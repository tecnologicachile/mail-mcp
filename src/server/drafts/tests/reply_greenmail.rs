use super::{
    DATE, DraftSendInput, DraftUpdateInput, MailImapServer, MessageId, ServerConfig,
    drafts_with_subject, ensure_uidvalidity_matches_readonly, greenmail_draft_config, imap,
    imap_expunge_message, mime, prepare_draft_for_send,
};

async fn source_flags(
    config: &ServerConfig,
    session: &mut imap::ImapSession,
    id: &MessageId,
) -> Vec<String> {
    ensure_uidvalidity_matches_readonly(config, session, id)
        .await
        .unwrap();
    let mut flags = imap::fetch_flags(config, session, id.uid).await.unwrap();
    flags.retain(|f| !f.eq_ignore_ascii_case(r"\Recent"));
    flags.sort();
    flags
}

pub(super) async fn exercise_reply_cycle() {
    use mailparse::MailHeaderMap;
    use rmcp::handler::server::wrapper::Parameters;

    let mut config = greenmail_draft_config();
    config.smtp_accounts.clear();
    config.write_enabled = false;
    config.smtp_write_enabled = false;
    config.drafts_enabled = true;
    let server = MailImapServer::new(config.clone(), None);
    let account = config.get_account("default").unwrap();
    let mut session = imap::connect_authenticated(&config, account, None)
        .await
        .unwrap();

    for has_parent in [true, false] {
        let subject = format!("review {}", uuid::Uuid::new_v4().simple());
        let reply_subject = format!("Re: {subject}");
        let parent = if has_parent {
            "Message-ID: <parent@example.org>\r\n"
        } else {
            ""
        };
        let original = format!(
            "From: {}\r\nCc: peer@example.net\r\nSubject: {subject}\r\n\
             {parent}References: <root@example.org>\r\n\r\nOriginal\r\n",
            account.user
        );
        imap::append(&config, &mut session, "INBOX", None, original.as_bytes())
            .await
            .unwrap();
        let uidvalidity = imap::select_mailbox_readonly(&config, &mut session, "INBOX")
            .await
            .unwrap();
        let uids = imap::uid_search(&config, &mut session, &format!("SUBJECT \"{subject}\""))
            .await
            .unwrap();
        assert_eq!(uids.len(), 1);
        let source = MessageId {
            account_id: account.account_id.clone(),
            mailbox: "INBOX".into(),
            uidvalidity,
            uid: uids[0],
        };
        let locator = source.encode();
        let flags_before = source_flags(&config, &mut session, &source).await;
        let input = serde_json::from_value(serde_json::json!({
            "message_id": locator, "reply_all": true, "body_text": "First version"
        }))
        .unwrap();
        let started = std::time::Instant::now();
        let envelope = server.draft_reply(Parameters(input)).await.unwrap().0;
        assert!(!envelope.meta.now_utc.is_empty());
        assert!(u128::from(envelope.meta.duration_ms) <= started.elapsed().as_millis());
        assert_eq!(
            envelope.data["status"],
            if has_parent { "ok" } else { "partial" }
        );
        if !has_parent {
            assert!(
                envelope
                    .summary
                    .contains("outside the original conversation")
            );
            assert_eq!(
                envelope.data["issues"][0]["code"],
                "missing_or_invalid_message_id"
            );
        }
        assert!(envelope.data["draft_id"].is_string());
        assert_eq!(envelope.data["source_message_id"], locator);
        assert_ne!(envelope.data["message_id"], "<parent@example.org>");
        let flags_after = source_flags(&config, &mut session, &source).await;
        assert_eq!(flags_before, flags_after);
        assert_eq!(drafts_with_subject(&server, &reply_subject).await.len(), 1);

        let draft_id = envelope.data["draft_id"].as_str().unwrap();
        let draft = MessageId::parse(draft_id).unwrap();
        ensure_uidvalidity_matches_readonly(&config, &mut session, &draft)
            .await
            .unwrap();
        let draft_flags = imap::fetch_flags(&config, &mut session, draft.uid)
            .await
            .unwrap();
        for flag in [r"\Draft", r"\Seen"] {
            assert!(draft_flags.iter().any(|f| f.eq_ignore_ascii_case(flag)));
        }
        let raw = imap::fetch_raw_message(&config, &mut session, draft.uid)
            .await
            .unwrap();
        let headers = mailparse::parse_mail(&raw).unwrap().headers;
        assert_eq!(
            headers.get_first_value("From").as_deref(),
            Some(account.user.as_str())
        );
        assert_eq!(
            headers.get_first_value("Message-ID").unwrap(),
            envelope.data["message_id"]
        );
        assert_eq!(headers.get_first_value("To"), None);
        assert_eq!(
            headers.get_first_value("Cc").as_deref(),
            Some("peer@example.net")
        );
        assert_eq!(
            headers.get_first_value("In-Reply-To").as_deref(),
            has_parent.then_some("<parent@example.org>")
        );
        assert_eq!(
            headers.get_first_value("References").unwrap(),
            if has_parent {
                "<root@example.org> <parent@example.org>"
            } else {
                "<root@example.org>"
            }
        );
        assert_eq!(
            headers.get_first_value("Subject").as_deref(),
            Some(reply_subject.as_str())
        );

        let updated = server
            .draft_update(Parameters(DraftUpdateInput {
                account_id: account.account_id.clone(),
                draft_id: draft_id.into(),
                #[cfg(mail_identity)]
                from_email: None,
                to: vec![],
                cc: vec!["peer@example.net".into()],
                bcc: vec![],
                subject: reply_subject.clone(),
                body_text: Some("Revised version".into()),
                body_html: None,
                reply_to: None,
                in_reply_to: headers.get_first_value("In-Reply-To"),
                references: headers.get_first_value("References"),
                attachments: vec![],
            }))
            .await
            .unwrap()
            .0
            .data;
        assert_eq!(updated["status"], "ok");
        assert_eq!(updated["previous_draft_removed"], true);
        assert_ne!(updated["draft_id"], envelope.data["draft_id"]);
        let new_id = updated["draft_id"].as_str().unwrap();
        let new_draft = MessageId::parse(new_id).unwrap();
        ensure_uidvalidity_matches_readonly(&config, &mut session, &new_draft)
            .await
            .unwrap();
        let replacement = imap::fetch_raw_message(&config, &mut session, new_draft.uid)
            .await
            .unwrap();
        let parsed = mailparse::parse_mail(&replacement).unwrap();
        assert_eq!(
            mime::extract_body_text(&parsed).unwrap().trim(),
            "Revised version"
        );
        let replacement_headers = parsed.headers;
        assert_eq!(replacement_headers.get_first_value("To"), None);
        assert_eq!(
            replacement_headers.get_first_value("Cc").as_deref(),
            Some("peer@example.net")
        );
        for name in ["Subject", "In-Reply-To", "References"] {
            assert_eq!(
                replacement_headers.get_first_value(name),
                headers.get_first_value(name)
            );
        }
        assert_eq!(
            prepare_draft_for_send(&replacement, DATE)
                .unwrap()
                .recipients,
            ["peer@example.net"]
        );
        let Err(disabled) = server
            .draft_send(Parameters(DraftSendInput {
                account_id: account.account_id.clone(),
                draft_id: new_id.into(),
            }))
            .await
        else {
            panic!("draft_send accepted a disabled send gate")
        };
        assert!(disabled.message.contains("MAIL_SMTP_WRITE_ENABLED"));

        let mut sent_matches = 0;
        for folder in imap::list_all_mailboxes(&config, &mut session)
            .await
            .unwrap()
        {
            if imap::is_sent_folder_name(folder.name()) {
                imap::select_mailbox_readonly(&config, &mut session, folder.name())
                    .await
                    .unwrap();
                sent_matches += imap::uid_search(
                    &config,
                    &mut session,
                    &format!("SUBJECT \"{reply_subject}\""),
                )
                .await
                .unwrap()
                .len();
            }
        }
        assert_eq!(sent_matches, 0);
        imap_expunge_message(&config, &mut session, &new_draft)
            .await
            .unwrap();
        imap_expunge_message(&config, &mut session, &source)
            .await
            .unwrap();
    }
}
