use super::super::reply::{reply_result, thread_warning};
use super::{
    AppError, CreatedDraft, DATE, DraftBackend, DraftContent, DraftUpdateInput, MailImapServer,
    ToolIssue, draft_input, oauth2_config, prepare_draft_for_send, routing_test_config, smtp,
    validate_draft_content, validate_reply_content,
};
use crate::mime::{addresses::Headers, reply};
use crate::models::DraftReplyInput;

#[test]
fn reply_save_both_warnings() {
    let created = CreatedDraft {
        draft_id: None,
        message_id: Some("<new@example.org>".into()),
        issues: vec![ToolIssue::from_error(
            "locate_draft",
            &AppError::Timeout("lookup".into()),
        )],
    };
    let (summary, data) = reply_result(
        "default",
        "imap:default:INBOX:12:34",
        created,
        vec![thread_warning()],
    );
    assert_eq!(data["status"], "partial");
    assert!(summary.contains("outside the original conversation"));
    assert!(summary.contains("draft_list"));
    assert_eq!(summary.matches("Draft saved.").count(), 1);
    assert!(data["draft_id"].is_null());
    assert_eq!(data["source_message_id"], "imap:default:INBOX:12:34");
    assert_eq!(data["message_id"], "<new@example.org>");
    assert_eq!(data["issues"][0]["code"], "missing_or_invalid_message_id");
    assert_eq!(data["issues"][1]["stage"], "locate_draft");
    assert_eq!(data["issues"][1]["code"], "timeout");
    assert_eq!(data["issues"][1]["message"], "operation timed out: lookup");
    assert!(
        data["issues"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["retryable"] == false)
    );
}

#[test]
fn reply_save_known_id() {
    let created = CreatedDraft {
        draft_id: Some("imap:default:Drafts:7:8".into()),
        message_id: Some("<new@example.org>".into()),
        issues: vec![],
    };
    let (summary, data) = reply_result(
        "default",
        "imap:default:INBOX:12:34",
        created,
        vec![thread_warning()],
    );
    assert_eq!(data["draft_id"], "imap:default:Drafts:7:8");
    assert_eq!(data["status"], "partial");
    assert_eq!(
        summary,
        "Draft saved. The original has no usable Message-ID, so the draft may appear outside the original conversation."
    );
}

fn check_cc_edit(raw: &[u8], content: &DraftContent) -> super::AppResult<()> {
    super::allow_cc_edit(&Headers::parse(raw)?, content)
}

pub(super) fn smtp_account() -> smtp::SmtpAccountConfig {
    smtp::SmtpAccountConfig {
        account_id: "default".into(),
        host: "127.0.0.1".into(),
        port: 0,
        user: "auth@example.org".into(),
        pass: None,
        security: smtp::SmtpSecurity::Starttls,
        auth_method: crate::config::AuthMethod::Password,
        save_sent: None,
        from_email: Some("team@example.org".into()),
        #[cfg(mail_identity)]
        from_addresses: None,
        from_name: Some("Support, Team".into()),
    }
}

fn imap_config() -> super::ServerConfig {
    let mut config = routing_test_config();
    config.accounts.insert(
        "default".into(),
        crate::config::AccountConfig {
            account_id: "default".into(),
            host: "localhost".into(),
            port: 0,
            secure: true,
            user: "team@example.org".into(),
            pass: None,
            auth_method: crate::config::AuthMethod::Password,
        },
    );
    config
}

fn cc_only_content() -> DraftContent {
    let mut c = DraftContent::from(draft_input("Re: test", "answer"));
    c.to.clear();
    c.bcc.clear();
    c.attachments.clear();
    c.cc = vec!["peer@example.net".into()];
    c
}

#[test]
fn reply_cc_edit_shape() {
    let mut c = cc_only_content();
    assert!(validate_draft_content(&c).is_err());
    assert!(validate_reply_content(&c).is_ok());
    let stored = b"Cc: peer@example.net\r\n\r\n";
    assert!(check_cc_edit(stored, &c).is_ok());
    for extra in [
        "Bcc:",
        "Bcc hidden@example.net",
        "To broken@example.net",
        "Bcc : hidden@example.net",
        "bCC: hidden@example.net",
        "To:",
        "To: a@example.org",
        "Cc: bad",
        "CC: peer@example.net",
    ] {
        assert!(
            check_cc_edit(
                format!("Cc: peer@example.net\r\n{extra}\r\n\r\n").as_bytes(),
                &c
            )
            .is_err()
        );
    }
    for invalid in [
        "",
        "Cc:",
        "Cc: List:;",
        "Cc: bad",
        "Cc: good@example.net, bad",
    ] {
        assert!(check_cc_edit(format!("{invalid}\r\n\r\n").as_bytes(), &c).is_err());
    }
    assert!(
        check_cc_edit(
            b"cC: \"Peer, One\" <one@example.net>,\r\n two@example.net\r\n\r\n",
            &c
        )
        .is_ok()
    );
    c.cc = vec!["broken@@example.net".into()];
    assert!(check_cc_edit(stored, &c).is_err());
    c.cc = vec!["peer@example.net".into()];
    c.bcc.push("hidden@example.net".into());
    assert!(check_cc_edit(stored, &c).is_err());
}

#[test]
fn reply_cc_render() {
    let c = cc_only_content();
    let server = MailImapServer::new(imap_config(), None);
    #[cfg(mail_identity)]
    let c = DraftContent {
        sender_header: Some("team@example.org".into()),
        ..c
    };
    let msg = server.render_for_append("default", &c, &[]).unwrap();
    check_cc_edit(&msg.rfc822, &c).unwrap();
    let prepared = prepare_draft_for_send(&msg.rfc822, DATE).unwrap();
    assert_eq!(prepared.envelope_from, "team@example.org");
    assert_eq!(prepared.recipients, ["peer@example.net"]);
    assert!(
        !String::from_utf8_lossy(&prepared.rfc822)
            .to_lowercase()
            .contains("\r\nto:")
    );
}

#[test]
fn reply_cc_limits() {
    let mut c = cc_only_content();
    for n in [0, 1, 50, 51] {
        c.cc = (0..n).map(|i| format!("peer{i}@example.net")).collect();
        assert_eq!(validate_reply_content(&c).is_ok(), (1..=50).contains(&n));
    }
    c.cc.clear();
    c.to.push("peer@example.net".into());
    assert!(validate_reply_content(&c).is_ok());
    c.bcc.push("hidden@example.net".into());
    assert!(validate_reply_content(&c).is_err());
    assert!(validate_draft_content(&c).is_ok());
}

#[tokio::test]
async fn reply_cc_update_preflight() {
    let mut config = imap_config();
    let server = MailImapServer::new(config.clone(), None);
    let mut message = serde_json::json!({
        "draft_id": "imap:other:Drafts:1:2", "cc": ["peer@example.net"],
        "subject": "Re: test", "body_text": "answer"
    });
    assert!(serde_json::from_value::<DraftUpdateInput>(message.clone()).is_err());
    message["to"] = serde_json::json!([]);
    let update = || serde_json::from_value::<DraftUpdateInput>(message.clone()).unwrap();
    // Account binding must precede attachment access as well as connecting.
    let mut wrong_account = update();
    wrong_account.attachments = serde_json::from_value(serde_json::json!([{
        "filename": "synthetic.txt", "content_base64": "!"
    }]))
    .unwrap();
    assert!(matches!(server.draft_update_impl(wrong_account).await,
        Err(AppError::InvalidInput(msg)) if msg.contains("account does not match")));
    for invalid in [
        "broken@@example.net",
        "peer@example.net\r\nBcc: hidden@example.net",
    ] {
        let mut input = update();
        input.cc = vec![invalid.into()];
        input.draft_id = "imap:default:Drafts:1:2".into();
        assert!(matches!(
            server.draft_update_impl(input).await,
            Err(AppError::InvalidInput(_))
        ));
    }
    config
        .graph_oauth2_accounts
        .insert("default".into(), oauth2_config());
    for backend in [DraftBackend::Graph, DraftBackend::Ews] {
        if backend == DraftBackend::Ews {
            config.ews_accounts.insert(
                "default".into(),
                crate::ews::EwsAccountConfig {
                    user: "team@example.org".into(),
                },
            );
        }
        let server = MailImapServer::new(config.clone(), None);
        let mut input = update();
        input.draft_id = "external-id".into();
        assert!(matches!(server.draft_update_impl(input).await,
            Err(AppError::InvalidInput(msg)) if msg.contains("to must have at least one recipient")));
    }
}

#[test]
fn reply_input_defaults() {
    let request = serde_json::json!({"message_id":"imap:default:INBOX:12:34","body_text":"Yes"});
    let input: DraftReplyInput = serde_json::from_value(request.clone()).unwrap();
    assert_eq!(input.account_id, "default");
    assert!(!input.reply_all && !input.quote_original && !input.include_original_attachments);
    assert!(input.attachments.is_empty() && input.from_email.is_none());
}

#[test]
fn reply_input_rejects_overrides() {
    let request = serde_json::json!({"message_id":"imap:default:INBOX:12:34","body_text":"Yes"});
    for key in [
        "to",
        "cc",
        "bcc",
        "send",
        "subject",
        "references",
        "in_reply_to",
        "reply_to",
    ] {
        let mut v = request.clone();
        v[key] = serde_json::Value::Null;
        assert!(
            serde_json::from_value::<DraftReplyInput>(v).is_err(),
            "{key}"
        );
    }
}

#[test]
fn reply_input_policy() {
    let config = || {
        let mut config = routing_test_config();
        config.accounts.insert(
            "default".into(),
            crate::config::AccountConfig {
                account_id: "default".into(),
                host: "127.0.0.1".into(),
                port: 0,
                secure: true,
                user: "box@example.org".into(),
                pass: None,
                auth_method: crate::config::AuthMethod::Password,
            },
        );
        config
    };
    let request = serde_json::json!({"message_id":"imap:default:INBOX:12:34","body_text":"Yes"});
    let input = || serde_json::from_value::<DraftReplyInput>(request.clone()).unwrap();
    let assert_invalid = |config, input, expected: &str| {
        let server = MailImapServer::new(config, None);
        assert!(matches!(server.check_reply(input),
            Err(AppError::InvalidInput(message)) if message.contains(expected)));
    };

    let server = MailImapServer::new(config(), None);
    let checked = server.check_reply(input()).unwrap();
    assert_eq!(checked.own, ["box@example.org"]);
    #[cfg(mail_identity)]
    assert_eq!(checked.sender_header.unwrap(), "box@example.org");
    #[cfg(not(mail_identity))]
    assert_eq!(
        server.imap_draft_from("default").unwrap(),
        "box@example.org"
    );
    assert_eq!(checked.id.account_id, "default");
    assert_eq!(checked.id.mailbox, "INBOX");
    assert_eq!(checked.id.uidvalidity, 12);
    assert_eq!(checked.id.uid, 34);
    assert_eq!(checked.input.body_text.as_deref(), Some("Yes"));
    assert!(checked.files.is_empty());

    let mut smtp_config = config();
    let account = smtp_account();
    let header = account.sender_header();
    smtp_config.smtp_accounts.insert("default".into(), account);
    let server = MailImapServer::new(smtp_config, None);
    let checked = server.check_reply(input()).unwrap();
    assert_eq!(checked.own, ["team@example.org"]);
    #[cfg(mail_identity)]
    assert_eq!(checked.sender_header.unwrap(), header);
    #[cfg(not(mail_identity))]
    assert_eq!(server.imap_draft_from("default").unwrap(), header);

    let mut disabled = config();
    disabled.drafts_enabled = false;
    assert_invalid(disabled, input(), "MAIL_DRAFTS_ENABLED");

    let mut graph = config();
    graph
        .graph_oauth2_accounts
        .insert("default".into(), oauth2_config());
    assert_invalid(graph, input(), "IMAP draft backend");

    let mut ews = config();
    ews.ews_accounts.insert(
        "default".into(),
        crate::ews::EwsAccountConfig {
            user: "box@example.org".into(),
        },
    );
    assert_invalid(ews, input(), "IMAP draft backend");

    let mut wrong_account = input();
    wrong_account.message_id = "imap:other:INBOX:12:34".into();
    assert_invalid(config(), wrong_account, "account does not match");

    for from in ["team@example.org", "", "    "] {
        let mut explicit = input();
        explicit.from_email = Some(from.into());
        explicit.attachments = vec![super::AttachmentInput::default()];
        assert_invalid(config(), explicit, "from_email");
    }

    let mut wrapped_text = input();
    wrapped_text.body_text = Some("<body_text>Yes</body_text>".into());
    assert_invalid(
        config(),
        wrapped_text,
        "body_text contains tool-call wrapper",
    );
    let mut wrapped_html = input();
    wrapped_html.body_html = Some("<body_html>Yes</body_html>".into());
    assert_invalid(
        config(),
        wrapped_html,
        "body_html contains tool-call wrapper",
    );

    let mut blank = input();
    blank.body_text = Some("  \n".into());
    blank.body_html = Some("\t".into());
    assert_invalid(config(), blank, "nonblank");

    let mut display_login = config();
    display_login.accounts.get_mut("default").unwrap().user = "Box <box@example.org>".into();
    assert_invalid(display_login, input(), "bare email address");

    let checked = MailImapServer::new(config(), None)
        .check_reply(
            serde_json::from_value(serde_json::json!({
                "message_id": "imap:default:INBOX:12:34",
                "body_html": "<p>Yes</p>",
                "from_email": null,
                "attachments": [{"filename": "synthetic.txt", "content_base64": "WWVz"}]
            }))
            .unwrap(),
        )
        .unwrap();
    assert!(checked.input.body_text.is_none());
    assert_eq!(checked.input.body_html.as_deref(), Some("<p>Yes</p>"));
    assert_eq!(checked.files.len(), 1);
    assert_eq!(checked.files[0].content, b"Yes");
}

#[test]
fn reply_headers_limits() {
    let resolve = |raw: &[u8], all: bool, own: &[String]| -> super::AppResult<DraftContent> {
        let headers = Headers::parse(raw)?;
        let reply = reply::parse(&headers, all)?;
        let mut c = cc_only_content();
        (c.to, c.cc) = reply.recipients(all, own)?;
        c.subject = reply.subject;
        validate_reply_content(&c)?;
        Ok(c)
    };
    for list in ["To", "Cc"] {
        let entries = (0..51)
            .map(|i| format!("p{i}@example.org"))
            .collect::<Vec<_>>()
            .join(", ");
        let raw = format!("From: me@example.org\r\n{list}: {entries}\r\n");
        let own = ["me@example.org".into(), "P50@example.org".into()];
        let DraftContent { to, cc, .. } = resolve(raw.as_bytes(), true, &own).unwrap();
        assert_eq!(to.len() + cc.len(), 50);
        assert!(resolve(raw.as_bytes(), true, &own[..1]).is_err());
    }
    let subject = |n| format!("From: me@example.org\r\nSubject: {}\r\n\r\n", "a".repeat(n));
    let h = resolve(subject(994).as_bytes(), false, &[]).unwrap();
    assert_eq!(h.subject.len(), 998);
    assert!(resolve(subject(995).as_bytes(), false, &[]).is_err());
    let raw = format!(
        "From: me@example.org\r\nSubject: {}\r\n\r\n",
        "é".repeat(498)
    );
    assert!(resolve(raw.as_bytes(), false, &[]).is_err());
}

#[tokio::test]
async fn reply_update_validation_order() {
    let server = MailImapServer::new(routing_test_config(), None);
    let input = serde_json::from_value(serde_json::json!({
        "draft_id": "imap:default:Drafts:1:2",
        "to": [], "subject": "Reply", "body_text": "Test"
    }))
    .unwrap();
    let error = server.draft_update_impl(input).await.unwrap_err();
    #[cfg(not(mail_identity))]
    assert!(
        matches!(error, AppError::InvalidInput(msg) if msg.contains("to must have at least one recipient"))
    );
    #[cfg(mail_identity)]
    assert!(matches!(error, AppError::NotFound(_)));
}

#[test]
fn reply_tool_discovery() {
    let tools = MailImapServer::tool_router().list_all();
    let tool = tools.iter().find(|t| t.name == "draft_reply").unwrap();
    let a = tool.annotations.as_ref().unwrap();
    assert_eq!(
        (
            a.read_only_hint,
            a.destructive_hint,
            a.idempotent_hint,
            a.open_world_hint
        ),
        (Some(false), Some(false), Some(false), Some(true))
    );
    assert_eq!(tool.input_schema["additionalProperties"], false);
    let fields = &tool.input_schema["properties"];
    assert_eq!(fields["account_id"]["default"], "default");
    for name in [
        "reply_all",
        "quote_original",
        "include_original_attachments",
    ] {
        assert_eq!(fields[name]["default"], false);
    }
    assert_eq!(fields["attachments"]["type"], "array");
    assert_eq!(
        tool.input_schema["required"],
        serde_json::json!(["message_id"])
    );

    let sender = fields["from_email"]["description"].as_str().unwrap();
    if cfg!(mail_identity) {
        assert!(sender.contains("To") && sender.contains("Cc") && sender.contains("authorized"));
    } else {
        assert!(sender.contains("null") && sender.contains("reject"));
    }
    let update = tools.iter().find(|t| t.name == "draft_update").unwrap();
    let to = update.input_schema["properties"]["to"]["description"]
        .as_str()
        .unwrap();
    assert!(to.contains("[]") && to.contains("Cc") && to.contains("no Bcc"));
}
