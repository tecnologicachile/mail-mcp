//! Preserve the original SMTP operations when their preview-capable modules
//! are absent. Each operation independently selects its own source reader.

#[cfg(not(mail_reply))]
use std::collections::BTreeSet;

#[cfg(not(mail_reply))]
use lettre::message::Mailbox;
#[cfg(any(not(mail_reply), not(mail_forward)))]
use tracing::warn;

#[cfg(any(not(mail_reply), not(mail_forward)))]
use super::{
    MailImapServer, ensure_uidvalidity_matches_readonly, parse_and_validate_message_id,
    require_smtp_write_enabled, validate_account_id, validate_email_no_wrapper_leak,
};
#[cfg(not(mail_forward))]
use super::{compose_sender, validate_email_recipients};
#[cfg(not(mail_reply))]
use super::{decode_attachments, extract_attachments_from_message};
#[cfg(any(not(mail_reply), not(mail_forward)))]
use crate::errors::{AppError, AppResult};
#[cfg(not(mail_reply))]
use crate::identity::{choose, reply_sender, self_addresses};
#[cfg(not(mail_forward))]
use crate::mime;
#[cfg(not(mail_reply))]
use crate::mime::addresses::Headers;
#[cfg(any(not(mail_reply), not(mail_forward)))]
use crate::{imap, smtp};

#[cfg(any(not(mail_reply), not(mail_forward)))]
impl MailImapServer {
    /// The legacy BODY[] compatibility retry is safe only under EXAMINE.
    async fn legacy_source(&self, account_id: &str, locator: &str) -> AppResult<Vec<u8>> {
        let id = parse_and_validate_message_id(account_id, locator)?;
        let account = self.config.get_account(account_id)?;
        let mut session =
            imap::connect_authenticated(&self.config, account, self.token_manager.as_deref())
                .await?;
        ensure_uidvalidity_matches_readonly(&self.config, &mut session, &id).await?;
        imap::fetch_raw_message(&self.config, &mut session, id.uid).await
    }

    async fn send_legacy(
        &self,
        account: &smtp::SmtpAccountConfig,
        composition: &smtp::EmailComposition,
    ) -> AppResult<(String, Option<bool>)> {
        let sent = smtp::send_email(
            account,
            self.token_manager.as_deref(),
            self.config.smtp_connect_timeout_ms,
            self.config.smtp_send_timeout_ms,
            composition,
        )
        .await?;
        let saved = if self.config.should_save_sent(&account.account_id) {
            match self
                .save_to_sent_folder(&account.account_id, &sent.rfc822)
                .await
            {
                Ok(()) => Some(true),
                Err(error) => {
                    warn!(
                        account_id = account.account_id,
                        "failed to save message to IMAP Sent folder: {error}"
                    );
                    Some(false)
                }
            }
        } else {
            None
        };
        Ok((sent.message_id, saved))
    }

    #[cfg(not(mail_reply))]
    pub(super) async fn dispatch_reply(
        &self,
        input: crate::models::SmtpReplyMessageInput,
    ) -> AppResult<(String, serde_json::Value)> {
        require_smtp_write_enabled(&self.config)?;
        validate_account_id(&input.account_id)?;
        validate_email_no_wrapper_leak("body_text", &input.body_text)?;
        if let Some(h) = input.body_html.as_deref() {
            validate_email_no_wrapper_leak("body_html", h)?;
        }

        // Reject unauthorized choices before reading the source message.
        let smtp_config = self.config.get_smtp_account(&input.account_id)?;
        let selected = choose(smtp_config, input.from_email.as_deref())?;
        let raw_bytes = self
            .legacy_source(&input.account_id, &input.message_id)
            .await?;
        let parsed = mailparse::parse_mail(&raw_bytes)
            .map_err(|_| AppError::invalid("cannot parse the original message for a reply"))?;

        let headers = Headers::parse(&raw_bytes)?;
        let sender = match selected {
            Some(sender) => sender,
            None => reply_sender(smtp_config, None, &headers)?,
        };
        let imap_user = &self.config.get_account(&input.account_id)?.user;
        let own = self_addresses(Some(smtp_config), Some(imap_user))?;
        let (to, cc) = reply_targets(&headers, input.reply_all, &own)?;

        // Extract headers for reply
        let get_header = |name: &str| -> Option<String> {
            parsed
                .headers
                .iter()
                .find(|h| h.get_key().eq_ignore_ascii_case(name))
                .map(|h| h.get_value())
        };

        let original_subject = get_header("Subject").unwrap_or_default();
        let original_message_id = get_header("Message-ID").unwrap_or_default();
        let original_references = get_header("References");

        // Build reply subject
        let reply_subject = if original_subject.to_ascii_lowercase().starts_with("re:") {
            original_subject.clone()
        } else {
            format!("Re: {original_subject}")
        };

        // Build References header: original References + original Message-ID
        let references = match original_references {
            Some(refs) => format!("{refs} {original_message_id}"),
            None => original_message_id.clone(),
        };

        // Collect attachments: original email's + any new ones
        let mut attachments = decode_attachments(
            &input.attachments,
            self.config.attachment_upload_dir.as_deref(),
        )?;
        if input.include_original_attachments {
            let original_attachments = extract_attachments_from_message(&parsed);
            attachments.extend(original_attachments);
        }

        let composition = smtp::EmailComposition {
            from: smtp_config.sender_header_for(&sender),
            to,
            cc,
            bcc: vec![],
            subject: reply_subject,
            body_text: Some(input.body_text),
            body_html: input.body_html,
            reply_to: None,
            in_reply_to: Some(original_message_id),
            references: Some(references),
            attachments,
        };

        let (message_id, saved_to_sent) = self.send_legacy(smtp_config, &composition).await?;
        let summary = match composition.to.first().or_else(|| composition.cc.first()) {
            Some(recipient) => format!("Reply sent to {recipient}"),
            None => "Reply sent".to_owned(),
        };
        let data = serde_json::json!({
            "status": "ok",
            "account_id": input.account_id,
            "message_id": message_id,
            "in_reply_to": input.message_id,
            "saved_to_sent": saved_to_sent,
        });
        Ok((summary, data))
    }

    #[cfg(not(mail_forward))]
    pub(super) async fn dispatch_forward(
        &self,
        input: crate::models::SmtpForwardMessageInput,
    ) -> AppResult<(String, serde_json::Value)> {
        require_smtp_write_enabled(&self.config)?;
        validate_account_id(&input.account_id)?;
        validate_email_recipients(&input.to, "to")?;
        if let Some(t) = input.body_text.as_deref() {
            validate_email_no_wrapper_leak("body_text", t)?;
        }
        if let Some(h) = input.body_html.as_deref() {
            validate_email_no_wrapper_leak("body_html", h)?;
        }

        let smtp_config = self.config.get_smtp_account(&input.account_id)?;
        let from = compose_sender(smtp_config, input.from_email.as_deref())?;
        let raw_bytes = self
            .legacy_source(&input.account_id, &input.message_id)
            .await?;
        let parsed = mailparse::parse_mail(&raw_bytes)
            .map_err(|e| AppError::Internal(format!("failed to parse original message: {e}")))?;

        let get_header = |name: &str| -> Option<String> {
            parsed
                .headers
                .iter()
                .find(|h| h.get_key().eq_ignore_ascii_case(name))
                .map(|h| h.get_value())
        };

        let original_subject = get_header("Subject").unwrap_or_default();
        let original_from = get_header("From").unwrap_or_default();
        let original_date = get_header("Date").unwrap_or_default();

        let fwd_subject = if original_subject.to_ascii_lowercase().starts_with("fwd:") {
            original_subject.clone()
        } else {
            format!("Fwd: {original_subject}")
        };

        // Build forward body with original message inline
        let original_body = mime::extract_body_text(&parsed).unwrap_or_default();
        let forward_text = format!(
            "{}\n\n---------- Forwarded message ----------\nFrom: {}\nDate: {}\nSubject: {}\n\n{}",
            input.body_text.as_deref().unwrap_or(""),
            original_from,
            original_date,
            original_subject,
            original_body,
        );

        let composition = smtp::EmailComposition {
            from,
            to: input.to.clone(),
            cc: vec![],
            bcc: vec![],
            subject: fwd_subject,
            body_text: Some(forward_text),
            body_html: input.body_html,
            reply_to: None,
            in_reply_to: None,
            references: None,
            attachments: vec![],
        };

        let (message_id, saved_to_sent) = self.send_legacy(smtp_config, &composition).await?;
        let summary = format!("Forwarded to {} recipient(s)", input.to.len());
        let data = serde_json::json!({
            "status": "ok",
            "account_id": input.account_id,
            "message_id": message_id,
            "forwarded_from": input.message_id,
            "saved_to_sent": saved_to_sent,
        });
        Ok((summary, data))
    }
}

#[cfg(not(mail_reply))]
/// Keep the original From as the primary target. Only reply-all excludes self.
fn reply_targets(
    headers: &Headers<'_>,
    all: bool,
    own: &BTreeSet<String>,
) -> AppResult<(Vec<String>, Vec<String>)> {
    let mut to = headers.mailboxes("From")?.unwrap_or_default();
    if to.is_empty() {
        return Err(AppError::invalid("reply requires an original From mailbox"));
    }
    let cc = if all {
        to.extend(headers.mailboxes("To")?.unwrap_or_default());
        headers.mailboxes("Cc")?.unwrap_or_default()
    } else {
        Vec::new()
    };

    // Validate every participating field before filtering. The first occurrence
    // supplies the display name and determines which list receives the address.
    let mut seen = BTreeSet::new();
    let mut render = |list: Vec<Mailbox>| {
        list.into_iter()
            .filter(|m| {
                let key = str::to_ascii_lowercase(m.email.as_ref());
                (!all || !own.contains(&key)) && seen.insert(key)
            })
            .map(|m| m.to_string())
            .collect::<Vec<_>>()
    };
    let to = render(to);
    let cc = render(cc);
    if to.is_empty() && cc.is_empty() {
        return Err(AppError::invalid(
            "reply-all has no recipients after excluding self",
        ));
    }
    Ok((to, cc))
}

#[cfg(test)]
mod tests {
    use crate::config::ServerConfig;
    use crate::config_file::Settings;
    use crate::errors::{AppError, AppResult};
    use crate::identity::{parse_list, reply_sender, self_addresses};
    use crate::mime::addresses::Headers;
    use crate::models::SmtpForwardMessageInput;
    use crate::server::{MailImapServer, compose_sender};

    fn identity_fixture() -> ServerConfig {
        let settings = Settings::from([
            ("MAIL_SMTP_WORK_HOST".to_owned(), "127.0.0.1".to_owned()),
            (
                "MAIL_SMTP_WORK_USER".to_owned(),
                "login@example.net".to_owned(),
            ),
            ("MAIL_SMTP_WORK_FROM_NAME".to_owned(), "Shop".to_owned()),
            ("MAIL_SMTP_WRITE_ENABLED".to_owned(), "true".to_owned()),
            ("MAIL_SMTP_SAVE_SENT".to_owned(), "false".to_owned()),
        ]);
        let mut config = ServerConfig::load(&settings).unwrap();
        config.smtp_accounts.get_mut("work").unwrap().from_addresses =
            Some(parse_list("shop@example.com,notes@example.org").unwrap());
        config
    }

    fn resolve_fixture(
        raw: &[u8],
        choice: Option<&str>,
        all: bool,
    ) -> AppResult<(String, Vec<String>, Vec<String>)> {
        let config = identity_fixture();
        let account = &config.smtp_accounts["work"];
        let headers = Headers::parse(raw)?;
        let from = reply_sender(account, choice, &headers)?;
        let own = self_addresses(Some(account), Some("imap@example.org"))?;
        #[cfg(not(mail_reply))]
        let (to, cc) = super::reply_targets(&headers, all, &own)?;
        #[cfg(mail_reply)]
        let (to, cc) = crate::mime::reply::parse(&headers, all)?
            .recipients(all, &own.into_iter().collect::<Vec<_>>())?;
        Ok((from, to, cc))
    }

    #[test]
    fn identity_reply_choice_and_fields() {
        let raw = b"From: shop@example.com\r\nReply-To: other@example.net\r\nTo: SHOP@example.com\r\nCc: team@example.net\r\n\r\n";
        let (from, to, cc) = resolve_fixture(raw, None, true).unwrap();
        assert_eq!(from, "shop@example.com");
        assert_eq!(cc, ["team@example.net"]);
        let ordinary = resolve_fixture(raw, None, false).unwrap().1;
        if cfg!(mail_reply) {
            assert_eq!(to, ["other@example.net"]);
            assert_eq!(ordinary, ["other@example.net"]);
        } else {
            assert!(to.is_empty());
            assert_eq!(ordinary, ["shop@example.com"]);
        }
        assert!(resolve_fixture(raw, Some("login@example.net"), false).is_err());
        assert_eq!(
            resolve_fixture(raw, Some("notes@example.org"), false)
                .unwrap()
                .0,
            "notes@example.org"
        );
        let fake =
            b"From: a@example.org\r\nTo: =?UTF-8?Q?shop=40example.com?= <x@example.net>\r\n\r\n";
        assert!(resolve_fixture(fake, None, false).is_err());
        let dup = b"From: a@example.org\r\nTo: shop@example.com\r\ntO: shop@example.com\r\n\r\n";
        assert!(resolve_fixture(dup, None, false).is_err());
        assert!(resolve_fixture(dup, Some("shop@example.com"), false).is_ok());
        assert!(resolve_fixture(dup, Some("shop@example.com"), true).is_err());
    }

    #[test]
    fn identity_reply_allows_display_name_spacing() {
        let raw =
            b"From: Example  Team <team@example.org>\r\nTo: West  Shop <SHOP@example.com>\r\n\r\n";
        let (from, to, cc) = resolve_fixture(raw, None, true).unwrap();
        assert_eq!(from, "shop@example.com");
        assert_eq!(to, ["Example  Team <team@example.org>"]);
        assert!(cc.is_empty());
    }

    #[test]
    fn identity_reply_matrix() {
        for (to, cc, ok) in [
            (
                "shop@example.com",
                Some("SHOP@example.com, team@example.net"),
                true,
            ),
            ("shop@example.com, notes@example.org", None, false),
            (
                "\"West, Shop\" <shop@example.com>",
                Some("team: a@example.org, b@example.org;"),
                true,
            ),
            ("shop@example.com", Some("bad, good@example.org"), false),
            ("shop+tag@example.com", None, false),
            ("shop@example.com", Some("login@example.net"), false),
        ] {
            let cc = cc.map(|addr| format!("Cc: {addr}\r\n")).unwrap_or_default();
            let raw = format!("From: shop@example.com\r\nTo: {to}\r\n{cc}\r\n");
            assert_eq!(
                resolve_fixture(raw.as_bytes(), None, true).is_ok(),
                ok,
                "{raw}"
            );
        }
    }

    #[test]
    fn identity_reply_deduplicates_in_wire_order_and_removes_self() {
        let raw = b"From: First <A@example.net>, imap@example.org\r\nTo: a@example.net, shop@example.com, Notshop@example.com, b@example.org\r\nCc: login@example.net, notes@example.org, B@example.org, c@example.net\r\n\r\n";
        let (_, to, cc) = resolve_fixture(raw, Some("shop@example.com"), true).unwrap();
        assert_eq!(
            to,
            [
                "First <A@example.net>",
                "Notshop@example.com",
                "b@example.org"
            ]
        );
        assert_eq!(cc, ["c@example.net"]);
    }

    #[test]
    fn identity_reply_missing_and_ambiguous_are_distinct() {
        let missing = b"From: shop@example.com\r\nBcc: shop@example.com\r\nDelivered-To: notes@example.org\r\n\r\n";
        let ambiguous =
            b"From: a@example.net\r\nTo: shop@example.com\r\nCc: notes@example.org\r\n\r\n";
        for (raw, reason) in [
            (missing.as_slice(), "no"),
            (ambiguous.as_slice(), "multiple"),
        ] {
            assert!(matches!(
                resolve_fixture(raw, None, false),
                Err(AppError::InvalidInput(e)) if e.starts_with(reason) && e.contains("from_email") && !e.contains('@')
            ));
        }
    }

    #[test]
    fn identity_reply_validates_primary_even_with_explicit_choice() {
        for field in [
            "",
            "From: undisclosed:;\r\n",
            "From: a@example.org\r\nFrom: a@example.org\r\n",
            "From: bad, a@example.org\r\n",
        ] {
            let raw = format!("{field}To: shop@example.com\r\n\r\n");
            assert!(resolve_fixture(raw.as_bytes(), Some("shop@example.com"), false).is_err());
        }
    }

    #[tokio::test]
    async fn identity_reply_preflight() {
        let server = MailImapServer::new(identity_fixture(), None);
        for (choice, reason) in [
            (
                "login@example.net",
                "from_email must match a configured sender",
            ),
            (
                "shop@example.com",
                "message_id account does not match account_id",
            ),
        ] {
            let input = serde_json::from_value(serde_json::json!({
                "account_id": "work",
                "message_id": "imap:other:INBOX:1:2",
                "from_email": choice,
                "body_text": "Hi"
            }))
            .unwrap();
            assert!(matches!(
                server.smtp_reply_message_impl(input).await,
                Err(AppError::InvalidInput(e)) if e == reason
            ));
        }
    }

    #[tokio::test]
    async fn identity_outbound_preflight() {
        let config = identity_fixture();
        let account = &config.smtp_accounts["work"];
        assert_eq!(
            compose_sender(account, Some("NOTES@EXAMPLE.ORG")).unwrap(),
            "Shop <notes@example.org>"
        );

        let server = MailImapServer::new(config, None);
        let mut args = serde_json::json!({
            "account_id": "work",
            "to": ["a@example.com"],
            "subject": "Hi",
            "body_text": "Hi",
            "attachments": [{"content_base64": "!"}],
            "message_id": "imap:other:INBOX:1:2"
        });
        let send = serde_json::from_value(args.clone()).unwrap();
        assert!(matches!(
            server.smtp_send_message_impl(send).await,
            Err(AppError::InvalidInput(e)) if e.contains("from_email")
        ));

        args["from_email"] = serde_json::json!("notes@example.org");
        let forward: SmtpForwardMessageInput = serde_json::from_value(args).unwrap();
        assert_eq!(forward.from_email.as_deref(), Some("notes@example.org"));
        assert!(matches!(
            server.smtp_forward_message_impl(forward).await,
            Err(AppError::InvalidInput(e)) if e == "message_id account does not match account_id"
        ));
    }

    #[tokio::test]
    async fn identity_outbound_forward_missing() {
        let server = MailImapServer::new(identity_fixture(), None);
        let input = serde_json::from_value(serde_json::json!({
            "account_id": "work",
            "message_id": "imap:work:INBOX:1:2",
            "to": ["a@example.com"]
        }))
        .unwrap();
        assert!(matches!(
            server.smtp_forward_message_impl(input).await,
            Err(AppError::InvalidInput(e)) if e.contains("from_email")
        ));
    }
}
