use sha2::{Digest, Sha256};

use crate::errors::{AppError, AppResult};
use crate::models::{ReplyFile, ReplyPage, SmtpReplyMessageInput};
use crate::server::preview::{
    FILE_PAGE_SIZE, field, length, next_cursor, optional, page_count, page_index, page_text,
};
use crate::smtp;

const VERSION: &str = "reply-v1";
const DISPOSITION: &str = "attachment";

pub(super) fn validate_digest(value: &str) -> AppResult<()> {
    crate::server::preview::validate_digest(VERSION, value)
}

pub(super) fn parse_cursor(raw: Option<&str>) -> AppResult<Option<(String, usize)>> {
    crate::server::preview::parse_cursor(VERSION, raw)
}

fn origin(input: &SmtpReplyMessageInput, index: usize) -> &'static str {
    if index < input.attachments.len() {
        "new"
    } else {
        "original"
    }
}

// Hash the prepared composition, excluding per-build MIME boundaries, Date and Message-ID.
pub(super) fn fingerprint(input: &SmtpReplyMessageInput, out: &smtp::Outbound) -> String {
    let mut hash = Sha256::new();
    let mail = &out.composition;
    field(&mut hash, VERSION);
    field(&mut hash, &input.account_id);
    field(&mut hash, &input.message_id);
    hash.update([
        u8::from(input.reply_all),
        u8::from(input.include_original_attachments),
    ]);
    field(&mut hash, &mail.from);
    optional(&mut hash, out.message.envelope().from().map(AsRef::as_ref));
    for list in [&mail.to, &mail.cc, &mail.bcc] {
        length(&mut hash, list.len());
        for address in list {
            field(&mut hash, address);
        }
    }
    field(&mut hash, &mail.subject);
    for value in [
        &mail.in_reply_to,
        &mail.references,
        &mail.reply_to,
        &mail.body_text,
        &mail.body_html,
    ] {
        optional(&mut hash, value.as_deref());
    }
    length(&mut hash, mail.attachments.len());
    for (index, file) in mail.attachments.iter().enumerate() {
        field(&mut hash, &file.filename);
        field(&mut hash, &file.content_type);
        // Replies attach ordinary files without a Content-ID.
        field(&mut hash, DISPOSITION);
        optional(&mut hash, None);
        field(&mut hash, origin(input, index));
        length(&mut hash, file.content.len());
        hash.update(Sha256::digest(&file.content));
    }
    format!("{VERSION}.{:x}", hash.finalize())
}

pub(super) fn page(
    input: &SmtpReplyMessageInput,
    out: &smtp::Outbound,
    enabled: bool,
    cursor: Option<(String, usize)>,
) -> AppResult<ReplyPage> {
    let fingerprint = fingerprint(input, out);
    let mail = &out.composition;
    let pages = page_count(
        mail.body_text.as_deref(),
        mail.body_html.as_deref(),
        mail.attachments.len(),
    );
    let index = page_index(cursor, &fingerprint, pages)?;
    let slice = |body: &Option<String>| body.as_deref().map(|s| page_text(s, index));
    let file_start = index * FILE_PAGE_SIZE;
    let attachments = mail
        .attachments
        .iter()
        .enumerate()
        .skip(file_start)
        .take(FILE_PAGE_SIZE)
        .map(|(i, file)| ReplyFile {
            filename: file.filename.clone(),
            media_type: file.content_type.clone(),
            disposition: DISPOSITION.to_owned(),
            origin: origin(input, i).to_owned(),
            cid: None,
            size_bytes: file.content.len(),
        })
        .collect();
    let next_cursor = next_cursor(&fingerprint, index, pages);
    Ok(ReplyPage {
        status: "ok".to_owned(),
        account_id: input.account_id.clone(),
        source_message_id: input.message_id.clone(),
        reply_all: input.reply_all,
        include_original_attachments: input.include_original_attachments,
        send_enabled: enabled,
        from: mail.from.clone(),
        envelope_from: out
            .message
            .envelope()
            .from()
            .ok_or_else(|| AppError::Internal("missing reply envelope sender".into()))?
            .to_string(),
        to: mail.to.clone(),
        cc: mail.cc.clone(),
        bcc: mail.bcc.clone(),
        subject: mail.subject.clone(),
        fingerprint,
        page: index,
        body_text: slice(&mail.body_text),
        body_html: slice(&mail.body_html),
        attachments,
        next_cursor,
    })
}

#[cfg(test)]
mod tests {
    use super::{fingerprint, page, parse_cursor, validate_digest};
    use crate::config::ServerConfig;
    use crate::errors::AppError;
    use crate::models::{SmtpPreviewReplyInput, SmtpReplyMessageInput};
    use crate::server::MailImapServer;
    use crate::server::preview::verify;
    use crate::smtp;

    fn sample() -> (SmtpReplyMessageInput, smtp::Outbound) {
        let input: SmtpReplyMessageInput = serde_json::from_value(serde_json::json!({
            "message_id": "imap:default:INBOX:7:42",
            "reply_all": true,
            "body_text": "hello",
            "attachments": [{"filename":"file.bin", "content_base64":"YWJj"}]
        }))
        .unwrap();
        let out = smtp::prepare_outbound(smtp::EmailComposition {
            from: "me@example.com".into(),
            to: vec![],
            cc: vec!["guest@example.com".into()],
            bcc: vec![],
            subject: "Re: Status".into(),
            body_text: Some(input.body_text.clone()),
            body_html: None,
            reply_to: None,
            in_reply_to: Some("<id@example.com>".into()),
            references: Some("<id@example.com>".into()),
            attachments: vec![smtp::EmailAttachment {
                filename: "file.bin".into(),
                content_type: "application/octet-stream".into(),
                content: b"abc".to_vec(),
            }],
        })
        .unwrap();
        (input, out)
    }

    #[test]
    fn reply05_drift() {
        let (i, a) = sample();
        let (_, mut b) = sample();
        let fp = fingerprint(&i, &a);
        assert_eq!(fp, fingerprint(&i, &b));
        assert_eq!(fp.len(), 73);
        assert!(fp.starts_with("reply-v1."));
        validate_digest(&fp).unwrap();
        verify(Some(&fp), &fp).unwrap();
        b.composition.attachments[0].content[2] = b'd';
        assert!(matches!(
            verify(Some(&fp), &fingerprint(&i, &b)),
            Err(AppError::Conflict(_))
        ));
        assert!(verify(None, &fp).is_ok());
        assert!(validate_digest(&fp.replace("reply-v1.", "forward-v1.")).is_err());
        assert!(validate_digest(&fp.to_uppercase()).is_err());
        for bad in [
            format!("reply-v1.{}", "A".repeat(64)),
            format!("{fp}\n"),
            fp[..72].to_string(),
            format!("reply-v1.{}", "g".repeat(64)),
        ] {
            assert!(matches!(
                validate_digest(&bad),
                Err(AppError::InvalidInput(_))
            ));
        }
    }

    #[tokio::test]
    async fn reply05_send_preflight() {
        let (mut input, out) = sample();
        let fp = fingerprint(&input, &out);
        input.preview_fingerprint = Some("invalid".into());
        assert_eq!(fp, fingerprint(&input, &out));
        for (enabled, reason) in [(false, "disabled"), (true, "reply-v1.")] {
            let mut config = ServerConfig::load(
                &[
                    ("MAIL_IMAP_DEFAULT_HOST".into(), "127.0.0.1".into()),
                    ("MAIL_IMAP_DEFAULT_USER".into(), "me@example.com".into()),
                    ("MAIL_IMAP_DEFAULT_PASS".into(), "fixture".into()),
                ]
                .into(),
            )
            .unwrap();
            config.smtp_write_enabled = enabled;
            let server = MailImapServer::new(config, None);
            let err = server
                .smtp_reply_message_impl(input.clone())
                .await
                .unwrap_err();
            assert!(matches!(err, AppError::InvalidInput(msg) if msg.contains(reason)));
            if enabled {
                input.preview_fingerprint = Some(fp.clone());
                assert!(matches!(
                    server.smtp_reply_message_impl(input.clone()).await,
                    Err(AppError::NotFound(_))
                ));
            }
        }
    }

    #[test]
    fn reply05_fields() {
        let (i, a) = sample();
        let fp = fingerprint(&i, &a);
        let check = |change: fn(&mut SmtpReplyMessageInput, &mut smtp::EmailComposition)| {
            let (mut j, mut b) = sample();
            change(&mut j, &mut b.composition);
            let changed = fingerprint(&j, &b);
            assert_ne!(fp, changed);
        };
        check(|_, c| c.from = "Me <me@example.com>".into());
        check(|i, _| i.message_id.push('3'));
        check(|i, _| i.account_id.push('1'));
        check(|i, _| i.reply_all = false);
        check(|i, _| i.include_original_attachments = true);
        check(|i, _| i.attachments.clear());
        check(|_, c| std::mem::swap(&mut c.to, &mut c.cc));
        check(|_, c| c.in_reply_to = None);
        check(|_, c| c.references = None);
        check(|_, c| c.body_text = Some("new".into()));
        check(|_, c| c.body_html = Some(String::new()));
        check(|_, c| c.attachments[0].filename.push('1'));
        check(|_, c| c.attachments[0].content_type = "text/plain".into());
        let (mut i, mut b) = sample();
        i.include_original_attachments = true;
        b.composition.attachments.push(smtp::EmailAttachment {
            filename: "other.bin".into(),
            content_type: "application/octet-stream".into(),
            content: b"xyz".to_vec(),
        });
        let fp = fingerprint(&i, &b);
        b.composition.attachments.reverse();
        let changed = fingerprint(&i, &b);
        assert_ne!(fp, changed);
    }

    #[test]
    fn reply06_unicode_and_shrink() {
        let (j, short) = sample();
        let (mut i, out) = sample();
        i.body_text = "é".repeat(16384) + "📨";
        i.attachments[0].filename = Some("x".into());
        i.attachments = vec![i.attachments[0].clone(); 11];
        let mut mail = out.composition;
        mail.body_text = Some(i.body_text.clone());
        mail.attachments = (0..11)
            .map(|_| smtp::EmailAttachment {
                filename: "x".into(),
                content_type: "application/octet-stream".into(),
                content: b"abc".to_vec(),
            })
            .collect();
        let long = smtp::prepare_outbound(mail).unwrap();
        let p = page(&i, &long, false, None).unwrap();
        assert_eq!(p.page, 0);
        assert_eq!(p.body_text.as_ref().unwrap().chars().count(), 16384);
        assert_eq!(p.attachments.len(), 10);
        let cursor = parse_cursor(p.next_cursor.as_deref()).unwrap();
        let q = page(&i, &long, false, cursor.clone()).unwrap();
        assert_eq!(q.body_text.as_deref(), Some("📨"));
        assert!(p.body_html.is_none() && q.body_html.is_none());
        assert_eq!(q.attachments.len(), 1);
        assert_eq!(q.fingerprint, p.fingerprint);
        assert!(q.next_cursor.is_none());
        assert!(matches!(
            page(&j, &short, false, cursor),
            Err(AppError::Conflict(_))
        ));
        assert!(parse_cursor(Some("junk")).is_err());
        assert!(matches!(
            page(&i, &long, false, Some((p.fingerprint, 2))),
            Err(AppError::InvalidInput(_))
        ));
        assert_eq!(q.page, 1);
        assert_eq!(q.cc, ["guest@example.com"]);
        assert_eq!(q.envelope_from, "me@example.com");
        assert!(!q.send_enabled);
        assert_eq!(q.attachments[0].origin, "new");
    }

    #[test]
    fn reply06_empty_streams() {
        let (mut i, out) = sample();
        let mut mail = out.composition;
        i.body_text.clear();
        i.attachments.clear();
        mail.body_text = Some(String::new());
        mail.attachments.clear();
        let empty = smtp::prepare_outbound(mail).unwrap();
        let first = page(&i, &empty, true, None).unwrap();
        assert_eq!(first.page, 0);
        assert_eq!(first.body_text.as_deref(), Some(""));
        assert!(first.attachments.is_empty() && first.next_cursor.is_none());

        i.body_html = Some("é".repeat(16384) + "📨");
        i.body_text = "short".to_owned();
        let mut mail = empty.composition;
        mail.body_html = i.body_html.clone();
        mail.body_text = Some(i.body_text.clone());
        let out = smtp::prepare_outbound(mail).unwrap();
        let first = page(&i, &out, true, None).unwrap();
        let cursor = parse_cursor(first.next_cursor.as_deref()).unwrap();
        let last = page(&i, &out, true, cursor).unwrap();
        assert_eq!(last.body_text.as_deref(), Some(""));
        assert_eq!(last.to.len(), 0);
        assert_eq!(last.cc, ["guest@example.com"]);
        assert_eq!(last.body_html.as_deref(), Some("📨"));
        assert!(last.next_cursor.is_none() && last.send_enabled);
    }

    #[test]
    fn reply06_manifest_and_boundaries() {
        let (mut input, out) = sample();
        input.include_original_attachments = true;
        input.body_text = "a".repeat(16384);
        let mut mail = out.composition;
        mail.body_text = Some(input.body_text.clone());
        for _ in 0..9 {
            mail.attachments.push(smtp::EmailAttachment {
                filename: "original.bin".into(),
                content_type: "invalid".into(),
                content: b"original".to_vec(),
            });
        }
        let out = smtp::prepare_outbound(mail).unwrap();
        let p = page(&input, &out, true, None).unwrap();
        assert!(p.next_cursor.is_none());
        assert_eq!(p.attachments.len(), 10);
        assert_eq!(p.attachments[0].origin, "new");
        let data = serde_json::to_value(p).unwrap();
        assert_eq!(
            data["attachments"][9],
            serde_json::json!({
                "filename": "original.bin", "media_type": "application/octet-stream",
                "size_bytes": 8, "origin": "original", "disposition": "attachment", "cid": null
            })
        );
        assert_eq!(data["bcc"], serde_json::json!([]));
        assert_eq!(data["status"], "ok");
        assert_eq!(data["source_message_id"], input.message_id);
        assert_eq!(data["subject"], "Re: Status");

        // When only the files continue, origin still depends on the absolute index.
        let mut mail = out.composition;
        mail.attachments.push(smtp::EmailAttachment {
            filename: "last.bin".into(),
            content_type: "application/octet-stream".into(),
            content: vec![0],
        });
        let out = smtp::prepare_outbound(mail).unwrap();
        let first = page(&input, &out, true, None).unwrap();
        let cursor = parse_cursor(first.next_cursor.as_deref()).unwrap();
        let last = page(&input, &out, true, cursor).unwrap();
        assert_eq!(last.attachments.len(), 1);
        assert_eq!(last.attachments[0].filename, "last.bin");
        assert_eq!(last.attachments[0].origin, "original");
        assert_eq!(last.body_text.as_deref(), Some(""));
        assert!(last.next_cursor.is_none());
    }

    #[test]
    fn reply06_cursor_syntax() {
        let (input, out) = sample();
        let fp = fingerprint(&input, &out);
        assert_eq!(parse_cursor(None).unwrap(), None);
        assert_eq!(
            parse_cursor(Some(&format!("v1:{fp}:12"))).unwrap(),
            Some((fp.clone(), 12))
        );
        for invalid in [
            format!("v2:{fp}:1"),
            format!("v1:{fp}:0"),
            format!("v1:{fp}:01"),
            format!("v1:{fp}:+1"),
            format!("v1:{fp}:1:2"),
            format!("v1:{fp}:١"),
            format!("v1:{fp}:{}0", usize::MAX),
            format!("v1:{fp}:{}", "1".repeat(128)),
            format!("v1:{}:1", fp.to_uppercase()),
            format!("v1:{fp}:"),
        ] {
            assert!(matches!(
                parse_cursor(Some(&invalid)),
                Err(AppError::InvalidInput(_))
            ));
        }
        assert!(matches!(
            page(&input, &out, true, Some((fp, usize::MAX))),
            Err(AppError::InvalidInput(_))
        ));
    }

    #[tokio::test]
    async fn reply06_request_and_preflight() {
        let args = serde_json::json!({"message_id":"imap:default:INBOX:7:42","body_text":"hello"});
        for key in ["to", "unexpected", "preview_fingerprint"] {
            let mut bad = args.clone();
            bad[key] = serde_json::json!("x");
            assert!(serde_json::from_value::<SmtpPreviewReplyInput>(bad).is_err());
        }
        let mut input: SmtpPreviewReplyInput = serde_json::from_value(args).unwrap();
        let (request, cursor) = input.clone().into_request();
        assert!(cursor.is_none() && request.preview_fingerprint.is_none());
        assert!(!request.reply_all && !request.include_original_attachments);
        assert_eq!(request.account_id, "default");
        assert!(request.attachments.is_empty() && request.body_html.is_none());

        let config = ServerConfig::load(
            &[
                ("MAIL_IMAP_DEFAULT_HOST".into(), "127.0.0.1".into()),
                ("MAIL_IMAP_DEFAULT_USER".into(), "me@example.com".into()),
                ("MAIL_IMAP_DEFAULT_PASS".into(), "fixture".into()),
            ]
            .into(),
        )
        .unwrap();
        let server = MailImapServer::new(config, None);
        input.cursor = Some("bad cursor".into());
        assert!(matches!(
            server.smtp_preview_reply_impl(input.clone()).await,
            Err(AppError::InvalidInput(_))
        ));
        input.cursor = None;
        input.attachments =
            serde_json::from_value(serde_json::json!([{"content_base64":"YWJj"}])).unwrap();
        assert!(matches!(
            server.smtp_preview_reply_impl(input.clone()).await,
            Err(AppError::NotFound(_))
        ));
        input.attachments.push(
            serde_json::from_value(
                serde_json::json!({"content_base64":"YWJj","file_path":"missing.bin"}),
            )
            .unwrap(),
        );
        for copy in [false, true] {
            input.include_original_attachments = copy;
            let err = server
                .smtp_preview_reply_impl(input.clone())
                .await
                .unwrap_err();
            assert!(
                matches!(err, AppError::InvalidInput(msg) if msg.contains("MAIL_SMTP_WRITE_ENABLED"))
            );
        }
    }

    #[cfg(not(mail_identity))]
    #[test]
    fn reply_unknown_identity_key() {
        use serde_json::{Value, json};

        let args = json!({"message_id":"imap:default:INBOX:7:42","body_text":"hello"});
        let decode_with = |key: &str, value: Value| {
            let mut input = args.clone();
            input[key] = value;
            serde_json::from_value::<SmtpReplyMessageInput>(input)
        };
        assert!(decode_with("future_option", Value::Null).is_ok());
        assert!(decode_with("from_email", Value::Null).is_err());
        for value in [Value::Null, json!(""), json!("other@example.com")] {
            let mut preview = args.clone();
            preview["from_email"] = value.clone();
            assert!(serde_json::from_value::<SmtpPreviewReplyInput>(preview).is_err());
            let error = decode_with("from_email", value).unwrap_err();
            assert!(error.to_string().contains("from_email"));
        }
        for schema in [
            schemars::schema_for!(SmtpReplyMessageInput),
            schemars::schema_for!(SmtpPreviewReplyInput),
        ] {
            assert!(schema.as_value()["properties"].get("from_email").is_none());
        }
    }

    #[test]
    fn reply_display_name_drift() {
        let (input, out) = sample();
        let render = |name: &str| {
            let (_, other) = sample();
            let mut mail = other.composition;
            mail.from = format!("{name} <me@example.com>");
            let prepared = smtp::prepare_outbound(mail).unwrap();
            assert_eq!(
                prepared.message.envelope().from(),
                out.message.envelope().from()
            );
            fingerprint(&input, &prepared)
        };
        let before = render("Alice");
        let after = render("Bob");
        assert_ne!(before, after);
        assert!(matches!(
            verify(Some(&before), &after),
            Err(AppError::Conflict(_))
        ));
    }
}
