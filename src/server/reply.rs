//! Prepare the same outbound composition for every preview page and send.

use tracing::warn;

use crate::errors::{AppError, AppResult};
use crate::imap::source::{ReadResult, Section, read_source};
use crate::mime::{addresses::Headers, reply};
use crate::models::{SmtpPreviewReplyInput, SmtpReplyMessageInput};
use crate::smtp;

use super::{
    MailImapServer, parse_and_validate_message_id, preview::verify, require_smtp_write_enabled,
    validate_account_id, validate_email_no_wrapper_leak,
};

mod files;
mod preview;

#[cfg(not(mail_reply))]
compile_error!("SMTP reply module requires mail_reply");
pub(crate) const PRESENT: () = ();

impl MailImapServer {
    pub(super) async fn dispatch_reply(
        &self,
        input: SmtpReplyMessageInput,
    ) -> AppResult<(String, serde_json::Value)> {
        require_smtp_write_enabled(&self.config)?;
        let expected = input.preview_fingerprint.as_deref();
        if let Some(value) = expected {
            preview::validate_digest(value)?;
        }
        let outbound = self.prepare_reply(&input).await?;
        if expected.is_some() {
            verify(expected, &preview::fingerprint(&input, &outbound))?;
        }
        let smtp::Outbound {
            composition,
            message,
        } = outbound;
        let summary = match composition.to.first() {
            Some(first) => format!("Reply sent to {first}"),
            None if composition.cc.len() == 1 => "Reply sent to 1 Cc recipient".to_owned(),
            None => format!("Reply sent to {} Cc recipients", composition.cc.len()),
        };
        drop(composition);
        let sent = smtp::send_built(
            self.config.get_smtp_account(&input.account_id)?,
            self.token_manager.as_deref(),
            self.config.smtp_connect_timeout_ms,
            self.config.smtp_send_timeout_ms,
            message,
        )
        .await
        .map_err(delivery_error)?;

        let saved_to_sent = if self.config.should_save_sent(&input.account_id) {
            match self
                .save_to_sent_folder(&input.account_id, &sent.rfc822)
                .await
            {
                Ok(()) => Some(true),
                Err(_) => {
                    warn!(
                        account_id = input.account_id,
                        "failed to save reply to IMAP Sent folder"
                    );
                    Some(false)
                }
            }
        } else {
            None
        };

        let data = serde_json::json!({
            "status": "ok",
            "account_id": input.account_id,
            "message_id": sent.message_id,
            "in_reply_to": input.message_id,
            "saved_to_sent": saved_to_sent,
        });
        Ok((summary, data))
    }

    pub(super) async fn smtp_preview_reply_impl(
        &self,
        input: SmtpPreviewReplyInput,
    ) -> AppResult<(String, serde_json::Value)> {
        let (request, cursor) = input.into_request();
        // Every page prepares afresh. Gate both attachment paths before any file lookup.
        if request
            .attachments
            .iter()
            .any(|file| file.file_path.is_some())
        {
            require_smtp_write_enabled(&self.config)?;
        }
        let cursor = preview::parse_cursor(cursor.as_deref())?;
        let out = self.prepare_reply(&request).await?;
        let page = preview::page(&request, &out, self.config.smtp_write_enabled, cursor)?;
        let summary = format!("Reply preview page {} (no message sent)", page.page + 1);
        let data = serde_json::to_value(page)
            .map_err(|_| AppError::Internal("cannot serialize reply preview".into()))?;
        Ok((summary, data))
    }

    pub(super) async fn prepare_reply(
        &self,
        input: &SmtpReplyMessageInput,
    ) -> AppResult<smtp::Outbound> {
        validate_account_id(&input.account_id)?;
        validate_email_no_wrapper_leak("body_text", &input.body_text)?;
        if let Some(h) = input.body_html.as_deref() {
            validate_email_no_wrapper_leak("body_html", h)?;
        }

        // Reject an unauthorized selection even on an SMTP-only account.
        // If SMTP is absent, still diagnose an invalid source locator first.
        let smtp_config = self.config.get_smtp_account(&input.account_id);
        #[cfg(mail_identity)]
        let selected = match smtp_config {
            Ok(config) => crate::identity::choose(config, input.from_email.as_deref())?,
            Err(_) => None,
        };
        let msg_id = parse_and_validate_message_id(&input.account_id, &input.message_id)?;
        let account = self
            .config
            .get_account(&input.account_id)
            .map_err(|_| AppError::NotFound("IMAP account is not configured".into()))?;
        let smtp_config =
            smtp_config.map_err(|_| AppError::NotFound("SMTP account is not configured".into()))?;
        files::validate_uploads(&input.attachments, input.include_original_attachments)?;

        // Only strict replies without an explicit sender require source headers
        // for authorization. Check every other sender before opening IMAP.
        #[cfg(mail_identity)]
        let selected = selected
            .map(|address| checked_from(smtp_config, address))
            .transpose()?;
        #[cfg(not(mail_identity))]
        let (address, from) = checked_from(smtp_config, smtp_config.effective_from().to_owned())?;
        let section = if input.include_original_attachments {
            Section::Body
        } else {
            Section::Headers
        };
        let ReadResult::Complete(raw_bytes) = read_source(
            &self.config,
            account,
            self.token_manager.as_deref(),
            &msg_id,
            section,
        )
        .await?
        else {
            return Err(AppError::invalid("original reply source exceeds 40 MiB"));
        };
        let headers = Headers::parse(&raw_bytes)?;
        let targets = reply::parse(&headers, input.reply_all)?;
        #[cfg(mail_identity)]
        let (address, from) = match selected {
            Some(sender) => sender,
            None => checked_from(
                smtp_config,
                crate::identity::reply_sender(smtp_config, None, &headers)?,
            )?,
        };
        #[cfg(mail_identity)]
        let own: Vec<_> = crate::identity::self_addresses(Some(smtp_config), Some(&account.user))?
            .into_iter()
            .collect();
        #[cfg(not(mail_identity))]
        let own = [address.clone()];
        let (to, cc) = targets.recipients(input.reply_all, &own)?;

        let attachments = files::reply_files(
            &input.attachments,
            self.config.attachment_upload_dir.as_deref(),
            input
                .include_original_attachments
                .then_some(raw_bytes.as_slice()),
        )?;

        let outbound = smtp::prepare_outbound(smtp::EmailComposition {
            from,
            to,
            cc,
            bcc: vec![],
            subject: targets.subject,
            body_text: Some(input.body_text.clone()),
            body_html: input.body_html.clone(),
            reply_to: None,
            in_reply_to: targets.parent,
            references: (!targets.references.is_empty()).then(|| targets.references.join(" ")),
            attachments,
        })?;
        if outbound.message.envelope().from().map(AsRef::as_ref) != Some(address.as_str()) {
            return Err(AppError::invalid("invalid SMTP reply envelope sender"));
        }
        Ok(outbound)
    }
}

fn checked_from(config: &smtp::SmtpAccountConfig, address: String) -> AppResult<(String, String)> {
    #[cfg(mail_identity)]
    let from = config.sender_header_for(&address);
    #[cfg(not(mail_identity))]
    let from = config.sender_header();
    let sender = from
        .parse::<lettre::message::Mailbox>()
        .map_err(|_| AppError::invalid("invalid configured SMTP sender"))?;
    if !str::eq(sender.email.as_ref(), &address) {
        return Err(AppError::invalid("invalid configured SMTP sender address"));
    }
    Ok((address, from))
}

// The SMTP server may echo a rejected mailbox or other private values.
fn delivery_error(error: AppError) -> AppError {
    match error {
        AppError::InvalidInput(_) => AppError::invalid("invalid reply delivery configuration"),
        AppError::AuthFailed(_) => AppError::AuthFailed("SMTP authentication failed".into()),
        AppError::Timeout(_) => AppError::Timeout("SMTP reply timed out".into()),
        AppError::NotFound(_) => AppError::NotFound("SMTP account is not configured".into()),
        AppError::Conflict(_) => AppError::Conflict("SMTP reply delivery conflict".into()),
        AppError::Internal(_) => AppError::Internal("SMTP reply delivery failed".into()),
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod preparation_tests {
    use crate::config::ServerConfig;
    use crate::errors::AppError;
    use crate::server::MailImapServer;

    #[test]
    fn reply04_delivery_error_hides_server_text() {
        let err = super::delivery_error(AppError::Internal(
            "550 rejected <guest@example.com>".into(),
        ));
        assert!(matches!(err, AppError::Internal(msg) if !msg.contains("guest@example.com")));
        let err = super::delivery_error(AppError::AuthFailed("private".into()));
        assert!(matches!(err, AppError::AuthFailed(msg) if !msg.contains("private")));
    }

    #[tokio::test]
    async fn reply04_preflight_before_source_access() {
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
        let mut input: crate::models::SmtpReplyMessageInput =
            serde_json::from_value(serde_json::json!({
                "message_id": "imap:other:INBOX:1:1", "body_text": "body"
            }))
            .unwrap();
        let err = server.prepare_reply(&input).await.err().unwrap();
        assert!(matches!(err, AppError::InvalidInput(msg) if msg.contains("account")));
        input.message_id = "imap:default:INBOX:1:1".into();
        input.body_html = Some("<body_html>".into());
        let err = server.prepare_reply(&input).await.err().unwrap();
        assert!(matches!(err, AppError::InvalidInput(msg) if msg.contains("body_html")));
        input.body_html = None;
        let err = server.prepare_reply(&input).await.err().unwrap();
        assert!(matches!(err, AppError::NotFound(msg) if msg.contains("SMTP")));
    }
}
