//! Prepare each forward from a fresh read. Preview never opens an SMTP connection.

use lettre::message::Mailbox;
use serde_json::{Value, json};
use tracing::warn;

use super::{
    MailImapServer, parse_and_validate_message_id,
    preview::{parse_cursor, validate_digest, verify},
    require_smtp_write_enabled, validate_account_id, validate_email_no_wrapper_leak,
    validate_email_recipients,
};
use crate::errors::{AppError, AppResult};
use crate::imap::source::{ReadResult, Section, read_source};
use crate::mime::source::parse_source;
use crate::models::{SmtpForwardMessageInput, SmtpPreviewForwardInput};
use crate::smtp::{self, forward::PreparedForward};

#[cfg(not(mail_forward))]
compile_error!("forward module requires mail_forward");

pub(crate) const PRESENT: () = ();

mod parts;
mod preview;
mod render;

#[cfg(test)]
mod tests;

fn fingerprint(input: &SmtpForwardMessageInput, mail: &PreparedForward) -> String {
    preview::fingerprint(
        &input.account_id,
        &input.message_id,
        input.include_original_content,
        mail,
    )
}

impl MailImapServer {
    async fn prepare_forward(&self, input: &SmtpForwardMessageInput) -> AppResult<PreparedForward> {
        validate_account_id(&input.account_id)?;
        validate_email_recipients(&input.to, "to")
            .map_err(|_| AppError::invalid("to must contain 1 to 50 valid recipients"))?;
        for address in &input.to {
            if address.chars().any(char::is_control) || address.parse::<Mailbox>().is_err() {
                return Err(AppError::invalid("invalid forward recipient"));
            }
        }
        if let Some(text) = &input.body_text {
            validate_email_no_wrapper_leak("body_text", text)?;
        }
        if let Some(html) = &input.body_html {
            validate_email_no_wrapper_leak("body_html", html)?;
        }

        // Authorize the sender before consulting the source, even on SMTP-only accounts.
        let smtp = self.config.get_smtp_account(&input.account_id)?;
        #[cfg(mail_identity)]
        let (selected, sender) = {
            let address = crate::identity::required_sender(smtp, input.from_email.as_deref())?;
            let header = smtp.sender_header_for(&address);
            (address, header)
        };
        #[cfg(not(mail_identity))]
        let (selected, sender) = (smtp.effective_from(), smtp.sender_header());
        let invalid_sender = || AppError::invalid("invalid configured forward sender");
        let parsed_sender = sender.parse::<Mailbox>().map_err(|_| invalid_sender())?;
        let envelope: &str = parsed_sender.email.as_ref();
        if sender.chars().any(char::is_control) || envelope != selected {
            return Err(invalid_sender());
        }

        let id = parse_and_validate_message_id(&input.account_id, &input.message_id)?;
        let account = self.config.get_account(&input.account_id)?;
        let raw = match read_source(
            &self.config,
            account,
            self.token_manager.as_deref(),
            &id,
            Section::Body,
        )
        .await?
        {
            ReadResult::Complete(raw) => raw,
            ReadResult::TooLarge => return Err(AppError::invalid("forward source exceeds 40 MiB")),
        };
        let source = parse_source(&raw)?;
        let body = render::render(
            &source,
            input.body_text.as_deref(),
            input.body_html.as_deref(),
            input.include_original_content,
        )?;
        let mail =
            smtp::forward::prepare(&sender, &input.to, body, input.include_original_content)?;
        if mail.envelope_from != selected {
            return Err(invalid_sender());
        }
        Ok(mail)
    }

    pub(super) async fn smtp_preview_forward_impl(
        &self,
        input: SmtpPreviewForwardInput,
    ) -> AppResult<(String, Value)> {
        let cursor = parse_cursor(preview::VERSION, input.cursor.as_deref())?;
        let input = SmtpForwardMessageInput::from(input);
        let mail = self.prepare_forward(&input).await?;
        let meta = preview::PreviewMeta {
            account: &input.account_id,
            locator: &input.message_id,
            fingerprint: &fingerprint(&input, &mail),
            complete: input.include_original_content,
            send_enabled: self.config.smtp_write_enabled,
        };
        let page = preview::page(&mail, meta, cursor)?;
        let summary = format!(
            "Forward preview for {} recipient(s), page {}",
            input.to.len(),
            page.page
        );
        let data = serde_json::to_value(page)
            .map_err(|_| AppError::Internal("failed to serialize forward preview".into()))?;
        Ok((summary, data))
    }

    pub(super) async fn dispatch_forward(
        &self,
        input: SmtpForwardMessageInput,
    ) -> AppResult<(String, Value)> {
        require_smtp_write_enabled(&self.config)?;
        let expected = input.preview_fingerprint.as_deref();
        if let Some(digest) = expected {
            validate_digest(preview::VERSION, digest)?;
        }
        let mail = self.prepare_forward(&input).await?;
        if expected.is_some() {
            verify(expected, &fingerprint(&input, &mail))?;
        }
        smtp::send_raw_email(
            self.config.get_smtp_account(&input.account_id)?,
            self.token_manager.as_deref(),
            self.config.smtp_connect_timeout_ms,
            self.config.smtp_send_timeout_ms,
            &mail.envelope_from,
            &mail.recipients,
            &mail.sent.rfc822,
        )
        .await?;

        let saved_to_sent = if self.config.should_save_sent(&input.account_id) {
            let result = self
                .save_to_sent_folder(&input.account_id, &mail.sent.rfc822)
                .await;
            if result.is_err() {
                warn!(
                    account_id = input.account_id,
                    "failed to save forwarded message to IMAP Sent folder"
                );
            }
            Some(result.is_ok())
        } else {
            None
        };
        let summary = format!("Forwarded to {} recipient(s)", input.to.len());
        let data = json!({
            "status": "ok",
            "account_id": input.account_id,
            "message_id": mail.sent.message_id,
            "forwarded_from": input.message_id,
            "saved_to_sent": saved_to_sent,
        });
        Ok((summary, data))
    }
}
