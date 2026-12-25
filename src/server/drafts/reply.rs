//! Read a source without changing its flags and save one reply for review.

use lettre::Address;

use super::parts::{enrich, uploads};
use super::{
    CreatedDraft, DraftBackend, DraftContent, ResolvedAttachment, require_drafts_enabled,
    validate_reply_content,
};
use crate::errors::{AppError, AppResult};
use crate::imap::source::{ReadResult, Section, read_source};
use crate::message_id::MessageId;
use crate::mime::{addresses::Headers, reply};
use crate::models::DraftReplyInput;
use crate::server::{
    MailImapServer, ToolIssue, parse_and_validate_message_id, validate_account_id,
    validate_email_no_wrapper_leak,
};

#[cfg(not(mail_draft_reply))]
compile_error!("draft_reply requires the mail_draft_reply build condition");
pub(crate) const PRESENT: () = ();

pub(super) struct CheckedReply {
    pub(super) input: DraftReplyInput,
    pub(super) id: MessageId,
    pub(super) files: Vec<ResolvedAttachment>,
    pub(super) own: Vec<String>,
    /// None only when the original To and Cc must identify a listed sender.
    #[cfg(mail_identity)]
    pub(super) sender_header: Option<String>,
}

impl MailImapServer {
    pub(super) fn check_reply(&self, input: DraftReplyInput) -> AppResult<CheckedReply> {
        require_drafts_enabled(&self.config)?;
        validate_account_id(&input.account_id)?;
        let id = parse_and_validate_message_id(&input.account_id, &input.message_id)?;
        if id.uid == 0 || id.uidvalidity == 0 {
            return Err(AppError::invalid("invalid IMAP source message_id"));
        }
        if self.draft_backend(&input.account_id)? != DraftBackend::Imap {
            return Err(AppError::invalid(
                "draft_reply requires an IMAP draft backend",
            ));
        }

        let text = input.body_text.as_deref();
        let html = input.body_html.as_deref();
        if ![text, html]
            .into_iter()
            .flatten()
            .any(|body| !body.trim().is_empty())
        {
            return Err(AppError::invalid(
                "at least one of body_text or body_html must be nonblank",
            ));
        }
        if let Some(text) = text {
            validate_email_no_wrapper_leak("body_text", text)?;
        }
        if let Some(html) = html {
            validate_email_no_wrapper_leak("body_html", html)?;
        }

        // An explicit sender is authorized before any file or network access.
        // Draft-only IMAP accounts need neither SMTP credentials nor a send gate.
        let smtp = self.config.smtp_accounts.get(&input.account_id);
        let login = &self.config.get_account(&input.account_id)?.user;
        if input.from_email.is_some() && (smtp.is_none() || !cfg!(mail_identity)) {
            return Err(AppError::invalid(
                "draft_reply does not support explicit from_email without a configured sender list",
            ));
        }
        if smtp.is_none()
            && (login.chars().any(char::is_control) || login.parse::<Address>().is_err())
        {
            return Err(AppError::invalid(
                "IMAP login must be a valid bare email address to create a reply draft",
            ));
        }

        #[cfg(mail_identity)]
        let sender_header = match smtp {
            Some(account) => crate::identity::choose(account, input.from_email.as_deref())?
                .map(|address| account.sender_header_for(&address)),
            None => Some(login.clone()),
        };
        #[cfg(mail_identity)]
        let own = crate::identity::self_addresses(smtp, Some(login))?
            .into_iter()
            .collect();
        #[cfg(not(mail_identity))]
        let own = vec![
            smtp.map_or(login.as_str(), |account| account.effective_from())
                .to_owned(),
        ];

        let files = uploads(
            &input.attachments,
            self.config.attachment_upload_dir.as_deref(),
        )?;
        Ok(CheckedReply {
            input,
            id,
            files,
            own,
            #[cfg(mail_identity)]
            sender_header,
        })
    }
}

// Compare wire lines, including every unrelated field and continuation. Only
// line endings and the terminating blank line can differ between the reads.
fn wire_lines(raw: &[u8]) -> impl Iterator<Item = &[u8]> {
    raw.split_inclusive(|b| *b == b'\n').map(|line| {
        line.strip_suffix(b"\r\n")
            .or_else(|| line.strip_suffix(b"\n"))
            .unwrap_or(line)
    })
}

fn same_headers(headers: &[u8], message: &[u8]) -> bool {
    let mut expected = wire_lines(headers);
    expected
        .by_ref()
        .take_while(|line| !line.is_empty())
        .eq(wire_lines(message).take_while(|line| !line.is_empty()))
        && expected.all(|line| line.is_empty())
}

// IMAP diagnostics can include server-echoed content or credentials. Keep the
// error category and operation, never the original diagnostic text.
pub(super) fn redact(error: AppError, stage: &'static str) -> AppError {
    match error {
        AppError::InvalidInput(_) => AppError::invalid(stage),
        AppError::NotFound(_) => AppError::NotFound(stage.into()),
        AppError::AuthFailed(_) => AppError::AuthFailed(stage.into()),
        AppError::Timeout(_) => AppError::Timeout(stage.into()),
        AppError::Conflict(_) => AppError::Conflict(stage.into()),
        AppError::Internal(_) => AppError::Internal(format!("{stage} failed")),
    }
}

pub(super) fn thread_warning() -> ToolIssue {
    ToolIssue {
        stage: "threading".into(),
        code: "missing_or_invalid_message_id".into(),
        message: "The original has no usable Message-ID, so the draft may appear outside the original conversation.".into(),
        retryable: false,
        uid: None,
        message_id: None,
    }
}

pub(super) fn reply_result(
    account: &str,
    source: &str,
    created: CreatedDraft,
    mut warnings: Vec<ToolIssue>,
) -> (String, serde_json::Value) {
    let mut summary = String::from("Draft saved.");
    for warning in &warnings {
        summary.push(' ');
        summary.push_str(&warning.message);
    }
    if created.draft_id.is_none() {
        summary.push_str(" Use draft_list to locate the saved draft.");
    }
    for mut issue in created.issues {
        // APPEND already succeeded. Repeating the call would create a duplicate.
        issue.retryable = false;
        warnings.push(issue);
    }
    let status = if created.draft_id.is_some() && warnings.is_empty() {
        "ok"
    } else {
        "partial"
    };
    let data = serde_json::json!({
        "status": status,
        "issues": warnings,
        "account_id": account,
        "backend": "imap",
        "draft_id": created.draft_id,
        "message_id": created.message_id,
        "source_message_id": source,
    });
    (summary, data)
}

impl MailImapServer {
    pub(in crate::server) async fn draft_reply_impl(
        &self,
        input: DraftReplyInput,
    ) -> AppResult<(String, serde_json::Value)> {
        let CheckedReply {
            input,
            id,
            mut files,
            own,
            #[cfg(mail_identity)]
            sender_header,
        } = self.check_reply(input)?;
        drop(input.attachments);
        let account = self.config.get_account(&input.account_id)?;
        let tokens = self.token_manager.as_deref();
        let ReadResult::Complete(raw) =
            read_source(&self.config, account, tokens, &id, Section::Headers).await?
        else {
            return Err(AppError::invalid("Original headers exceed the read limit"));
        };
        let headers = Headers::parse(&raw)?;
        #[cfg(mail_identity)]
        let selected_header = match sender_header {
            Some(header) => header,
            None => {
                let smtp = self.config.get_smtp_account(&input.account_id)?;
                let address = crate::identity::reply_sender(smtp, None, &headers)?;
                smtp.sender_header_for(&address)
            }
        };
        let reply = reply::parse(&headers, input.reply_all)?;
        drop(headers);
        let (to, cc) = reply.recipients(input.reply_all, &own)?;
        let mut warnings = Vec::new();
        if reply.parent.is_none() {
            warnings.push(thread_warning());
        }
        let mut content = DraftContent {
            #[cfg(mail_identity)]
            sender_header: Some(selected_header),
            to,
            cc,
            bcc: vec![],
            subject: reply.subject,
            body_text: input.body_text,
            body_html: input.body_html,
            reply_to: None,
            in_reply_to: reply.parent,
            references: (!reply.references.is_empty()).then(|| reply.references.join(" ")),
            attachments: vec![],
        };
        validate_reply_content(&content)?;

        let quote = input.quote_original;
        let copy = input.include_original_attachments;
        let body = if quote || copy {
            let body = read_source(&self.config, account, tokens, &id, Section::Body).await?;
            if let ReadResult::Complete(message) = &body
                && !same_headers(&raw, message)
            {
                return Err(AppError::Conflict(
                    "Original headers changed between IMAP reads".into(),
                ));
            }
            Some(body)
        } else {
            None
        };
        drop(raw);
        if let Some(body) = body {
            warnings.extend(enrich(body, quote, copy, &mut content, &mut files)?);
        }
        let rendered = self
            .render_for_append(&input.account_id, &content, &files)
            .map_err(|e| redact(e, "reply draft composition"))?;
        let created = self
            .append_rendered(&input.account_id, rendered, true)
            .await?;
        Ok(reply_result(
            &input.account_id,
            &input.message_id,
            created,
            warnings,
        ))
    }
}
