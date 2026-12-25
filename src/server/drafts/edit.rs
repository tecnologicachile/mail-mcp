//! Prepare a replacement completely before saving a new draft. An explicit
//! sender can repair a bad From, but never bypass draft or recipient checks.

use super::{
    DraftBackend, DraftContent, DraftUpdateInput, MailImapServer, ResolvedAttachment,
    parse_and_validate_message_id, validate_draft_content,
};
use crate::errors::{AppError, AppResult};
use crate::imap::{
    self,
    source::{ReadResult, Section, read_source},
};
use crate::message_id::MessageId;
use crate::mime::addresses::Headers;
use crate::smtp;

pub(super) struct PreparedEdit {
    pub(super) backend: DraftBackend,
    pub(super) account_id: String,
    pub(super) old_draft_id: String,
    pub(super) content: DraftContent,
    pub(super) attachments: Vec<ResolvedAttachment>,
}

impl MailImapServer {
    pub(super) async fn prepare_edit(&self, input: DraftUpdateInput) -> AppResult<PreparedEdit> {
        let account_id = input.account_id.clone();
        let old_draft_id = input.draft_id.clone();
        let backend = self.draft_backend(&account_id);
        // Without sender selection, malformed content has always taken
        // precedence over a missing account. No backend allows empty To here.
        #[cfg(not(mail_identity))]
        if let Err(error) = backend {
            validate_draft_content(&DraftContent::from(input))?;
            return Err(error);
        }
        let backend = backend?;
        #[cfg(mail_identity)]
        let (mut content, inherit) = {
            let sender =
                self.draft_sender(backend, &account_id, input.from_email.as_deref(), true)?;
            let inherit = backend == DraftBackend::Imap && sender.is_none();
            let mut content = DraftContent::from(input);
            content.sender_header = sender;
            (content, inherit)
        };
        #[cfg(not(mail_identity))]
        let (content, inherit) = (DraftContent::from(input), false);

        #[cfg(mail_draft_reply)]
        let cc_only = backend == DraftBackend::Imap && content.to.is_empty();
        #[cfg(not(mail_draft_reply))]
        let cc_only = false;
        if cc_only {
            #[cfg(mail_draft_reply)]
            super::validate_reply_content(&content)?;
        } else {
            validate_draft_content(&content)?;
        }

        // Bind Cc-only edits to the account before accessing any upload.
        // Ordinary explicit replacements preserve local attachment errors
        // ahead of old-draft lookup. Inheritance authorizes From first.
        let header_id = (inherit || cc_only)
            .then(|| parse_and_validate_message_id(&account_id, &old_draft_id))
            .transpose()?;
        let resolve = || self.resolve_draft_attachments(&content.attachments);
        let files = (!inherit).then(resolve).transpose()?;
        if let Some(id) = header_id {
            let raw = self.stored_draft_headers(&id).await?;
            let headers = Headers::parse(&raw)?;
            #[cfg(mail_identity)]
            if inherit {
                let account = self.config.get_smtp_account(&account_id)?;
                let address = super::replacement_sender(account, None, &headers)?;
                content.sender_header = Some(account.sender_header_for(&address));
            }
            #[cfg(mail_draft_reply)]
            if cc_only {
                super::allow_cc_edit(&headers, &content)?;
            }
        } else {
            self.ensure_is_draft(backend, &account_id, &old_draft_id)
                .await?;
        }
        let attachments = match files {
            Some(files) => files,
            None => resolve()?,
        };
        Ok(PreparedEdit {
            backend,
            account_id,
            old_draft_id,
            content,
            attachments,
        })
    }

    async fn stored_draft_headers(&self, id: &MessageId) -> AppResult<Vec<u8>> {
        let account = self.config.get_account(&id.account_id)?;
        let tokens = self.token_manager.as_deref();
        // Resolve the actual Drafts folder before the guarded reader opens
        // its read-only session and checks UIDVALIDITY and UID existence.
        {
            let mut session = imap::connect_authenticated(&self.config, account, tokens).await?;
            self.imap_ensure_drafts_mailbox(&mut session, id).await?;
        }
        match read_source(&self.config, account, tokens, id, Section::Headers).await? {
            ReadResult::Complete(raw) => Ok(raw),
            ReadResult::TooLarge => Err(AppError::invalid(
                "Stored draft headers exceed the read limit",
            )),
        }
    }

    pub(super) fn render_for_append(
        &self,
        _account_id: &str,
        content: &DraftContent,
        attachments: &[ResolvedAttachment],
    ) -> AppResult<smtp::SentMessage> {
        #[cfg(mail_identity)]
        let from = content
            .sender_header
            .clone()
            .ok_or_else(|| AppError::invalid("missing draft sender; select from_email"))?;
        #[cfg(not(mail_identity))]
        let from = self.imap_draft_from(_account_id)?;
        smtp::render_draft(&smtp::EmailComposition {
            from,
            to: content.to.clone(),
            cc: content.cc.clone(),
            bcc: content.bcc.clone(),
            subject: content.subject.clone(),
            body_text: content.body_text.clone(),
            body_html: content.body_html.clone(),
            reply_to: content.reply_to.clone(),
            in_reply_to: content.in_reply_to.clone(),
            references: content.references.clone(),
            attachments: attachments
                .iter()
                .map(|a| smtp::EmailAttachment {
                    filename: a.filename.clone(),
                    content_type: a.content_type.clone(),
                    content: a.content.clone(),
                })
                .collect(),
        })
    }
}
