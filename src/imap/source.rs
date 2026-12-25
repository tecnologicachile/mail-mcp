//! Bounded, read-only source retrieval. Each read owns a fresh session, so
//! cancellation or a protocol error cannot leave another command out of sync.

use async_imap::imap_proto::{
    AttributeValue, MailboxDatum, MessageSection, Response, ResponseCode, SectionPath, Status,
};
use tokio::time::timeout;

use super::{ImapSession, ImapStream, connect_inner, socket_timeout};
use crate::config::{AccountConfig, ServerConfig};
use crate::errors::{AppError, AppResult};
use crate::message_id::MessageId;
use crate::oauth2::TokenManager;

mod guard;
pub use guard::FetchGuard;

#[cfg(test)]
mod tests;

const MAX_SOURCE: usize = 40 * 1024 * 1024;
const WINDOW: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    Headers,
    #[cfg(any(mail_reply, mail_forward, mail_draft_reply))]
    Body,
}

impl Section {
    fn fields(self) -> &'static str {
        match self {
            Self::Headers => "HEADER",
            #[cfg(any(mail_reply, mail_forward, mail_draft_reply))]
            Self::Body => "",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReadResult {
    Complete(Vec<u8>),
    TooLarge,
}

#[derive(Clone, Copy)]
struct PartialFetch {
    uid: u32,
    section: Section,
    origin: usize,
    count: usize,
}

impl PartialFetch {
    fn command(self) -> String {
        format!(
            "UID FETCH {} (UID BODY.PEEK[{}]<{}.{}>)",
            self.uid,
            self.section.fields(),
            self.origin,
            self.count
        )
    }

    // The guard substitutes an empty literal for the captured payload. Verify
    // its exact position and the UID together, allowing UID after the payload.
    fn matches(self, attrs: &[AttributeValue<'_>], complete: bool) -> bool {
        let expected =
            (self.section == Section::Headers).then_some(SectionPath::Full(MessageSection::Header));
        let mut uid = false;
        let mut body = false;
        for attr in attrs {
            match attr {
                AttributeValue::Uid(value) if !uid && *value == self.uid => uid = true,
                AttributeValue::BodySection {
                    section,
                    index: Some(origin),
                    data: Some(bytes),
                } if !body
                    && *section == expected
                    && *origin as usize == self.origin
                    && bytes.is_empty() =>
                {
                    body = true;
                }
                AttributeValue::Flags(_)
                | AttributeValue::Rfc822Size(_)
                | AttributeValue::ModSeq(_) => {}
                _ => return false,
            }
        }
        body && (uid || !complete)
    }
}

fn protocol_error() -> AppError {
    AppError::Internal("invalid or incomplete IMAP source response".into())
}

// Connection errors can include server text, account details or tokens.
fn access_error(error: AppError) -> AppError {
    match error {
        AppError::InvalidInput(_) => AppError::invalid("invalid IMAP source configuration"),
        AppError::AuthFailed(_) => AppError::AuthFailed("IMAP source authentication failed".into()),
        AppError::NotFound(_) => AppError::NotFound("IMAP source unavailable".into()),
        AppError::Timeout(_) => AppError::Timeout("IMAP source access timed out".into()),
        AppError::Conflict(_) => AppError::Conflict("IMAP source changed".into()),
        AppError::Internal(_) => AppError::Internal("cannot open IMAP source".into()),
    }
}

fn stale() -> AppError {
    AppError::Conflict("message UIDVALIDITY no longer matches mailbox".into())
}

fn guard(session: &mut ImapSession) -> AppResult<&mut FetchGuard> {
    match session.as_mut() {
        ImapStream::Guarded(_, guard) => Ok(guard),
        _ => Err(protocol_error()),
    }
}

pub(crate) async fn read_source(
    config: &ServerConfig,
    account: &AccountConfig,
    tokens: Option<&TokenManager>,
    id: &MessageId,
    section: Section,
) -> AppResult<ReadResult> {
    if id.account_id != account.account_id {
        return Err(AppError::invalid(
            "message_id account does not match account_id",
        ));
    }
    if id.uid == 0
        || id.uidvalidity == 0
        || id.mailbox.is_empty()
        || id.mailbox.len() > 256
        || id.mailbox.chars().any(|ch| ch.is_ascii_control())
    {
        return Err(AppError::invalid("invalid IMAP source message_id"));
    }

    let mut session = connect_inner(config, account, tokens, true)
        .await
        .map_err(access_error)?;
    checked_command(config, &mut session, Command::Examine, id, |_| Ok(())).await?;

    let mut raw = Vec::new();
    loop {
        // Neither RFC822.SIZE nor a short read establishes EOF. At the limit
        // probe for one octet and never append the probe to the result.
        let request = PartialFetch {
            uid: id.uid,
            section,
            origin: raw.len(),
            count: (MAX_SOURCE - raw.len()).clamp(1, WINDOW),
        };
        guard(&mut session)?.fetch(request);
        let mut received = false;
        checked_command(
            config,
            &mut session,
            Command::Fetch(request),
            id,
            |response| {
                if let Response::Fetch(_, attrs) = response {
                    if received || !request.matches(attrs, true) {
                        return Err(protocol_error());
                    }
                    received = true;
                }
                Ok(())
            },
        )
        .await?;
        let capture = guard(&mut session)?.finish();
        if !received {
            ensure_uid_exists(config, &mut session, id).await?;
            return Err(protocol_error());
        }
        let chunk = capture.ok_or_else(protocol_error)?;
        if chunk.is_empty() {
            return Ok(ReadResult::Complete(raw));
        }
        if raw.len() == MAX_SOURCE {
            return Ok(ReadResult::TooLarge);
        }
        // Keep the final growth step from doubling the Vec beyond 40 MiB.
        if raw.len() + chunk.len() > raw.capacity() && raw.capacity() > MAX_SOURCE / 2 {
            raw.reserve_exact(MAX_SOURCE - raw.len());
        }
        raw.extend_from_slice(&chunk);
    }
}

fn flag_update(attrs: &[AttributeValue<'_>]) -> bool {
    let mut flags = false;
    let mut uid = false;
    let mut modseq = false;
    for attr in attrs {
        match attr {
            AttributeValue::Flags(_) if !flags => flags = true,
            AttributeValue::Uid(value) if !uid && *value != 0 => uid = true,
            AttributeValue::ModSeq(_) if !modseq => modseq = true,
            _ => return false,
        }
    }
    flags
}

async fn ensure_uid_exists(
    config: &ServerConfig,
    session: &mut ImapSession,
    id: &MessageId,
) -> AppResult<()> {
    let mut found = None;
    checked_command(config, session, Command::Search, id, |response| {
        if let Response::MailboxData(MailboxDatum::Search(matches)) = response {
            if found.is_some() {
                return Err(protocol_error());
            }
            found = Some(match matches.as_slice() {
                [] => false,
                [uid] if *uid == id.uid => true,
                _ => return Err(protocol_error()),
            });
        }
        Ok(())
    })
    .await?;
    match found {
        Some(true) => Ok(()),
        Some(false) => Err(AppError::NotFound(format!(
            "message uid {} not found",
            id.uid
        ))),
        None => Err(protocol_error()),
    }
}

enum Command {
    Examine,
    Fetch(PartialFetch),
    Search,
}

// The high-level EXAMINE helper retains only the last untagged UIDVALIDITY.
// Check every announcement, including on the matching completion. FETCH and
// SEARCH also require a matching OK, even after an apparently complete result.
async fn checked_command(
    config: &ServerConfig,
    session: &mut ImapSession,
    command: Command,
    id: &MessageId,
    mut visit: impl FnMut(&Response<'_>) -> AppResult<()>,
) -> AppResult<()> {
    timeout(socket_timeout(config), async {
        let query = match command {
            Command::Examine => {
                // Control bytes were rejected before connecting.
                let mailbox = id.mailbox.replace('\\', "\\\\").replace('"', "\\\"");
                format!("EXAMINE \"{mailbox}\"")
            }
            Command::Fetch(request) => request.command(),
            Command::Search => format!("UID SEARCH UID {}", id.uid),
        };
        let mut needs_validity = matches!(command, Command::Examine);
        let tag = session
            .run_command(query)
            .await
            .map_err(|_| protocol_error())?;
        loop {
            let response = session
                .read_response()
                .await
                .map_err(|_| protocol_error())?
                .ok_or_else(protocol_error)?;
            let parsed = response.parsed();
            if let Response::Done {
                code: Some(ResponseCode::UidValidity(validity)),
                ..
            }
            | Response::Data {
                code: Some(ResponseCode::UidValidity(validity)),
                ..
            } = parsed
            {
                if *validity != id.uidvalidity {
                    return Err(stale());
                }
                needs_validity = false;
            }
            match parsed {
                Response::Done {
                    tag: received,
                    status: Status::Ok,
                    ..
                } if *received == tag && !needs_validity => return Ok(()),
                Response::Done {
                    tag: received,
                    status: Status::No,
                    ..
                } if *received == tag && matches!(command, Command::Examine) => {
                    return Err(AppError::NotFound("IMAP source mailbox unavailable".into()));
                }
                Response::Fetch(0, _) => return Err(protocol_error()),
                Response::Fetch(_, attrs) if flag_update(attrs) => {}
                Response::Fetch(..) if !matches!(command, Command::Fetch(_)) => {
                    return Err(protocol_error());
                }
                Response::Done { .. }
                | Response::Continue { .. }
                | Response::Id(_)
                | Response::Data {
                    status: Status::Bye | Status::Bad | Status::No | Status::PreAuth,
                    ..
                } => return Err(protocol_error()),
                response => visit(response)?,
            }
        }
    })
    .await
    .map_err(|_| AppError::Timeout("IMAP source read timed out".into()))?
}
