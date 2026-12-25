//! IMAP transport and session operations
//!
//! Provides timeout-bounded wrappers around `async-imap` operations. Supports
//! both TLS and plaintext connections, with timeouts derived from server config.

use std::borrow::Cow;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use async_imap::imap_proto::{Response, Status};
use async_imap::types::{Fetch, Flag};
use async_imap::{Client, Session};
use futures::TryStreamExt;
use rustls_pki_types::ServerName;
use secrecy::ExposeSecret;
use tokio::io::{AsyncRead, AsyncWrite, BufStream, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::config::{AccountConfig, AuthMethod, ServerConfig};
use crate::errors::{AppError, AppResult};
use crate::oauth2::{TokenManager, XOAuth2Authenticator};

pub(crate) mod source;

/// Wrapper enum that supports both TLS and plaintext IMAP streams.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // TLS is the dominant variant; boxing it would add indirection on the hot path
pub enum ImapStream {
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
    Plain(TcpStream),
    // Retain read-ahead behind the guard. Buffer async-imap's small writes
    // until it flushes the complete command.
    Guarded(Box<BufStream<ImapStream>>, Box<source::FetchGuard>),
}

impl AsyncRead for ImapStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ImapStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
            ImapStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            ImapStream::Guarded(s, guard) => guard.poll_read(s, cx, buf),
        }
    }
}

impl AsyncWrite for ImapStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            ImapStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
            ImapStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            ImapStream::Guarded(s, _) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ImapStream::Tls(s) => Pin::new(s).poll_flush(cx),
            ImapStream::Plain(s) => Pin::new(s).poll_flush(cx),
            ImapStream::Guarded(s, _) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ImapStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
            ImapStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            ImapStream::Guarded(s, _) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl Unpin for ImapStream {}

/// Type alias for authenticated IMAP session supporting both TLS and plaintext.
pub type ImapSession = Session<ImapStream>;

/// Get socket timeout duration from server config
///
/// Helper to avoid repeatedly accessing the config field.
fn socket_timeout(server: &ServerConfig) -> Duration {
    Duration::from_millis(server.socket_timeout_ms)
}

/// Classify a failed IMAP LOGIN.
///
/// A NO or BAD reply is the server rejecting the credentials, whatever its
/// text says (Gmail answers `[ALERT] Application-specific password required`),
/// so it is `AuthFailed` with the server text kept. Other failures keep the
/// older text heuristic. The password is removed from the message.
fn login_error(error: &async_imap::error::Error, pass: &str) -> AppError {
    let msg = redact(&error.to_string(), pass);
    match error {
        async_imap::error::Error::No(text) | async_imap::error::Error::Bad(text) => {
            let text = redact(&server_reply_text(text), pass);
            AppError::AuthFailed(format!("IMAP LOGIN rejected: {text}"))
        }
        _ if msg.to_ascii_lowercase().contains("auth") || msg.contains("LOGIN") => {
            AppError::AuthFailed(msg)
        }
        _ => AppError::Internal(msg),
    }
}

/// Server text of a NO/BAD reply as the server sent it.
///
/// async-imap renders these replies as `code: Some(Alert), info: Some("...")`.
/// This turns that into `[ALERT] ...`, keeping any other response code as
/// written. Text in another shape is returned unchanged.
fn server_reply_text(text: &str) -> String {
    let Some((code, info)) = text
        .strip_prefix("code: ")
        .and_then(|rest| rest.split_once(", info: "))
    else {
        return text.to_owned();
    };
    let info = match info
        .strip_prefix("Some(\"")
        .and_then(|i| i.strip_suffix("\")"))
    {
        Some(quoted) => quoted.replace("\\\"", "\"").replace("\\\\", "\\"),
        None if info == "None" => String::new(),
        None => info.to_owned(),
    };
    let code = match code {
        "None" => String::new(),
        "Some(Alert)" => "[ALERT] ".to_owned(),
        other => format!("[{other}] "),
    };
    format!("{code}{info}").trim().to_owned()
}

/// Replace every occurrence of `secret` in `text`.
fn redact(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_owned()
    } else {
        text.replace(secret, "[redacted]")
    }
}

/// Connect to IMAP server and authenticate
///
/// Performs full connection sequence with timeouts:
/// 1. TCP connect
/// 2. TLS handshake (if `secure: true`) or plaintext (if `secure: false`)
/// 3. Read IMAP greeting
/// 4. Authentication (LOGIN or XOAUTH2 depending on `auth_method`)
/// 5. Client identification when the server advertises RFC 2971 `ID`
///
/// # Security
///
/// When `secure` is false, plaintext IMAP is used. This is intended for
/// local proxies (e.g., OAuth2 proxy on localhost) and should only be used
/// on trusted networks.
///
/// # Timeouts
///
/// - TCP connect: `connect_timeout_ms`
/// - TLS handshake: `greeting_timeout_ms` (TLS mode only)
/// - Greeting read: `greeting_timeout_ms`
/// - LOGIN/AUTHENTICATE: `greeting_timeout_ms`
///
/// # Errors
///
/// - `InvalidInput` if hostname is invalid for TLS SNI (TLS mode only)
/// - `Timeout` if any connection phase times out
/// - `AuthFailed` if authentication fails, including any NO/BAD reply to
///   LOGIN or AUTHENTICATE (the server text is kept, secrets are not)
/// - `Internal` for TCP, TLS, or greeting failures
pub async fn connect_authenticated(
    server: &ServerConfig,
    account: &AccountConfig,
    token_manager: Option<&TokenManager>,
) -> AppResult<ImapSession> {
    connect_inner(server, account, token_manager, false).await
}

async fn connect_inner(
    server: &ServerConfig,
    account: &AccountConfig,
    token_manager: Option<&TokenManager>,
    guarded: bool,
) -> AppResult<ImapSession> {
    let connect_duration = Duration::from_millis(server.connect_timeout_ms);
    let greeting_duration = Duration::from_millis(server.greeting_timeout_ms);

    let tcp = timeout(
        connect_duration,
        TcpStream::connect((account.host.as_str(), account.port)),
    )
    .await
    .map_err(|_| AppError::Timeout("tcp connect timeout".to_owned()))
    .and_then(|r| r.map_err(|e| AppError::Internal(format!("tcp connect failed: {e}"))))?;

    let stream = if account.secure {
        let connector = TlsConnector::from(crate::tls::imap_client_config());

        let server_name = ServerName::try_from(account.host.clone())
            .map_err(|_| AppError::InvalidInput("invalid IMAP host for TLS SNI".to_owned()))?;
        let tls_stream = timeout(greeting_duration, connector.connect(server_name, tcp))
            .await
            .map_err(|_| AppError::Timeout("TLS handshake timeout".to_owned()))
            .and_then(|r| {
                r.map_err(|e| AppError::Internal(format!("TLS handshake failed: {e}")))
            })?;

        ImapStream::Tls(tls_stream)
    } else {
        ImapStream::Plain(tcp)
    };
    let mut client = Client::new(if guarded {
        ImapStream::Guarded(Box::new(BufStream::new(stream)), Box::default())
    } else {
        stream
    });
    let greeting = timeout(greeting_duration, client.read_response())
        .await
        .map_err(|_| AppError::Timeout("IMAP greeting timeout".to_owned()))
        .and_then(|r| r.map_err(|e| AppError::Internal(format!("IMAP greeting failed: {e}"))))?;

    if greeting.is_none() {
        return Err(AppError::Internal(
            "IMAP server closed connection before greeting".to_owned(),
        ));
    }

    // A source session always authenticates below. Never send credentials
    // after a refusal, a tagged response or an unexpected PREAUTH.
    if guarded
        && !matches!(
            greeting.as_ref().map(|r| r.parsed()),
            Some(Response::Data {
                status: Status::Ok,
                ..
            })
        )
    {
        return Err(AppError::Internal("invalid IMAP source greeting".into()));
    }

    let mut session = match account.auth_method {
        AuthMethod::OAuth2 => {
            let tm = token_manager.ok_or_else(|| {
                AppError::Internal(format!(
                    "account '{}' requires OAuth2 but no token manager available",
                    account.account_id
                ))
            })?;
            let access_token = tm.get_access_token(&account.account_id).await?;
            let authenticator = XOAuth2Authenticator::new(&account.user, &access_token);
            let static_token = tm.uses_static_token(&account.account_id);

            timeout(
                greeting_duration,
                client.authenticate("XOAUTH2", authenticator),
            )
            .await
            .map_err(|_| AppError::Timeout("IMAP XOAUTH2 authenticate timeout".to_owned()))
            .and_then(|r| {
                r.map_err(|(e, _)| {
                    let msg = match &e {
                        async_imap::error::Error::No(text)
                        | async_imap::error::Error::Bad(text) => server_reply_text(text),
                        other => other.to_string(),
                    };
                    let msg = redact(&msg, &access_token);
                    let hint = if static_token {
                        format!(
                            " (MAIL_OAUTH2_{}_ACCESS_TOKEN was rejected; it may be expired)",
                            account.account_id.to_ascii_uppercase()
                        )
                    } else {
                        String::new()
                    };
                    AppError::AuthFailed(format!("XOAUTH2 authentication failed: {msg}{hint}"))
                })
            })?
        }
        AuthMethod::Password => {
            let pass = account.pass.as_ref().ok_or_else(|| {
                AppError::Internal(format!(
                    "account '{}' uses password auth but no password configured",
                    account.account_id
                ))
            })?;
            timeout(
                greeting_duration,
                client.login(account.user.as_str(), pass.expose_secret()),
            )
            .await
            .map_err(|_| AppError::Timeout("IMAP login timeout".to_owned()))
            .and_then(|r| r.map_err(|(e, _)| login_error(&e, pass.expose_secret())))?
        }
    };

    send_client_identification_if_supported(greeting_duration, &mut session).await?;

    Ok(session)
}

/// Identify mail-mcp to servers that advertise the RFC 2971 `ID` extension.
///
/// Some providers, including NetEase, reject mailbox access from unidentified
/// clients after authentication. Servers without the extension are left
/// untouched.
async fn send_client_identification_if_supported(
    operation_timeout: Duration,
    session: &mut ImapSession,
) -> AppResult<()> {
    if let ImapStream::Guarded(_, guard) = session.as_mut() {
        guard.capabilities();
    }
    let capabilities = timeout(operation_timeout, session.capabilities())
        .await
        .map_err(|_| AppError::Timeout("CAPABILITY timed out before IMAP ID".to_owned()))
        .and_then(|result| {
            result.map_err(|error| {
                AppError::Internal(format!(
                    "CAPABILITY failed before IMAP client identification: {error}"
                ))
            })
        })?;

    let supports_id = capabilities.has_str("ID");
    if let ImapStream::Guarded(_, guard) = session.as_mut() {
        guard.negotiating_id(supports_id);
    }
    if !supports_id {
        return Ok(());
    }

    timeout(
        operation_timeout,
        session.id([
            ("name", Some("mail-mcp")),
            ("version", Some(env!("CARGO_PKG_VERSION"))),
            ("vendor", Some("tecnologicachile")),
            ("support-url", Some(env!("CARGO_PKG_REPOSITORY"))),
        ]),
    )
    .await
    .map_err(|_| AppError::Timeout("IMAP ID timed out".to_owned()))
    .and_then(|result| {
        result.map_err(|error| AppError::Internal(format!("IMAP ID failed: {error}")))
    })?;
    if let ImapStream::Guarded(_, guard) = session.as_mut() {
        guard.negotiating_id(false);
    }

    Ok(())
}

/// Send NOOP to test connection liveness
///
/// Typically used after connection to verify the server is responsive.
pub async fn noop(server: &ServerConfig, session: &mut ImapSession) -> AppResult<()> {
    timeout(socket_timeout(server), session.noop())
        .await
        .map_err(|_| AppError::Timeout("NOOP timed out".to_owned()))
        .and_then(|r| r.map_err(|e| AppError::Internal(format!("NOOP failed: {e}"))))
}

/// Query server capabilities
///
/// Returns the IMAP capabilities supported by the server. Used to detect
/// support for features like `MOVE`.
pub async fn capabilities(
    server: &ServerConfig,
    session: &mut ImapSession,
) -> AppResult<async_imap::types::Capabilities> {
    timeout(socket_timeout(server), session.capabilities())
        .await
        .map_err(|_| AppError::Timeout("CAPABILITY timed out".to_owned()))
        .and_then(|r| r.map_err(|e| AppError::Internal(format!("CAPABILITY failed: {e}"))))
}

/// List all visible mailboxes/folders
///
/// Returns up to the server's full mailbox list. Caller should truncate if
/// necessary (e.g., to 200 items).
pub async fn list_all_mailboxes(
    server: &ServerConfig,
    session: &mut ImapSession,
) -> AppResult<Vec<async_imap::types::Name>> {
    let stream = timeout(socket_timeout(server), session.list(None, Some("*")))
        .await
        .map_err(|_| AppError::Timeout("LIST timed out".to_owned()))
        .and_then(|r| r.map_err(|e| AppError::Internal(format!("LIST failed: {e}"))))?;

    timeout(socket_timeout(server), stream.try_collect::<Vec<_>>())
        .await
        .map_err(|_| AppError::Timeout("LIST stream timed out".to_owned()))
        .and_then(|r| r.map_err(|e| AppError::Internal(format!("LIST stream failed: {e}"))))
}

/// Select mailbox in read-only mode
///
/// Uses `EXAMINE` command to fetch mailbox state without marking messages
/// as read. Returns the `UIDVALIDITY` for message ID stability.
pub async fn select_mailbox_readonly(
    server: &ServerConfig,
    session: &mut ImapSession,
    mailbox: &str,
) -> AppResult<u32> {
    let selected = timeout(socket_timeout(server), session.examine(mailbox))
        .await
        .map_err(|_| AppError::Timeout(format!("EXAMINE timed out for mailbox '{mailbox}'")))
        .and_then(|r| {
            r.map_err(|e| AppError::NotFound(format!("cannot examine mailbox '{mailbox}': {e}")))
        })?;
    selected
        .uid_validity
        .ok_or_else(|| AppError::Internal("mailbox missing UIDVALIDITY".to_owned()))
}

/// Select mailbox in read-write mode
///
/// Uses `SELECT` command to enable write operations. Returns the `UIDVALIDITY`
/// for message ID stability.
pub async fn select_mailbox_readwrite(
    server: &ServerConfig,
    session: &mut ImapSession,
    mailbox: &str,
) -> AppResult<u32> {
    let selected = timeout(socket_timeout(server), session.select(mailbox))
        .await
        .map_err(|_| AppError::Timeout(format!("SELECT timed out for mailbox '{mailbox}'")))
        .and_then(|r| {
            r.map_err(|e| AppError::NotFound(format!("cannot select mailbox '{mailbox}': {e}")))
        })?;
    selected
        .uid_validity
        .ok_or_else(|| AppError::Internal("mailbox missing UIDVALIDITY".to_owned()))
}

/// Fetch a single message with custom query
///
/// Runs a `UID FETCH` for a specific UID and returns the first result.
/// Used internally by other fetch functions.
///
/// # Errors
///
/// - `NotFound` if UID does not exist in mailbox
/// - `Timeout` or `Internal` for network/protocol errors
pub async fn fetch_one(
    server: &ServerConfig,
    session: &mut ImapSession,
    uid: u32,
    query: &str,
) -> AppResult<Fetch> {
    let stream = timeout(
        socket_timeout(server),
        session.uid_fetch(uid.to_string(), query),
    )
    .await
    .map_err(|_| AppError::Timeout("UID FETCH timed out".to_owned()))
    .and_then(|r| r.map_err(|e| AppError::Internal(format!("uid fetch failed: {e}"))))?;
    let fetches: Vec<Fetch> = timeout(socket_timeout(server), stream.try_collect())
        .await
        .map_err(|_| AppError::Timeout("UID FETCH stream timed out".to_owned()))
        .and_then(|r| r.map_err(|e| AppError::Internal(format!("uid fetch stream failed: {e}"))))?;

    if let Some(fetch) = fetches.into_iter().next() {
        return Ok(fetch);
    }

    let existence_query = format!("UID {uid}");
    match uid_search(server, session, existence_query.as_str()).await {
        Ok(matches) if matches.contains(&uid) => Err(AppError::Internal(format!(
            "UID FETCH returned no data for existing uid {uid}; possible server FETCH incompatibility (query: {query})"
        ))),
        Ok(_) => Err(AppError::NotFound(format!("message uid {uid} not found"))),
        Err(error) => Err(AppError::Internal(format!(
            "UID FETCH returned no data for uid {uid}; failed to verify existence: {error}"
        ))),
    }
}

/// Fetch full message source (headers + body).
///
/// Prefers `BODY.PEEK[]` so the message is not marked `\Seen` as a side
/// effect of reading it. Falls back to the IMAP4rev1 `BODY[]` item for
/// servers that reject `PEEK`. The deprecated `RFC822` item is deliberately
/// not used: some servers (notably iCloud, `imap.mail.me.com`) accept an
/// `RFC822` fetch but leave the body unpopulated, returning an empty result.
pub async fn fetch_raw_message(
    server: &ServerConfig,
    session: &mut ImapSession,
    uid: u32,
) -> AppResult<Vec<u8>> {
    match fetch_one(server, session, uid, "BODY.PEEK[]").await {
        Ok(fetch) => {
            if let Some(body) = fetch.body().filter(|b| !b.is_empty()) {
                return Ok(body.to_vec());
            }
        }
        Err(AppError::NotFound(msg)) => return Err(AppError::NotFound(msg)),
        Err(AppError::Timeout(msg)) => return Err(AppError::Timeout(msg)),
        // Protocol/query incompatibility: try a plain BODY[] fetch.
        Err(_) => {}
    }

    let fetch = fetch_one(server, session, uid, "BODY[]").await?;
    let body = fetch.body().filter(|b| !b.is_empty()).ok_or_else(|| {
        AppError::Internal("message has no body (BODY.PEEK[] and BODY[] both empty)".to_owned())
    })?;
    Ok(body.to_vec())
}

/// Common mailbox roles used for short-name alias resolution across providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailboxRole {
    Sent,
    Trash,
    Drafts,
    Junk,
}

/// Return `true` if `name` looks like a Sent folder on any major provider,
/// including common non-English names. Case-insensitive.
pub fn is_sent_folder_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "sent"
            | "sent items"
            | "sent mail"
            | "sent messages"
            | "enviado"
            | "enviados"
            | "enviadas"
            | "elementos enviados"
            | "correo enviado"
            | "itens enviados"
            | "mensagens enviadas"
            | "envoyés"
            | "éléments envoyés"
            | "gesendet"
            | "gesendete elemente"
            | "posta inviata"
            | "inviati"
            | "verzonden"
            | "wyslane"
            | "wysłane"
    ) || lower.ends_with("/sent")
        || lower.ends_with("/sent items")
        || lower.ends_with("/sent mail")
        || lower.ends_with("/sent messages")
        || lower.ends_with("/enviado")
        || lower.ends_with("/enviados")
        || lower.ends_with("/elementos enviados")
        || lower.contains("[gmail]/sent")
}

/// Return `true` if `name` looks like a Trash/Deleted folder.
pub fn is_trash_folder_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "trash"
            | "deleted"
            | "deleted messages"
            | "deleted items"
            | "bin"
            | "papelera"
            | "elementos eliminados"
            | "lixeira"
            | "itens excluídos"
            | "corbeille"
            | "éléments supprimés"
            | "papierkorb"
            | "gelöschte elemente"
            | "cestino"
    ) || lower.ends_with("/trash")
        || lower.ends_with("/deleted messages")
        || lower.ends_with("/deleted items")
        || lower.ends_with("/bin")
        || lower.contains("[gmail]/trash")
}

/// Return `true` if `name` looks like a Drafts folder.
pub fn is_drafts_folder_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "drafts"
            | "draft"
            | "borrador"
            | "borradores"
            | "rascunhos"
            | "brouillons"
            | "entwürfe"
            | "bozze"
    ) || lower.ends_with("/drafts")
        || lower.ends_with("/draft")
        || lower.contains("[gmail]/drafts")
}

/// Return `true` if `name` looks like a Junk/Spam folder.
pub fn is_junk_folder_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "junk"
            | "spam"
            | "junk email"
            | "junk e-mail"
            | "bulk mail"
            | "correo no deseado"
            | "lixo eletrônico"
            | "lixo eletronico"
            | "courrier indésirable"
            | "junk-e-mail"
    ) || lower.ends_with("/junk")
        || lower.ends_with("/spam")
        || lower.contains("[gmail]/spam")
        || lower.contains("[gmail]/junk")
}

/// Map a user-facing short mailbox name to a [`MailboxRole`], if it is a known alias.
///
/// Case-insensitive. Real provider folder names that are also aliases (e.g.
/// iCloud `"Sent Messages"`) return `Some` so LIST + exact match can run.
pub fn mailbox_role_for_alias(name: &str) -> Option<MailboxRole> {
    let lower = name.trim().to_ascii_lowercase();
    match lower.as_str() {
        "sent" | "sent items" | "sent mail" | "sent messages" => Some(MailboxRole::Sent),
        "trash" | "deleted" | "deleted messages" | "deleted items" | "bin" => {
            Some(MailboxRole::Trash)
        }
        "drafts" | "draft" => Some(MailboxRole::Drafts),
        "junk" | "spam" | "junk email" | "junk e-mail" | "bulk mail" => Some(MailboxRole::Junk),
        _ => None,
    }
}

fn role_detector(role: MailboxRole) -> fn(&str) -> bool {
    match role {
        MailboxRole::Sent => is_sent_folder_name,
        MailboxRole::Trash => is_trash_folder_name,
        MailboxRole::Drafts => is_drafts_folder_name,
        MailboxRole::Junk => is_junk_folder_name,
    }
}

/// Resolve a requested mailbox name against a LIST of available folders.
///
/// Order: exact match → case-insensitive exact match → role-alias detector →
/// return `requested` unchanged.
pub fn resolve_mailbox_among(requested: &str, available: &[impl AsRef<str>]) -> String {
    if let Some(hit) = available.iter().find(|n| n.as_ref() == requested) {
        return hit.as_ref().to_owned();
    }
    if let Some(hit) = available
        .iter()
        .find(|n| n.as_ref().eq_ignore_ascii_case(requested))
    {
        return hit.as_ref().to_owned();
    }
    if let Some(role) = mailbox_role_for_alias(requested) {
        let detector = role_detector(role);
        if let Some(hit) = available.iter().find(|n| detector(n.as_ref())) {
            return hit.as_ref().to_owned();
        }
    }
    requested.to_owned()
}

/// Resolve a user-supplied mailbox name to the provider's real folder name.
///
/// Fast path: if `requested` is not a known role alias (`INBOX`, custom folders,
/// already-canonical non-alias names), returns it unchanged without LIST.
/// When the name is a role alias (`Sent`, `Trash`, …), lists mailboxes and
/// resolves via [`resolve_mailbox_among`].
pub async fn resolve_mailbox_name(
    server: &ServerConfig,
    session: &mut ImapSession,
    requested: &str,
) -> AppResult<String> {
    if mailbox_role_for_alias(requested).is_none() {
        return Ok(requested.to_owned());
    }
    let listed = list_all_mailboxes(server, session).await?;
    let available: Vec<&str> = listed.iter().map(async_imap::types::Name::name).collect();
    Ok(resolve_mailbox_among(requested, &available))
}

/// Fetch curated headers and flags
///
/// Returns standard headers (Date, From, To, CC, Subject) and message flags.
/// Uses `BODY.PEEK` to avoid marking the message as read.
pub async fn fetch_headers_and_flags(
    server: &ServerConfig,
    session: &mut ImapSession,
    uid: u32,
) -> AppResult<(Vec<u8>, Vec<String>)> {
    let fetch = fetch_one(
        server,
        session,
        uid,
        "(FLAGS BODY.PEEK[HEADER.FIELDS (DATE FROM TO CC SUBJECT)])",
    )
    .await?;
    let header_bytes = fetch
        .header()
        .or_else(|| fetch.body())
        .ok_or_else(|| AppError::Internal("message headers not available".to_owned()))?
        .to_vec();
    Ok((header_bytes, flags_to_strings(&fetch)))
}

/// Fetch curated headers and flags for several messages in one `UID FETCH`
///
/// Same items as [`fetch_headers_and_flags`], but one round trip for the
/// whole set instead of one per message. Returns `(uid, headers, flags)` in
/// the order the server sent them; a UID the server did not answer for (for
/// example, expunged in the meantime) is simply absent from the result.
pub async fn fetch_headers_and_flags_many(
    server: &ServerConfig,
    session: &mut ImapSession,
    uids: &[u32],
) -> AppResult<Vec<(u32, Vec<u8>, Vec<String>)>> {
    if uids.is_empty() {
        return Ok(Vec::new());
    }
    let uid_set = uids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let stream = timeout(
        socket_timeout(server),
        session.uid_fetch(
            uid_set,
            "(UID FLAGS BODY.PEEK[HEADER.FIELDS (DATE FROM TO CC SUBJECT)])",
        ),
    )
    .await
    .map_err(|_| AppError::Timeout("UID FETCH timed out".to_owned()))
    .and_then(|r| r.map_err(|e| AppError::Internal(format!("uid fetch failed: {e}"))))?;
    let fetches: Vec<Fetch> = timeout(socket_timeout(server), stream.try_collect())
        .await
        .map_err(|_| AppError::Timeout("UID FETCH stream timed out".to_owned()))
        .and_then(|r| r.map_err(|e| AppError::Internal(format!("uid fetch stream failed: {e}"))))?;

    Ok(fetches
        .iter()
        .filter_map(|fetch| {
            let uid = fetch.uid?;
            let headers = fetch.header().or_else(|| fetch.body())?.to_vec();
            Some((uid, headers, flags_to_strings(fetch)))
        })
        .collect())
}

/// Fetch message flags only
///
/// Returns IMAP flags (e.g., `\Seen`, `\Flagged`, `\Draft`) as strings.
pub async fn fetch_flags(
    server: &ServerConfig,
    session: &mut ImapSession,
    uid: u32,
) -> AppResult<Vec<String>> {
    let fetch = fetch_one(server, session, uid, "FLAGS").await?;
    Ok(flags_to_strings(&fetch))
}

/// Convert fetch flags to IMAP string representation
///
/// Helper to serialize flag types to IMAP wire-format strings.
pub fn flags_to_strings(fetch: &Fetch) -> Vec<String> {
    fetch.flags().map(flag_to_string).collect()
}

fn flag_to_string(flag: Flag<'_>) -> String {
    match flag {
        Flag::Seen => "\\Seen".to_owned(),
        Flag::Answered => "\\Answered".to_owned(),
        Flag::Flagged => "\\Flagged".to_owned(),
        Flag::Deleted => "\\Deleted".to_owned(),
        Flag::Draft => "\\Draft".to_owned(),
        Flag::Recent => "\\Recent".to_owned(),
        Flag::MayCreate => "\\*".to_owned(),
        Flag::Custom(value) => value.into_owned(),
    }
}

/// Search for messages matching query
///
/// Runs `UID SEARCH` and returns matching UIDs in descending order (newest
/// first). Callers typically limit the result set via pagination.
pub async fn uid_search(
    server: &ServerConfig,
    session: &mut ImapSession,
    query: &str,
) -> AppResult<Vec<u32>> {
    let set = timeout(socket_timeout(server), session.uid_search(query))
        .await
        .map_err(|_| AppError::Timeout("UID SEARCH timed out".to_owned()))
        .and_then(|r| r.map_err(|e| AppError::Internal(format!("uid search failed: {e}"))))?;
    let mut uids: Vec<u32> = set.into_iter().collect();
    uids.sort_unstable_by(|a, b| b.cmp(a));
    Ok(uids)
}

/// Store flags on a message
///
/// Runs `UID STORE` with a flag query string. Use `+FLAGS.SILENT` to add
/// flags or `-FLAGS.SILENT` to remove flags.
pub async fn uid_store(
    server: &ServerConfig,
    session: &mut ImapSession,
    uid: u32,
    query: &str,
) -> AppResult<()> {
    let stream = timeout(
        socket_timeout(server),
        session.uid_store(uid.to_string(), query),
    )
    .await
    .map_err(|_| AppError::Timeout("UID STORE timed out".to_owned()))
    .and_then(|r| r.map_err(|e| AppError::Internal(format!("uid store failed: {e}"))))?;
    let _: Vec<Fetch> = timeout(socket_timeout(server), stream.try_collect())
        .await
        .map_err(|_| AppError::Timeout("UID STORE stream timed out".to_owned()))
        .and_then(|r| r.map_err(|e| AppError::Internal(format!("uid store stream failed: {e}"))))?;
    Ok(())
}

/// Copy message to another mailbox
///
/// Runs `UID COPY` to duplicate the message. Returns the new UID on success
/// (currently not captured due to protocol limitations).
pub async fn uid_copy(
    server: &ServerConfig,
    session: &mut ImapSession,
    uid: u32,
    mailbox: &str,
) -> AppResult<()> {
    timeout(
        socket_timeout(server),
        session.uid_copy(uid.to_string(), mailbox),
    )
    .await
    .map_err(|_| AppError::Timeout("UID COPY timed out".to_owned()))
    .and_then(|r| r.map_err(|e| AppError::Internal(format!("UID COPY failed: {e}"))))
}

/// Move message to another mailbox
///
/// Runs `UID MOVE` if server supports it (RFC 6851). More efficient than
/// copy+delete as it's atomic.
pub async fn uid_move(
    server: &ServerConfig,
    session: &mut ImapSession,
    uid: u32,
    mailbox: &str,
) -> AppResult<()> {
    timeout(
        socket_timeout(server),
        session.uid_mv(uid.to_string(), mailbox),
    )
    .await
    .map_err(|_| AppError::Timeout("UID MOVE timed out".to_owned()))
    .and_then(|r| r.map_err(|e| AppError::Internal(format!("UID MOVE failed: {e}"))))
}

/// Permanently delete a message
///
/// Runs `UID EXPUNGE` to immediately remove the message marked as `\Deleted`.
pub async fn uid_expunge(
    server: &ServerConfig,
    session: &mut ImapSession,
    uid: u32,
) -> AppResult<()> {
    let stream = timeout(socket_timeout(server), session.uid_expunge(uid.to_string()))
        .await
        .map_err(|_| AppError::Timeout("UID EXPUNGE timed out".to_owned()))
        .and_then(|r| r.map_err(|e| AppError::Internal(format!("UID EXPUNGE failed: {e}"))))?;
    let _: Vec<u32> = timeout(socket_timeout(server), stream.try_collect())
        .await
        .map_err(|_| AppError::Timeout("UID EXPUNGE stream timed out".to_owned()))
        .and_then(|r| {
            r.map_err(|e| AppError::Internal(format!("UID EXPUNGE stream failed: {e}")))
        })?;
    Ok(())
}

/// Normalize an IMAP APPEND flags argument so it is always properly
/// parenthesized on the wire.
///
/// `async-imap`'s `Session::append` interpolates `flags` verbatim into the
/// APPEND command (e.g. `APPEND "Sent" <flags> {N}`) — it does not wrap the
/// value in parens itself. Per RFC 3501, a non-empty flag list must be
/// parenthesized (`(\Seen)`), so callers that pass a bare flag like
/// `"\\Seen"` produce a malformed command that servers such as iCloud's
/// reject. This normalizes any non-empty, not-already-parenthesized flags
/// string by wrapping it; `None`/empty and an already-parenthesized string
/// pass through unchanged.
fn normalize_append_flags(flags: Option<&str>) -> Option<Cow<'_, str>> {
    flags.and_then(|f| {
        if f.is_empty() {
            None
        } else if f.starts_with('(') && f.ends_with(')') {
            Some(Cow::Borrowed(f))
        } else {
            Some(Cow::Owned(format!("({f})")))
        }
    })
}

/// Append raw RFC822 message to mailbox
///
/// Used for cross-account copy operations and sent-mail archival.
/// Pass `flags` to set initial flags on the appended message (e.g.
/// `Some("\\Seen")` for sent mail) — the value need not be parenthesized by
/// the caller, it is normalized before being sent on the wire. Does not
/// return the new UID directly (would require `UIDPLUS` capability).
pub async fn append(
    server: &ServerConfig,
    session: &mut ImapSession,
    mailbox: &str,
    flags: Option<&str>,
    content: &[u8],
) -> AppResult<()> {
    append_classified(server, session, mailbox, flags, content)
        .await
        .map_err(|failure| failure.error)
}

/// Preserve the ordinary APPEND error but distinguish lost acknowledgements.
pub(crate) struct AppendFailure {
    pub error: AppError,
    pub uncertain: bool,
}

pub(crate) async fn append_classified(
    server: &ServerConfig,
    session: &mut ImapSession,
    mailbox: &str,
    flags: Option<&str>,
    content: &[u8],
) -> Result<(), AppendFailure> {
    use async_imap::error::Error;

    let flags = normalize_append_flags(flags);
    timeout(
        socket_timeout(server),
        session.append(mailbox, flags.as_deref(), None, content),
    )
    .await
    .map_err(|_| AppendFailure {
        error: AppError::Timeout("APPEND timed out".to_owned()),
        uncertain: true,
    })?
    .map_err(|e| AppendFailure {
        // async-imap returns Append when it lacks a continuation, before
        // sending the literal. NO/BAD are explicit negative completions.
        uncertain: !matches!(
            e,
            Error::Append | Error::Validate(_) | Error::No(_) | Error::Bad(_)
        ),
        error: AppError::Internal(format!("APPEND failed: {e}")),
    })
}

/// Create a new mailbox/folder
pub async fn create_mailbox(
    server: &ServerConfig,
    session: &mut ImapSession,
    mailbox: &str,
) -> AppResult<()> {
    timeout(socket_timeout(server), session.create(mailbox))
        .await
        .map_err(|_| AppError::Timeout(format!("CREATE timed out for mailbox '{mailbox}'")))
        .and_then(|r| {
            r.map_err(|e| AppError::Internal(format!("CREATE failed for mailbox '{mailbox}': {e}")))
        })
}

/// Delete a mailbox/folder
pub async fn delete_mailbox(
    server: &ServerConfig,
    session: &mut ImapSession,
    mailbox: &str,
) -> AppResult<()> {
    timeout(socket_timeout(server), session.delete(mailbox))
        .await
        .map_err(|_| AppError::Timeout(format!("DELETE timed out for mailbox '{mailbox}'")))
        .and_then(|r| {
            r.map_err(|e| AppError::Internal(format!("DELETE failed for mailbox '{mailbox}': {e}")))
        })
}

/// Rename a mailbox/folder
pub async fn rename_mailbox(
    server: &ServerConfig,
    session: &mut ImapSession,
    from: &str,
    to: &str,
) -> AppResult<()> {
    timeout(socket_timeout(server), session.rename(from, to))
        .await
        .map_err(|_| AppError::Timeout(format!("RENAME timed out for mailbox '{from}'")))
        .and_then(|r| {
            r.map_err(|e| {
                AppError::Internal(format!("RENAME failed for mailbox '{from}' -> '{to}': {e}"))
            })
        })
}

/// Get mailbox status (message counts) without selecting it
///
/// Returns (messages, unseen, recent) counts.
pub async fn mailbox_status(
    server: &ServerConfig,
    session: &mut ImapSession,
    mailbox: &str,
) -> AppResult<(u32, u32, u32)> {
    let mbox = timeout(
        socket_timeout(server),
        session.status(mailbox, "(MESSAGES UNSEEN RECENT)"),
    )
    .await
    .map_err(|_| AppError::Timeout(format!("STATUS timed out for mailbox '{mailbox}'")))
    .and_then(|r| {
        r.map_err(|e| AppError::Internal(format!("STATUS failed for mailbox '{mailbox}': {e}")))
    })?;

    Ok((mbox.exists, mbox.unseen.unwrap_or(0) as u32, mbox.recent))
}

/// Store flags on multiple messages at once
///
/// `uid_set` is a comma-separated list of UIDs (e.g., "1,2,3" or "1:100").
pub async fn uid_store_bulk(
    server: &ServerConfig,
    session: &mut ImapSession,
    uid_set: &str,
    query: &str,
) -> AppResult<()> {
    let stream = timeout(socket_timeout(server), session.uid_store(uid_set, query))
        .await
        .map_err(|_| AppError::Timeout("UID STORE (bulk) timed out".to_owned()))
        .and_then(|r| r.map_err(|e| AppError::Internal(format!("uid store (bulk) failed: {e}"))))?;
    let _: Vec<Fetch> = timeout(socket_timeout(server), stream.try_collect())
        .await
        .map_err(|_| AppError::Timeout("UID STORE (bulk) stream timed out".to_owned()))
        .and_then(|r| {
            r.map_err(|e| AppError::Internal(format!("uid store (bulk) stream failed: {e}")))
        })?;
    Ok(())
}

/// Move multiple messages to another mailbox at once
///
/// `uid_set` is a comma-separated list of UIDs.
pub async fn uid_move_bulk(
    server: &ServerConfig,
    session: &mut ImapSession,
    uid_set: &str,
    mailbox: &str,
) -> AppResult<()> {
    timeout(socket_timeout(server), session.uid_mv(uid_set, mailbox))
        .await
        .map_err(|_| AppError::Timeout("UID MOVE (bulk) timed out".to_owned()))
        .and_then(|r| r.map_err(|e| AppError::Internal(format!("UID MOVE (bulk) failed: {e}"))))
}

/// Copy multiple messages to another mailbox at once
///
/// `uid_set` is a comma-separated list of UIDs.
pub async fn uid_copy_bulk(
    server: &ServerConfig,
    session: &mut ImapSession,
    uid_set: &str,
    mailbox: &str,
) -> AppResult<()> {
    timeout(socket_timeout(server), session.uid_copy(uid_set, mailbox))
        .await
        .map_err(|_| AppError::Timeout("UID COPY (bulk) timed out".to_owned()))
        .and_then(|r| r.map_err(|e| AppError::Internal(format!("UID COPY (bulk) failed: {e}"))))
}

/// Expunge multiple messages at once
///
/// `uid_set` is a comma-separated list of UIDs that should already have \Deleted flag.
pub async fn uid_expunge_bulk(
    server: &ServerConfig,
    session: &mut ImapSession,
    uid_set: &str,
) -> AppResult<()> {
    let stream = timeout(socket_timeout(server), session.uid_expunge(uid_set))
        .await
        .map_err(|_| AppError::Timeout("UID EXPUNGE (bulk) timed out".to_owned()))
        .and_then(|r| {
            r.map_err(|e| AppError::Internal(format!("UID EXPUNGE (bulk) failed: {e}")))
        })?;
    let _: Vec<u32> = timeout(socket_timeout(server), stream.try_collect())
        .await
        .map_err(|_| AppError::Timeout("UID EXPUNGE (bulk) stream timed out".to_owned()))
        .and_then(|r| {
            r.map_err(|e| AppError::Internal(format!("UID EXPUNGE (bulk) stream failed: {e}")))
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {

    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use async_imap::Client;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
    use secrecy::{ExposeSecret, SecretString};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::sleep;
    use tokio::time::timeout;
    use tokio_rustls::TlsConnector;

    use super::{
        MailboxRole, append, fetch_flags, fetch_headers_and_flags_many, fetch_raw_message,
        is_drafts_folder_name, is_junk_folder_name, is_sent_folder_name, is_trash_folder_name,
        list_all_mailboxes, mailbox_role_for_alias, noop, normalize_append_flags,
        resolve_mailbox_among, select_mailbox_readonly, select_mailbox_readwrite, socket_timeout,
        uid_copy, uid_expunge, uid_move, uid_search, uid_store,
    };
    use crate::config::{AccountConfig, ServerConfig};

    async fn read_imap_command(stream: &mut BufReader<TcpStream>) -> String {
        let mut command = String::new();
        stream
            .read_line(&mut command)
            .await
            .expect("test IMAP server should read a command");
        assert!(
            !command.is_empty(),
            "client closed before sending a command"
        );
        command
    }

    async fn reply_ok(stream: &mut BufReader<TcpStream>, command: &str, message: &str) {
        let tag = command
            .split_whitespace()
            .next()
            .expect("IMAP command should have a tag");
        stream
            .get_mut()
            .write_all(format!("{tag} OK {message}\r\n").as_bytes())
            .await
            .expect("test IMAP server should write a response");
    }

    #[tokio::test]
    async fn sends_client_identification_when_server_advertises_id() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let address = listener
            .local_addr()
            .expect("test listener should expose its address");

        let server = tokio::spawn(async move {
            let (socket, _) = listener
                .accept()
                .await
                .expect("test server should accept a client");
            let mut stream = BufReader::new(socket);

            let login = read_imap_command(&mut stream).await;
            assert!(login.contains(" LOGIN "));
            reply_ok(&mut stream, &login, "LOGIN completed").await;

            let capability = read_imap_command(&mut stream).await;
            assert!(capability.contains(" CAPABILITY"));
            let tag = capability
                .split_whitespace()
                .next()
                .expect("CAPABILITY command should have a tag");
            stream
                .get_mut()
                .write_all(
                    format!("* CAPABILITY IMAP4rev1 ID\r\n{tag} OK CAPABILITY completed\r\n")
                        .as_bytes(),
                )
                .await
                .expect("test server should advertise ID");

            let identification = read_imap_command(&mut stream).await;
            assert!(identification.contains(" ID ("));
            assert!(identification.contains("\"name\" \"mail-mcp\""));
            assert!(identification.contains("\"version\""));
            assert!(identification.contains("\"vendor\" \"tecnologicachile\""));
            assert!(identification.contains("\"support-url\""));
            let tag = identification
                .split_whitespace()
                .next()
                .expect("ID command should have a tag");
            stream
                .get_mut()
                .write_all(format!("* ID NIL\r\n{tag} OK ID completed\r\n").as_bytes())
                .await
                .expect("test server should accept ID");
        });

        let tcp = TcpStream::connect(address)
            .await
            .expect("test client should connect");
        let client = Client::new(super::ImapStream::Plain(tcp));
        let test_password = ["test", "password"].join("-");
        let mut session = client
            .login("user@example.com", test_password)
            .await
            .map_err(|(error, _)| error)
            .expect("test client should authenticate");

        super::send_client_identification_if_supported(Duration::from_secs(1), &mut session)
            .await
            .expect("client identification should succeed");

        server.await.expect("test IMAP server should finish");
    }

    #[tokio::test]
    async fn skips_client_identification_without_id_capability() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let address = listener
            .local_addr()
            .expect("test listener should expose its address");

        let server = tokio::spawn(async move {
            let (socket, _) = listener
                .accept()
                .await
                .expect("test server should accept a client");
            let mut stream = BufReader::new(socket);

            let login = read_imap_command(&mut stream).await;
            reply_ok(&mut stream, &login, "LOGIN completed").await;

            let capability = read_imap_command(&mut stream).await;
            let tag = capability
                .split_whitespace()
                .next()
                .expect("CAPABILITY command should have a tag");
            stream
                .get_mut()
                .write_all(
                    format!("* CAPABILITY IMAP4rev1\r\n{tag} OK CAPABILITY completed\r\n")
                        .as_bytes(),
                )
                .await
                .expect("test server should answer CAPABILITY");

            let mut unexpected = String::new();
            stream
                .read_line(&mut unexpected)
                .await
                .expect("test server should observe client close");
            assert!(
                unexpected.is_empty(),
                "client must not send ID when the server does not advertise it"
            );
        });

        let tcp = TcpStream::connect(address)
            .await
            .expect("test client should connect");
        let client = Client::new(super::ImapStream::Plain(tcp));
        let test_password = ["test", "password"].join("-");
        let mut session = client
            .login("user@example.com", test_password)
            .await
            .map_err(|(error, _)| error)
            .expect("test client should authenticate");

        super::send_client_identification_if_supported(Duration::from_secs(1), &mut session)
            .await
            .expect("servers without ID should remain compatible");
        drop(session);

        server.await.expect("test IMAP server should finish");
    }

    /// Regression test for iCloud content reads (see the upstream iCloud issue):
    /// `fetch_raw_message` must request the message with the IMAP4rev1 `BODY[]`
    /// item, not the deprecated `RFC822` item that iCloud leaves unpopulated,
    /// and must return the body bytes from a `BODY[]` response unchanged.
    #[tokio::test]
    async fn fetch_raw_message_requests_body_and_returns_it() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let address = listener
            .local_addr()
            .expect("test listener should expose its address");

        let body: &[u8] = b"Subject: iCloud Body Test\r\n\r\nHello from BODY[].\r\n";

        let server = tokio::spawn(async move {
            let (socket, _) = listener
                .accept()
                .await
                .expect("test server should accept a client");
            let mut stream = BufReader::new(socket);

            let login = read_imap_command(&mut stream).await;
            assert!(login.contains(" LOGIN "));
            reply_ok(&mut stream, &login, "LOGIN completed").await;

            let fetch = read_imap_command(&mut stream).await;
            assert!(
                fetch.contains("UID FETCH 42"),
                "expected a UID FETCH for uid 42, got {fetch:?}"
            );
            assert!(
                fetch.contains("BODY.PEEK[]"),
                "raw fetch must request BODY.PEEK[] (no \\Seen side effect), got {fetch:?}"
            );
            assert!(
                !fetch.contains("RFC822"),
                "raw fetch must not use the deprecated RFC822 item, got {fetch:?}"
            );
            let tag = fetch
                .split_whitespace()
                .next()
                .expect("FETCH command should have a tag");

            let header = format!("* 1 FETCH (UID 42 BODY[] {{{}}}\r\n", body.len());
            let socket = stream.get_mut();
            socket
                .write_all(header.as_bytes())
                .await
                .expect("test server should write the fetch header");
            socket
                .write_all(body)
                .await
                .expect("test server should write the body literal");
            socket
                .write_all(format!(")\r\n{tag} OK UID FETCH completed\r\n").as_bytes())
                .await
                .expect("test server should complete the fetch");
        });

        let tcp = TcpStream::connect(address)
            .await
            .expect("test client should connect");
        let client = Client::new(super::ImapStream::Plain(tcp));
        let test_password = ["test", "password"].join("-");
        let mut session = client
            .login("user@example.com", test_password)
            .await
            .map_err(|(error, _)| error)
            .expect("test client should authenticate");

        let endpoints = GreenmailEndpoints {
            host: "127.0.0.1".to_owned(),
            smtp_port: 0,
            imap_port: 0,
            user: "user@example.com".to_owned(),
            pass: "test-password".to_owned(),
        };
        let config = greenmail_test_config(&endpoints);

        let raw = fetch_raw_message(&config, &mut session, 42)
            .await
            .expect("fetching a BODY[] message should succeed");
        assert_eq!(raw, body, "returned bytes should match the BODY[] literal");

        server.await.expect("test IMAP server should finish");
    }

    /// Summaries for a page of UIDs must come from a single `UID FETCH` over
    /// the whole set, not one round trip per message.
    #[tokio::test]
    async fn fetch_headers_and_flags_many_uses_one_uid_fetch() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let address = listener
            .local_addr()
            .expect("test listener should expose its address");

        let first: &[u8] = b"Subject: First\r\n\r\n";
        let second: &[u8] = b"Subject: Second\r\n\r\n";

        let server = tokio::spawn(async move {
            let (socket, _) = listener
                .accept()
                .await
                .expect("test server should accept a client");
            let mut stream = BufReader::new(socket);

            let login = read_imap_command(&mut stream).await;
            reply_ok(&mut stream, &login, "LOGIN completed").await;

            let fetch = read_imap_command(&mut stream).await;
            assert!(
                fetch.contains("UID FETCH 42,7 "),
                "expected one UID FETCH for both uids, got {fetch:?}"
            );
            assert!(
                fetch.contains("BODY.PEEK[HEADER.FIELDS"),
                "summary fetch must use BODY.PEEK (no \\Seen side effect), got {fetch:?}"
            );
            let tag = fetch
                .split_whitespace()
                .next()
                .expect("FETCH command should have a tag");

            let socket = stream.get_mut();
            for (seq, uid, header) in [(2, 42, first), (1, 7, second)] {
                let line = format!(
                    "* {seq} FETCH (UID {uid} FLAGS (\\Seen) BODY[HEADER.FIELDS (DATE FROM TO CC SUBJECT)] {{{}}}\r\n",
                    header.len()
                );
                socket
                    .write_all(line.as_bytes())
                    .await
                    .expect("test server should write the fetch line");
                socket
                    .write_all(header)
                    .await
                    .expect("test server should write the header literal");
                socket
                    .write_all(b")\r\n")
                    .await
                    .expect("test server should close the fetch item");
            }
            socket
                .write_all(format!("{tag} OK UID FETCH completed\r\n").as_bytes())
                .await
                .expect("test server should complete the fetch");
        });

        let tcp = TcpStream::connect(address)
            .await
            .expect("test client should connect");
        let client = Client::new(super::ImapStream::Plain(tcp));
        let test_password = ["test", "password"].join("-");
        let mut session = client
            .login("user@example.com", test_password)
            .await
            .map_err(|(error, _)| error)
            .expect("test client should authenticate");

        let endpoints = GreenmailEndpoints {
            host: "127.0.0.1".to_owned(),
            smtp_port: 0,
            imap_port: 0,
            user: "user@example.com".to_owned(),
            pass: "test-password".to_owned(),
        };
        let config = greenmail_test_config(&endpoints);

        let fetched = fetch_headers_and_flags_many(&config, &mut session, &[42, 7])
            .await
            .expect("batched header fetch should succeed");
        assert_eq!(
            fetched,
            vec![
                (42, first.to_vec(), vec!["\\Seen".to_owned()]),
                (7, second.to_vec(), vec!["\\Seen".to_owned()]),
            ]
        );

        server.await.expect("test IMAP server should finish");
    }

    #[test]
    fn resolve_mailbox_among_icloud_aliases() {
        let icloud = [
            "INBOX",
            "Sent Messages",
            "Deleted Messages",
            "Junk",
            "Drafts",
            "Archive",
        ];
        assert_eq!(resolve_mailbox_among("Sent", &icloud), "Sent Messages");
        assert_eq!(resolve_mailbox_among("Trash", &icloud), "Deleted Messages");
        assert_eq!(resolve_mailbox_among("Junk", &icloud), "Junk");
        assert_eq!(resolve_mailbox_among("Drafts", &icloud), "Drafts");
        assert_eq!(
            resolve_mailbox_among("Sent Messages", &icloud),
            "Sent Messages"
        );
        assert_eq!(
            resolve_mailbox_among("Deleted Messages", &icloud),
            "Deleted Messages"
        );
    }

    #[test]
    fn resolve_mailbox_among_gmail_aliases() {
        let gmail = [
            "INBOX",
            "[Gmail]/Sent Mail",
            "[Gmail]/Trash",
            "[Gmail]/Drafts",
            "[Gmail]/Spam",
            "Work",
        ];
        assert_eq!(resolve_mailbox_among("Sent", &gmail), "[Gmail]/Sent Mail");
        assert_eq!(resolve_mailbox_among("Trash", &gmail), "[Gmail]/Trash");
        assert_eq!(resolve_mailbox_among("Drafts", &gmail), "[Gmail]/Drafts");
        assert_eq!(resolve_mailbox_among("Spam", &gmail), "[Gmail]/Spam");
        assert_eq!(resolve_mailbox_among("Junk", &gmail), "[Gmail]/Spam");
    }

    #[test]
    fn resolve_mailbox_among_exact_and_case_and_passthrough() {
        let boxes = ["INBOX", "Projects", "Sent Items"];
        assert_eq!(resolve_mailbox_among("Projects", &boxes), "Projects");
        assert_eq!(resolve_mailbox_among("inbox", &boxes), "INBOX");
        assert_eq!(resolve_mailbox_among("Sent", &boxes), "Sent Items");
        // Unknown custom folder is returned unchanged (caller may still select it).
        assert_eq!(
            resolve_mailbox_among("MyCustomFolder", &boxes),
            "MyCustomFolder"
        );
        // Alias with no matching folder on this provider stays as requested.
        assert_eq!(resolve_mailbox_among("Junk", &boxes), "Junk");
    }

    #[test]
    fn mailbox_role_for_alias_covers_short_names() {
        assert_eq!(mailbox_role_for_alias("Sent"), Some(MailboxRole::Sent));
        assert_eq!(
            mailbox_role_for_alias("sent messages"),
            Some(MailboxRole::Sent)
        );
        assert_eq!(mailbox_role_for_alias("Trash"), Some(MailboxRole::Trash));
        assert_eq!(
            mailbox_role_for_alias("Deleted Messages"),
            Some(MailboxRole::Trash)
        );
        assert_eq!(mailbox_role_for_alias("Drafts"), Some(MailboxRole::Drafts));
        assert_eq!(mailbox_role_for_alias("spam"), Some(MailboxRole::Junk));
        assert_eq!(mailbox_role_for_alias("INBOX"), None);
        assert_eq!(mailbox_role_for_alias("Archive"), None);
        assert_eq!(mailbox_role_for_alias("Projects"), None);
    }

    #[test]
    fn folder_role_detectors_cover_common_providers() {
        assert!(is_sent_folder_name("[Gmail]/Sent Mail"));
        assert!(is_sent_folder_name("Sent Messages"));
        assert!(is_sent_folder_name("Sent Items"));
        assert!(is_trash_folder_name("Deleted Messages"));
        assert!(is_trash_folder_name("[Gmail]/Trash"));
        assert!(is_trash_folder_name("Trash"));
        assert!(is_drafts_folder_name("Drafts"));
        assert!(is_drafts_folder_name("[Gmail]/Drafts"));
        assert!(is_junk_folder_name("Junk"));
        assert!(is_junk_folder_name("[Gmail]/Spam"));
        assert!(is_junk_folder_name("Spam"));
        assert!(!is_trash_folder_name("INBOX"));
        assert!(!is_junk_folder_name("Archive"));
    }

    /// Holds connection details for a GreenMail test server instance.
    #[derive(Debug, Clone)]
    struct GreenmailEndpoints {
        host: String,
        smtp_port: u16,
        imap_port: u16,
        user: String,
        pass: String,
    }

    /// Parses a test port from the environment, falling back to a default.
    fn parse_test_port(key: &str, default: u16) -> u16 {
        std::env::var(key)
            .ok()
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(default)
    }

    /// Returns GreenmailEndpoints using environment variables or defaults.
    fn greenmail_endpoints() -> GreenmailEndpoints {
        GreenmailEndpoints {
            host: std::env::var("GREENMAIL_HOST").unwrap_or_else(|_| "localhost".to_owned()),
            smtp_port: parse_test_port("GREENMAIL_SMTP_PORT", 3025),
            imap_port: parse_test_port("GREENMAIL_IMAP_PORT", 3143),
            user: std::env::var("GREENMAIL_USER").unwrap_or_else(|_| "test@localhost".to_owned()),
            pass: std::env::var("GREENMAIL_PASS").unwrap_or_else(|_| "test".to_owned()),
        }
    }

    /// Constructs a ServerConfig for GreenMail integration tests.
    fn greenmail_test_config(endpoints: &GreenmailEndpoints) -> ServerConfig {
        let account = AccountConfig {
            account_id: "default".to_owned(),
            host: endpoints.host.clone(),
            port: endpoints.imap_port,
            secure: true,
            user: endpoints.user.clone(),
            pass: Some(SecretString::new(endpoints.pass.clone().into())),
            auth_method: crate::config::AuthMethod::Password,
        };

        let mut accounts = BTreeMap::new();
        accounts.insert(account.account_id.clone(), account);

        ServerConfig {
            accounts,
            oauth2_accounts: std::collections::HashMap::new(),
            graph_oauth2_accounts: std::collections::HashMap::new(),
            ews_accounts: std::collections::HashMap::new(),
            ews_oauth2_accounts: std::collections::HashMap::new(),
            smtp_accounts: std::collections::HashMap::new(),
            smtp_write_enabled: false,
            smtp_save_sent: None,
            smtp_connect_timeout_ms: 30_000,
            smtp_send_timeout_ms: 300_000,
            write_enabled: true,
            drafts_enabled: true,
            connect_timeout_ms: 5_000,
            greeting_timeout_ms: 5_000,
            socket_timeout_ms: 15_000,
            cursor_ttl_seconds: 600,
            cursor_max_entries: 128,
            max_mailboxes: crate::config::DEFAULT_MAX_MAILBOXES,
            search_concurrency: crate::config::DEFAULT_SEARCH_CONCURRENCY,
            attachment_download_dir: None,
            attachment_upload_dir: None,
            oauth2_token_store: None,
            tls_trust: Default::default(),
        }
    }

    /// Minimal `ServerConfig` for plaintext fake-server tests that don't need
    /// a real (or GreenMail) IMAP backend — just timeouts.
    pub(super) fn minimal_test_config() -> ServerConfig {
        ServerConfig {
            accounts: BTreeMap::new(),
            oauth2_accounts: std::collections::HashMap::new(),
            graph_oauth2_accounts: std::collections::HashMap::new(),
            ews_accounts: std::collections::HashMap::new(),
            ews_oauth2_accounts: std::collections::HashMap::new(),
            smtp_accounts: std::collections::HashMap::new(),
            smtp_write_enabled: false,
            smtp_save_sent: None,
            smtp_connect_timeout_ms: 30_000,
            smtp_send_timeout_ms: 300_000,
            write_enabled: true,
            drafts_enabled: true,
            connect_timeout_ms: 5_000,
            greeting_timeout_ms: 5_000,
            socket_timeout_ms: 5_000,
            cursor_ttl_seconds: 600,
            cursor_max_entries: 128,
            max_mailboxes: crate::config::DEFAULT_MAX_MAILBOXES,
            search_concurrency: crate::config::DEFAULT_SEARCH_CONCURRENCY,
            attachment_download_dir: None,
            attachment_upload_dir: None,
            oauth2_token_store: None,
            tls_trust: Default::default(),
        }
    }

    /// Disables certificate verification for test TLS connections.
    #[derive(Debug)]
    struct NoCertificateVerification;

    impl ServerCertVerifier for NoCertificateVerification {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, RustlsError> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ED25519,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
            ]
        }
    }

    /// Connects and authenticates to the GreenMail IMAP server for integration tests.
    async fn connect_authenticated_greenmail(
        config: &ServerConfig,
    ) -> Result<super::ImapSession, String> {
        // `main` installs the process-wide provider; tests must do it too.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let account = config
            .get_account("default")
            .map_err(|e| format!("missing default account: {e}"))?;
        let connect_duration = Duration::from_millis(config.connect_timeout_ms);
        let greeting_duration = Duration::from_millis(config.greeting_timeout_ms);

        let tcp = timeout(
            connect_duration,
            TcpStream::connect((account.host.as_str(), account.port)),
        )
        .await
        .map_err(|_| "tcp connect timeout".to_owned())
        .and_then(|r| r.map_err(|e| format!("tcp connect failed: {e}")))?;

        let tls_config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_config));

        let server_name = ServerName::try_from(account.host.clone())
            .map_err(|_| "invalid IMAP host for TLS SNI".to_owned())?;
        let tls_stream = timeout(greeting_duration, connector.connect(server_name, tcp))
            .await
            .map_err(|_| "TLS handshake timeout".to_owned())
            .and_then(|r| r.map_err(|e| format!("TLS handshake failed: {e}")))?;

        let mut client = Client::new(super::ImapStream::Tls(tls_stream));
        let greeting = timeout(greeting_duration, client.read_response())
            .await
            .map_err(|_| "IMAP greeting timeout".to_owned())
            .and_then(|r| r.map_err(|e| format!("IMAP greeting failed: {e}")))?;
        if greeting.is_none() {
            return Err("IMAP server closed connection before greeting".to_owned());
        }

        let login = timeout(
            greeting_duration,
            client.login(
                account.user.as_str(),
                account.pass.as_ref().unwrap().expose_secret(),
            ),
        )
        .await
        .map_err(|_| "IMAP login timeout".to_owned())?;

        login.map_err(|(e, _)| format!("IMAP login failed: {e}"))
    }

    /// Attempts to connect to the GreenMail IMAP port to verify server availability.
    async fn probe_greenmail_imap(endpoints: &GreenmailEndpoints) -> Result<(), String> {
        timeout(
            Duration::from_secs(1),
            TcpStream::connect((endpoints.host.as_str(), endpoints.imap_port)),
        )
        .await
        .map_err(|_| "tcp connect timeout".to_owned())
        .and_then(|r| r.map_err(|e| format!("tcp connect failed: {e}")))?;

        Ok(())
    }

    /// Waits until the GreenMail IMAP server is reachable and login succeeds.
    ///
    /// Retries for up to 60 seconds, returning an error if the server does not become ready.
    async fn wait_until_login_works(
        config: &ServerConfig,
        endpoints: &GreenmailEndpoints,
    ) -> Result<(), String> {
        let mut last_probe_err = String::new();
        let mut last_login_err = String::new();

        for _ in 0..60 {
            match probe_greenmail_imap(endpoints).await {
                Ok(()) => match connect_authenticated_greenmail(config).await {
                    Ok(_) => return Ok(()),
                    Err(e) => last_login_err = e,
                },
                Err(e) => last_probe_err = e,
            }

            sleep(Duration::from_secs(1)).await;
        }

        Err(format!(
            "greenmail unreachable at {}:{} (SMTP={}) after 60s; probe_error='{}'; login_error='{}'",
            endpoints.host,
            endpoints.imap_port,
            endpoints.smtp_port,
            if last_probe_err.is_empty() {
                "none"
            } else {
                last_probe_err.as_str()
            },
            if last_login_err.is_empty() {
                "none"
            } else {
                last_login_err.as_str()
            }
        ))
    }

    /// Creates a mailbox if it does not already exist.
    ///
    /// Ignores errors if the mailbox already exists.
    async fn create_mailbox_if_missing(
        config: &ServerConfig,
        session: &mut super::ImapSession,
        mailbox: &str,
    ) -> Result<(), String> {
        let result = timeout(socket_timeout(config), session.create(mailbox))
            .await
            .map_err(|_| format!("CREATE timed out for mailbox '{mailbox}'"))?;
        match result {
            Ok(_) => Ok(()),
            Err(e) => {
                let msg = e.to_string().to_lowercase();
                if msg.contains("exists") || msg.contains("already") {
                    Ok(())
                } else {
                    Err(format!("CREATE failed for mailbox '{mailbox}': {e}"))
                }
            }
        }
    }

    /// Connects to a GreenMail IMAP server and verifies basic read operations.
    ///
    /// This test checks that the server is reachable, login works, and
    /// that expected mailboxes and seeded messages are present and accessible.
    /// It also verifies fetching a known message by subject.
    #[tokio::test]
    #[ignore = "requires running GreenMail IMAP server"]
    async fn greenmail_imap_smoke_test() {
        let endpoints = greenmail_endpoints();
        let config = greenmail_test_config(&endpoints);
        wait_until_login_works(&config, &endpoints)
            .await
            .expect("greenmail did not become ready");

        let mut session = connect_authenticated_greenmail(&config)
            .await
            .expect("imap login should work");

        noop(&config, &mut session)
            .await
            .expect("NOOP should succeed");

        let mailboxes = list_all_mailboxes(&config, &mut session)
            .await
            .expect("LIST should succeed");
        let mailbox_names: Vec<String> = mailboxes
            .into_iter()
            .map(|mailbox| mailbox.name().to_owned())
            .collect();

        for required_mailbox in ["INBOX", "Archive", "Spam", "Newsletters"] {
            assert!(
                mailbox_names
                    .iter()
                    .any(|name| name.contains(required_mailbox)),
                "expected seeded mailbox {required_mailbox:?}, got {mailbox_names:?}"
            );
        }

        assert!(
            mailbox_names.len() >= 5,
            "expected at least five seeded mailboxes, got {mailbox_names:?}"
        );

        let uidvalidity = select_mailbox_readonly(&config, &mut session, "INBOX")
            .await
            .expect("INBOX should be selectable");
        assert!(uidvalidity > 0);

        let inbox_uids = uid_search(&config, &mut session, "ALL")
            .await
            .expect("UID SEARCH ALL should succeed");
        assert!(
            inbox_uids.len() >= 4,
            "expected seeded INBOX corpus with at least 4 messages, got {}",
            inbox_uids.len()
        );

        let unseen_uids = uid_search(&config, &mut session, "UNSEEN")
            .await
            .expect("UID SEARCH UNSEEN should succeed");
        assert!(
            !unseen_uids.is_empty(),
            "expected at least one unread seeded INBOX message"
        );

        let roadmap_uids = uid_search(&config, &mut session, "SUBJECT \"Roadmap Review\"")
            .await
            .expect("UID SEARCH SUBJECT should find seeded roadmap message");
        assert_eq!(
            roadmap_uids.len(),
            1,
            "expected exactly one seeded Roadmap Review message"
        );

        let archive_mailbox = mailbox_names
            .iter()
            .find(|name| name.contains("Archive") && name.contains("2025"))
            .cloned()
            .expect("expected archive mailbox in seeded dataset");

        select_mailbox_readonly(&config, &mut session, &archive_mailbox)
            .await
            .expect("archive mailbox should be selectable");
        let archive_uids = uid_search(&config, &mut session, "ALL")
            .await
            .expect("UID SEARCH in archive should succeed");
        assert!(
            archive_uids.len() >= 2,
            "expected at least two seeded archive messages, got {}",
            archive_uids.len()
        );

        select_mailbox_readonly(&config, &mut session, "INBOX")
            .await
            .expect("INBOX should be re-selectable");

        let raw = fetch_raw_message(&config, &mut session, roadmap_uids[0])
            .await
            .expect("fetching seeded roadmap message should succeed");
        let raw_text = String::from_utf8_lossy(&raw);
        assert!(
            raw_text.contains("Subject: Roadmap Review"),
            "fetched seeded message should contain expected subject"
        );
    }

    /// Exercises IMAP write-path operations against GreenMail.
    ///
    /// This test covers appending a message, flag updates, mailbox creation,
    /// copying, moving, deleting, and expunging messages. It ensures that
    /// all write operations succeed and that mailbox/message state is correct
    /// after each operation.
    #[tokio::test]
    #[ignore = "requires running GreenMail IMAP server"]
    async fn greenmail_imap_write_paths_test() {
        let endpoints = greenmail_endpoints();
        let config = greenmail_test_config(&endpoints);
        wait_until_login_works(&config, &endpoints)
            .await
            .expect("greenmail did not become ready");

        let mut session = connect_authenticated_greenmail(&config)
            .await
            .expect("imap login should work");

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock must be monotonic enough for test")
            .as_nanos();
        let subject = format!("Greenmail write path {nonce}");
        let destination_mailbox = format!("INBOX.greenmail_{nonce}");

        let message = format!(
            "From: sender@example.com\r\nTo: user@example.com\r\nSubject: {subject}\r\n\r\nWrite-path body\r\n"
        );
        append(&config, &mut session, "INBOX", None, message.as_bytes())
            .await
            .expect("APPEND should succeed");

        select_mailbox_readwrite(&config, &mut session, "INBOX")
            .await
            .expect("INBOX should be selectable read-write");
        let source_uids = uid_search(&config, &mut session, &format!("SUBJECT \"{subject}\""))
            .await
            .expect("UID SEARCH by SUBJECT should succeed");
        assert_eq!(source_uids.len(), 1, "expected exactly one source message");
        let source_uid = source_uids[0];

        uid_store(&config, &mut session, source_uid, "+FLAGS.SILENT (\\Seen)")
            .await
            .expect("UID STORE should set \\Seen flag");
        let flags = fetch_flags(&config, &mut session, source_uid)
            .await
            .expect("fetch_flags should succeed after UID STORE");
        assert!(
            flags.iter().any(|f| f == "\\Seen"),
            "expected \\Seen in flags after UID STORE"
        );

        create_mailbox_if_missing(&config, &mut session, &destination_mailbox)
            .await
            .expect("CREATE destination mailbox should succeed");

        uid_copy(&config, &mut session, source_uid, &destination_mailbox)
            .await
            .expect("UID COPY should succeed");

        select_mailbox_readonly(&config, &mut session, &destination_mailbox)
            .await
            .expect("destination mailbox should be selectable");
        let copied_uids = uid_search(&config, &mut session, &format!("SUBJECT \"{subject}\""))
            .await
            .expect("UID SEARCH in destination should succeed");
        assert_eq!(
            copied_uids.len(),
            1,
            "expected one copied message in destination mailbox"
        );

        select_mailbox_readwrite(&config, &mut session, "INBOX")
            .await
            .expect("INBOX should be selectable read-write for move");
        uid_move(&config, &mut session, source_uid, &destination_mailbox)
            .await
            .expect("UID MOVE should succeed");

        select_mailbox_readonly(&config, &mut session, "INBOX")
            .await
            .expect("INBOX should be selectable readonly after move");
        let remaining_in_source =
            uid_search(&config, &mut session, &format!("SUBJECT \"{subject}\""))
                .await
                .expect("UID SEARCH in source after move should succeed");
        assert!(
            remaining_in_source.is_empty(),
            "expected no source messages after UID MOVE"
        );

        select_mailbox_readwrite(&config, &mut session, &destination_mailbox)
            .await
            .expect("destination mailbox should be selectable read-write");
        let moved_and_copied = uid_search(&config, &mut session, &format!("SUBJECT \"{subject}\""))
            .await
            .expect("UID SEARCH in destination after move should succeed");
        assert_eq!(
            moved_and_copied.len(),
            2,
            "expected two messages in destination after copy+move"
        );

        let uid_to_delete = moved_and_copied[0];
        uid_store(
            &config,
            &mut session,
            uid_to_delete,
            "+FLAGS.SILENT (\\Deleted)",
        )
        .await
        .expect("UID STORE should set \\Deleted flag");
        uid_expunge(&config, &mut session, uid_to_delete)
            .await
            .expect("UID EXPUNGE should remove deleted message");

        let after_delete = uid_search(&config, &mut session, &format!("SUBJECT \"{subject}\""))
            .await
            .expect("UID SEARCH after delete should succeed");
        assert_eq!(
            after_delete.len(),
            1,
            "expected one message remaining after delete"
        );

        let raw = fetch_raw_message(&config, &mut session, after_delete[0])
            .await
            .expect("remaining message should be fetchable");
        let raw_text = String::from_utf8_lossy(&raw);
        assert!(
            raw_text.contains(&subject),
            "remaining message should contain test subject"
        );
    }

    #[test]
    fn normalize_append_flags_wraps_bare_flags_in_parens() {
        assert_eq!(
            normalize_append_flags(Some("\\Seen")).as_deref(),
            Some("(\\Seen)")
        );
    }

    #[test]
    fn normalize_append_flags_passes_through_already_parenthesized_flags() {
        assert_eq!(
            normalize_append_flags(Some("(\\Seen \\Flagged)")).as_deref(),
            Some("(\\Seen \\Flagged)")
        );
    }

    #[test]
    fn normalize_append_flags_none_stays_none() {
        assert_eq!(normalize_append_flags(None), None);
    }

    #[test]
    fn normalize_append_flags_empty_string_becomes_none() {
        assert_eq!(normalize_append_flags(Some("")), None);
    }

    /// Mailbox and message body the fake APPEND server expects to see on the
    /// wire.
    const APPEND_MAILBOX: &str = "Sent Messages";
    const APPEND_CONTENT: &[u8] = b"body content";

    /// Spins up a fake plaintext IMAP server, performs LOGIN followed by
    /// `append()` with the given `flags`, and returns the exact APPEND
    /// command line as sent on the wire so callers can assert on its
    /// literal format (parenthesized flags, no flags argument, etc).
    ///
    /// Also asserts the parts of the exchange that don't depend on `flags`,
    /// so every caller inherits them: the mailbox reaches the wire quoted and
    /// unmodified, the announced literal length matches the message body, and
    /// that body arrives byte-for-byte followed by CRLF.
    async fn capture_append_command_line(flags_in: Option<&'static str>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let address = listener
            .local_addr()
            .expect("test listener should expose its address");

        let server = tokio::spawn(async move {
            let (socket, _) = listener
                .accept()
                .await
                .expect("test server should accept a client");
            let mut stream = BufReader::new(socket);

            let login = read_imap_command(&mut stream).await;
            reply_ok(&mut stream, &login, "LOGIN completed").await;

            let append_command = read_imap_command(&mut stream).await;

            // Callers only assert on the flags substring, so pin the mailbox
            // here: it must reach the wire quoted and exactly as passed in.
            assert!(
                append_command.contains(&format!(" APPEND \"{APPEND_MAILBOX}\" ")),
                "APPEND must target the caller's mailbox, quoted; got {append_command:?}"
            );

            // The command line ends with a literal byte count, e.g.
            // `... {9}\r\n` — parse it so we know how many bytes (plus the
            // trailing CRLF the client sends after the literal) to drain
            // before replying.
            let literal_len: usize = append_command
                .rsplit('{')
                .next()
                .and_then(|s| s.trim_end().strip_suffix('}'))
                .and_then(|s| s.parse().ok())
                .expect("APPEND command should announce a literal length");
            assert_eq!(
                literal_len,
                APPEND_CONTENT.len(),
                "APPEND must announce the message's exact byte count; got {append_command:?}"
            );

            stream
                .get_mut()
                .write_all(b"+ OK\r\n")
                .await
                .expect("test server should send literal continuation");

            let mut literal = vec![0u8; literal_len + 2];
            stream
                .read_exact(&mut literal)
                .await
                .expect("test server should read literal content plus trailing CRLF");
            assert_eq!(
                &literal[..literal_len],
                APPEND_CONTENT,
                "the message literal must arrive byte-for-byte"
            );
            assert_eq!(
                &literal[literal_len..],
                b"\r\n",
                "the message literal must be followed by CRLF"
            );

            let tag = append_command
                .split_whitespace()
                .next()
                .expect("APPEND command should have a tag");
            stream
                .get_mut()
                .write_all(format!("{tag} OK APPEND completed\r\n").as_bytes())
                .await
                .expect("test server should reply to APPEND");

            append_command
        });

        let tcp = TcpStream::connect(address)
            .await
            .expect("test client should connect");
        let client = Client::new(super::ImapStream::Plain(tcp));
        let test_password = ["test", "password"].join("-");
        let mut session = client
            .login("user@example.com", test_password)
            .await
            .map_err(|(error, _)| error)
            .expect("test client should authenticate");

        let config = minimal_test_config();
        append(
            &config,
            &mut session,
            APPEND_MAILBOX,
            flags_in,
            APPEND_CONTENT,
        )
        .await
        .expect("APPEND should succeed");

        server.await.expect("test IMAP server should finish")
    }

    #[tokio::test]
    async fn append_wraps_bare_flags_in_parens_on_the_wire() {
        let command = capture_append_command_line(Some("\\Seen")).await;
        assert!(
            command.contains("(\\Seen)"),
            "expected wrapped flags in APPEND command, got: {command:?}"
        );
        assert!(
            !command.contains(" \\Seen {"),
            "flags must not appear unparenthesized on the wire: {command:?}"
        );
    }

    #[tokio::test]
    async fn append_leaves_already_parenthesized_flags_unchanged_on_the_wire() {
        let command = capture_append_command_line(Some("(\\Seen \\Flagged)")).await;
        assert!(
            command.contains("(\\Seen \\Flagged)"),
            "expected already-parenthesized flags to pass through unchanged: {command:?}"
        );
    }

    #[tokio::test]
    async fn append_with_no_flags_sends_no_flags_argument_on_the_wire() {
        let command = capture_append_command_line(None).await;
        assert!(
            !command.contains('('),
            "expected no flags parenthesis when flags is None: {command:?}"
        );
    }

    #[test]
    fn login_rejection_keeps_server_text_without_the_password() {
        let error = async_imap::error::Error::No(
            "code: Some(Alert), info: Some(\"Application-specific password required: pw-123\")"
                .to_owned(),
        );
        let mapped = super::login_error(&error, "pw-123");
        assert!(matches!(mapped, crate::errors::AppError::AuthFailed(_)));
        assert_eq!(
            mapped.to_string(),
            "authentication failed: IMAP LOGIN rejected: [ALERT] Application-specific password required: [redacted]"
        );
        let plain = super::login_error(
            &async_imap::error::Error::No(
                "code: None, info: Some(\"Please log in via your web browser\")".to_owned(),
            ),
            "x",
        );
        assert!(
            plain
                .to_string()
                .ends_with("rejected: Please log in via your web browser")
        );
        let io = super::login_error(&async_imap::error::Error::ConnectionLost, "x");
        assert!(matches!(io, crate::errors::AppError::Internal(_)));
    }
}
