//! Exercise reply preparation, submission and archiving against loopback peers.
use std::fs;
use std::sync::atomic::Ordering;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use mailparse::MailHeaderMap;
use rmcp::ServerHandler;
use rmcp::handler::server::wrapper::Parameters;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use super::files::ATTACHMENT_LOOKUPS;
use crate::config::ServerConfig;
use crate::errors::AppError;
use crate::models::SmtpPreviewReplyInput;
use crate::server::MailImapServer;

const LOCATOR: &str = "imap:default:INBOX:7:42";

fn request() -> SmtpPreviewReplyInput {
    serde_json::from_value(json!({
        "message_id": LOCATOR,
        "reply_all": true,
        "body_text": format!("{}🚀", "é".repeat(16_384))
    }))
    .unwrap()
}

fn original(subject: &str) -> String {
    format!(
        "From: alerts@example.com\r\nReply-To: me@example.com\r\nTo: ME@example.com\r\n\
             Cc: guest@example.com\r\n{subject}Message-ID: <parent@example.com>\r\n\
             References: <root@example.com>\r\n\r\n"
    )
}

fn multipart() -> String {
    let mut mail = original("").trim_end().to_owned();
    mail.push_str(
        "\r\nContent-Type: multipart/mixed; boundary=files\r\n\r\n\
                   --files\r\nContent-Type: text/plain\r\n\r\n",
    );
    mail.push_str(&"large body\r\n".repeat(90_000));
    for size in 1..=10 {
        mail.push_str(&format!(
            "--files\r\nContent-Type: application/octet-stream\r\n\
                     Content-Disposition: attachment; filename=copy.bin\r\n\
                     Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            STANDARD.encode(vec![0xfe; size])
        ));
    }
    mail.push_str("--files--\r\n");
    mail
}

#[derive(Default)]
struct Exchange {
    connections: usize,
    body_fetches: usize,
    header_fetches: usize,
    appends: usize,
    saved_bytes: Vec<u8>,
    smtp_connections: usize,
    sender: String,
    recipients: Vec<String>,
    submitted_bytes: Vec<u8>,
}

impl Exchange {
    fn assert_read_only(&self) {
        assert_eq!(self.smtp_connections, 0);
        assert_eq!(self.appends, 0);
    }
}

struct Peers {
    imap: TcpListener,
    smtp: TcpListener,
    source: String,
    wire: Exchange,
}

impl Peers {
    async fn new(source: String) -> Self {
        Self {
            imap: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            smtp: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            source,
            wire: Exchange::default(),
        }
    }

    fn server(&self, enabled: bool, sender: &str, dir: &std::path::Path) -> MailImapServer {
        self.server_with(enabled, sender, dir, &[])
    }

    fn server_with(
        &self,
        enabled: bool,
        sender: &str,
        dir: &std::path::Path,
        extra: &[(&str, &str)],
    ) -> MailImapServer {
        let mut settings = crate::config_file::Settings::from([
            ("MAIL_IMAP_DEFAULT_HOST".into(), "127.0.0.1".into()),
            (
                "MAIL_IMAP_DEFAULT_PORT".into(),
                self.imap.local_addr().unwrap().port().to_string(),
            ),
            ("MAIL_IMAP_DEFAULT_SECURE".into(), "false".into()),
            ("MAIL_IMAP_DEFAULT_USER".into(), "me@example.com".into()),
            ("MAIL_IMAP_DEFAULT_PASS".into(), "fixture".into()),
            ("MAIL_SMTP_DEFAULT_HOST".into(), "127.0.0.1".into()),
            (
                "MAIL_SMTP_DEFAULT_PORT".into(),
                self.smtp.local_addr().unwrap().port().to_string(),
            ),
            ("MAIL_SMTP_DEFAULT_SECURE".into(), "plain".into()),
            ("MAIL_SMTP_DEFAULT_USER".into(), "me@example.com".into()),
            ("MAIL_SMTP_DEFAULT_PASS".into(), "fixture".into()),
            ("MAIL_SMTP_DEFAULT_FROM_EMAIL".into(), sender.into()),
            ("MAIL_SMTP_WRITE_ENABLED".into(), enabled.to_string()),
            ("MAIL_SMTP_SAVE_SENT".into(), "true".into()),
            (
                "MAIL_ATTACHMENT_UPLOAD_DIR".into(),
                dir.to_str().unwrap().into(),
            ),
        ]);
        for &(key, value) in extra {
            settings.insert(key.to_owned(), value.to_owned());
        }
        let config = ServerConfig::load(&settings).unwrap();
        MailImapServer::new(config, None)
    }

    // Drive both peers in the calling test so protocol assertion failures propagate.
    async fn run<T>(&mut self, client: impl Future<Output = T>) -> T {
        let service = async {
            loop {
                tokio::select! {
                    Ok((socket, _)) = self.imap.accept() => {
                        self.wire.connections += 1;
                        serve_imap(socket, &self.source, &mut self.wire).await;
                    }
                    Ok((socket, _)) = self.smtp.accept() => {
                        self.wire.smtp_connections += 1;
                        serve_smtp(socket, &mut self.wire).await;
                    }
                }
            }
        };
        tokio::select! {
            result = client => result,
            () = service => unreachable!(),
            () = tokio::time::sleep(Duration::from_secs(10)) => panic!("reply exchange timed out"),
        }
    }
}

async fn serve_imap(socket: TcpStream, source: &str, wire: &mut Exchange) {
    socket.set_nodelay(true).unwrap();
    let mut stream = BufReader::new(socket);
    stream.get_mut().write_all(b"* OK ready\r\n").await.unwrap();
    let mut line = String::new();
    let mut examined = false;
    let mut expected_offset = 0;
    let mut fixed_section = None;
    while stream.read_line(&mut line).await.unwrap() != 0 {
        let (tag, command) = line.trim_end().split_once(' ').unwrap();
        let mut answer = String::new();
        match command {
            "LOGIN \"me@example.com\" \"fixture\"" => {}
            "CAPABILITY" => answer.push_str("* CAPABILITY IMAP4rev1\r\n"),
            "EXAMINE \"INBOX\"" => {
                examined = true;
                answer.push_str("* 1 EXISTS\r\n* OK [UIDVALIDITY 7] valid\r\n");
            }
            "UID SEARCH UID 43" => answer.push_str("* SEARCH\r\n"),
            cmd if cmd.starts_with("UID FETCH 43 (UID BODY.PEEK") => {
                // Missing UID: no untagged FETCH response.
                assert!(examined);
            }
            cmd if cmd.starts_with("UID FETCH 42 ") => {
                assert!(examined);
                let section = cmd.strip_prefix("UID FETCH 42 (UID BODY.PEEK").unwrap();
                let (name, range) = section.split_once('<').unwrap();
                let raw = match name {
                    "[]" => {
                        wire.body_fetches += 1;
                        source
                    }
                    "[HEADER]" => {
                        wire.header_fetches += 1;
                        &source[..source.find("\r\n\r\n").unwrap() + 4]
                    }
                    _ => panic!("unrequested section {name}"),
                };
                assert_eq!(*fixed_section.get_or_insert_with(|| name.to_owned()), name);
                let (offset, size) = range.strip_suffix(">)").unwrap().split_once('.').unwrap();
                let offset: usize = offset.parse().unwrap();
                let size: usize = size.parse().unwrap();
                assert_eq!(offset, expected_offset);
                assert!((1..=65_536).contains(&size));
                let item = format!("BODY{name}<{offset}>");
                let bytes = &raw[offset..raw.len().min(offset + size)];
                expected_offset += bytes.len();
                answer = format!(
                    "* 1 FETCH (UID 42 {item} {{{}}}\r\n{bytes})\r\n",
                    bytes.len()
                );
            }
            cmd if cmd.starts_with("LIST ") => answer.push_str("* LIST () \"/\" \"Sent\"\r\n"),
            cmd if cmd.starts_with("APPEND \"Sent\" (\\Seen) ") => {
                wire.appends += 1;
                let len = cmd
                    .split_once('{')
                    .unwrap()
                    .1
                    .trim_end_matches('}')
                    .parse()
                    .unwrap();
                stream.get_mut().write_all(b"+ ready\r\n").await.unwrap();
                wire.saved_bytes.resize(len, 0);
                stream.read_exact(&mut wire.saved_bytes).await.unwrap();
                assert_eq!(
                    stream.read_u16().await.unwrap(),
                    u16::from_be_bytes(*b"\r\n")
                );
            }
            _ => panic!("unexpected IMAP command: {command}"),
        }
        answer.push_str(&format!("{tag} OK done\r\n"));
        stream.get_mut().write_all(answer.as_bytes()).await.unwrap();
        line.clear();
    }
}

async fn serve_smtp(socket: TcpStream, wire: &mut Exchange) {
    let mut stream = BufReader::new(socket);
    stream
        .get_mut()
        .write_all(b"220 localhost ready\r\n")
        .await
        .unwrap();
    let mut line = String::new();
    while stream.read_line(&mut line).await.unwrap() != 0 {
        let cmd = line.trim_end();
        let response = if cmd.starts_with("EHLO ") {
            "250-localhost\r\n250 AUTH PLAIN\r\n"
        } else if cmd.starts_with("AUTH PLAIN ") {
            "235 authenticated\r\n"
        } else if let Some(sender) = cmd.strip_prefix("MAIL FROM:<") {
            wire.sender = sender.split_once('>').unwrap().0.to_owned();
            "250 ok\r\n"
        } else if let Some(recipient) = cmd.strip_prefix("RCPT TO:<") {
            wire.recipients
                .push(recipient.strip_suffix('>').unwrap().to_owned());
            "250 ok\r\n"
        } else if cmd == "DATA" {
            wire.submitted_bytes.clear();
            stream.get_mut().write_all(b"354 go\r\n").await.unwrap();
            loop {
                let mut bytes = Vec::new();
                assert_ne!(stream.read_until(b'\n', &mut bytes).await.unwrap(), 0);
                if bytes == b".\r\n" {
                    break;
                }
                wire.submitted_bytes
                    .extend_from_slice(bytes.strip_prefix(b".").unwrap_or(&bytes));
            }
            "250 accepted\r\n"
        } else if cmd == "QUIT" {
            "221 bye\r\n"
        } else {
            panic!("unexpected SMTP command: {cmd}")
        };
        stream
            .get_mut()
            .write_all(response.as_bytes())
            .await
            .unwrap();
        if cmd == "QUIT" {
            break;
        }
        line.clear();
    }
}

#[tokio::test]
async fn reply07_discovery() {
    let peers = Peers::new(original("")).await;
    let dir = tempfile::tempdir().unwrap();
    let off = peers.server(false, "me@example.com", dir.path());
    let info = off.get_info().instructions.unwrap();
    for s in [
        "smtp_preview_reply",
        "next_cursor",
        "preview_fingerprint",
        "explicit confirmation",
        "tools/list",
        "upgrade",
        "HARD RULE #1",
        "HARD RULE #2",
        "HARD RULE #3",
    ] {
        assert!(info.contains(s), "missing {s}");
    }
    let tools = MailImapServer::tool_router().list_all();
    let preview = tools
        .iter()
        .find(|t| t.name == "smtp_preview_reply")
        .unwrap();
    let ann = preview.annotations.as_ref().unwrap();
    assert_eq!(ann.read_only_hint, Some(true));
    assert_eq!(ann.open_world_hint, Some(true));
    assert_eq!(ann.destructive_hint, Some(false));
    assert_eq!(ann.idempotent_hint, Some(true));
    assert!(preview.input_schema["properties"]["cursor"].is_object());
    assert!(preview.input_schema["properties"]["preview_fingerprint"].is_null());
    let send = tools
        .iter()
        .find(|t| t.name == "smtp_reply_message")
        .unwrap();
    for tool in [preview, send] {
        assert_eq!(
            tool.input_schema["properties"].get("from_email").is_some(),
            cfg!(mail_identity)
        );
    }
    assert!(send.input_schema["properties"]["preview_fingerprint"].is_object());
    assert!(
        !send.input_schema["required"]
            .as_array()
            .unwrap()
            .contains(&json!("preview_fingerprint"))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn reply07_revoke() {
    let mut peers = Peers::new(original("")).await;
    let dir = tempfile::tempdir().unwrap();
    let on = peers.server(true, "me@example.com", dir.path());
    let off = peers.server(false, "me@example.com", dir.path());
    let path = dir.path().join("local.txt");
    fs::write(&path, "private contents").unwrap();
    let mut request = request();
    request.attachments = serde_json::from_value(json!([{"file_path":path}])).unwrap();
    let lookups = ATTACHMENT_LOOKUPS.with(Clone::clone);
    for copy in [false, true] {
        lookups.store(0, Ordering::SeqCst);
        request.include_original_attachments = copy;
        let before = lookups.load(Ordering::SeqCst);
        let connections = peers.wire.connections;
        let err = peers
            .run(off.smtp_preview_reply_impl(request.clone()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("MAIL_SMTP_WRITE_ENABLED"));
        assert_eq!(lookups.load(Ordering::SeqCst), before);
        assert_eq!(peers.wire.connections, connections);
        let (_, first) = peers
            .run(on.smtp_preview_reply_impl(request.clone()))
            .await
            .unwrap();
        assert!(!first.to_string().contains(dir.path().to_str().unwrap()));
        assert!(!first.to_string().contains("private contents"));
        let mut next = request.clone();
        next.cursor = Some(first["next_cursor"].as_str().unwrap().to_owned());
        fs::remove_file(&path).unwrap();
        let before = lookups.load(Ordering::SeqCst);
        assert!(
            before > 0,
            "missing positive lookup control for copy={copy}"
        );
        assert_eq!(first["attachments"][0]["filename"], "local.txt");
        let connections = peers.wire.connections;
        let err = peers
            .run(off.smtp_preview_reply_impl(next))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("MAIL_SMTP_WRITE_ENABLED"));
        assert_eq!(lookups.load(Ordering::SeqCst), before);
        assert_eq!(peers.wire.connections, connections);
        fs::write(&path, "private contents").unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        let mut bad = request.clone();
        bad.attachments = serde_json::from_value(json!([{"file_path":outside.path()}])).unwrap();
        let err = peers
            .run(on.smtp_preview_reply_impl(bad))
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::InvalidInput(_)));
        assert!(!err.to_string().contains(outside.path().to_str().unwrap()));
    }
    peers.wire.assert_read_only();
}

#[tokio::test]
async fn reply07_checked_delivery() {
    for (subject, expected) in [
        ("Subject: Weekly\r\n status\r\n", "Re: Weekly status"),
        ("Subject:    \r\n", "Re:"),
        ("Subject:\r\n", "Re:"),
        ("", "Re:"),
        ("Subject: rE: Status\r\n", "rE: Status"),
    ] {
        let mut peers = Peers::new(original(subject)).await;
        let dir = tempfile::tempdir().unwrap();
        let on = peers.server(true, "me@example.com", dir.path());
        let mut request = request();
        request.body_html = Some("<p>HTML alternative</p>".into());
        request.attachments = (1..=11)
            .map(|i| {
                serde_json::from_value(json!({
                    "filename":"same.bin",
                    "content_base64":STANDARD.encode(vec![0xff;i])
                }))
                .unwrap()
            })
            .collect();
        let first = peers
            .run(on.smtp_preview_reply(Parameters(request.clone())))
            .await
            .unwrap()
            .0;
        assert!(!first.summary.is_empty());
        let first = first.data;
        let mut next = request.clone();
        next.cursor = Some(first["next_cursor"].as_str().unwrap().to_owned());
        let (_, second) = peers.run(on.smtp_preview_reply_impl(next)).await.unwrap();
        for (i, page) in [&first, &second].into_iter().enumerate() {
            assert_eq!(page["page"], i);
            assert_eq!(page["send_enabled"], true);
            assert_eq!(page["to"], json!([]));
            assert_eq!(page["cc"], json!(["guest@example.com"]));
            assert_eq!(page["bcc"], json!([]));
            assert_eq!(page["subject"], expected);
            assert_eq!(page["fingerprint"], first["fingerprint"]);
            assert_eq!(page["from"], "me@example.com");
            assert_eq!(page["envelope_from"], "me@example.com");
        }
        assert_eq!(second["body_text"], "🚀");
        assert_eq!(second["body_html"], "");
        assert!(second["next_cursor"].is_null());
        let assemble = |field: &str| {
            format!(
                "{}{}",
                first[field].as_str().unwrap(),
                second[field].as_str().unwrap()
            )
        };
        let assembled_text = assemble("body_text");
        let assembled_html = assemble("body_html");
        let manifest: Vec<_> = [&first, &second]
            .into_iter()
            .flat_map(|p| p["attachments"].as_array().unwrap())
            .collect();
        assert_eq!(manifest.len(), 11);
        peers.wire.assert_read_only();
        let (mut send, _) = request.into_request();
        send.preview_fingerprint = Some(first["fingerprint"].as_str().unwrap().to_owned());
        let (summary, data) = peers.run(on.smtp_reply_message_impl(send)).await.unwrap();
        assert_eq!(summary, "Reply sent to 1 Cc recipient");
        assert_eq!(data["saved_to_sent"], true);
        let Exchange {
            sender,
            recipients: captured_rcpt,
            saved_bytes,
            submitted_bytes,
            appends,
            smtp_connections,
            ..
        } = peers.wire;
        assert_eq!((smtp_connections, appends), (1, 1));
        assert_eq!(captured_rcpt, ["guest@example.com"]);
        assert_eq!(first["cc"], json!(captured_rcpt));
        assert_eq!(first["envelope_from"], sender);
        assert_eq!(saved_bytes, submitted_bytes);
        let mail = mailparse::parse_mail(&submitted_bytes).unwrap();
        let header = |name| mail.headers.get_first_value(name);
        assert_eq!(header("From").unwrap(), first["from"]);
        assert_eq!(header("To"), None);
        assert_eq!(header("Cc").unwrap(), first["cc"][0]);
        assert_eq!(header("Bcc"), None);
        assert_eq!(header("Subject").unwrap(), expected);
        assert_eq!(header("In-Reply-To").unwrap(), "<parent@example.com>");
        assert_eq!(
            header("References").unwrap(),
            "<root@example.com> <parent@example.com>"
        );
        let alternatives = &mail.subparts[0].subparts;
        let decoded_plain = alternatives[0].get_body().unwrap();
        let decoded_html = alternatives[1].get_body().unwrap();
        assert_eq!(assembled_text, decoded_plain);
        assert_eq!(assembled_html, decoded_html);
        assert_eq!(mail.subparts.len(), 12);
        for (i, (part, entry)) in mail.subparts[1..].iter().zip(manifest).enumerate() {
            let decoded = part.get_body_raw().unwrap();
            assert_eq!(decoded, vec![0xff; i + 1]);
            let disposition = part.get_content_disposition();
            assert_eq!(
                disposition.disposition,
                mailparse::DispositionType::Attachment
            );
            assert_eq!(entry["filename"], disposition.params["filename"]);
            assert_eq!(entry["media_type"], part.ctype.mimetype);
            assert_eq!(entry["disposition"], "attachment");
            assert_eq!(entry["size_bytes"], decoded.len());
            assert_eq!(entry["origin"], "new");
            assert!(entry["cid"].is_null());
        }
    }
}

#[tokio::test]
async fn reply07_malformed_reply_to_never_falls_back() {
    let dir = tempfile::tempdir().unwrap();
    for damaged in ["Reply-To : team@example.com", "Reply-To team@example.com"] {
        for copy in [false, true] {
            let mut peers =
                Peers::new(original("").replace("Reply-To: me@example.com", damaged)).await;
            let on = peers.server(true, "me@example.com", dir.path());
            let mut input = request();
            let lookups = ATTACHMENT_LOOKUPS.with(Clone::clone);
            lookups.store(0, Ordering::SeqCst);
            input.attachments =
                serde_json::from_value(json!([{"file_path":dir.path().join("not-present")}]))
                    .unwrap();
            input.include_original_attachments = copy;
            for all in [false, true] {
                input.reply_all = all;
                let preview = peers.run(on.smtp_preview_reply_impl(input.clone())).await;
                let send = peers
                    .run(on.smtp_reply_message_impl(input.clone().into_request().0))
                    .await;
                for result in [preview, send] {
                    assert!(
                        matches!(result, Err(AppError::InvalidInput(msg)) if msg.contains("Reply-To") && !msg.contains('@'))
                    );
                }
            }
            assert_eq!(peers.wire.body_fetches > 0, copy);
            assert_eq!(peers.wire.header_fetches > 0, !copy);
            assert_eq!(peers.wire.connections, 4);
            assert_eq!(lookups.load(Ordering::SeqCst), 0);
            peers.wire.assert_read_only();
        }
    }
}

#[tokio::test]
async fn reply07_quoted_local_delivery() {
    let source = original("").replace(
        "me@example.com",
        r#"Staff: "team, east"@example.com, ops@example.com;"#,
    );
    let mut peers = Peers::new(source).await;
    let dir = tempfile::tempdir().unwrap();
    let on = peers.server(true, "me@example.com", dir.path());
    let mut input = request();
    input.reply_all = false;
    let (_, page) = peers
        .run(on.smtp_preview_reply_impl(input.clone()))
        .await
        .unwrap();
    let expected = [r#""team, east"@example.com"#, "ops@example.com"];
    assert_eq!(page["to"], json!(expected));
    peers
        .run(on.smtp_reply_message_impl(input.into_request().0))
        .await
        .unwrap();
    assert_eq!(peers.wire.recipients, expected);
    let mail = mailparse::parse_mail(&peers.wire.submitted_bytes).unwrap();
    assert_eq!(
        mail.headers.get_first_value("To").unwrap(),
        expected.join(", ")
    );
}

#[tokio::test]
async fn reply07_copy_ignores_unused_root_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let source = original("").replace("From: alerts", "From alerts");
    let mut peers = Peers::new(source.clone()).await;
    let on = peers.server(true, "me@example.com", dir.path());
    let mut input = request();
    input.include_original_attachments = true;
    let (_, page) = peers
        .run(on.smtp_preview_reply_impl(input.clone()))
        .await
        .unwrap();
    assert_eq!(page["cc"], json!(["guest@example.com"]));
    peers.source = source
        .replace("To: ME", "To ME")
        .replace("Cc: guest", "Cc guest");
    assert!(
        matches!(peers.run(on.smtp_preview_reply_impl(input.clone())).await, Err(AppError::InvalidInput(msg)) if msg.contains("To"))
    );
    input.reply_all = false;
    let (_, page) = peers.run(on.smtp_preview_reply_impl(input)).await.unwrap();
    assert_eq!(page["to"], json!(["me@example.com"]));
    peers.wire.assert_read_only();
}

#[tokio::test]
async fn reply07_failures() {
    let mut peers = Peers::new(multipart()).await;
    let dir = tempfile::tempdir().unwrap();
    let off = peers.server(false, "me@example.com", dir.path());
    let mut input = request();
    input.include_original_attachments = true;
    input.attachments =
        serde_json::from_value(json!([{"content_base64":"YQ==","filename":"new.txt"}])).unwrap();
    assert!(peers.source.len() > 1_000_000);
    let (_, first) = peers
        .run(off.smtp_preview_reply_impl(input.clone()))
        .await
        .unwrap();
    assert_eq!(first["send_enabled"], false);
    assert_eq!(first["attachments"][0]["origin"], "new");
    assert_eq!(first["attachments"].as_array().unwrap().len(), 10);
    input.cursor = Some(first["next_cursor"].as_str().unwrap().to_owned());
    let (_, second) = peers.run(off.smtp_preview_reply_impl(input)).await.unwrap();
    assert_eq!(second["send_enabled"], false);
    assert!(second["next_cursor"].is_null());
    assert_eq!(second["attachments"].as_array().unwrap().len(), 1);
    for (index, entry) in first["attachments"].as_array().unwrap()[1..]
        .iter()
        .chain(second["attachments"].as_array().unwrap())
        .enumerate()
    {
        assert_eq!(entry["origin"], "original");
        assert_eq!(entry["filename"], "copy.bin");
        assert_eq!(entry["size_bytes"], index + 1);
    }
    assert!(peers.wire.body_fetches > 2);
    peers.wire.assert_read_only();

    let mut large = original("");
    large.extend(std::iter::repeat_n('x', 41 * 1024 * 1024));
    let mut peers = Peers::new(large).await;
    let on = peers.server(true, "me@example.com", dir.path());
    let mut input = request();
    input.message_id = "imap:other:INBOX:7:42".into();
    assert!(matches!(
        peers.run(on.smtp_preview_reply_impl(input.clone())).await,
        Err(AppError::InvalidInput(_))
    ));
    assert!(matches!(
        peers
            .run(on.smtp_reply_message_impl(input.clone().into_request().0))
            .await,
        Err(AppError::InvalidInput(_))
    ));
    assert_eq!(peers.wire.connections, 0);
    input.message_id = "imap:default:INBOX:8:42".into();
    let stale = peers.run(on.smtp_preview_reply_impl(input.clone())).await;
    assert!(matches!(stale, Err(AppError::Conflict(_))));
    input.message_id = "imap:default:INBOX:7:43".into();
    let missing = peers.run(on.smtp_preview_reply_impl(input)).await;
    assert!(matches!(missing, Err(AppError::NotFound(_))));
    peers
        .run(on.smtp_preview_reply_impl(request()))
        .await
        .unwrap();
    peers.source =
        original("").replace("Reply-To: me@example.com", "Reply-To: me@example.com, bad");
    let err = peers
        .run(on.smtp_reply_message_impl(request().into_request().0))
        .await
        .unwrap_err();
    assert!(
        matches!(err, AppError::InvalidInput(ref msg) if msg.contains("Reply-To") && !msg.contains("me@example.com"))
    );
    assert_eq!(peers.wire.body_fetches, 0);
    peers.wire.assert_read_only();
}

#[tokio::test]
async fn reply07_drift_and_legacy_delivery() {
    let source = original("").replace(
        "Reply-To: me@example.com",
        "Reply-To: =?UTF-8?Q?Doe=2C_Sam?= <me@example.com>",
    );
    let mut peers = Peers::new(source.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let on = peers.server(true, "me@example.com", dir.path());
    let other = peers.server(true, "other@example.com", dir.path());
    let renamed = peers.server_with(
        true,
        "me@example.com",
        dir.path(),
        &[("MAIL_SMTP_DEFAULT_FROM_NAME", "Desk")],
    );
    let path = dir.path().join("file.bin");
    fs::write(&path, b"abc").unwrap();
    let mut input = request();
    // An ordinary reply keeps its target when the sender alone changes.
    input.reply_all = false;
    input.attachments = serde_json::from_value(json!([{"file_path":path}])).unwrap();
    let (_, first) = peers
        .run(on.smtp_preview_reply_impl(input.clone()))
        .await
        .unwrap();
    assert_eq!(first["to"], json!(["\"Doe, Sam\" <me@example.com>"]));
    let digest = first["fingerprint"].as_str().unwrap();
    for change in ["bytes", "recipient", "body", "sender", "name"] {
        let mut next = input.clone();
        let mut server = &on;
        match change {
            "bytes" => fs::write(&path, b"xyz").unwrap(),
            "recipient" => peers.source = source.replace("<me@", "<team@"),
            "body" => next.body_text = "changed".into(),
            "sender" => server = &other,
            "name" => server = &renamed,
            _ => unreachable!(),
        }
        next.cursor = Some(first["next_cursor"].as_str().unwrap().to_owned());
        let continued = peers
            .run(server.smtp_preview_reply_impl(next.clone()))
            .await;
        assert!(matches!(continued, Err(AppError::Conflict(_))), "{change}");
        let (mut send, _) = next.into_request();
        send.preview_fingerprint = Some(digest.to_owned());
        let checked = peers.run(server.smtp_reply_message_impl(send)).await;
        assert!(matches!(checked, Err(AppError::Conflict(_))), "{change}");
        peers.wire.assert_read_only();
        peers.source.clone_from(&source);
        fs::write(&path, b"abc").unwrap();
    }
    let (mut send, _) = input.into_request();
    send.preview_fingerprint = Some(digest.to_owned());
    let lookups = ATTACHMENT_LOOKUPS.with(Clone::clone);
    lookups.store(0, Ordering::SeqCst);
    peers.run(on.smtp_reply_message_impl(send)).await.unwrap();
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
    assert_eq!(peers.wire.submitted_bytes, peers.wire.saved_bytes);
    let delivered = mailparse::parse_mail(&peers.wire.submitted_bytes).unwrap();
    assert_eq!(delivered.subparts[1].get_body_raw().unwrap(), b"abc");
    // Compare mailboxes before flattening RFC 2047 words into unquoted commas.
    let recipient = mailparse::addrparse_header(delivered.headers.get_first_header("To").unwrap())
        .unwrap()
        .extract_single_info()
        .unwrap();
    assert_eq!(recipient.display_name.as_deref(), Some("Doe, Sam"));
    assert_eq!(recipient.addr, "me@example.com");
    let legacy =
        serde_json::from_value(json!({"message_id":LOCATOR,"body_text":"legacy"})).unwrap();
    peers.run(on.smtp_reply_message_impl(legacy)).await.unwrap();
    assert_eq!(peers.wire.smtp_connections, 2);
    assert_eq!(peers.wire.appends, 2);
    assert_eq!(peers.wire.recipients, ["me@example.com", "me@example.com"]);
}

#[tokio::test]
async fn reply_validation_before_io() {
    let mut peers = Peers::new(original("")).await;
    let dir = tempfile::tempdir().unwrap();
    let server = peers.server(true, "me@example.com", dir.path());
    let path = dir.path().join("not-present");
    let lookups = ATTACHMENT_LOOKUPS.with(Clone::clone);
    lookups.store(0, Ordering::SeqCst);
    for copy in [false, true] {
        for attachments in [
            json!([{"file_path":path, "content_base64":"YQ=="}]),
            json!([{"file_path":path}, {}]),
            json!([{"file_path":path}, {"content_base64":"YQ=?"}]),
            json!([{"file_path":path}, {"content_base64":"YR=="}]),
            json!([{"file_path":path}, {"content_base64":"YQ==YWJj"}]),
            json!([{"file_path":path}, {"file_path":""}]),
        ] {
            let mut input = request();
            input.include_original_attachments = copy;
            input.attachments = serde_json::from_value(attachments).unwrap();
            for result in [
                peers
                    .run(server.smtp_preview_reply_impl(input.clone()))
                    .await,
                peers
                    .run(server.smtp_reply_message_impl(input.into_request().0))
                    .await,
            ] {
                assert!(matches!(result, Err(AppError::InvalidInput(_))));
            }
            assert_eq!(
                (peers.wire.connections, lookups.load(Ordering::SeqCst)),
                (0, 0)
            );
        }
    }
    let mut input = request();
    input.attachments = serde_json::from_value(json!([{"file_path":path}])).unwrap();
    let disabled = peers.server(false, "me@example.com", dir.path());
    let (mut send, _) = input.clone().into_request();
    let denied = peers
        .run(disabled.smtp_reply_message_impl(send.clone()))
        .await;
    assert!(
        matches!(denied, Err(AppError::InvalidInput(reason)) if reason.contains("MAIL_SMTP_WRITE_ENABLED"))
    );
    send.preview_fingerprint = Some(format!("forward-v1.{}", "a".repeat(64)));
    let wrong_domain = peers.run(server.smtp_reply_message_impl(send)).await;
    assert!(
        matches!(wrong_domain, Err(AppError::InvalidInput(reason)) if reason.contains("reply-v1"))
    );
    input.cursor = Some(format!("v1:forward-v1.{}:1", "a".repeat(64)));
    assert!(matches!(
        peers
            .run(server.smtp_preview_reply_impl(input.clone()))
            .await,
        Err(AppError::InvalidInput(_))
    ));
    input.cursor = None;
    input.attachments = vec![input.attachments[0].clone(); 51];
    input.include_original_attachments = true;
    assert!(matches!(
        peers.run(server.smtp_preview_reply_impl(input)).await,
        Err(AppError::InvalidInput(_))
    ));
    assert_eq!(
        (peers.wire.connections, lookups.load(Ordering::SeqCst)),
        (0, 0)
    );
    peers.wire.assert_read_only();
}

#[tokio::test]
async fn reply_inaccessible_file_after_read_only_source() {
    let mut peers = Peers::new(original("")).await;
    let dir = tempfile::tempdir().unwrap();
    let server = peers.server(true, "me@example.com", dir.path());
    let lookups = ATTACHMENT_LOOKUPS.with(Clone::clone);
    lookups.store(0, Ordering::SeqCst);
    let mut input = request();
    input.attachments =
        serde_json::from_value(json!([{"file_path":dir.path().join("not-present")}])).unwrap();
    for copy in [false, true] {
        let calls = peers.wire.connections;
        let files = lookups.load(Ordering::SeqCst);
        input.include_original_attachments = copy;
        let result = peers
            .run(server.smtp_reply_message_impl(input.clone().into_request().0))
            .await;
        assert!(matches!(result, Err(AppError::InvalidInput(_))));
        assert_eq!(
            (
                peers.wire.connections - calls,
                lookups.load(Ordering::SeqCst) - files
            ),
            (1, 1)
        );
        assert_eq!((peers.wire.smtp_connections, peers.wire.appends), (0, 0));
    }
}

#[tokio::test]
async fn reply_duplicate_parent_omits_in_reply_to() {
    let mut peers = Peers::new(original("Message-ID: <other@example.com>\r\n")).await;
    let dir = tempfile::tempdir().unwrap();
    let server = peers.server(true, "me@example.com", dir.path());
    let input = request();
    let (_, first) = peers
        .run(server.smtp_preview_reply_impl(input.clone()))
        .await
        .unwrap();
    let (mut send, _) = input.into_request();
    send.preview_fingerprint = Some(first["fingerprint"].as_str().unwrap().to_owned());
    peers
        .run(server.smtp_reply_message_impl(send))
        .await
        .unwrap();
    let mail = mailparse::parse_mail(&peers.wire.submitted_bytes).unwrap();
    assert_eq!(mail.headers.get_first_value("In-Reply-To"), None);
    assert_eq!(
        mail.headers.get_first_value("References").as_deref(),
        Some("<root@example.com>")
    );
    assert_eq!(peers.wire.submitted_bytes, peers.wire.saved_bytes);
}

#[cfg(mail_identity)]
#[tokio::test]
async fn reply_selected_sender_and_revocation() {
    let source = original("")
        .replace("Reply-To: me@", "Reply-To: team@")
        .replace("To: ME@", "To: TEAM@example.com, old@")
        .replace(
            "Cc: guest@",
            "Cc: team@example.com, me@example.com, auth@example.com, guest@",
        );
    let mut peers = Peers::new(source).await;
    let dir = tempfile::tempdir().unwrap();
    let strict = |allowed: &str| {
        peers.server_with(
            true,
            "old@example.com",
            dir.path(),
            &[
                ("MAIL_SMTP_DEFAULT_USER", "auth@example.com"),
                ("MAIL_SMTP_DEFAULT_FROM_ADDRESSES", allowed),
                ("MAIL_SMTP_DEFAULT_FROM_NAME", "Support"),
            ],
        )
    };
    let on = strict("Team@example.com,sales@example.com");
    let revoked = strict("sales@example.com");
    let path = dir.path().join("note.txt");
    fs::write(&path, "note").unwrap();
    let mut input: SmtpPreviewReplyInput = serde_json::from_value(json!({
        "message_id":LOCATOR, "reply_all":true, "from_email":null,
        "body_text":"x".repeat(16_385), "attachments":[{"file_path":path}]
    }))
    .unwrap();
    let mut bad = input.clone();
    bad.message_id = "imap:other:INBOX:7:42".into();
    bad.from_email = Some("auth@example.com".into());
    assert!(matches!(peers.run(on.smtp_preview_reply_impl(bad)).await,
        Err(AppError::InvalidInput(reason)) if reason.contains("from_email")));
    assert_eq!(peers.wire.connections, 0);
    let (_, first) = peers
        .run(on.smtp_preview_reply_impl(input.clone()))
        .await
        .unwrap();
    assert_eq!(first["from"], "Support <Team@example.com>");
    assert_eq!(first["envelope_from"], "Team@example.com");
    assert_eq!(first["to"], json!([]));
    assert_eq!(first["cc"], json!(["guest@example.com"]));
    input.from_email = Some("TEAM@example.com".into());
    input.cursor = Some(first["next_cursor"].as_str().unwrap().to_owned());
    let (_, last) = peers
        .run(on.smtp_preview_reply_impl(input.clone()))
        .await
        .unwrap();
    assert_eq!(last["from"], first["from"]);
    assert_eq!(last["envelope_from"], first["envelope_from"]);
    assert_eq!(last["fingerprint"], first["fingerprint"]);
    let lookups = ATTACHMENT_LOOKUPS.with(Clone::clone);
    for (server, explicit) in [
        (&revoked, "team@example.com"),
        (&on, "auth@example.com"),
        (&on, ""),
    ] {
        let mut denied = input.clone();
        denied.from_email = Some(explicit.into());
        let connections = peers.wire.connections;
        let accesses = lookups.load(Ordering::SeqCst);
        let (mut send, _) = denied.clone().into_request();
        send.preview_fingerprint = Some(first["fingerprint"].as_str().unwrap().to_owned());
        for result in [
            peers.run(server.smtp_preview_reply_impl(denied)).await,
            peers.run(server.smtp_reply_message_impl(send)).await,
        ] {
            assert!(matches!(result, Err(AppError::InvalidInput(_))));
        }
        assert_eq!(
            (
                peers.wire.connections - connections,
                lookups.load(Ordering::SeqCst) - accesses
            ),
            (0, 0)
        );
    }

    let (mut send, _) = input.into_request();
    send.preview_fingerprint = Some(first["fingerprint"].as_str().unwrap().to_owned());
    let mut changed = send.clone();
    changed.from_email = Some("sales@example.com".into());
    assert!(matches!(
        peers.run(on.smtp_reply_message_impl(changed)).await,
        Err(AppError::Conflict(_))
    ));
    peers.wire.assert_read_only();
    peers.run(on.smtp_reply_message_impl(send)).await.unwrap();
    assert_eq!(peers.wire.sender, "Team@example.com");
    assert_eq!(peers.wire.recipients, ["guest@example.com"]);
    assert_eq!(peers.wire.submitted_bytes, peers.wire.saved_bytes);
    let mail = mailparse::parse_mail(&peers.wire.submitted_bytes).unwrap();
    assert_eq!(mail.headers.get_first_value("From").unwrap(), first["from"]);
    assert_eq!(mail.headers.get_first_value("To"), None);
    assert_eq!(mail.headers.get_first_value("Cc").unwrap(), first["cc"][0]);
}

#[cfg(mail_identity)]
#[tokio::test]
async fn reply_explicit_does_not_bypass_recipient_validation() {
    let mut peers = Peers::new(original("")).await;
    let dir = tempfile::tempdir().unwrap();
    let server = peers.server_with(
        false,
        "old@example.com",
        dir.path(),
        &[(
            "MAIL_SMTP_DEFAULT_FROM_ADDRESSES",
            "team@example.com,sales@example.com",
        )],
    );
    let mut input = request();
    for source in [
        original("To: team@example.com\r\n"),
        original("").replace("Cc: guest@", "Cc: bad, team@"),
    ] {
        peers.source = source;
        input.reply_all = false;
        input.from_email = None;
        assert!(matches!(
            peers
                .run(server.smtp_preview_reply_impl(input.clone()))
                .await,
            Err(AppError::InvalidInput(_))
        ));
        input.from_email = Some("team@example.com".to_owned());
        let (_, preview) = peers
            .run(server.smtp_preview_reply_impl(input.clone()))
            .await
            .unwrap();
        assert_eq!(preview["to"], json!(["me@example.com"]));
        input.reply_all = true;
        assert!(matches!(
            peers
                .run(server.smtp_preview_reply_impl(input.clone()))
                .await,
            Err(AppError::InvalidInput(_))
        ));
    }
    peers.wire.assert_read_only();
}
