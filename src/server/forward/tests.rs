//! Offline end-to-end checks using the real handlers and transports on loopback.
use mailparse::{DispositionType, MailHeaderMap, ParsedMail, parse_mail};
use rmcp::ServiceExt;
use rmcp::handler::server::wrapper::Parameters;
use serde_json::{Value, from_value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, duplex};
use tokio::net::TcpListener;

use crate::config::ServerConfig;
use crate::errors::{AppError, AppResult};
use crate::models::{SmtpForwardMessageInput, SmtpPreviewForwardInput};
use crate::server::MailImapServer;

const SOURCE: &str = "imap:default:INBOX:7:42";
const READER: &str = "Reader <reader@example.invalid>";
const HTML: &str = "Content-Type: text/html; charset=utf-8\r\n\r\n<p>Original</p><img src='cid:logo'><img src='cid:logo'>";
const PNG: &str = "Content-Type: image/png; name=logo.png\r\nContent-ID: <logo>\r\n\r\nPNG";
const PDF: &str =
    "Content-Type: application/pdf; name=A.pdf\r\nContent-Disposition: attachment\r\n\r\nPDF";

fn request() -> Value {
    json!({"message_id": SOURCE, "to": [READER], "body_text": "Review.", "include_original_content": true})
}

fn group(kind: &str, boundary: &str, parts: &[&str]) -> String {
    let mut result = format!("Content-Type: multipart/{kind}; boundary={boundary}\r\n\r\n");
    for part in parts {
        result.push_str(&format!("--{boundary}\r\n{part}\r\n"));
    }
    result.push_str(&format!("--{boundary}--\r\n"));
    result
}

fn mixed(parts: &[&str]) -> String {
    let headers = "Subject: Morning\r\nFrom: author@example.invalid\r\nReply-To: broken\r\nTo: old@example.invalid\r\nTo: duplicate\r\nBcc: hidden@example.invalid\r\n";
    format!("{headers}{}", group("mixed", "outer", parts))
}

struct Fixture {
    imap: TcpListener,
    smtp: TcpListener,
    config: ServerConfig,
    source: String,
    failure: Option<Failure>,
}

#[derive(PartialEq)]
enum Failure {
    Login,
    OversizedLiteral,
    Append,
    SmtpTimeout,
}

#[derive(Default)]
struct ImapLog {
    connections: usize,
    logins: usize,
    reads: usize,
    appends: Vec<Vec<u8>>,
}

#[derive(Default)]
struct SmtpLog {
    connections: usize,
    envelope: Vec<String>,
    submissions: Vec<Vec<u8>>,
}

impl Fixture {
    async fn new(source: impl Into<String>) -> Self {
        let imap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = ServerConfig::load(
            &[
                ("MAIL_IMAP_DEFAULT_HOST", "127.0.0.1"),
                ("MAIL_IMAP_DEFAULT_USER", "test@example.invalid"),
                ("MAIL_IMAP_DEFAULT_PASS", "synthetic"),
                ("MAIL_IMAP_DEFAULT_SECURE", "false"),
                ("MAIL_SMTP_DEFAULT_HOST", "127.0.0.1"),
                ("MAIL_SMTP_DEFAULT_SECURE", "plain"),
                ("MAIL_SMTP_DEFAULT_USER", "login@example.invalid"),
                ("MAIL_SMTP_DEFAULT_FROM_EMAIL", "shop@example.invalid"),
                ("MAIL_SMTP_DEFAULT_FROM_NAME", "Shop"),
                ("MAIL_SMTP_WRITE_ENABLED", "true"),
                ("MAIL_SMTP_SAVE_SENT", "true"),
                ("MAIL_IMAP_SOCKET_TIMEOUT_MS", "5000"),
                ("MAIL_SMTP_SEND_TIMEOUT_MS", "30000"),
            ]
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .into(),
        )
        .unwrap();
        config.accounts.get_mut("default").unwrap().port = imap.local_addr().unwrap().port();
        config.smtp_accounts.get_mut("default").unwrap().port = smtp.local_addr().unwrap().port();
        Self {
            imap,
            smtp,
            config,
            source: source.into(),
            failure: None,
        }
    }

    // Drive both listeners inside the test, so unexpected commands fail it directly.
    async fn run<T>(&self, operation: impl Future<Output = T>) -> (T, ImapLog, SmtpLog) {
        let mut imap = ImapLog::default();
        let mut smtp = SmtpLog::default();
        let result = tokio::select! {
            result = operation => result,
            _ = self.serve_imap(&mut imap) => unreachable!(),
            _ = self.serve_smtp(&mut smtp) => unreachable!(),
        };
        (result, imap, smtp)
    }

    async fn serve_imap(&self, log: &mut ImapLog) {
        loop {
            let (socket, _) = self.imap.accept().await.unwrap();
            log.connections += 1;
            socket.set_nodelay(true).unwrap();
            let mut stream = BufReader::new(socket);
            stream.write_all(b"* OK ready\r\n").await.unwrap();
            let mut offset = 0;
            let mut line = String::new();
            while stream.read_line(&mut line).await.unwrap() != 0 {
                let (tag, command) = line.trim_end().split_once(' ').unwrap();
                let mut status = "OK";
                if command.starts_with("LOGIN ") {
                    log.logins += 1;
                    if self.failure == Some(Failure::Login) {
                        status = "NO";
                    }
                } else if command == "CAPABILITY" {
                    stream
                        .write_all(b"* CAPABILITY IMAP4rev1\r\n")
                        .await
                        .unwrap();
                } else if command == "EXAMINE \"INBOX\"" {
                    stream
                        .write_all(b"* OK [UIDVALIDITY 7] valid\r\n")
                        .await
                        .unwrap();
                } else if command.starts_with("UID FETCH ") {
                    // Only a read-only partial fetch is allowed, never STORE or BODY[].
                    assert_eq!(
                        command,
                        format!("UID FETCH 42 (UID BODY.PEEK[]<{offset}.65536>)")
                    );
                    if offset == 0 {
                        log.reads += 1;
                    }
                    if self.failure == Some(Failure::OversizedLiteral) {
                        stream
                            .write_all(b"* 1 FETCH (UID 42 BODY[]<0> {65537}\r\n")
                            .await
                            .unwrap();
                        line.clear();
                        continue;
                    }
                    let end = self.source.len().min(offset + 65536);
                    let bytes = &self.source.as_bytes()[offset..end];
                    let prefix =
                        format!("* 1 FETCH (UID 42 BODY[]<{offset}> {{{}}}\r\n", bytes.len());
                    stream.write_all(prefix.as_bytes()).await.unwrap();
                    stream.write_all(bytes).await.unwrap();
                    stream.write_all(b")\r\n").await.unwrap();
                    offset = end;
                } else if command.starts_with("LIST ") {
                    stream
                        .write_all(b"* LIST () \"/\" \"Sent\"\r\n")
                        .await
                        .unwrap();
                } else if command.starts_with("APPEND ") {
                    assert!(command.contains("Sent"));
                    let len = command
                        .rsplit_once('{')
                        .unwrap()
                        .1
                        .trim_end_matches('}')
                        .parse()
                        .unwrap();
                    stream.write_all(b"+ continue\r\n").await.unwrap();
                    let mut bytes = vec![0; len];
                    stream.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(
                        stream.read_u16().await.unwrap(),
                        u16::from_be_bytes(*b"\r\n")
                    );
                    log.appends.push(bytes);
                    if self.failure == Some(Failure::Append) {
                        status = "NO";
                    }
                } else {
                    panic!("unexpected IMAP command {command}");
                }
                stream
                    .write_all(format!("{tag} {status} done\r\n").as_bytes())
                    .await
                    .unwrap();
                line.clear();
            }
        }
    }

    async fn serve_smtp(&self, log: &mut SmtpLog) {
        let mut unanswered = Vec::new();
        loop {
            let (socket, _) = self.smtp.accept().await.unwrap();
            log.connections += 1;
            let mut stream = BufReader::new(socket);
            stream
                .write_all(b"220 example.invalid ready\r\n")
                .await
                .unwrap();
            let mut line = String::new();
            while stream.read_line(&mut line).await.unwrap() != 0 {
                let command = line.trim_end();
                if command == "QUIT" {
                    stream.write_all(b"221 bye\r\n").await.unwrap();
                    break;
                } else if command.starts_with("MAIL FROM:") || command.starts_with("RCPT TO:") {
                    log.envelope.push(command.to_owned());
                } else if command == "DATA" {
                    stream.write_all(b"354 send data\r\n").await.unwrap();
                    let mut bytes = Vec::new();
                    let mut chunk = Vec::new();
                    loop {
                        chunk.clear();
                        assert_ne!(stream.read_until(b'\n', &mut chunk).await.unwrap(), 0);
                        if chunk == b".\r\n" {
                            break;
                        }
                        bytes.extend_from_slice(chunk.strip_prefix(b".").unwrap_or(&chunk));
                    }
                    log.submissions.push(bytes);
                    if self.failure == Some(Failure::SmtpTimeout) {
                        // Keep DATA unanswered while still accepting any retry.
                        unanswered.push(stream);
                        break;
                    }
                } else {
                    assert!(command.starts_with("EHLO "), "{command}");
                }
                stream
                    .write_all(b"250 example.invalid OK\r\n")
                    .await
                    .unwrap();
                line.clear();
            }
        }
    }

    async fn preview(&self, args: Value) -> (AppResult<Value>, ImapLog) {
        let server = MailImapServer::new(self.config.clone(), None);
        let (result, imap, smtp) = self
            .run(server.smtp_preview_forward_impl(from_value(args).unwrap()))
            .await;
        assert_eq!(smtp.connections, 0);
        assert!(imap.appends.is_empty());
        assert_eq!(imap.connections, imap.logins);
        assert!(imap.connections <= 1);
        if result.is_ok() {
            assert_eq!(imap.reads, 1);
        }
        (result.map(|(_, v)| v), imap)
    }

    async fn send(&self, args: Value) -> (AppResult<Value>, ImapLog, SmtpLog) {
        let server = MailImapServer::new(self.config.clone(), None);
        let (result, imap, smtp) = self
            .run(server.smtp_forward_message_impl(from_value(args).unwrap()))
            .await;
        if result.is_err() {
            assert!(imap.appends.is_empty());
        }
        (
            result.map(|(summary, v)| {
                assert_eq!(summary, "Forwarded to 1 recipient(s)");
                assert_eq!(v["status"], "ok");
                assert_eq!(v["account_id"], "default");
                assert_eq!(v["forwarded_from"], SOURCE);
                v
            }),
            imap,
            smtp,
        )
    }
}

#[test]
fn forward_flow_schema() {
    let tools = MailImapServer::tool_router().list_all();
    for name in ["smtp_forward_message", "smtp_preview_forward"] {
        let tool = tools.iter().find(|t| t.name == name).unwrap();
        let props = &tool.input_schema["properties"];
        assert_eq!(props["include_original_content"]["default"], false);
        let preview = name == "smtp_preview_forward";
        assert_eq!(props.get("cursor").is_some(), preview);
        assert_eq!(props.get("preview_fingerprint").is_some(), !preview);
        assert_eq!(tool.input_schema["required"], json!(["message_id", "to"]));
        if preview {
            assert_eq!(tool.input_schema["additionalProperties"], false);
        } else {
            assert_eq!(props["preview_fingerprint"]["type"], "string");
            assert!(props["preview_fingerprint"].get("default").is_none());
        }
        assert_eq!(
            tool.annotations.as_ref().unwrap().read_only_hint,
            Some(preview)
        );
    }
    let mut args = request();
    args.as_object_mut()
        .unwrap()
        .remove("include_original_content");
    assert!(
        !from_value::<SmtpForwardMessageInput>(args.clone())
            .unwrap()
            .include_original_content
    );
    for value in [Value::Null, json!("true"), json!(1)] {
        args["include_original_content"] = value;
        assert!(from_value::<SmtpForwardMessageInput>(args.clone()).is_err());
        assert!(from_value::<SmtpPreviewForwardInput>(args.clone()).is_err());
    }
    for value in [Value::Null, json!(false), json!([])] {
        let mut args = request();
        args["preview_fingerprint"] = value;
        assert!(from_value::<SmtpForwardMessageInput>(args.clone()).is_err());
        assert!(from_value::<SmtpPreviewForwardInput>(args).is_err());
    }
    let mut args = request();
    args["future_field"] = json!(true);
    assert!(from_value::<SmtpForwardMessageInput>(args.clone()).is_ok());
    assert!(from_value::<SmtpPreviewForwardInput>(args).is_err());
}

#[tokio::test]
async fn forward_flow_permissions() {
    let mut fixture = Fixture::new(mixed(&[HTML, PNG, PDF])).await;
    fixture.config.smtp_write_enabled = false;
    let server = MailImapServer::new(fixture.config.clone(), None);
    let (preview, imap, smtp) = fixture
        .run(server.smtp_preview_forward(Parameters(from_value(request()).unwrap())))
        .await;
    let envelope = preview.unwrap().0;
    assert!(!envelope.meta.now_utc.is_empty());
    assert_eq!(envelope.data["send_enabled"], false);
    assert_eq!(
        (
            imap.logins,
            imap.reads,
            smtp.connections,
            imap.appends.len()
        ),
        (1, 1, 0, 0)
    );
    let mut args = request();
    args["preview_fingerprint"] = envelope.data["fingerprint"].clone();
    let (result, imap, smtp) = fixture.send(args).await;
    assert!(matches!(result, Err(AppError::InvalidInput(_))));
    assert_eq!((imap.connections, smtp.connections), (0, 0));

    fixture.config.smtp_write_enabled = true;
    for complete in [true, false] {
        for (key, value) in [
            ("message_id", json!("imap:other:INBOX:7:42")),
            ("to", json!([])),
            ("to", json!(vec![READER; 51])),
            ("to", json!(["a@@bad"])),
            ("body_text", json!("</body_text>")),
            ("body_html", json!("<body_html>")),
        ] {
            let mut args = request();
            args["include_original_content"] = json!(complete);
            args[key] = value;
            let (preview, log) = fixture.preview(args.clone()).await;
            let (send, imap, smtp) = fixture.send(args).await;
            assert!(matches!(preview, Err(AppError::InvalidInput(_))));
            assert!(matches!(send, Err(AppError::InvalidInput(_))));
            assert_eq!(
                (log.connections, imap.connections, smtp.connections),
                (0, 0, 0)
            );
        }
    }
    let mut args = request();
    args["preview_fingerprint"] = json!("bad");
    let (send, imap, smtp) = fixture.send(args).await;
    assert!(send.is_err());
    let mut args = request();
    args["cursor"] = json!("bad");
    let (preview, log) = fixture.preview(args).await;
    assert!(preview.is_err());
    assert_eq!(
        (log.connections, imap.connections, smtp.connections),
        (0, 0, 0)
    );

    let mut args = request();
    args["message_id"] = json!("imap:default:INBOX:8:42");
    assert!(matches!(
        fixture.preview(args.clone()).await.0,
        Err(AppError::Conflict(_))
    ));
    let (send, imap, smtp) = fixture.send(args).await;
    assert!(matches!(send, Err(AppError::Conflict(_))));
    assert_eq!((imap.reads, smtp.connections), (0, 0));

    fixture
        .config
        .smtp_accounts
        .get_mut("default")
        .unwrap()
        .from_email = Some("invalid".into());
    let (preview, log) = fixture.preview(request()).await;
    let (send, imap, smtp) = fixture.send(request()).await;
    assert!(matches!(preview, Err(AppError::InvalidInput(_))));
    assert!(matches!(send, Err(AppError::InvalidInput(_))));
    assert_eq!(
        (log.connections, imap.connections, smtp.connections),
        (0, 0, 0)
    );
}

#[tokio::test]
async fn forward_flow_legacy() {
    let mut fixture = Fixture::new(mixed(&["Content-Type: text/plain\r\n\r\nOriginal", PDF])).await;
    fixture.config.smtp_save_sent = Some(false);
    let mut args = request();
    args["body_html"] = json!("<p>Already composed</p>");
    args.as_object_mut()
        .unwrap()
        .remove("include_original_content");
    let first = fixture.preview(args.clone()).await.0.unwrap();
    args["include_original_content"] = json!(false);
    assert_eq!(fixture.preview(args.clone()).await.0.unwrap(), first);
    assert_eq!(first["attachments"], json!([]));
    assert!(first["body_text"].as_str().unwrap().contains("Original"));
    assert_eq!(first["body_html"], args["body_html"]);
    for omitted in [false, true] {
        if omitted {
            args.as_object_mut()
                .unwrap()
                .remove("include_original_content");
        }
        let (result, imap, smtp) = fixture.send(args.clone()).await;
        assert_eq!(result.unwrap()["saved_to_sent"], Value::Null);
        assert!(imap.appends.is_empty());
        assert_eq!(smtp.submissions.len(), 1);
        let mail = parse_mail(&smtp.submissions[0]).unwrap();
        assert_eq!(mail.ctype.mimetype, "multipart/alternative");
        assert_eq!(mail.subparts.len(), 2);
        assert_eq!(
            mail.subparts[1].get_body().unwrap().trim_end(),
            args["body_html"]
        );
    }
}

// Exercise rmcp over its newline-delimited transport without enabling client
// features in the production build. The fixture still controls both mail servers.
struct Client {
    stream: BufReader<DuplexStream>,
    id: usize,
    calls: Vec<String>,
}

impl Client {
    async fn connect(fixture: &Fixture) -> (Self, Value, impl Drop) {
        let server = MailImapServer::new(fixture.config.clone(), None);
        let (local, remote) = duplex(65536);
        let mut client = Self {
            stream: BufReader::new(local),
            id: 0,
            calls: vec![],
        };
        let params = json!({
            "protocolVersion":"2025-06-18", "capabilities":{},
            "clientInfo":{"name":"forward-test","version":"0"}
        });
        let (running, info) = tokio::join!(server.serve(remote), async {
            let info = client.rpc("initialize", params).await;
            client
                .stream
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
                .await
                .unwrap();
            info
        });
        (client, info, running.unwrap())
    }

    async fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        if method == "tools/call" {
            self.calls.push(params["name"].as_str().unwrap().into());
        }
        let message = json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params});
        self.stream
            .write_all(format!("{message}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        self.stream.read_line(&mut line).await.unwrap();
        let mut response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], self.id);
        assert!(response.get("error").is_none(), "{}", response["error"]);
        response["result"].take()
    }

    async fn call(&mut self, name: &str, args: &Value) -> Value {
        let result = self
            .rpc("tools/call", json!({"name":name,"arguments":args}))
            .await;
        assert_ne!(result["isError"], true, "{}", result["content"]);
        let envelope = &result["structuredContent"];
        assert!(envelope["summary"].is_string());
        assert!(envelope["meta"]["duration_ms"].is_number());
        assert!(envelope["meta"]["now_utc"].is_string());
        assert_eq!(envelope["data"]["status"], "ok");
        envelope["data"].clone()
    }
}

fn supports_checked_forward(tools: &[Value]) -> bool {
    [
        ("smtp_preview_forward", "cursor"),
        ("smtp_forward_message", "preview_fingerprint"),
    ]
    .iter()
    .all(|&(name, field)| {
        tools.iter().any(|tool| {
            let fields = &tool["inputSchema"]["properties"];
            tool["name"] == name
                && fields["include_original_content"].is_object()
                && fields[field].is_object()
        })
    })
}

#[tokio::test]
async fn forward_contract_discovery() {
    let fixture = Fixture::new(HTML).await;
    let (mut client, info, _running) = Client::connect(&fixture).await;
    let listing = client.rpc("tools/list", json!({})).await;
    let tools = listing["tools"].as_array().unwrap();
    let find = |name: &str| tools.iter().find(|t| t["name"] == name).unwrap();
    let preview = find("smtp_preview_forward");
    let send = find("smtp_forward_message");
    assert_eq!(preview["annotations"]["readOnlyHint"], true);
    assert!(send["inputSchema"]["properties"]["include_original_content"].is_object());
    assert!(send["inputSchema"]["properties"]["preview_fingerprint"].is_object());
    assert!(
        preview["inputSchema"]["properties"]
            .get("preview_fingerprint")
            .is_none()
    );
    let instructions = info["instructions"].as_str().unwrap();
    for term in [
        "smtp_preview_forward",
        "preview_fingerprint",
        "tools/list",
        "upgrade",
        "never probe",
    ] {
        assert!(instructions.contains(term), "missing {term}");
    }
    assert!(supports_checked_forward(tools));
    let mut legacy = tools.clone();
    legacy.retain(|tool| tool["name"] != "smtp_preview_forward");
    assert!(!supports_checked_forward(&legacy));
    assert!(client.calls.is_empty());
}

async fn preview_page(fixture: &Fixture, client: &mut Client, args: &Value) -> Value {
    let (data, imap, smtp) = fixture.run(client.call("smtp_preview_forward", args)).await;
    assert_eq!(
        (
            imap.logins,
            imap.reads,
            imap.appends.len(),
            smtp.connections
        ),
        (1, 1, 0, 0)
    );
    data
}

// As an MCP client, reconstruct the page streams and use only the approval digest on send.
async fn checked_delivery(fixture: &Fixture) -> (Value, Vec<u8>) {
    let mut args = request();
    let (mut client, _, _running) = Client::connect(fixture).await;
    let listing = client.rpc("tools/list", json!({})).await;
    assert!(supports_checked_forward(
        listing["tools"].as_array().unwrap()
    ));
    let mut preview = preview_page(fixture, &mut client, &args).await;
    assert_eq!(preview["page"], 0);
    let mut page = 0;
    while !preview["next_cursor"].is_null() {
        args["cursor"] = preview["next_cursor"].take();
        let next = preview_page(fixture, &mut client, &args).await;
        page += 1;
        assert_eq!(next["page"], page);
        assert_eq!(next["fingerprint"], preview["fingerprint"]);
        for key in ["body_text", "body_html"] {
            if let Some(chunk) = next[key].as_str() {
                preview[key] = json!(format!("{}{chunk}", preview[key].as_str().unwrap()));
            }
        }
        preview["attachments"]
            .as_array_mut()
            .unwrap()
            .extend(next["attachments"].as_array().unwrap().iter().cloned());
        preview["next_cursor"] = next["next_cursor"].clone();
    }
    args.as_object_mut().unwrap().remove("cursor");
    args["preview_fingerprint"] = preview["fingerprint"].clone();
    let (sent, imap, mut smtp) = fixture
        .run(client.call("smtp_forward_message", &args))
        .await;
    let raw_diagnostic_calls = client
        .calls
        .iter()
        .filter(|s| *s == "imap_get_message_raw")
        .count();
    assert_eq!(raw_diagnostic_calls, 0);
    assert_eq!(client.calls.len(), page + 2);
    assert_eq!(sent["saved_to_sent"], true);
    assert_eq!(imap.reads, 1);
    assert_eq!(
        (smtp.connections, smtp.submissions.len(), imap.appends.len()),
        (1, 1, 1)
    );
    assert_eq!(
        smtp.envelope,
        [
            "MAIL FROM:<shop@example.invalid>",
            "RCPT TO:<reader@example.invalid>"
        ]
    );
    let bytes = smtp.submissions.pop().unwrap();
    assert!(bytes == imap.appends[0], "SMTP and Sent bytes differ");
    let mail = parse_mail(&bytes).unwrap();
    for (name, expected) in [
        ("Subject", &preview["subject"]),
        ("From", &preview["from"]),
        ("To", &preview["to"][0]),
        ("Message-ID", &sent["message_id"]),
    ] {
        assert_eq!(mail.headers.get_first_value(name).unwrap(), *expected);
    }
    assert_eq!(preview["envelope_from"], "shop@example.invalid");
    assert_eq!(preview["cc"], json!([]));
    assert_eq!(preview["bcc"], json!([]));
    assert!(mail.headers.get_first_value("Bcc").is_none());
    (preview, bytes)
}

fn wire_file(part: &ParsedMail<'_>, size: usize) -> Value {
    let disposition = part.get_content_disposition();
    let label = match disposition.disposition {
        DispositionType::Inline => "inline",
        DispositionType::Attachment => "attachment",
        other => panic!("unexpected file disposition {other:?}"),
    };
    let cid = part.headers.get_first_value("Content-ID").map(|id| {
        id.strip_prefix('<')
            .unwrap()
            .strip_suffix('>')
            .unwrap()
            .to_owned()
    });
    json!({"filename": disposition.params["filename"], "media_type":part.ctype.mimetype,
        "size_bytes":size, "cid":cid, "disposition":label, "origin":"original"})
}

fn check_mixed(preview: &Value, bytes: &[u8]) {
    let mail = parse_mail(bytes).unwrap();
    assert_eq!(mail.ctype.mimetype, "multipart/mixed");
    let alt = &mail.subparts[0];
    assert_eq!(alt.ctype.mimetype, "multipart/alternative");
    let wire_text = alt.subparts[0].get_body().unwrap();
    let related = &alt.subparts[1];
    assert_eq!(related.ctype.mimetype, "multipart/related");
    let wire_html = related.subparts[0].get_body().unwrap();
    let joined_text = preview["body_text"].as_str().unwrap();
    let joined_html = preview["body_html"].as_str().unwrap();
    assert_eq!(
        (joined_text, joined_html),
        (wire_text.as_str(), wire_html.as_str())
    );
    assert_eq!(
        preview["body_html"]
            .as_str()
            .unwrap()
            .matches("cid:logo")
            .count(),
        2
    );
    let parts = related.subparts[1..].iter().chain(&mail.subparts[1..]);
    let manifest = preview["attachments"].as_array().unwrap();
    let wire_manifest: Vec<_> = parts
        .map(|part| wire_file(part, part.get_body_raw().unwrap().len()))
        .collect();
    assert_eq!(*manifest, wire_manifest);
}

#[tokio::test]
async fn forward_flow_checked_delivery() {
    let alt = group(
        "alternative",
        "alt",
        &["Content-Type: text/plain\r\n\r\nPlain", HTML],
    );
    for body in [HTML, alt.as_str()] {
        for logo in [
            PNG.to_owned(),
            format!("Content-Disposition: inline\r\n{PNG}"),
        ] {
            let fixture = Fixture::new(mixed(&[body, &logo, PDF])).await;
            let (preview, bytes) = checked_delivery(&fixture).await;
            check_mixed(&preview, &bytes);
            assert!(
                preview["body_text"]
                    .as_str()
                    .unwrap()
                    .contains(if body == HTML { "Original" } else { "Plain" })
            );
            assert_eq!(preview["attachments"].as_array().unwrap().len(), 2);
            assert_eq!(preview["attachments"][0]["cid"], "logo");
            let mail = parse_mail(&bytes).unwrap();
            let related = &mail.subparts[0].subparts[1];
            assert_eq!(related.subparts.len(), 2);
            assert_eq!(related.subparts[1].get_body_raw().unwrap(), b"PNG");
            assert_eq!(mail.subparts[1].get_body_raw().unwrap(), b"PDF");
        }
    }
    let html = format!("{HTML}<img src='cid:first'>");
    let first = PNG.replace("logo", "first");
    let fixture = Fixture::new(mixed(&[
        &html,
        PDF,
        &first,
        &PDF.replace("A.pdf", "B.pdf"),
        PNG,
    ]))
    .await;
    let (preview, bytes) = checked_delivery(&fixture).await;
    check_mixed(&preview, &bytes);
    let names: Vec<_> = preview["attachments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["filename"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["first.png", "logo.png", "A.pdf", "B.pdf"]);
}

#[tokio::test]
async fn forward_flow_unsafe_sources_never_sent() {
    let attached = format!("Content-Type: message/rfc822\r\n\r\n{PNG}");
    let nested = group("mixed", "other", &[PNG]);
    let related = group("related", "rel", &[HTML]);
    let orphan = group(
        "related",
        "rel",
        &[HTML, PNG, &PNG.replace("logo", "extra")],
    );
    for source in [
        group(
            "related",
            "rel",
            &[&format!("Content-ID: <logo>\r\n{HTML}"), PNG],
        ),
        group(
            "related",
            "rel",
            &[&format!("Content-ID: logo\r\n{HTML}"), PNG],
        ),
        mixed(&[HTML]),
        mixed(&[HTML, PNG, PNG]),
        mixed(&[HTML, &format!("Content-Disposition: attachment\r\n{PNG}")]),
        mixed(&[HTML, &PNG.replace("image/png", "image/svg+xml")]),
        mixed(&[HTML, &attached]),
        mixed(&[HTML, &nested]),
        mixed(&[&related, PNG]),
        mixed(&[&orphan]),
        mixed(&[&HTML.replace("logo", "%0d%0a"), PNG]),
        mixed(&[
            HTML,
            PNG,
            &format!("Content-Transfer-Encoding: base64\r\n{PDF}!"),
        ]),
        mixed(&[HTML, PNG, PDF]).replace("--outer--", "--missing"),
        mixed(&[PDF; 51]),
    ] {
        let fixture = Fixture::new(source).await;
        assert!(matches!(
            fixture.preview(request()).await.0,
            Err(AppError::InvalidInput(_))
        ));
        let (send, _, smtp) = fixture.send(request()).await;
        assert!(matches!(send, Err(AppError::InvalidInput(_))));
        assert_eq!(smtp.connections, 0);
    }
    let fixture = Fixture::new(mixed(&[HTML, &attached, PNG, PDF])).await;
    let (preview, bytes) = checked_delivery(&fixture).await;
    check_mixed(&preview, &bytes);
    assert_eq!(preview["attachments"][0]["cid"], "logo");
    assert_eq!(preview["attachments"][1]["media_type"], "message/rfc822");
}

#[tokio::test]
async fn forward_flow_stale_and_revoked() {
    let original = mixed(&[HTML, PNG, PDF]);
    let mut fixture = Fixture::new(&original).await;
    let mut args = request();
    args["body_text"] = json!("🐈".repeat(16_400));
    let first = fixture.preview(args.clone()).await.0.unwrap();
    assert!(first["next_cursor"].is_string());
    let mut send = args.clone();
    send["preview_fingerprint"] = first["fingerprint"].clone();
    args["cursor"] = first["next_cursor"].clone();
    fixture.failure = Some(Failure::Login);
    assert!(matches!(
        fixture.preview(args.clone()).await.0,
        Err(AppError::AuthFailed(_))
    ));
    let (result, _, smtp) = fixture.send(send.clone()).await;
    assert!(matches!(result, Err(AppError::AuthFailed(_))));
    assert_eq!(smtp.connections, 0);
    fixture.failure = None;
    for change in ["recipient", "note", "mode", "sender", "file", "source"] {
        let mut page = args.clone();
        match change {
            "recipient" => page["to"] = json!(["other@example.invalid"]),
            "note" => page["body_text"] = json!("short"),
            "mode" => page["include_original_content"] = json!(false),
            "sender" => {
                fixture
                    .config
                    .smtp_accounts
                    .get_mut("default")
                    .unwrap()
                    .from_name = Some("Other".into())
            }
            "file" => fixture.source = original.replace("PDF", "ALT"),
            _ => fixture.source = original.replace("Original", "Edited"),
        }
        let mut approved = page.clone();
        approved.as_object_mut().unwrap().remove("cursor");
        approved["preview_fingerprint"] = send["preview_fingerprint"].clone();
        assert!(
            matches!(fixture.preview(page).await.0, Err(AppError::Conflict(_))),
            "{change}"
        );
        let (result, _, smtp) = fixture.send(approved).await;
        assert!(matches!(result, Err(AppError::Conflict(_))), "{change}");
        assert_eq!(smtp.connections, 0);
        fixture
            .config
            .smtp_accounts
            .get_mut("default")
            .unwrap()
            .from_name = Some("Shop".into());
        fixture.source.clone_from(&original);
    }
    args["cursor"] = json!(format!("v1:{}:9", first["fingerprint"].as_str().unwrap()));
    assert!(matches!(
        fixture.preview(args).await.0,
        Err(AppError::InvalidInput(_))
    ));
}

// Positive control for the no-retry assertion: the fake must observe a
// second attempt even when it never acknowledged the first DATA.
#[tokio::test]
async fn forward_flow_timeout_can_observe_a_second_attempt() {
    let mut fixture = Fixture::new(mixed(&[HTML, PNG])).await;
    fixture.failure = Some(Failure::SmtpTimeout);
    fixture.config.smtp_send_timeout_ms = 500;
    let server = MailImapServer::new(fixture.config.clone(), None);
    let (_, imap, smtp) = fixture
        .run(async {
            for _ in 0..2 {
                let result = server
                    .smtp_forward_message_impl(from_value(request()).unwrap())
                    .await;
                assert!(matches!(result, Err(AppError::Timeout(_))));
            }
        })
        .await;
    assert_eq!((smtp.connections, smtp.submissions.len()), (2, 2));
    assert!(imap.appends.is_empty());
}

#[tokio::test]
async fn forward_flow_transport_failures() {
    let mut fixture = Fixture::new(mixed(&[HTML, PNG, PDF])).await;
    fixture.failure = Some(Failure::OversizedLiteral);
    assert!(matches!(
        fixture.preview(request()).await.0,
        Err(AppError::Internal(_))
    ));
    let (result, _, smtp) = fixture.send(request()).await;
    assert!(matches!(result, Err(AppError::Internal(_))));
    assert_eq!(smtp.connections, 0);
    fixture.failure = Some(Failure::Append);
    let (result, imap, smtp) = fixture.send(request()).await;
    assert_eq!(result.unwrap()["saved_to_sent"], false);
    assert_eq!(
        (smtp.connections, smtp.submissions.len(), imap.appends.len()),
        (1, 1, 1)
    );
    fixture.failure = Some(Failure::SmtpTimeout);
    fixture.config.smtp_send_timeout_ms = 500;
    let (result, _, smtp) = fixture.send(request()).await;
    assert!(matches!(result, Err(AppError::Timeout(_))));
    assert_eq!((smtp.connections, smtp.submissions.len()), (1, 1));
}

#[tokio::test]
async fn forward_contract_reassembly() {
    let plain = format!(
        "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{}",
        "🌍".repeat(17000)
    );
    let html = format!(
        "Content-Transfer-Encoding: 8bit\r\n{HTML}{}",
        "🍀".repeat(18000)
    );
    let alt = group("alternative", "alt", &[&plain, &html]);
    let image = format!("{PNG}{}", "x".repeat(1_000_000));
    let files: Vec<_> = (0..11)
        .map(|n| PDF.replace("A.pdf", &format!("{n}.pdf")))
        .collect();
    let mut parts = vec![alt.as_str(), image.as_str()];
    parts.extend(files.iter().map(String::as_str));
    let fixture = Fixture::new(mixed(&parts)).await;
    assert!(fixture.source.len() > 1_000_000);
    let (preview, bytes) = checked_delivery(&fixture).await;
    check_mixed(&preview, &bytes);
    assert_eq!(preview["attachments"].as_array().unwrap().len(), 12);
    assert_eq!(preview["attachments"][11]["filename"], "10.pdf");
    assert_eq!(
        preview["body_text"].as_str().unwrap().matches('🌍').count(),
        17000
    );
    assert_eq!(
        preview["body_html"].as_str().unwrap().matches('🍀').count(),
        18000
    );
}

#[tokio::test]
async fn forward_contract_large_attachment() {
    const LIMIT: usize = 25 * 1_048_576;
    let mut fixture = Fixture::new(mixed(&[
        "Content-Type: text/plain\r\n\r\nOriginal",
        &PDF.replace("PDF", &"X".repeat(LIMIT)),
    ]))
    .await;
    {
        let (preview, bytes) = checked_delivery(&fixture).await;
        assert_eq!(preview["attachments"][0]["size_bytes"], LIMIT);
        let mail = parse_mail(&bytes).unwrap();
        assert_eq!(mail.subparts[0].get_body().unwrap(), preview["body_text"]);
        let data = mail.subparts[1].get_body_raw().unwrap();
        assert!(preview["body_html"].is_null());
        assert_eq!(mail.subparts.len(), 2);
        assert_eq!(
            preview["attachments"],
            json!([wire_file(&mail.subparts[1], data.len())])
        );
        assert_eq!(data.len(), LIMIT);
        assert!(data.iter().all(|b| *b == b'X'));
    }
    fixture
        .source
        .insert(fixture.source.find("XXXXX").unwrap(), 'X');
    assert!(matches!(
        fixture.preview(request()).await.0,
        Err(AppError::InvalidInput(_))
    ));
    let (send, _, smtp) = fixture.send(request()).await;
    assert!(matches!(send, Err(AppError::InvalidInput(_))));
    assert_eq!(smtp.connections, 0);
}

#[cfg(not(mail_identity))]
#[test]
fn forward_unknown_identity_key() {
    for value in [
        Value::Null,
        json!(""),
        json!("   "),
        json!("unknown@example.invalid"),
    ] {
        let mut args = request();
        args["from_email"] = value;
        let send = from_value::<SmtpForwardMessageInput>(args.clone()).unwrap_err();
        let preview = from_value::<SmtpPreviewForwardInput>(args).unwrap_err();
        for error in [send, preview] {
            assert!(error.to_string().contains("from_email"));
            assert!(!error.to_string().contains("unknown@example.invalid"));
        }
    }
    for name in ["smtp_forward_message", "smtp_preview_forward"] {
        let tool = MailImapServer::tool_router()
            .list_all()
            .into_iter()
            .find(|t| t.name == name)
            .unwrap();
        assert!(tool.input_schema["properties"].get("from_email").is_none());
    }
}

#[tokio::test]
async fn forward_location_orphan() {
    for media in ["image/png", "image/png; name=orphan.png"] {
        let orphan = format!("Content-Type: {media}\r\nContent-Location: logo.png\r\n\r\norphan");
        let source = group("related", "rel", &[HTML, PNG, &orphan]);
        let fixture = Fixture::new(source).await;
        assert!(matches!(
            fixture.preview(request()).await.0,
            Err(AppError::InvalidInput(_))
        ));
        let (result, imap, smtp) = fixture.send(request()).await;
        assert!(matches!(result, Err(AppError::InvalidInput(_))));
        assert_eq!((imap.appends.len(), smtp.connections), (0, 0));
    }
}

#[cfg(mail_identity)]
#[tokio::test]
async fn forward_chosen_sender_both_stages() {
    let selected = "Notes@other.invalid";
    let mut fixture = Fixture::new(mixed(&[HTML, PNG, PDF])).await;
    fixture
        .config
        .smtp_accounts
        .get_mut("default")
        .unwrap()
        .from_addresses = Some(vec![selected.into()]);
    for name in ["smtp_forward_message", "smtp_preview_forward"] {
        let tool = MailImapServer::tool_router()
            .list_all()
            .into_iter()
            .find(|t| t.name == name)
            .unwrap();
        assert!(tool.input_schema["properties"]["from_email"]["description"].is_string());
    }
    for complete in [false, true] {
        let mut args = request();
        args["include_original_content"] = json!(complete);
        args["from_email"] = json!("NOTES@other.invalid");
        let page = fixture.preview(args.clone()).await.0.unwrap();
        args["preview_fingerprint"] = page["fingerprint"].clone();
        let (result, imap, smtp) = fixture.send(args).await;
        result.unwrap();
        assert_eq!(smtp.submissions, imap.appends);
        let mail = parse_mail(&smtp.submissions[0]).unwrap();
        let from = mail.headers.get_first_value("From").unwrap();
        let rendered_from = from
            .parse::<lettre::message::Mailbox>()
            .unwrap()
            .email
            .to_string();
        assert_eq!(selected, rendered_from);
        assert_eq!(from, "Shop <Notes@other.invalid>");
        assert_eq!(smtp.envelope[0], "MAIL FROM:<Notes@other.invalid>");
        assert!(
            mail.headers
                .get_first_value("Message-ID")
                .unwrap()
                .ends_with("@other.invalid>")
        );
        assert_eq!(page["from"], from);
        assert_eq!(page["envelope_from"], selected);
    }
}

#[tokio::test]
async fn forward_display_name_invalidates_approval() {
    let mut fixture = Fixture::new(mixed(&[HTML, PNG, PDF])).await;
    let mut args = request();
    #[cfg(mail_identity)]
    {
        fixture
            .config
            .smtp_accounts
            .get_mut("default")
            .unwrap()
            .from_addresses = Some(vec!["shop@example.invalid".into()]);
        args["from_email"] = json!("SHOP@example.invalid");
    }
    let page = fixture.preview(args.clone()).await.0.unwrap();
    fixture
        .config
        .smtp_accounts
        .get_mut("default")
        .unwrap()
        .from_name = Some("Desk".into());
    #[cfg(mail_identity)]
    {
        args["from_email"] = json!("shop@example.invalid");
    }
    args["preview_fingerprint"] = page["fingerprint"].clone();
    let (result, imap, smtp) = fixture.send(args).await;
    assert!(matches!(result, Err(AppError::Conflict(_))));
    assert_eq!((imap.appends.len(), smtp.connections), (0, 0));
}

#[cfg(mail_identity)]
#[tokio::test]
async fn forward_reauthorizes_selection_before_source_access() {
    let mut fixture = Fixture::new(mixed(&[HTML, PNG, PDF])).await;
    let mut args = request();
    args["from_email"] = json!("unlisted@example.invalid");
    let (preview, before) = fixture.preview(args.clone()).await;
    let (send, imap, smtp) = fixture.send(args.clone()).await;
    assert!(matches!(preview, Err(AppError::InvalidInput(_))));
    assert!(matches!(send, Err(AppError::InvalidInput(_))));
    assert_eq!(
        (before.connections, imap.connections, smtp.connections),
        (0, 0, 0)
    );
    args["from_email"] = Value::Null;
    assert_eq!(
        fixture.preview(args.clone()).await.0.unwrap()["envelope_from"],
        "shop@example.invalid"
    );

    fixture
        .config
        .smtp_accounts
        .get_mut("default")
        .unwrap()
        .from_addresses = Some(vec!["Notes@other.invalid".into()]);
    for value in [
        None,
        Some(Value::Null),
        Some(json!("")),
        Some(json!("  ")),
        Some(json!("shop@example.invalid")),
        Some(json!("unlisted@example.invalid")),
    ] {
        let mut args = request();
        if let Some(value) = value {
            args["from_email"] = value;
        }
        let (preview, before) = fixture.preview(args.clone()).await;
        let (send, imap, smtp) = fixture.send(args.clone()).await;
        assert!(matches!(preview, Err(AppError::InvalidInput(_))));
        assert!(matches!(send, Err(AppError::InvalidInput(_))));
        assert_eq!(
            (before.connections, imap.connections, smtp.connections),
            (0, 0, 0)
        );
    }
    args["from_email"] = json!("notes@other.invalid");
    args["body_text"] = json!("a".repeat(16_385));
    let first = fixture.preview(args.clone()).await.0.unwrap();
    assert!(first["next_cursor"].is_string());
    let mut next = args.clone();
    next["cursor"] = first["next_cursor"].clone();
    let second = fixture.preview(next.clone()).await.0.unwrap();
    assert_eq!(second["from"], "Shop <Notes@other.invalid>");
    assert_eq!(second["envelope_from"], "Notes@other.invalid");
    assert_eq!(second["fingerprint"], first["fingerprint"]);
    fixture
        .config
        .smtp_accounts
        .get_mut("default")
        .unwrap()
        .from_addresses = Some(vec!["shop@example.invalid".into()]);
    let (preview, before) = fixture.preview(next).await;
    args["preview_fingerprint"] = first["fingerprint"].clone();
    let (send, imap, smtp) = fixture.send(args).await;
    assert!(matches!(preview, Err(AppError::InvalidInput(_))));
    assert!(matches!(send, Err(AppError::InvalidInput(_))));
    assert_eq!(
        (before.connections, imap.connections, smtp.connections),
        (0, 0, 0)
    );
}

#[tokio::test]
async fn forward_attached_mail_survives_transfer_encoding() {
    let original_eml = b"Subject: Attached\r\nContent-Type: text/plain\r\n\r\nprivate text\r\n\r\n";
    let file = format!(
        "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n{}",
        quoted_printable::encode_binary_to_str(original_eml)
    );
    let fixture = Fixture::new(mixed(&[HTML, PNG, &file])).await;
    let (page, sent) = checked_delivery(&fixture).await;
    assert!(!page["body_text"].as_str().unwrap().contains("private text"));
    assert_eq!(page["attachments"][1]["size_bytes"], original_eml.len());
    let mail = parse_mail(&sent).unwrap();
    let attached_eml = mail.subparts[1].get_body_raw().unwrap();
    assert_eq!(attached_eml, original_eml);
}

#[tokio::test]
async fn forward_sender_precedes_source_validation() {
    let mut fixture = Fixture::new(HTML).await;
    fixture.config.accounts.clear();
    let smtp = fixture.config.smtp_accounts.get_mut("default").unwrap();
    #[cfg(mail_identity)]
    {
        smtp.from_addresses = Some(vec!["shop@example.invalid".into()]);
    }
    #[cfg(not(mail_identity))]
    {
        smtp.from_email = Some("invalid".into());
    }

    for id in [SOURCE, "imap:other:INBOX:7:42"] {
        let mut args = request();
        args["message_id"] = json!(id);
        let (preview, before) = fixture.preview(args.clone()).await;
        let (send, imap, smtp) = fixture.send(args).await;
        for result in [preview, send] {
            let error = result.unwrap_err();
            #[cfg(mail_identity)]
            let expected = "from_email";
            #[cfg(not(mail_identity))]
            let expected = "sender";
            assert!(
                matches!(&error, AppError::InvalidInput(message) if message.contains(expected)),
                "{error}"
            );
        }
        assert_eq!(
            (before.connections, imap.connections, smtp.connections),
            (0, 0, 0)
        );
    }
}

#[tokio::test]
async fn forward_legacy_never_quotes_multipart_attachments() {
    let attachment = format!(
        "Content-Disposition: attachment\r\n{}",
        group(
            "mixed",
            "nested",
            &["Content-Type: text/plain\r\n\r\nPRIVATE_ATTACHMENT"]
        )
    );
    let fixture = Fixture::new(mixed(&[
        &attachment,
        "Content-Type: text/plain\r\n\r\nPublic body",
    ]))
    .await;
    for omitted in [true, false] {
        let mut args = request();
        if omitted {
            args.as_object_mut()
                .unwrap()
                .remove("include_original_content");
        } else {
            args["include_original_content"] = json!(false);
        }
        let page = fixture.preview(args.clone()).await.0.unwrap();
        args["preview_fingerprint"] = page["fingerprint"].clone();
        let (result, imap, smtp) = fixture.send(args).await;
        assert_eq!(result.unwrap()["saved_to_sent"], true);
        assert_eq!(smtp.submissions.len(), 1);
        assert_eq!(imap.appends, smtp.submissions);
        let bytes = &smtp.submissions[0];
        let message = parse_mail(bytes).unwrap();
        assert_eq!(message.ctype.mimetype, "multipart/alternative");
        assert_eq!(message.subparts.len(), 1);
        assert_eq!(message.subparts[0].ctype.mimetype, "text/plain");
        assert_eq!(page["attachments"], json!([]));
        let wire_text = message.subparts[0].get_body().unwrap();
        let preview_text = page["body_text"].as_str().unwrap();
        assert_eq!(
            (
                preview_text.contains("PRIVATE_ATTACHMENT"),
                wire_text.contains("PRIVATE_ATTACHMENT")
            ),
            (false, false)
        );
        assert!(
            !bytes
                .windows(b"PRIVATE_ATTACHMENT".len())
                .any(|window| window == b"PRIVATE_ATTACHMENT")
        );
        assert!(preview_text.ends_with("Public body"));
        assert!(wire_text.trim_end().ends_with("Public body"));
    }
}
