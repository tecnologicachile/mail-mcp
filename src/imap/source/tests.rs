// Exercise the real async-imap parser over loopback as well as deterministic
// transport splits. All responses, including errors and credentials, are synthetic.
use std::io::ErrorKind;
use std::task::{Context, Poll};
use std::time::Duration;

use secrecy::SecretString;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, ReadBuf, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use super::{FetchGuard, PartialFetch, ReadResult, Section, access_error, read_source};
use crate::config::{AccountConfig, AuthMethod};
use crate::errors::{AppError, AppResult};
use crate::imap::tests::minimal_test_config;
use crate::message_id::MessageId;

const LIMIT: usize = 40 * 1024 * 1024;
const HEADERS: &[u8] =
    b"Reply-To: a@example.net\r\nReply-To: b@example.net\r\nBcc:\r\nX-Extra: abc\r\n\r\n";
const SECTIONS: &[Section] = &[
    Section::Headers,
    #[cfg(any(mail_reply, mail_forward, mail_draft_reply))]
    Section::Body,
];

#[derive(Clone, Copy)]
enum Script<'a> {
    // Literal chunks followed by quoted chunks starting at the given index.
    Chunks(&'a [&'a [u8]], usize),
    Size(usize, bool),
    Short,
    GreenMail,
    Headers,
    Wire(&'a str),
    Responses(&'a [(usize, &'a str)]),
    // Wait for the reader to drop the socket instead of supplying a payload.
    Prefix(&'a str),
    Timeout(&'a str),
    Search(&'a str),
    Id(&'a str),
    LateId,
    LoginDenied,
    Greeting(&'a str),
    Capability(&'a str),
    Examine(&'a str),
    QuotedMailbox,
    Stale,
}

fn account(port: u16) -> AccountConfig {
    AccountConfig {
        account_id: "demo".into(),
        host: "127.0.0.1".into(),
        port,
        secure: false,
        user: "reader@example.net".into(),
        pass: Some(SecretString::new("fixture".into())),
        auth_method: AuthMethod::Password,
    }
}

async fn run(section: Section, script: Script<'_>) -> (AppResult<ReadResult>, Vec<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let account = account(listener.local_addr().unwrap().port());
    let mut config = minimal_test_config();
    config.socket_timeout_ms = if matches!(script, Script::Timeout(_)) {
        100
    } else {
        5_000
    };
    let mut id = MessageId::parse("imap:demo:INBOX:7:42").unwrap();
    if matches!(script, Script::QuotedMailbox) {
        id.mailbox = r#"Projects: "early" \ later"#.into();
    }
    let server = async {
        let (socket, _) = listener.accept().await.unwrap();
        serve(socket, section, script).await
    };
    tokio::join!(read_source(&config, &account, None, &id, section), server)
}

async fn command(stream: &mut BufReader<TcpStream>, expected: &str) -> String {
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    let (tag, query) = line.split_once(' ').unwrap();
    assert_eq!(query, format!("{expected}\r\n"));
    tag.to_owned()
}

async fn write(stream: &mut BufReader<TcpStream>, text: &str) {
    stream.write_all(text.as_bytes()).await.unwrap();
}

async fn disconnected(stream: &mut BufReader<TcpStream>) {
    assert_eq!(
        stream.read(&mut [0]).await.unwrap(),
        0,
        "unexpected command"
    );
}

async fn serve(socket: TcpStream, section: Section, script: Script<'_>) -> Vec<String> {
    socket.set_nodelay(true).unwrap();
    let mut stream = BufReader::new(socket);
    if let Script::Greeting(wire) = script {
        write(&mut stream, wire).await;
        disconnected(&mut stream).await;
        return vec![];
    }
    write(&mut stream, "* OK ready\r\n").await;
    let tag = command(&mut stream, "LOGIN \"reader@example.net\" \"fixture\"").await;
    if matches!(script, Script::LoginDenied) {
        write(&mut stream, &format!("{tag} NO private folder fixture\r\n")).await;
        return vec![];
    }
    write(&mut stream, &format!("{tag} OK logged in\r\n")).await;
    let tag = command(&mut stream, "CAPABILITY").await;
    if let Script::Capability(wire) = script {
        write(&mut stream, &wire.replace("$tag", &tag)).await;
        disconnected(&mut stream).await;
        return vec![];
    }
    let handshake = match script {
        Script::LateId => Script::Id("* ID NIL\r\n$tag OK done\r\n"),
        _ => script,
    };
    if let Script::Id(wire) = handshake {
        write(
            &mut stream,
            &format!("* CAPABILITY IMAP4rev1 ID\r\n{tag} OK ready\r\n"),
        )
        .await;
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let (tag, query) = line.split_once(' ').unwrap();
        assert!(query.starts_with("ID ("));
        write(&mut stream, &wire.replace("$tag", tag)).await;
        if !wire.ends_with("OK done\r\n") {
            disconnected(&mut stream).await;
            return vec![];
        }
    } else {
        write(
            &mut stream,
            &format!("* CAPABILITY IMAP4rev1\r\n{tag} OK ready\r\n"),
        )
        .await;
    }
    let examine = if matches!(script, Script::QuotedMailbox) {
        r#"EXAMINE "Projects: \"early\" \\ later""#
    } else {
        "EXAMINE \"INBOX\""
    };
    let tag = command(&mut stream, examine).await;
    if let Script::Examine(wire) = script {
        write(&mut stream, &wire.replace("$tag", &tag)).await;
        disconnected(&mut stream).await;
        return vec![];
    }
    let validity = if matches!(script, Script::Stale) {
        8
    } else {
        7
    };
    write(
        &mut stream,
        &format!("* OK [UIDVALIDITY {validity}] valid\r\n{tag} OK ready\r\n"),
    )
    .await;
    if matches!(script, Script::Stale) {
        disconnected(&mut stream).await;
        return vec![];
    }

    let fields = if section == Section::Headers {
        "HEADER"
    } else {
        ""
    };
    let mut trace = Vec::new();
    let mut offset = 0;
    let mut step = 0;
    loop {
        let count = (LIMIT - offset).clamp(1, 65_536);
        let query = format!("UID FETCH 42 (UID BODY.PEEK[{fields}]<{offset}.{count}>)");
        let tag = command(&mut stream, &query).await;
        trace.push(query);
        let mut size = "";
        let mut space = " ";
        let mut quoted = false;
        let allocated;
        let bytes: &[u8] = match script {
            Script::Chunks(parts, first_quote) => {
                quoted = step >= first_quote;
                parts[step]
            }
            Script::Size(total, quote_probe) => {
                quoted = quote_probe && offset == LIMIT;
                allocated = vec![b'x'; count.min(total - offset)];
                &allocated
            }
            Script::Short => {
                size = "RFC822.SIZE 1 ";
                allocated = vec![b'x'; 8192.min(1_048_577 - offset)];
                &allocated
            }
            Script::Headers => {
                size = "RFC822.SIZE 41943041 ";
                &HEADERS[offset..(offset + 23).min(HEADERS.len())]
            }
            Script::GreenMail => {
                space = "";
                if offset == 0 { b"xxxxxxx" } else { b"" }
            }
            Script::Id(_) | Script::QuotedMailbox => b"",
            Script::LateId => {
                write(&mut stream, &format!("* ID (\"name\" {{3}}\r\nabc)\r\n* 1 FETCH (UID 42 BODY[{fields}]<0> {{0}}\r\n)\r\n{tag} OK done\r\n")).await;
                break;
            }
            Script::Responses(responses) => {
                let (len, wire) = responses[step];
                write(
                    &mut stream,
                    &wire.replace("$tag", &tag).replace("$fields", fields),
                )
                .await;
                if step + 1 == responses.len() {
                    break;
                }
                step += 1;
                offset += len;
                continue;
            }
            Script::Wire(wire) | Script::Prefix(wire) | Script::Timeout(wire) => {
                let wire = wire.replace("$tag", &tag).replace("$fields", fields);
                for part in wire.split('|') {
                    write(&mut stream, part).await;
                    tokio::task::yield_now().await;
                }
                if matches!(script, Script::Wire(_)) {
                    stream.shutdown().await.unwrap();
                }
                break;
            }
            Script::Search(search) => {
                write(&mut stream, &format!("{tag} OK done\r\n")).await;
                let tag = command(&mut stream, "UID SEARCH UID 42").await;
                write(&mut stream, &search.replace("$tag", &tag)).await;
                break;
            }
            Script::LoginDenied
            | Script::Stale
            | Script::Examine(_)
            | Script::Greeting(_)
            | Script::Capability(_) => unreachable!(),
        };
        let mut reply =
            format!("* 1 FETCH ({size}UID 42 BODY[{fields}]<{offset}>{space}").into_bytes();
        if quoted {
            reply.push(b'"');
            for &byte in bytes {
                if matches!(byte, b'"' | b'\\') {
                    reply.push(b'\\');
                }
                reply.push(byte);
            }
            reply.push(b'"');
        } else {
            reply.extend_from_slice(format!("{{{}}}\r\n", bytes.len()).as_bytes());
            reply.extend_from_slice(bytes);
        }
        reply.extend_from_slice(format!(")\r\n{tag} OK done\r\n").as_bytes());
        stream.write_all(&reply).await.unwrap();
        offset += bytes.len();
        step += 1;
        if bytes.is_empty() || offset > LIMIT {
            break;
        }
    }
    if matches!(script, Script::Prefix(_)) {
        // Closing while excess bytes are still queued can produce RST.
        match stream.read(&mut [0]).await {
            Ok(0) => {}
            Err(error) if error.kind() == ErrorKind::ConnectionReset => {}
            other => panic!("expected disconnect, got {other:?}"),
        }
    } else {
        disconnected(&mut stream).await;
    }
    trace
}

fn complete(result: AppResult<ReadResult>) -> Vec<u8> {
    let ReadResult::Complete(bytes) = result.unwrap() else {
        panic!("unexpected size limit")
    };
    bytes
}

fn range(command: &str) -> (usize, usize) {
    let (_, range) = command.strip_suffix(">)").unwrap().split_once('<').unwrap();
    let (start, count) = range.split_once('.').unwrap();
    (start.parse().unwrap(), count.parse().unwrap())
}

#[tokio::test]
async fn headers_probe_cap() {
    for total in [LIMIT, LIMIT + 1] {
        let (result, commands) = run(Section::Headers, Script::Size(total, false)).await;
        let trace = commands.join("");
        assert!(!trace.contains("HEADER.FIELDS"));
        assert!(!trace.contains("BODY.PEEK[]"));
        assert!(trace.contains("BODY.PEEK[HEADER]<0.65536>"));
        let probe = range(commands.last().unwrap());
        assert_eq!(probe, (40 * 1024 * 1024, 1));
        if total == LIMIT {
            let raw = complete(result);
            assert_eq!(raw.len(), LIMIT);
            assert!(raw.capacity() <= LIMIT);
        } else {
            assert_eq!(result.unwrap(), ReadResult::TooLarge);
        }
    }
}

#[tokio::test]
async fn reply_source_headers() {
    let (result, commands) = run(Section::Headers, Script::Headers).await;
    assert_eq!(complete(result), HEADERS);
    assert!(commands.iter().all(|c| c.contains("BODY.PEEK[HEADER]")));
    for wire in [
        "* 1 FETCH (UID 43 BODY[HEADER]<0> {0}\r\n)\r\n$tag OK done\r\n",
        "* 1 FETCH (UID 42 BODY[HEADER.FIELDS (FROM)]<0> \"\")\r\n$tag OK done\r\n",
        "* 1 FETCH (UID 42 BODY[HEADER.FIELDS.NOT (BCC)]<0> {0}\r\n)\r\n$tag OK done\r\n",
        "* 1 FETCH (UID 42 BODY[]<0> {0}\r\n)\r\n$tag OK done\r\n",
    ] {
        assert!(matches!(
            run(Section::Headers, Script::Wire(wire)).await.0,
            Err(AppError::Internal(_))
        ));
    }
}

#[tokio::test]
async fn quoted_split_and_tagged_same_read() {
    for &section in SECTIONS {
        let (result, commands) = run(section, Script::Chunks(&[b"a\\b", b"\"c", b""], 0)).await;
        assert_eq!(complete(result), b"a\\b\"c");
        let offsets: Vec<_> = commands.iter().map(|cmd| range(cmd).0).collect();
        assert_eq!(offsets, [0, 3, 5]);
        for (first, second, decoded) in [
            ("\"a\\", "\\b\"", b"a\\b".as_slice()),
            ("\"\\", "\"c\"", b"\"c"),
            ("\"", "\"", b""),
        ] {
            let mut guard = armed(section, 0, 3);
            let prefix = format!("* 1 FETCH (BODY[{}]<0> {first}", section.fields());
            let end = format!("{second} UID 42)\r\n");
            let packet = format!("{end}A1 OK <id> \"done\" {{99}}\r\n");
            assert_eq!(guard.feed(prefix.as_bytes()).unwrap(), prefix.len());
            assert_eq!(guard.feed(packet.as_bytes()).unwrap(), end.len());
            assert_eq!(guard.captured(), Some(decoded));
        }
    }
}

#[tokio::test]
async fn reply_source_quoted_strings() {
    for &section in SECTIONS {
        let (result, commands) = run(section, Script::Chunks(&[b"a{b\"\\c!", b""], 0)).await;
        assert_eq!(complete(result), b"a{b\"\\c!");
        assert_eq!(commands.len(), 2);
        assert!(commands[1].contains("<7.65536>"));
    }
}

#[tokio::test]
async fn reply02_status_text_is_not_a_body() {
    for &section in SECTIONS {
        for wire in [
            "* 1 FETCH (UID 42 BODY[$fields]<0> {0}\r\n)\r\n$tag OK <id> \"done\"\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> \"\")\r\n$tag OK done {info}\r\n",
            "* OK diagnostic about BODY[] {123}\r\n* 1 FETCH (UID 42 BODY[$fields]<0> \"\")\r\n$tag OK done\r\n",
            "* OK <id> \"notice\" {info}\r\n* 1 FETCH (UID 42 BODY[$fields]<0> \"\")\r\n$tag OK done\r\n",
            "* 1 FETCH (body[$fields]<0> {0}\r\n UID 42)\r\n$tag OK done {123456789}\r\n",
            "* 1 FETCH (BODY[$fields]<0> \"\" UID 42)\r\n$tag OK done > \"fine\"\r\n",
        ] {
            assert_eq!(complete(run(section, Script::Wire(wire)).await.0), b"");
        }
    }
}

#[tokio::test]
async fn reply02_protocol() {
    for &section in SECTIONS {
        for wire in [
            "* 1 FETCH (UID 42 BODY[$fields]<0> NIL)\r\n$tag OK done\r\n",
            "* 1 FETCH (UID 43 BODY[$fields]<0> \"\")\r\n$tag OK done\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<1> \"\")\r\n$tag OK done\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> \"\")\r\n$tag NO denied\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> \"\")\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> \"unfinished)\r\n$tag OK done\r\n",
            "* 1 FETCH (UID 43 FLAGS () BODY[$fields]<0> {0}\r\n)\r\n$tag OK done\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<1> {0}\r\n)\r\n$tag OK done\r\n",
            "* 1 FETCH (UID 42 BODY[TEXT]<0> {0}\r\n)\r\n$tag OK done\r\n",
            "* 1 FETCH (UID 42 BODY[$fields] {0}\r\n)\r\n$tag OK done\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> {65537}\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> {2}\r\na",
            "* 1 FETCH (UID 42 BODY[$fields]<0> {0}\r\n)\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> {0}\r\n)\r\n$tag NO synthetic diagnostic\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> {0}\r\n)\r\n$tag BAD synthetic diagnostic\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> {0}\r\n)\r\nwrong OK done\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> {0}\r\n BODY[$fields]<0> {0}\r\n)\r\n$tag OK done\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> {0}\r\n BODY[$fields]<0> {1}\r\nx)\r\n$tag OK done\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> \"\")\r\n* 2 FETCH (UID 42 BODY[$fields]<0> \"\")\r\n$tag OK done\r\n",
            "* 1 FETCH (BODY[$fields]<0> \"\")\r\n$tag OK done\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> \"\" UID 42)\r\n$tag OK done\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> \"\")\r\n* BYE synthetic diagnostic\r\n$tag OK done\r\n",
            "* PREAUTH invalid\r\n* 1 FETCH (UID 42 BODY[$fields]<0> \"\")\r\n$tag OK done\r\n",
        ] {
            let error = run(section, Script::Wire(wire)).await.0.unwrap_err();
            assert!(matches!(error, AppError::Internal(_)), "{wire:?}: {error}");
            assert!(!error.to_string().contains("synthetic diagnostic"));
        }
    }
}

#[tokio::test]
async fn reply02_rejects_before_payload() {
    for &section in SECTIONS {
        for prefix in [
            "* 1 FETCH (UID 42 BODY[$fields]<0> {99999999}\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> {65|537}\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<1> {9}\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<1> \"",
            "* 1 FETCH (UID 42 BODY[TEXT]<0> {1}\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> {+1}\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> {99999999999}\r\n",
            &"x".repeat(65537),
        ] {
            let (result, trace) =
                timeout(Duration::from_secs(2), run(section, Script::Prefix(prefix)))
                    .await
                    .unwrap();
            assert!(matches!(result, Err(AppError::Internal(_))), "{prefix:?}");
            assert_eq!(trace.len(), 1);
            assert!(!trace[0].contains("BODY[]") && !trace[0].contains("SIZE"));
        }
    }
}

#[tokio::test]
async fn reply02_timeout() {
    for &section in SECTIONS {
        for prefix in ["", "* 1 FETCH (UID 42 BODY[$fields]<0> {8}\r\na"] {
            assert!(matches!(
                run(section, Script::Timeout(prefix)).await.0,
                Err(AppError::Timeout(_))
            ));
        }
    }
}

#[tokio::test]
async fn reply02_missing_uid() {
    for &section in SECTIONS {
        assert!(matches!(
            run(section, Script::Search("* SEARCH\r\n$tag OK done\r\n"))
                .await
                .0,
            Err(AppError::NotFound(_))
        ));
        for wire in [
            "* SEARCH 42\r\n$tag OK done\r\n",
            "* SEARCH 43\r\n$tag OK done\r\n",
            "* SEARCH\r\n$tag NO failed\r\n",
            "* SEARCH\r\n* SEARCH\r\n$tag OK done\r\n",
            "$tag OK done\r\n",
        ] {
            assert!(matches!(
                run(section, Script::Search(wire)).await.0,
                Err(AppError::Internal(_))
            ));
        }
    }
}

#[tokio::test]
async fn forward_read_errors_are_never_eof() {
    for &section in SECTIONS {
        let (stale, trace) = run(section, Script::Stale).await;
        assert!(matches!(stale, Err(AppError::Conflict(_))));
        assert!(trace.is_empty());
        for update in ["MODSEQ (123)", "UID 42", "UID 42 FLAGS () RFC822.SIZE 3"] {
            let wire = format!(
                "* 1 FETCH ({update})\r\n* 1 FETCH (UID 42 BODY[$fields]<0> {{0}}\r\n)\r\n$tag OK done\r\n"
            );
            assert!(matches!(
                run(section, Script::Wire(&wire)).await.0,
                Err(AppError::Internal(_))
            ));
        }
        for wire in [
            "* OK [UIDVALIDITY 8] changed\r\n$tag OK done\r\n",
            "* 1 FETCH (UID 42 BODY[$fields]<0> \"\")\r\n$tag OK [UIDVALIDITY 8] changed\r\n",
        ] {
            assert!(matches!(
                run(section, Script::Wire(wire)).await.0,
                Err(AppError::Conflict(_))
            ));
        }
    }
}

#[tokio::test]
async fn reply02_source_errors_do_not_echo_server_details() {
    let secret = "private folder";
    for error in [
        AppError::NotFound(secret.into()),
        AppError::AuthFailed(secret.into()),
        AppError::Conflict(secret.into()),
        AppError::Timeout(secret.into()),
        AppError::InvalidInput(secret.into()),
        AppError::Internal(secret.into()),
    ] {
        let kind = std::mem::discriminant(&error);
        let safe = access_error(error);
        assert_eq!(std::mem::discriminant(&safe), kind);
        assert!(!safe.to_string().contains(secret));
    }
    let error = run(Section::Headers, Script::LoginDenied)
        .await
        .0
        .unwrap_err();
    assert!(matches!(error, AppError::AuthFailed(_)));
    assert!(!error.to_string().contains(secret));
    assert!(!error.to_string().contains("fixture"));
}

#[tokio::test]
async fn invalid_id_is_rejected_before_connecting() {
    for raw in [
        "imap:other:INBOX:7:42",
        "imap:demo:INBOX:0:42",
        "imap:demo:INBOX:7:0",
        "imap:demo:INBOX\r\n:7:42",
    ] {
        let id = MessageId::parse(raw).unwrap();
        let result = read_source(
            &minimal_test_config(),
            &account(0),
            None,
            &id,
            Section::Headers,
        )
        .await;
        assert!(matches!(result, Err(AppError::InvalidInput(_))));
    }
}

#[tokio::test]
async fn forward_read_allows_bounded_id_literals_only_during_negotiation() {
    let id = "* ID ({4}\r\nname {5}\r\na\r\nbc \"os\" {3}\r\nabc)\r\n$tag OK done\r\n";
    for &section in SECTIONS {
        let (result, trace) = run(section, Script::Id(id)).await;
        assert!(complete(result).is_empty());
        assert_eq!(trace.len(), 1);
        for script in [
            Script::LateId,
            Script::Id("* ID (\"name\" {999999999}\r\n"),
            Script::Id("* ID NIL\r\n$tag NO synthetic diagnostic\r\n"),
            Script::Wire(
                "* ID (\"name\" {3}\r\nabc)\r\n* 1 FETCH (UID 42 BODY[$fields]<0> {0}\r\n)\r\n$tag OK done\r\n",
            ),
        ] {
            assert!(matches!(
                run(section, script).await.0,
                Err(AppError::Internal(_))
            ));
        }
    }
}

fn armed(section: Section, origin: usize, count: usize) -> FetchGuard {
    let mut guard = FetchGuard::default();
    guard.fetch(PartialFetch {
        uid: 42,
        section,
        origin,
        count,
    });
    guard
}

fn rejected(mut guard: FetchGuard, mut input: &[u8]) {
    let mut forwarded = [0; 128];
    let mut buf = ReadBuf::new(&mut forwarded);
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    let error = guard.poll_read(&mut input, &mut cx, &mut buf);
    assert!(matches!(error, Poll::Ready(Err(e)) if e.kind() == ErrorKind::InvalidData));
    assert!(buf.filled().is_empty());
}

#[test]
fn forward_read_id_budget_covers_the_whole_response() {
    let mut guard = FetchGuard::default();
    guard.negotiating_id(true);
    let mut metadata = b"* ID (\"name\" {32768}\r\n".to_vec();
    metadata.resize(metadata.len() + 32768, b'a');
    metadata.extend_from_slice(b" \"version\" {32768}\r\n");
    rejected(guard, &metadata);
    rejected(FetchGuard::default(), b"* ID (\"name\" {3}\r\n");
    let mut guard = FetchGuard::default();
    guard.negotiating_id(true);
    rejected(guard, b"* 1 FETCH (BODY[]<0> {3}\r\n");
}

#[tokio::test]
async fn forward_read_split_marker() {
    for &section in SECTIONS {
        let marker = format!(
            "* 1 FETCH (UID 42 BODY[{}]<0> {{65537}}\r\n",
            section.fields()
        );
        for split in 1..marker.len() {
            let mut guard = armed(section, 0, 65536);
            let (reader, mut writer) = duplex(128);
            let mut reader = BufReader::new(reader);
            let mut forwarded = [0; 128];
            let mut buf = ReadBuf::new(&mut forwarded);
            let mut cx = Context::from_waker(futures::task::noop_waker_ref());
            writer.write_all(&marker.as_bytes()[..split]).await.unwrap();
            assert!(guard.poll_read(&mut reader, &mut cx, &mut buf).is_pending());
            writer.write_all(&marker.as_bytes()[split..]).await.unwrap();
            writer.write_all(b"rejected").await.unwrap();
            let error = guard.poll_read(&mut reader, &mut cx, &mut buf);
            assert!(matches!(error, Poll::Ready(Err(e)) if e.kind() == ErrorKind::InvalidData));
            assert!(buf.filled().is_empty());
        }
    }
}

#[test]
fn reply_source_malformed_framing_never_reaches_parser() {
    for &section in SECTIONS {
        for line in [
            "* 2 FETCH (UID 42 BODY[$fields]<9> {2}\r\n",
            "* 2 FETCH (UID 42 BODY[$fields]<9> \"xx\")\r\n",
            "* 2 FETCH (UID 42 BODY[$fields]<9> \"\\q\")\r\n",
            "* 2 FETCH (UID 42 BODY[$fields]<9> \"a\" BODY[$fields]<9> {2}\r\n",
            "* 2 FETCH (UID 42 BODY[$fields]<9> {+1}\r\n",
            "* 2 FETCH (UID 42 BODY[$fields]<9> {1}\n",
            "* 2 FETCH (UID 42 BODY[$fields] {1}\r\n",
            "* 2 FETCH (UID 42 BODY[$fields]<9> {99999999999}\r\n",
            "* 2 FETCH (UID 42 BODY[$fields]<1> {1}\r\n",
            "* OK BODY[$fields]<9> {1}\r\n",
            "* 2 FETCH (UID 42 NOTBODY[$fields]<9> {1}\r\n",
            "* 2 FETCH (UID 43 BODY[$fields]<9> {1}\r\n",
            "* 2 FETCH (UID 42 UID 42 BODY[$fields]<9> {1}\r\n",
            "* 2 FETCH (BROKEN BODY[$fields]<9> {1}\r\n",
        ] {
            rejected(
                armed(section, 9, 1),
                line.replace("$fields", section.fields()).as_bytes(),
            );
        }
        rejected(armed(section, 9, 1), &[b'x'; 8193]);
        rejected(armed(section, 9, 65536), &[b'x'; 16_384]);
        let oversized_status = format!("A2 OK > \"{}\"\r\n", "x".repeat(8192));
        rejected(armed(section, 9, 64), oversized_status.as_bytes());
    }
}

#[tokio::test]
async fn fetch_metadata_budget_is_per_command() {
    let notice = format!("* OK {}\r\n", "x".repeat(8192 - 7));
    assert_eq!(notice.len(), 8192);
    let tail = "* 1 FETCH (UID 42 BODY[HEADER]<0> \"\")\r\n$tag OK done\r\n";
    let valid = format!("{}{tail}", notice.repeat(7));
    assert!(complete(run(Section::Headers, Script::Wire(&valid)).await.0).is_empty());
    let over = format!("{}{tail}", notice.repeat(8));
    assert!(matches!(
        run(Section::Headers, Script::Wire(&over)).await.0,
        Err(AppError::Internal(_))
    ));
}

#[test]
fn reply02_quoted_window_guard() {
    for &section in SECTIONS {
        let mut guard = armed(section, 2, 1);
        guard
            .feed(format!("* 4 FETCH (UID 42 BODY[{}]<2> \"", section.fields()).as_bytes())
            .unwrap();
        guard.feed(b"\\").unwrap();
        guard.feed(b"\"").unwrap();
        assert!(guard.feed(b"x").is_err());
    }
}

#[test]
fn reply_source_fragmented_framing_preserves_binary_literals() {
    for &section in SECTIONS {
        let data = b"\r\n{9999999}\r\n\xff\x00)\r\nA2 OK ignored\r\n";
        let mut guard = armed(section, 9, data.len());
        let line = format!(
            "* 2 FETCH (BODY[{}]<9>{{{}}}\r\n",
            section.fields(),
            data.len()
        );
        for byte in line.as_bytes().iter().chain(data).chain(b" UID 42)\r\n") {
            assert_eq!(guard.feed(&[*byte]).unwrap(), 1);
        }
        assert_eq!(guard.captured(), Some(data.as_slice()));
    }
}

#[test]
fn reply_source_max_quoted_chunk_bounds_escaped_wire_data() {
    for &section in SECTIONS {
        let mut guard = armed(section, 9, 65536);
        let wire = format!(
            "* 2 FETCH (BODY[{}]<9> \"{}\" UID 42)\r\n",
            section.fields(),
            "\\\\".repeat(65536)
        );
        for fragment in wire.as_bytes().chunks(4096) {
            assert_eq!(guard.feed(fragment).unwrap(), fragment.len());
        }
        assert_eq!(guard.captured(), Some(vec![b'\\'; 65536].as_slice()));
    }
}

#[test]
fn reply02_split_framing() {
    for &section in SECTIONS {
        for (offset, size, valid) in [(2, 7, true), (2, 8, false), (1, 7, false)] {
            let prefix = format!(
                "* 4 FETCH (UID 42 BODY[{}]<{offset}> {{{size}}}\r\n",
                section.fields()
            );
            let mut guard = armed(section, 2, 7);
            let accepted = prefix.bytes().all(|byte| guard.feed(&[byte]).is_ok());
            assert_eq!(accepted, valid);
            if valid {
                assert_eq!(guard.feed(b"\r\n{9}\r\n").unwrap(), 7);
                assert_eq!(guard.feed(b")\r\n").unwrap(), 3);
                assert_eq!(guard.captured(), Some(b"\r\n{9}\r\n".as_slice()));
            }
        }
    }
}

#[cfg(any(mail_reply, mail_forward, mail_draft_reply))]
mod body {
    use super::{LIMIT, ReadResult, Script, Section, complete, run};

    #[tokio::test]
    async fn reply02_raw_boundary() {
        for quoted in [false, true] {
            let (result, commands) = run(Section::Body, Script::Size(LIMIT, quoted)).await;
            let bytes = complete(result);
            assert_eq!(bytes.len(), 41_943_040);
            assert!(bytes.capacity() <= LIMIT);
            drop(bytes);
            assert_eq!(
                commands.last().unwrap(),
                "UID FETCH 42 (UID BODY.PEEK[]<41943040.1>)"
            );
            let (result, _) = run(Section::Body, Script::Size(LIMIT + 1, quoted)).await;
            assert_eq!(result.unwrap(), ReadResult::TooLarge);
        }
    }

    #[tokio::test]
    async fn reply02_short_literal() {
        let binary = b")\r\n* 9 FETCH (UID 6 BODY[]<5> {9999999}\r\n\x00\xff";
        for (parts, expected) in [
            (&[b"ab".as_slice(), b"c", b""][..], b"abc".as_slice()),
            (&[binary.as_slice(), b""][..], binary.as_slice()),
        ] {
            assert_eq!(
                complete(
                    run(Section::Body, Script::Chunks(parts, usize::MAX))
                        .await
                        .0
                ),
                expected
            );
        }
    }

    #[tokio::test]
    async fn reply02_quoted_data() {
        let escaped = b"a\\b\"c";
        let window = vec![b'"'; 65536];
        let parts: &[&[u8]] = &[escaped, &window, b""];
        let raw = complete(run(Section::Body, Script::Chunks(parts, 0)).await.0);
        assert_eq!(&raw[..escaped.len()], escaped);
        assert_eq!(&raw[escaped.len()..], window);
    }

    #[tokio::test]
    async fn reply02_quoted_eof() {
        let (result, trace) = run(Section::Body, Script::Chunks(&[b"abc", b""], 1)).await;
        assert_eq!(complete(result), b"abc");
        assert_eq!(trace.len(), 2);
    }
}
#[tokio::test]
async fn reply_source_short_reads() {
    for &section in SECTIONS {
        let (result, commands) = run(section, Script::Short).await;
        assert_eq!(complete(result), vec![b'x'; 1_048_577]);
        assert!(commands.last().unwrap().contains("<1048577."));
        let (result, commands) = run(section, Script::GreenMail).await;
        assert_eq!(complete(result), vec![b'x'; 7]);
        assert_eq!(commands.len(), 2);
    }
}

#[tokio::test]
async fn forward_read_short_chunks_and_opaque_payload() {
    let script = [
        (
            3,
            "* 2 FETCH (FLAGS (\\Seen))\r\n* 2 FETCH (UID 43 FLAGS (\\Seen) MODSEQ (123))\r\n* 1 FETCH (FLAGS () UID 42)\r\n* 1 FETCH (RFC822.SIZE 1 BODY[$fields]<0> {3}\r\nabc UID 42)\r\n$tag OK done\r\n",
        ),
        (
            16,
            "* 1 FETCH (RFC822.SIZE 4294967295 BODY[$fields]<3> {16}\r\n\r\n{999999999}\r\n! UID 42)\r\n$tag OK done\r\n",
        ),
        (
            0,
            "* 1 FETCH (BODY[$fields]<19> \"\" UID 42)\r\n$tag OK done\r\n",
        ),
    ];
    for &section in SECTIONS {
        let (result, trace) = run(section, Script::Responses(&script)).await;
        assert_eq!(complete(result), b"abc\r\n{999999999}\r\n!");
        assert_eq!(trace.len(), 3);
        let binary = b"\r\n{999999999}\r\n\xff";
        let (result, trace) =
            run(section, Script::Chunks(&[b"abc", binary, b""], usize::MAX)).await;
        assert_eq!(complete(result), b"abc\r\n{999999999}\r\n\xff");
        assert_eq!(trace.len(), 3);
    }
}

#[tokio::test]
async fn reply_source_status_text_is_not_fetch_data() {
    for &section in SECTIONS {
        for diagnostic in ["done {123456789}", "done > \"fine\""] {
            let data = format!(
                "* 1 FETCH (UID 42 BODY[$fields]<0> {{7}}\r\nxxxxxxx)\r\n$tag OK {diagnostic}\r\n"
            );
            let eof = format!(
                "* 1 FETCH (UID 42 BODY[$fields]<7> {{0}}\r\n)\r\n$tag OK {diagnostic}\r\n"
            );
            let (result, trace) = run(section, Script::Responses(&[(7, &data), (0, &eof)])).await;
            assert_eq!(complete(result), b"xxxxxxx");
            assert_eq!(trace.len(), 2);
        }
        let wrong = [
            (
                7,
                "* 1 FETCH (UID 42 BODY[$fields]<0> \"a{b\\\"\\\\c!\")\r\n$tag OK done\r\n",
            ),
            (
                0,
                "* 1 FETCH (UID 42 BODY[$fields]<8> \"\")\r\n$tag OK done\r\n",
            ),
        ];
        assert!(matches!(
            run(section, Script::Responses(&wrong)).await.0,
            Err(AppError::Internal(_))
        ));
    }
}

#[test]
fn duplicate_frames_rejected_and_read_ahead_stays_guarded() {
    let literal = b"* 2 FETCH (UID 42 BODY[HEADER]<9> {1}\r\nx)\r\n";
    let mut guard = armed(Section::Headers, 9, 1);
    let mut input = [literal.as_slice(), literal].concat();
    let mut stream = input.as_slice();
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    let mut output = [0; 128];
    let mut buf = ReadBuf::new(&mut output);
    assert!(matches!(
        guard.poll_read(&mut stream, &mut cx, &mut buf),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream, literal);
    assert_eq!(
        buf.filled(),
        b"* 2 FETCH (UID 42 BODY[HEADER]<9> {0}\r\n)\r\n"
    );
    rejected(guard, stream);

    input.clear();
    input.extend_from_slice(b"* OK ready\r\n* 2 FETCH (UID 42 BODY[HEADER]<9> {99999999}\r\n");
    let mut stream = input.as_slice();
    let mut guard = FetchGuard::default();
    buf.clear();
    assert!(matches!(
        guard.poll_read(&mut stream, &mut cx, &mut buf),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(buf.filled(), b"* OK ready\r\n");
    guard.fetch(PartialFetch {
        uid: 42,
        section: Section::Headers,
        origin: 9,
        count: 1,
    });
    rejected(guard, stream);
}

#[test]
fn id_budget_includes_all_frames_and_tagged_completion() {
    for total in [65_536, 65_537] {
        let end = b"A1 OK done\r\n";
        let mut metadata = b"* ID (\"name\" {65480}\r\n".to_vec();
        metadata.resize(metadata.len() + 65480, b'a');
        metadata.extend_from_slice(b" \"os\" \"");
        metadata.resize(total - end.len() - 4, b'b');
        metadata.extend_from_slice(b"\")\r\n");
        let mut guard = FetchGuard::default();
        guard.negotiating_id(true);
        let mut stream = metadata.as_slice();
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        let mut output = vec![0; 65536];
        let mut buf = ReadBuf::new(&mut output);
        assert!(matches!(
            guard.poll_read(&mut stream, &mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), metadata);
        if total == 65_536 {
            assert_eq!(guard.feed(end).unwrap(), end.len());
        } else {
            rejected(guard, end);
        }
    }
}

#[test]
fn invalid_quoted_octets_are_rejected_on_arrival() {
    for invalid in [b"\xff".as_slice(), b"\0", b"\r", b"\n", b"\\\\\\"] {
        let mut guard = armed(Section::Headers, 0, 1);
        guard.feed(b"* 1 FETCH (UID 42 BODY[HEADER]<0> \"").unwrap();
        assert!(guard.feed(invalid).is_err(), "{invalid:?}");
    }
}

#[tokio::test]
async fn guarded_greeting_failure_stops_before_login() {
    for wire in [
        "* BYE private diagnostic\r\n",
        "* NO private diagnostic\r\n",
        "* BAD private diagnostic\r\n",
        "other OK wrong tag\r\n",
    ] {
        let error = run(Section::Headers, Script::Greeting(wire))
            .await
            .0
            .unwrap_err();
        assert!(matches!(error, AppError::Internal(_)));
        assert!(!error.to_string().contains("private diagnostic"));
    }
}

#[tokio::test]
async fn guarded_capability_failure_stops_before_id_or_examine() {
    for wire in [
        "* CAPABILITY IMAP4rev1 ID\r\n$tag NO private diagnostic\r\n",
        "* CAPABILITY IMAP4rev1\r\n$tag BAD private diagnostic\r\n",
        "* BYE private diagnostic\r\n$tag OK done\r\n",
        "* NO private diagnostic\r\n$tag OK done\r\n",
    ] {
        let error = run(Section::Headers, Script::Capability(wire))
            .await
            .0
            .unwrap_err();
        assert!(matches!(error, AppError::Internal(_)));
        assert!(!error.to_string().contains("private diagnostic"));
    }
}

#[tokio::test]
async fn guarded_examine_checks_every_uidvalidity_before_fetch() {
    for wire in [
        "* OK [UIDVALIDITY 7] valid\r\n$tag OK [UIDVALIDITY 8] changed\r\n",
        "* OK [UIDVALIDITY 8] stale\r\n* OK [UIDVALIDITY 7] current\r\n$tag OK done\r\n",
        "* OK [UIDVALIDITY 8] stale\r\n",
    ] {
        assert!(matches!(
            run(Section::Headers, Script::Examine(wire)).await.0,
            Err(AppError::Conflict(_))
        ));
    }
    for wire in [
        "$tag OK missing UIDVALIDITY\r\n",
        "* OK [UIDVALIDITY 7] valid\r\n$tag BAD private diagnostic\r\n",
        "* OK [UIDVALIDITY 7] valid\r\nwrong OK wrong tag\r\n",
    ] {
        assert!(matches!(
            run(Section::Headers, Script::Examine(wire)).await.0,
            Err(AppError::Internal(_))
        ));
    }
    let unavailable = run(
        Section::Headers,
        Script::Examine("$tag NO private diagnostic\r\n"),
    )
    .await
    .0
    .unwrap_err();
    assert!(matches!(unavailable, AppError::NotFound(_)));
    assert!(!unavailable.to_string().contains("private diagnostic"));
}

#[tokio::test]
async fn guarded_examine_quotes_mailbox() {
    let (result, commands) = run(Section::Headers, Script::QuotedMailbox).await;
    assert!(complete(result).is_empty());
    assert_eq!(commands.len(), 1);
}

#[tokio::test]
async fn guarded_flag_updates_require_valid_sequence_and_optional_uid() {
    for &section in SECTIONS {
        for update in [
            "* 2 FETCH (UID 42 UID 43 FLAGS ())",
            "* 2 FETCH (FLAGS () UID 43 UID 43)",
            "* 0 FETCH (FLAGS ())",
            "* 2 FETCH (UID 0 FLAGS ())",
        ] {
            let wire =
                format!("{update}\r\n* 1 FETCH (UID 42 BODY[$fields]<0> \"\")\r\n$tag OK done\r\n");
            assert!(
                matches!(
                    run(section, Script::Wire(&wire)).await.0,
                    Err(AppError::Internal(_))
                ),
                "{update}"
            );
        }
        let wire = "* 2 FETCH (UID 43 FLAGS (\\Seen) MODSEQ (3))\r\n* 1 FETCH (UID 42 BODY[$fields]<0> \"\")\r\n$tag OK done\r\n";
        assert!(complete(run(section, Script::Wire(wire)).await.0).is_empty());
    }
}
