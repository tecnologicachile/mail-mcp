use mailparse::MailHeaderMap;

use super::{AppError, AppResult, MailImapServer, routing_test_config};

const HEAD: &str = "From: peer@example.net\r\nMessage-ID: <old@example.net>\r\n";

fn source(case: &str) -> (String, Vec<u8>) {
    let original = match case {
        "sender default" => format!("{HEAD}To: team@sender.test\r\nCc: team@example.org, auth@example.org, legacy@example.org\r\n\r\ntext"),
        "sender explicit" | "sender ambiguous" => format!("{HEAD}To: team@sender.test, other@sender.test\r\n\r\ntext"),
        "invalid" => "From: peer@example.net\r\nReply-To: invalid\r\n\r\ntext".into(),
        "missing colon" => "From: peer@example.net\r\nReply-To broken@example.net\r\n\r\ntext".into(),
        "lookup timeout" => "From: peer@example.net\r\n\r\ntext".into(),
        "quote and files" => format!(
            "{HEAD}Content-Type: multipart/related; boundary=m\r\n\r\n\
             --m\r\nContent-Type: text/html\r\n\r\n<p>html</p>\r\n\
             --m\r\nContent-Type: image/png; name=logo.png\r\nContent-Location: logo.png\r\n\r\nprivate\r\n\
             --m\r\nContent-Disposition: attachment; filename=report.txt\r\nContent-Type: text/plain\r\n\r\nreport\r\n--m--\r\n"
        ),
        "edit bcc" => "From: revoked@example.org\r\nCc: peer@example.net\r\nBcc: hidden@example.net\r\n\r\nold".into(),
        "edit invalid" => "From: revoked@example.org\r\nCc: broken\r\n\r\nold".into(),
        _ if case.starts_with("edit ") => "From: revoked@example.org\r\nCc: peer@example.net\r\n\r\nold".into(),
        _ => format!("{HEAD}X-Unrelated: first second\r\nBcc: hidden@example.net\r\nContent-Type: text/plain\r\n\r\noriginal text"),
    };
    let headers = &original[..original.find("\r\n\r\n").unwrap() + 4];
    let headers = match case {
        "mismatch" => headers.replace("first second", "FIRST second"),
        "after separator" => format!("{headers}X-Extra: value\r\n"),
        "fold" => headers.replace("first second", "first\r\n second"),
        "line endings" => headers.trim_end_matches("\r\n").replace("\r\n", "\n") + "\n",
        _ => headers.to_owned(),
    };
    let oversized = case.starts_with("oversized");
    let full = if oversized {
        let mut bytes = original.into_bytes();
        bytes.resize(40 * 1024 * 1024 + 1, b'x');
        bytes
    } else {
        original.into_bytes()
    };
    (headers, full)
}

fn check_appended(case: &str, appended: &[u8], quote: bool) {
    let rendered = std::str::from_utf8(appended).unwrap();
    let parsed = mailparse::parse_mail(appended).unwrap();
    let new_message_id = parsed.headers.get_first_value("Message-ID").unwrap();
    assert_ne!(new_message_id, "<old@example.net>");
    assert_eq!(parsed.headers.get_first_value("Bcc"), None);
    assert!(!rendered.contains("hidden@example.net"));
    if case.starts_with("edit ") {
        assert_eq!(parsed.headers.get_first_value("To"), None);
        assert_eq!(
            parsed.headers.get_first_value("Cc").as_deref(),
            Some("peer@example.net")
        );
        assert_eq!(
            parsed.headers.get_first_value("From").as_deref(),
            Some("team@example.org")
        );
    } else {
        assert!(rendered.contains("To: peer@example.net"));
        if case.starts_with("sender ") {
            let from =
                mailparse::addrparse_header(parsed.headers.get_first_header("From").unwrap())
                    .unwrap()
                    .extract_single_info()
                    .unwrap();
            assert_eq!(from.display_name.as_deref(), Some("Support, Team"));
            if cfg!(mail_identity) {
                let sender = if case == "sender default" {
                    "Team@sender.test"
                } else {
                    "Other@sender.test"
                };
                assert_eq!(from.addr, sender);
                assert!(new_message_id.ends_with("@sender.test>"));
                assert_eq!(
                    parsed.headers.get_first_value("To").as_deref(),
                    Some("peer@example.net")
                );
                assert_eq!(parsed.headers.get_first_value("Cc"), None);
            } else {
                assert_eq!(from.addr, "legacy@example.org");
                assert!(new_message_id.ends_with("@example.org>"));
                if case == "sender ambiguous" {
                    assert_eq!(
                        parsed.headers.get_first_value("To").as_deref(),
                        Some("peer@example.net, team@sender.test, other@sender.test")
                    );
                    assert_eq!(parsed.headers.get_first_value("Cc"), None);
                } else {
                    assert_eq!(
                        parsed.headers.get_first_value("To").as_deref(),
                        Some("peer@example.net, team@sender.test")
                    );
                    assert_eq!(
                        parsed.headers.get_first_value("Cc").as_deref(),
                        Some("team@example.org, auth@example.org")
                    );
                }
            }
        }
        assert_eq!(
            rendered.contains("In-Reply-To: <old@example.net>"),
            case != "lookup timeout"
        );
        if case == "quote and files" {
            assert_eq!(parsed.subparts.len(), 3);
            assert_eq!(
                parsed.subparts[0].subparts[0].get_body().unwrap().trim(),
                "answer"
            );
            assert_eq!(parsed.subparts[1].get_body_raw().unwrap(), b"new");
            assert_eq!(parsed.subparts[2].get_body_raw().unwrap(), b"report");
            assert!(!rendered.contains("logo.png"));
        } else {
            assert_eq!(
                rendered.contains("original text"),
                quote && !case.starts_with("oversized")
            );
        }
    }
}

async fn exercise_reply(case: &str) -> (AppResult<(String, serde_json::Value)>, Vec<String>) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut config = routing_test_config();
    if matches!(case, "lookup timeout" | "append timeout") {
        config.socket_timeout_ms = 500;
    }
    config.accounts.insert(
        "default".into(),
        crate::config::AccountConfig {
            account_id: "default".into(),
            host: address.ip().to_string(),
            port: address.port(),
            secure: false,
            user: "team@example.org".into(),
            pass: Some(secrecy::SecretString::new("fixture".into())),
            auth_method: crate::config::AuthMethod::Password,
        },
    );

    let edit = case.starts_with("edit ");
    if case.starts_with("sender ") {
        let mut account = super::reply_cases::smtp_account();
        account.from_email = Some("legacy@example.org".into());
        #[cfg(mail_identity)]
        {
            account.from_addresses =
                Some(vec!["Team@sender.test".into(), "Other@sender.test".into()]);
        }
        config.smtp_accounts.insert("default".into(), account);
    }
    #[cfg(mail_identity)]
    if edit {
        let mut account = super::reply_cases::smtp_account();
        account.from_name = None;
        account.from_addresses = Some(vec!["team@example.org".into()]);
        config.smtp_accounts.insert("default".into(), account);
    }
    let server = MailImapServer::new(config, None);
    let copy = matches!(case, "quote and files" | "oversized copy");
    let quote = matches!(
        case,
        "quote"
            | "quote and files"
            | "mismatch"
            | "fold"
            | "after separator"
            | "line endings"
            | "lost body"
            | "bad body"
            | "oversized quote"
    );
    let (headers, full) = source(case);
    let oversized = case.starts_with("oversized");
    let input = serde_json::from_value(serde_json::json!({
        "message_id": "imap:default:INBOX:12:34",
        "body_text": "answer",
        "quote_original": quote,
        "reply_all": case.starts_with("sender "),
        "from_email": (case == "sender explicit").then_some("OTHER@sender.test"),
        "include_original_attachments": copy,
        "attachments": if case == "quote and files" { serde_json::json!([{"filename":"new.txt","content_base64":"bmV3"}]) } else { serde_json::json!([]) },
    }))
    .unwrap();

    let mut commands = Vec::new();
    let mut appended = Vec::new();
    let mut search_id = String::new();
    let mut headers_read = 0;
    let mut body_read = 0;
    let mut headers_done = false;
    let mut body_done = false;
    // Accept any number of sessions so even a reconnect and retry is visible.
    let peer = async {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            socket.set_nodelay(true).unwrap();
            let mut stream = BufReader::new(socket);
            stream.get_mut().write_all(b"* OK ready\r\n").await.unwrap();
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let (tag, command) = line.trim_end().split_once(' ').unwrap();
                if !command.starts_with("LOGIN ") {
                    commands.push(line.clone());
                }
                let mut status = "OK done";
                let response = if command.starts_with("LOGIN ") {
                    String::new()
                } else if command == "CAPABILITY" {
                    "* CAPABILITY IMAP4rev1\r\n".into()
                } else if command.starts_with("EXAMINE ") {
                    let validity = if command.contains("Drafts") {
                        7
                    } else if case == "stale" {
                        13
                    } else {
                        12
                    };
                    format!("* OK [UIDVALIDITY {validity}] valid\r\n")
                } else if let Some(item) = command.strip_prefix("UID FETCH 34 (UID BODY.PEEK[") {
                    let (fields, offset) = item.split_once("]<").unwrap();
                    let origin = offset.split_once('.').unwrap().0.parse::<usize>().unwrap();
                    let (bytes, read, done) = if fields.is_empty() {
                        assert!(quote || copy);
                        (&full[..], &mut body_read, &mut body_done)
                    } else {
                        assert_eq!(fields, "HEADER");
                        (headers.as_bytes(), &mut headers_read, &mut headers_done)
                    };
                    assert!(!*done);
                    assert_eq!(origin, *read);
                    let count = (40 * 1024 * 1024 - origin).clamp(1, 65_536);
                    assert_eq!(offset, format!("{origin}.{count}>)"));
                    if matches!(case, "missing" | "edit missing")
                        || (case == "lost body" && fields.is_empty())
                    {
                        String::new()
                    } else if case == "bad body" && fields.is_empty() {
                        status = "NO private diagnostic";
                        String::new()
                    } else {
                        let len = (bytes.len() - origin).min(count).min(if oversized {
                            count
                        } else {
                            27
                        });
                        *read += len;
                        *done = len == 0;
                        let value = if len == 0 {
                            "\"\"".to_owned()
                        } else {
                            let text = std::str::from_utf8(&bytes[origin..origin + len]).unwrap();
                            format!("{{{len}}}\r\n{text}")
                        };
                        format!("* 1 FETCH (UID 34 BODY[{fields}]<{origin}> {value})\r\n")
                    }
                } else if command == "UID SEARCH UID 34" {
                    assert!(matches!(case, "missing" | "lost body" | "edit missing"));
                    "* SEARCH\r\n".into()
                } else if command.starts_with("LIST ") {
                    "* LIST (\\Drafts) \"/\" \"Drafts\"\r\n".into()
                } else if command.starts_with("APPEND ") {
                    assert!(command.starts_with("APPEND \"Drafts\" (\\Draft \\Seen) "));
                    if case == "before continuation" {
                        break;
                    }
                    let size: usize = command
                        .rsplit_once('{')
                        .unwrap()
                        .1
                        .trim_end_matches('}')
                        .parse()
                        .unwrap();
                    stream.get_mut().write_all(b"+ OK\r\n").await.unwrap();
                    let mut literal = vec![0; size + 2];
                    stream.read_exact(&mut literal).await.unwrap();
                    assert_eq!(&literal[size..], b"\r\n");
                    literal.truncate(size);
                    appended = literal;
                    check_appended(case, &appended, quote);
                    match case {
                        "disconnect" | "edit disconnect" => break,
                        "append timeout" => continue,
                        "reject" | "edit reject" => status = "NO private diagnostic",
                        _ => (),
                    }
                    String::new()
                } else if command.starts_with("UID SEARCH HEADER Message-ID ") {
                    search_id = command
                        .strip_prefix("UID SEARCH HEADER Message-ID \"")
                        .unwrap()
                        .strip_suffix('"')
                        .unwrap()
                        .to_owned();
                    let parsed = mailparse::parse_mail(&appended).unwrap();
                    let parsed_append_id = parsed.headers.get_first_value("Message-ID").unwrap();
                    assert_eq!(parsed_append_id, search_id);
                    match case {
                        "lookup timeout" => continue,
                        "lookup missing" => "* SEARCH\r\n".into(),
                        "lookup error" => {
                            status = "NO private diagnostic";
                            String::new()
                        }
                        _ => "* SEARCH 8\r\n".into(),
                    }
                } else {
                    panic!("Unexpected command: {command}");
                };
                stream
                    .get_mut()
                    .write_all(format!("{response}{tag} {status}\r\n").as_bytes())
                    .await
                    .unwrap();
            }
        }
    };
    let request = async {
        if edit {
            let mut message = serde_json::json!({
                "draft_id": "imap:default:Drafts:7:34",
                "to": [], "cc": ["peer@example.net"], "subject": "Edited", "body_text": "answer"
            });
            if cfg!(mail_identity) {
                message["from_email"] = "team@example.org".into();
            }
            server
                .draft_update_impl(serde_json::from_value(message).unwrap())
                .await
        } else {
            server.draft_reply_impl(input).await
        }
    };
    let result = tokio::select! {
        result = request => result,
        _ = peer => unreachable!(),
    };
    if let Ok((_, data)) = &result {
        let response_id = data["message_id"].as_str().unwrap();
        assert_eq!(response_id, search_id);
        assert!(headers_done);
        assert_eq!(body_done, (quote || copy) && !oversized);
    }
    (result, commands)
}

#[tokio::test]
async fn reply_save_wire_failures() {
    for case in ["stale", "missing", "invalid", "missing colon"] {
        let (result, commands) = exercise_reply(case).await;
        assert!(!commands.iter().any(|s| s.contains(" APPEND ")));
        match case {
            "stale" => {
                assert!(matches!(result, Err(AppError::Conflict(_))));
                assert!(!commands.iter().any(|s| s.contains(" UID FETCH ")));
            }
            "missing" => assert!(matches!(result, Err(AppError::NotFound(_)))),
            _ => assert!(matches!(result, Err(AppError::InvalidInput(_)))),
        }
    }
    for case in [
        "disconnect",
        "append timeout",
        "before continuation",
        "reject",
        "lookup timeout",
        "lookup error",
        "lookup missing",
        "quote",
    ] {
        let (result, commands) = exercise_reply(case).await;
        assert_eq!(
            commands.iter().filter(|s| s.contains(" APPEND ")).count(),
            1,
            "{case}: {result:?}"
        );
        assert_eq!(deletes(&commands), 0);
        match case {
            "disconnect" | "append timeout" => {
                let error = result.unwrap_err().to_error_data();
                assert!(error.message.contains("uncertain"));
                assert!(error.message.contains("Check Drafts before retrying"));
            }
            "reject" | "before continuation" => {
                let error = result.unwrap_err().to_string();
                assert!(
                    error.contains("IMAP APPEND failed. The draft was not saved."),
                    "{case}: {error}"
                );
                assert!(!error.contains("private diagnostic"));
            }
            "quote" => {
                let (_, data) = result.unwrap();
                assert_eq!(data["status"], "ok");
                assert_eq!(data["draft_id"], "imap:default:Drafts:7:8");
                assert!(
                    commands
                        .iter()
                        .any(|s| s.contains(data["message_id"].as_str().unwrap()))
                );
                assert!(commands.iter().any(|s| s.contains("BODY.PEEK[]")));
            }
            _ => {
                let (summary, data) = result.unwrap();
                assert_eq!(data["status"], "partial");
                assert!(data["draft_id"].is_null());
                assert!(summary.contains("draft_list"));
                assert!(!data.to_string().contains("private diagnostic"));
                let issues = data["issues"].as_array().unwrap();
                let lookup = issues.last().unwrap();
                assert_eq!(lookup["stage"], "locate_draft");
                assert_eq!(lookup["retryable"], false);
                if case == "lookup timeout" {
                    assert!(summary.contains("outside the original conversation"));
                    assert_eq!(issues[0]["code"], "missing_or_invalid_message_id");
                    assert_eq!(lookup["code"], "timeout");
                }
            }
        }
    }
}

fn appends(commands: &[String]) -> usize {
    commands.iter().filter(|s| s.contains(" APPEND ")).count()
}

fn deletes(commands: &[String]) -> usize {
    commands
        .iter()
        .filter(|s| s.contains(" STORE ") || s.contains(" EXPUNGE"))
        .count()
}

#[tokio::test]
async fn reply_mismatched_headers() {
    for case in ["mismatch", "fold", "after separator"] {
        let (result, commands) = exercise_reply(case).await;
        assert_eq!(appends(&commands), 0);
        assert!(matches!(result, Err(AppError::Conflict(_))), "{result:?}");
    }
    let (result, commands) = exercise_reply("line endings").await;
    assert_eq!(result.unwrap().1["status"], "ok");
    assert_eq!(appends(&commands), 1);
}

#[tokio::test]
async fn reply_keep_files_when_quote_unavailable() {
    let (result, commands) = exercise_reply("quote and files").await;
    assert_eq!(appends(&commands), 1);
    let (_, data) = result.unwrap();
    assert_eq!(data["status"], "partial");
    assert_eq!(data["draft_id"], "imap:default:Drafts:7:8");
    assert_eq!(data["issues"].as_array().unwrap().len(), 1);
    assert_eq!(data["issues"][0]["code"], "quote_unavailable");
    assert_eq!(data["issues"][0]["retryable"], false);
}

#[tokio::test]
async fn reply_body_failure_cannot_be_a_quote_warning() {
    for case in ["lost body", "bad body"] {
        let (result, commands) = exercise_reply(case).await;
        assert_eq!(appends(&commands), 0);
        let error = result.unwrap_err();
        assert!(!error.to_string().contains("private diagnostic"));
        match case {
            "lost body" => assert!(matches!(error, AppError::NotFound(_))),
            _ => assert!(matches!(error, AppError::Internal(_))),
        }
    }
}

#[tokio::test]
async fn reply_large_original() {
    let (result, commands) = exercise_reply("oversized header only").await;
    assert_eq!(result.unwrap().1["status"], "ok");
    assert!(!commands.iter().any(|line| line.contains("BODY.PEEK[]")));
    assert_eq!(appends(&commands), 1);
    let (result, commands) = exercise_reply("oversized quote").await;
    let data = result.unwrap().1;
    assert_eq!(data["status"], "partial");
    assert_eq!(data["issues"][0]["code"], "quote_unavailable");
    assert_eq!(appends(&commands), 1);
    let (result, commands) = exercise_reply("oversized copy").await;
    assert!(matches!(result, Err(AppError::InvalidInput(_))));
    assert_eq!(appends(&commands), 0);
}

#[tokio::test]
async fn repair_cc_only_still_checks_old() {
    for case in [
        "edit bcc",
        "edit invalid",
        "edit missing",
        "edit disconnect",
        "edit reject",
    ] {
        let (result, commands) = exercise_reply(case).await;
        assert_eq!(deletes(&commands), 0);
        assert_eq!(
            commands
                .iter()
                .filter(|line| line.contains("BODY.PEEK[HEADER]<0."))
                .count(),
            1
        );
        match case {
            "edit disconnect" | "edit reject" => {
                assert_eq!(appends(&commands), 1);
                let error = result.unwrap_err();
                assert!(!error.to_string().contains("uncertain"));
                assert!(matches!(error, AppError::Internal(_)));
            }
            "edit missing" => {
                assert_eq!(appends(&commands), 0);
                assert!(matches!(result, Err(AppError::NotFound(_))));
            }
            _ => {
                assert_eq!(appends(&commands), 0);
                assert!(matches!(result, Err(AppError::InvalidInput(_))));
            }
        }
    }
}

#[tokio::test]
async fn reply_sender_on_stored_message() {
    for case in ["sender default", "sender explicit", "sender ambiguous"] {
        let (result, commands) = exercise_reply(case).await;
        if (case == "sender ambiguous" && cfg!(mail_identity))
            || (case == "sender explicit" && !cfg!(mail_identity))
        {
            assert!(matches!(result, Err(AppError::InvalidInput(_))));
            assert_eq!(appends(&commands), 0);
            if case == "sender explicit" {
                assert!(commands.is_empty());
            }
        } else {
            assert_eq!(result.unwrap().1["status"], "ok");
            assert_eq!(appends(&commands), 1);
        }
    }
}
