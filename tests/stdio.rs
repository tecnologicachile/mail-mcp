//! Behavioral checks for the MCP server over stdio.
//!
//! Each test runs the built binary with a private `HOME`, so the default
//! config file is the one the test writes, and talks JSON-RPC over its pipes.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

const TIMEOUT: Duration = Duration::from_secs(15);

const FILE_ACCOUNT: &str = "\
[settings]
smtp_write_enabled = true

[accounts.fileacct.imap]
host = \"imap.example.invalid\"
port = 993
secure = true
user = \"file@example.invalid\"
pass = \"file-secret\"
";

struct Dirs {
    home: TempDir,
    work: TempDir,
}

impl Dirs {
    fn with_default_config(text: &str) -> Self {
        let home = TempDir::new().expect("home dir");
        let config_dir = home.path().join(".mail-mcp");
        fs::create_dir_all(&config_dir).expect("config dir");
        fs::write(config_dir.join("config.toml"), text).expect("config file");
        Self {
            home,
            work: TempDir::new().expect("work dir"),
        }
    }

    fn without_config() -> Self {
        Self {
            home: TempDir::new().expect("home dir"),
            work: TempDir::new().expect("work dir"),
        }
    }
}

fn server(dirs: &Dirs, env: &[(&str, &str)]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mail-mcp"));
    cmd.current_dir(dirs.work.path())
        .env("HOME", dirs.home.path())
        .env_remove("USERPROFILE")
        .env_remove("RUST_LOG");
    for (key, _) in std::env::vars_os() {
        if key.to_str().is_some_and(|key| key.starts_with("MAIL_")) {
            cmd.env_remove(key);
        }
    }
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// A running server whose stdout lines arrive on a channel.
struct Session {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    stderr: Receiver<String>,
}

impl Session {
    fn start(mut cmd: Command) -> Self {
        let mut child = cmd.spawn().expect("spawn mail-mcp");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("stdout");
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let stderr = child.stderr.take().expect("stderr");
        let (stderr_sender, stderr_text) = mpsc::channel();
        std::thread::spawn(move || {
            let mut text = Vec::new();
            let _ = BufReader::new(stderr).read_to_end(&mut text);
            let _ = stderr_sender.send(String::from_utf8_lossy(&text).into_owned());
        });
        Self {
            child,
            stdin,
            lines,
            stderr: stderr_text,
        }
    }

    fn send(&mut self, message: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{message}").expect("write request");
        stdin.flush().expect("flush request");
    }

    /// Send a request and return its response. Every stdout line read on the
    /// way must be a JSON-RPC 2.0 message.
    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        let message = self.response(id, method, params);
        assert!(message.get("error").is_none(), "{method} failed: {message}");
        message
    }

    /// Like [`Self::request`], but a JSON-RPC error response is returned too.
    fn response(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let line = self
                .lines
                .recv_timeout(remaining)
                .unwrap_or_else(|_| panic!("no response to {method} within {TIMEOUT:?}"));
            let message = json_rpc(&line);
            if message.get("id") == Some(&json!(id)) {
                return message;
            }
        }
    }

    fn initialize(&mut self) {
        self.request(
            1,
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "stdio-test", "version": "0"}
            }),
        );
        self.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    }

    fn account_ids(&mut self) -> Vec<String> {
        let response = self.request(
            2,
            "tools/call",
            json!({"name": "list_all_accounts", "arguments": {}}),
        );
        let result = &response["result"];
        let envelope = match result.get("structuredContent") {
            Some(structured) => structured.clone(),
            None => {
                let text = result["content"][0]["text"].as_str().expect("tool text");
                serde_json::from_str(text).expect("tool text is JSON")
            }
        };
        envelope["data"]["accounts"]
            .as_array()
            .expect("accounts array")
            .iter()
            .map(|account| account["account_id"].as_str().expect("id").to_owned())
            .collect()
    }

    /// Close stdin, wait for exit, check the remaining stdout lines, and
    /// return what the server wrote to stderr.
    fn finish(mut self) -> String {
        drop(self.stdin.take());
        let deadline = Instant::now() + TIMEOUT;
        while self.child.try_wait().expect("wait").is_none() {
            if Instant::now() > deadline {
                let _ = self.child.kill();
                panic!("mail-mcp did not exit after stdin closed");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        while let Ok(line) = self.lines.recv_timeout(Duration::from_secs(1)) {
            json_rpc(&line);
        }
        self.stderr
            .recv_timeout(Duration::from_secs(1))
            .expect("stderr closed after exit")
    }
}

fn json_rpc(line: &str) -> Value {
    let message: Value = serde_json::from_str(line)
        .unwrap_or_else(|err| panic!("stdout line is not JSON ({err}): {line}"));
    assert_eq!(
        message["jsonrpc"], "2.0",
        "stdout line is not JSON-RPC: {line}"
    );
    message
}

#[test]
fn stdio_stdout_carries_only_json_rpc_and_loads_the_default_file() {
    let dirs = Dirs::with_default_config(FILE_ACCOUNT);
    let mut session = Session::start(server(&dirs, &[]));
    session.initialize();
    assert_eq!(session.account_ids(), ["fileacct"]);
    session.finish();
}

#[test]
fn unrecognized_arguments_warn_on_stderr_and_still_start_the_server() {
    let dirs = Dirs::with_default_config(FILE_ACCOUNT);
    let mut cmd = server(&dirs, &[]);
    cmd.arg("--stdio");
    let mut session = Session::start(cmd);
    session.initialize();
    assert_eq!(session.account_ids(), ["fileacct"]);
    let stderr = session.finish();
    assert!(stderr.contains("--stdio"), "{stderr}");
}

#[test]
fn legacy_dotenv_exports_other_variables_and_supplies_mail_settings() {
    let dirs = Dirs::without_config();
    fs::write(
        dirs.work.path().join(".env"),
        "RUST_LOG=info\n\
         MAIL_IMAP_DOTACCT_HOST=imap.example.invalid\n\
         MAIL_IMAP_DOTACCT_USER=dot@example.invalid\n\
         MAIL_IMAP_DOTACCT_PASS=dot-secret\n",
    )
    .expect(".env file");
    let mut session = Session::start(server(&dirs, &[]));
    session.initialize();
    assert_eq!(session.account_ids(), ["dotacct"]);
    let stderr = session.finish();
    // The startup line is logged at info, which only RUST_LOG from `.env` enables.
    assert!(stderr.contains("starting MCP server"), "{stderr}");
}

/// A `.env` in a parent of the working directory is still found, and
/// `MAIL_DOTENV=false` turns that discovery off entirely.
#[test]
fn mail_dotenv_false_ignores_a_parent_dotenv() {
    let start = |dotenv: Option<&str>| {
        let dirs = Dirs::without_config();
        fs::write(
            dirs.work.path().join(".env"),
            "RUST_LOG=info\n\
             MAIL_IMAP_WRITE_ENABLED=true\n\
             MAIL_IMAP_DOTACCT_HOST=imap.example.invalid\n\
             MAIL_IMAP_DOTACCT_USER=dot@example.invalid\n\
             MAIL_IMAP_DOTACCT_PASS=dot-secret\n",
        )
        .expect(".env file");
        let nested = dirs.work.path().join("nested");
        fs::create_dir(&nested).expect("nested dir");
        let mut env = vec![
            ("MAIL_CONFIG_FILE", "none"),
            ("MAIL_IMAP_ENVACCT_HOST", "imap.example.invalid"),
            ("MAIL_IMAP_ENVACCT_USER", "env@example.invalid"),
            ("MAIL_IMAP_ENVACCT_PASS", "env-secret"),
        ];
        if let Some(value) = dotenv {
            env.push(("MAIL_DOTENV", value));
        }
        let mut cmd = server(&dirs, &env);
        cmd.current_dir(&nested);
        let mut session = Session::start(cmd);
        session.initialize();
        let ids = session.account_ids();
        (ids, session.finish())
    };

    let (ids, stderr) = start(None);
    assert_eq!(
        ids,
        ["dotacct", "envacct"],
        "control: the parent .env is read"
    );
    assert!(stderr.contains("starting MCP server"), "{stderr}");

    for value in ["false", "0", "off"] {
        let (ids, stderr) = start(Some(value));
        assert_eq!(ids, ["envacct"], "MAIL_DOTENV={value} still read .env");
        // RUST_LOG=info comes only from .env, so no info line means it was not exported.
        assert!(!stderr.contains("starting MCP server"), "{stderr}");
    }
}

#[test]
fn invalid_mail_dotenv_is_rejected_at_startup() {
    let dirs = Dirs::without_config();
    let output = server(
        &dirs,
        &[
            ("MAIL_CONFIG_FILE", "none"),
            ("MAIL_DOTENV", "maybe"),
            ("MAIL_IMAP_ENVACCT_HOST", "imap.example.invalid"),
            ("MAIL_IMAP_ENVACCT_USER", "env@example.invalid"),
            ("MAIL_IMAP_ENVACCT_PASS", "env-secret"),
        ],
    )
    .stdin(Stdio::null())
    .output()
    .expect("run mail-mcp");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "startup should fail");
    assert!(output.stdout.is_empty(), "stdout must stay empty");
    assert!(stderr.contains("MAIL_DOTENV"), "{stderr}");
}

/// Under systemd `ProtectHome=true` the home directory cannot be read. The
/// server must still start from the environment, as releases before the
/// config file did.
#[cfg(unix)]
#[test]
fn inaccessible_home_falls_back_to_the_environment() {
    use std::os::unix::fs::PermissionsExt;

    let dirs = Dirs::with_default_config(FILE_ACCOUNT);
    let home = dirs.home.path();
    fs::set_permissions(home, fs::Permissions::from_mode(0o000)).expect("lock home");
    let blocked = fs::metadata(home.join(".mail-mcp").join("config.toml")).is_err();
    if blocked {
        let env = [
            ("MAIL_IMAP_ENVACCT_HOST", "imap.example.invalid"),
            ("MAIL_IMAP_ENVACCT_USER", "env@example.invalid"),
            ("MAIL_IMAP_ENVACCT_PASS", "env-secret"),
        ];
        let mut session = Session::start(server(&dirs, &env));
        session.initialize();
        assert_eq!(session.account_ids(), ["envacct"]);
        let stderr = session.finish();
        assert!(stderr.contains("permission denied"), "{stderr}");
    }
    fs::set_permissions(home, fs::Permissions::from_mode(0o700)).expect("unlock home");
    // Running as root bypasses the permission check, so there is nothing to test.
}

#[test]
fn mail_config_file_none_ignores_the_default_file() {
    let dirs = Dirs::with_default_config(FILE_ACCOUNT);
    let env = [
        ("MAIL_CONFIG_FILE", "none"),
        ("MAIL_IMAP_ENVACCT_HOST", "imap.example.invalid"),
        ("MAIL_IMAP_ENVACCT_USER", "env@example.invalid"),
        ("MAIL_IMAP_ENVACCT_PASS", "env-secret"),
    ];
    let mut session = Session::start(server(&dirs, &env));
    session.initialize();
    assert_eq!(session.account_ids(), ["envacct"]);
    session.finish();
}

/// Start a server with every HTTPS request sent to a local proxy that never
/// answers, and report whether the server opened a connection to it.
fn startup_contacts_the_network(env: &[(&str, &str)]) -> bool {
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").expect("proxy listener");
    let proxy_url = format!("http://{}", proxy.local_addr().expect("proxy address"));
    let dirs = Dirs::without_config();
    let mut account = vec![
        ("MAIL_CONFIG_FILE", "none"),
        ("MAIL_IMAP_ENVACCT_HOST", "imap.example.invalid"),
        ("MAIL_IMAP_ENVACCT_USER", "env@example.invalid"),
        ("MAIL_IMAP_ENVACCT_PASS", "env-secret"),
    ];
    account.extend_from_slice(env);
    let mut cmd = server(&dirs, &account);
    for key in ["NO_PROXY", "no_proxy", "HTTP_PROXY", "http_proxy"] {
        cmd.env_remove(key);
    }
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        cmd.env(key, &proxy_url);
    }
    let mut session = Session::start(cmd);
    session.initialize();
    assert_eq!(session.account_ids(), ["envacct"]);
    session.finish();
    proxy.set_nonblocking(true).expect("nonblocking proxy");
    proxy.accept().is_ok()
}

#[test]
fn mail_update_check_false_keeps_startup_off_the_network() {
    assert!(
        startup_contacts_the_network(&[]),
        "control: the default startup should ask GitHub for the latest release"
    );
    for value in ["false", "0", "off"] {
        assert!(
            !startup_contacts_the_network(&[("MAIL_UPDATE_CHECK", value)]),
            "MAIL_UPDATE_CHECK={value} still contacted the network"
        );
    }
}

#[test]
fn invalid_mail_update_check_is_rejected_at_startup() {
    let dirs = Dirs::without_config();
    let output = server(
        &dirs,
        &[
            ("MAIL_CONFIG_FILE", "none"),
            ("MAIL_UPDATE_CHECK", "sometimes"),
            ("MAIL_IMAP_ENVACCT_HOST", "imap.example.invalid"),
            ("MAIL_IMAP_ENVACCT_USER", "env@example.invalid"),
            ("MAIL_IMAP_ENVACCT_PASS", "env-secret"),
        ],
    )
    .stdin(Stdio::null())
    .output()
    .expect("run mail-mcp");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "startup should fail");
    assert!(output.stdout.is_empty(), "stdout must stay empty");
    assert!(stderr.contains("MAIL_UPDATE_CHECK"), "{stderr}");
}

#[test]
fn transport_in_the_default_file_does_not_leave_stdio_clients_waiting() {
    let text = FILE_ACCOUNT.replace(
        "[settings]\n",
        "[settings]\ntransport = \"http\"\nhttp_port = 0\n",
    );
    let dirs = Dirs::with_default_config(&text);
    let mut child = server(&dirs, &[]).spawn().expect("spawn mail-mcp");
    drop(child.stdin.take());
    let deadline = Instant::now() + TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("mail-mcp kept running with transport in the default file");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stdout = String::new();
    let mut stderr = String::new();
    child
        .stdout
        .take()
        .expect("stdout")
        .read_to_string(&mut stdout)
        .expect("read stdout");
    child
        .stderr
        .take()
        .expect("stderr")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    assert!(!status.success(), "startup should fail");
    assert!(stdout.is_empty(), "stdout must stay empty: {stdout}");
    assert!(stderr.contains("unknown key"), "{stderr}");
}

#[test]
fn transport_still_comes_from_the_environment() {
    let dirs = Dirs::with_default_config(FILE_ACCOUNT);
    let output = server(
        &dirs,
        &[("MAIL_MCP_TRANSPORT", "http"), ("MAIL_MCP_HTTP_PORT", "0")],
    )
    .args(["config", "validate"])
    .stdin(Stdio::null())
    .output()
    .expect("validate");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    assert!(stdout.contains("transport: http"), "{stdout}");
}

/// Plaintext IMAP stand-in for one connection. `auth_reply` answers
/// AUTHENTICATE XOAUTH2 and LOGIN (for example `OK done` or `NO ...`).
/// The returned channel yields the decoded SASL and LOGIN lines it saw.
fn fake_imap(auth_reply: &'static str) -> (u16, Receiver<Vec<String>>) {
    use base64::Engine;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("imap listener");
    let port = listener.local_addr().expect("imap address").port();
    let (sender, seen) = mpsc::channel();
    std::thread::spawn(move || {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let mut writer = stream.try_clone().expect("clone stream");
        let mut reader = BufReader::new(stream);
        let mut lines = Vec::new();
        let _ = writer.write_all(b"* OK fake IMAP ready\r\n");
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let mut parts = line.trim_end().splitn(3, ' ');
            let tag = parts.next().unwrap_or("*").to_owned();
            let command = parts.next().unwrap_or("").to_ascii_uppercase();
            let rest = parts.next().unwrap_or("").to_owned();
            let reply = match command.as_str() {
                "AUTHENTICATE" => {
                    let _ = writer.write_all(b"+ \r\n");
                    let mut sasl = String::new();
                    let _ = reader.read_line(&mut sasl);
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(sasl.trim())
                        .unwrap_or_default();
                    lines.push(format!("SASL {}", String::from_utf8_lossy(&decoded)));
                    lines.push(format!("RAW {}", sasl.trim()));
                    format!("{tag} {auth_reply}\r\n")
                }
                "LOGIN" => {
                    lines.push(format!("LOGIN {rest}"));
                    format!("{tag} {auth_reply}\r\n")
                }
                "CAPABILITY" => format!("* CAPABILITY IMAP4rev1 AUTH=XOAUTH2\r\n{tag} OK done\r\n"),
                "LOGOUT" => format!("* BYE\r\n{tag} OK done\r\n"),
                _ => format!("{tag} OK done\r\n"),
            };
            let _ = writer.write_all(reply.as_bytes());
            if command == "LOGOUT" || (reply.contains(" NO ") && command != "CAPABILITY") {
                break;
            }
        }
        let _ = sender.send(lines);
    });
    (port, seen)
}

/// Fail if any secret, or the raw base64 SASL line carrying it, is in `text`.
fn assert_no_leak(text: &str, secrets: &[&str], lines: &[String]) {
    for secret in secrets {
        assert!(!text.contains(secret), "secret leaked");
    }
    for raw in lines.iter().filter_map(|line| line.strip_prefix("RAW ")) {
        assert!(!raw.is_empty() && !text.contains(raw), "SASL blob leaked");
    }
}

/// The environment an embedding host such as ERPSync Host launches with.
fn embedded_env(port: &str) -> Vec<(&'static str, String)> {
    vec![
        ("MAIL_CONFIG_FILE", "none".to_owned()),
        ("MAIL_DOTENV", "false".to_owned()),
        ("MAIL_UPDATE_CHECK", "false".to_owned()),
        ("MAIL_IMAP_WRITE_ENABLED", "false".to_owned()),
        ("MAIL_SMTP_WRITE_ENABLED", "false".to_owned()),
        ("MAIL_DRAFTS_ENABLED", "false".to_owned()),
        ("MAIL_IMAP_WORK_HOST", "127.0.0.1".to_owned()),
        ("MAIL_IMAP_WORK_PORT", port.to_owned()),
        ("MAIL_IMAP_WORK_SECURE", "false".to_owned()),
        ("MAIL_IMAP_WORK_USER", "user@outlook.com".to_owned()),
        ("RUST_LOG", "trace".to_owned()),
    ]
}

/// Run `imap_verify_account` for account `work`; returns the tool envelope,
/// stderr, and whether any HTTPS request (a token refresh) was attempted.
fn verify_work_account(env: &[(&'static str, String)]) -> (Value, String, bool) {
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").expect("proxy listener");
    let proxy_url = format!("http://{}", proxy.local_addr().expect("proxy address"));
    let dirs = Dirs::without_config();
    let pairs: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let mut cmd = server(&dirs, &pairs);
    for key in ["NO_PROXY", "no_proxy", "HTTP_PROXY", "http_proxy"] {
        cmd.env_remove(key);
    }
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        cmd.env(key, &proxy_url);
    }
    let mut session = Session::start(cmd);
    session.initialize();
    let response = session.request(
        3,
        "tools/call",
        json!({"name": "imap_verify_account", "arguments": {"account_id": "work"}}),
    );
    let result = &response["result"];
    let envelope = match result.get("structuredContent") {
        Some(structured) => structured.clone(),
        None => {
            let text = result["content"][0]["text"].as_str().expect("tool text");
            serde_json::from_str(text).expect("tool text is JSON")
        }
    };
    let stderr = session.finish();
    proxy.set_nonblocking(true).expect("nonblocking proxy");
    (envelope, stderr, proxy.accept().is_ok())
}

#[test]
fn host_managed_access_token_authenticates_imap_without_refresh() {
    let token = "EwBIA8l6BAAU.host-access-token-accepted";
    let (port, seen) = fake_imap("OK AUTHENTICATE completed");
    let mut env = embedded_env(&port.to_string());
    env.push(("MAIL_OAUTH2_WORK_PROVIDER", "microsoft".to_owned()));
    env.push(("MAIL_OAUTH2_WORK_ACCESS_TOKEN", token.to_owned()));
    let (envelope, stderr, refreshed) = verify_work_account(&env);
    let lines = seen.recv_timeout(TIMEOUT).expect("fake IMAP lines");
    assert_eq!(
        lines.first().map(String::as_str),
        Some(format!("SASL user=user@outlook.com\x01auth=Bearer {token}\x01\x01").as_str()),
        "{lines:?}"
    );
    assert_eq!(envelope["data"]["ok"], json!(true), "{envelope}");
    assert_eq!(
        envelope["summary"],
        json!("Account verification succeeded"),
        "{envelope}"
    );
    assert!(
        !refreshed,
        "a host-managed token must not trigger a refresh"
    );
    assert_no_leak(&stderr, &[token], &lines);
    assert_no_leak(&envelope.to_string(), &[token], &lines);
}

#[test]
fn rejected_access_token_is_auth_failed_without_the_token() {
    let token = "EwBIA8l6BAAU.host-access-token-expired";
    let (port, seen) = fake_imap("NO AUTHENTICATE failed.");
    let mut env = embedded_env(&port.to_string());
    env.push(("MAIL_OAUTH2_WORK_PROVIDER", "microsoft".to_owned()));
    env.push(("MAIL_OAUTH2_WORK_ACCESS_TOKEN", token.to_owned()));
    let (envelope, stderr, refreshed) = verify_work_account(&env);
    let issue = &envelope["data"]["issues"][0];
    assert_eq!(envelope["data"]["ok"], json!(false), "{envelope}");
    assert_eq!(
        envelope["summary"],
        json!("Account verification failed"),
        "{envelope}"
    );
    assert_eq!(issue["code"], json!("auth_failed"), "{envelope}");
    assert_eq!(issue["stage"], json!("connect_authenticated"), "{envelope}");
    let message = issue["message"].as_str().expect("issue message");
    assert!(message.contains("AUTHENTICATE failed."), "{message}");
    assert!(
        message.contains("MAIL_OAUTH2_WORK_ACCESS_TOKEN"),
        "{message}"
    );
    assert!(
        !refreshed,
        "a rejected host-managed token must not be refreshed"
    );
    let lines = seen.recv_timeout(TIMEOUT).expect("fake IMAP lines");
    assert!(lines.iter().any(|l| l.starts_with("RAW ")), "{lines:?}");
    assert_no_leak(&stderr, &[token], &lines);
    assert_no_leak(&envelope.to_string(), &[token], &lines);
}

#[test]
fn login_rejection_is_auth_failed_with_the_server_text() {
    let pass = "wrong-app-password-value";
    let (port, seen) = fake_imap(
        "NO [ALERT] Application-specific password required: https://support.google.com/accounts/answer/185833 (Failure)",
    );
    let mut env = embedded_env(&port.to_string());
    env.push(("MAIL_IMAP_WORK_PASS", pass.to_owned()));
    let (envelope, stderr, _) = verify_work_account(&env);
    let lines = seen.recv_timeout(TIMEOUT).expect("fake IMAP lines");
    assert!(lines.iter().any(|l| l.starts_with("LOGIN")), "{lines:?}");
    let issue = &envelope["data"]["issues"][0];
    assert_eq!(issue["code"], json!("auth_failed"), "{envelope}");
    let message = issue["message"].as_str().expect("issue message");
    assert!(
        message.contains("[ALERT] Application-specific password required"),
        "{message}"
    );
    assert!(
        !envelope.to_string().contains(pass),
        "password leaked to the result"
    );
    assert!(!stderr.contains(pass), "password leaked to stderr");
}

/// Plaintext SMTP stand-in for one connection; `auth_reply` answers AUTH
/// (for example `235 2.7.0 Accepted`). Yields the decoded XOAUTH2 strings.
fn fake_smtp(auth_reply: &'static str) -> (u16, Receiver<Vec<String>>) {
    use base64::Engine;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("smtp listener");
    let port = listener.local_addr().expect("smtp address").port();
    let (sender, seen) = mpsc::channel();
    std::thread::spawn(move || {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let mut writer = stream.try_clone().expect("clone stream");
        let mut reader = BufReader::new(stream);
        let mut lines = Vec::new();
        let _ = writer.write_all(b"220 fake ESMTP\r\n");
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let upper = line.trim_end().to_ascii_uppercase();
            let reply = if upper.starts_with("EHLO") {
                "250-fake\r\n250 AUTH XOAUTH2\r\n".to_owned()
            } else if upper.starts_with("AUTH XOAUTH2") {
                let mut initial = line.trim_end()["AUTH XOAUTH2".len()..].trim().to_owned();
                if initial.is_empty() {
                    let _ = writer.write_all(b"334 \r\n");
                    let mut next = String::new();
                    let _ = reader.read_line(&mut next);
                    initial = next.trim().to_owned();
                }
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(&initial)
                    .unwrap_or_default();
                lines.push(format!("SASL {}", String::from_utf8_lossy(&decoded)));
                lines.push(format!("RAW {initial}"));
                format!("{auth_reply}\r\n")
            } else if upper.starts_with("QUIT") {
                "221 bye\r\n".to_owned()
            } else {
                "250 ok\r\n".to_owned()
            };
            let _ = writer.write_all(reply.as_bytes());
            if upper.starts_with("QUIT") || reply.starts_with('5') {
                break;
            }
        }
        let _ = sender.send(lines);
    });
    (port, seen)
}

/// Run `smtp_verify_account` for account `work` with a host-managed token.
fn verify_work_smtp(auth_reply: &'static str, token: &str) -> (Value, String, Vec<String>) {
    let (port, seen) = fake_smtp(auth_reply);
    let dirs = Dirs::without_config();
    let port = port.to_string();
    let mut env: Vec<(&str, &str)> = vec![
        ("MAIL_CONFIG_FILE", "none"),
        ("MAIL_DOTENV", "false"),
        ("MAIL_UPDATE_CHECK", "false"),
        ("MAIL_SMTP_WORK_HOST", "127.0.0.1"),
        ("MAIL_SMTP_WORK_PORT", &port),
        ("MAIL_SMTP_WORK_SECURE", "plain"),
        ("MAIL_SMTP_WORK_USER", "user@outlook.com"),
        ("MAIL_OAUTH2_WORK_PROVIDER", "microsoft"),
        ("MAIL_OAUTH2_WORK_ACCESS_TOKEN", token),
        ("RUST_LOG", "trace"),
    ];
    // An IMAP account is required at startup; it is never contacted here.
    env.extend([
        ("MAIL_IMAP_WORK_HOST", "imap.example.invalid"),
        ("MAIL_IMAP_WORK_USER", "user@outlook.com"),
    ]);
    let mut session = Session::start(server(&dirs, &env));
    session.initialize();
    let response = session.response(
        3,
        "tools/call",
        json!({"name": "smtp_verify_account", "arguments": {"account_id": "work"}}),
    );
    let stderr = session.finish();
    let lines = seen.recv_timeout(TIMEOUT).unwrap_or_default();
    (response, stderr, lines)
}

#[test]
fn host_managed_access_token_authenticates_smtp() {
    let token = "EwBIA8l6BAAU.host-smtp-token";
    let (response, stderr, lines) = verify_work_smtp("235 2.7.0 Accepted", token);
    assert!(response.get("error").is_none(), "{response}");
    assert_eq!(
        lines.first().map(String::as_str),
        Some(format!("SASL user=user@outlook.com\x01auth=Bearer {token}\x01\x01").as_str()),
        "{lines:?} {response}"
    );
    assert_no_leak(&stderr, &[token], &lines);
    assert_no_leak(&response.to_string(), &[token], &lines);

    let (response, stderr, lines) =
        verify_work_smtp("535 5.7.3 Authentication unsuccessful", token);
    assert!(lines.iter().any(|l| l.starts_with("RAW ")), "{lines:?}");
    let text = response.to_string();
    assert_eq!(
        response["error"]["data"]["code"],
        json!("auth_failed"),
        "{text}"
    );
    assert!(text.contains("535"), "{text}");
    assert_no_leak(&stderr, &[token], &lines);
    assert_no_leak(&text, &[token], &lines);
}

/// A prompt-injected `output_dir` outside the download directory is refused
/// as `invalid_input` before any IMAP connection, and nothing is created there.
#[test]
fn attachment_output_dir_outside_the_download_dir_is_rejected() {
    let dirs = Dirs::without_config();
    let downloads = dirs.work.path().join("downloads");
    let autostart = dirs.home.path().join(".config").join("autostart");
    let downloads_value = downloads.to_str().expect("utf-8 path").to_owned();
    let mut env = embedded_env("1");
    env.push(("MAIL_IMAP_WORK_PASS", "unused".to_owned()));
    env.push(("MAIL_ATTACHMENT_DOWNLOAD_DIR", downloads_value));
    env.retain(|(key, _)| *key != "RUST_LOG");
    let pairs: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let mut session = Session::start(server(&dirs, &pairs));
    session.initialize();
    for (id, output_dir) in [
        (3, autostart.to_str().expect("utf-8 path").to_owned()),
        (4, "../escape".to_owned()),
    ] {
        let response = session.response(
            id,
            "tools/call",
            json!({"name": "imap_get_attachment", "arguments": {
                "account_id": "work",
                "message_id": "imap:work:INBOX:1:2",
                "part_id": "2",
                "output_dir": output_dir,
            }}),
        );
        let error = &response["error"];
        assert_eq!(error["data"]["code"], json!("invalid_input"), "{response}");
        let message = error["message"].as_str().expect("error message");
        assert!(message.contains("output_dir must be inside"), "{message}");
    }
    session.finish();
    assert!(!autostart.exists(), "nothing may be created outside");
    assert!(!dirs.work.path().join("escape").exists());
}
