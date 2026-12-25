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

    fn initialize(&mut self) -> Value {
        let init = self.request(
            1,
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "stdio-test", "version": "0"}
            }),
        );
        self.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        init
    }

    fn account_ids(&mut self) -> Vec<String> {
        let response = self.request(
            2,
            "tools/call",
            json!({"name": "list_all_accounts", "arguments": {}}),
        );
        tool_data(&response)["accounts"]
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

fn tool_data(response: &Value) -> Value {
    assert!(response.get("error").is_none(), "{response}");
    let result = &response["result"];
    let mut envelope = match result.get("structuredContent") {
        Some(structured) => structured.clone(),
        None => {
            let text = result["content"][0]["text"].as_str().expect("tool text");
            serde_json::from_str(text).expect("tool text is JSON")
        }
    };
    envelope["data"].take()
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
    listen_once(None, imap_session, auth_reply)
}

/// A connection the fake servers talk over: plain TCP or rustls.
trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

/// Accept one connection (TLS when `tls` is set), run `session` on it and
/// send what it saw. A failed TLS handshake ends the session early.
fn listen_once(
    tls: Option<std::sync::Arc<rustls::ServerConfig>>,
    session: fn(Box<dyn Stream>, &'static str) -> Vec<String>,
    auth_reply: &'static str,
) -> (u16, Receiver<Vec<String>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let (sender, seen) = mpsc::channel();
    std::thread::spawn(move || {
        let Ok((tcp, _)) = listener.accept() else {
            return;
        };
        let stream: Box<dyn Stream> = match tls {
            None => Box::new(tcp),
            Some(config) => Box::new(rustls::StreamOwned::new(
                rustls::ServerConnection::new(config).expect("TLS session"),
                tcp,
            )),
        };
        let _ = sender.send(session(stream, auth_reply));
    });
    (port, seen)
}

fn reply(reader: &mut BufReader<Box<dyn Stream>>, text: &[u8]) {
    let _ = reader.get_mut().write_all(text);
    let _ = reader.get_mut().flush();
}

fn imap_session(stream: Box<dyn Stream>, auth_reply: &'static str) -> Vec<String> {
    use base64::Engine;
    let mut reader = BufReader::new(stream);
    let mut lines = Vec::new();
    reply(&mut reader, b"* OK fake IMAP ready\r\n");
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
        let answer = match command.as_str() {
            "AUTHENTICATE" => {
                reply(&mut reader, b"+ \r\n");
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
        reply(&mut reader, answer.as_bytes());
        if command == "LOGOUT" || (answer.contains(" NO ") && command != "CAPABILITY") {
            break;
        }
    }
    lines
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
    listen_once(None, smtp_session, auth_reply)
}

fn smtp_session(stream: Box<dyn Stream>, auth_reply: &'static str) -> Vec<String> {
    use base64::Engine;
    let mut reader = BufReader::new(stream);
    let mut lines = Vec::new();
    reply(&mut reader, b"220 fake ESMTP\r\n");
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let upper = line.trim_end().to_ascii_uppercase();
        let answer = if upper.starts_with("EHLO") {
            "250-fake\r\n250 AUTH XOAUTH2 PLAIN LOGIN\r\n".to_owned()
        } else if upper.starts_with("AUTH XOAUTH2") {
            let mut initial = line.trim_end()["AUTH XOAUTH2".len()..].trim().to_owned();
            if initial.is_empty() {
                reply(&mut reader, b"334 \r\n");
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
        } else if upper.starts_with("AUTH PLAIN") {
            lines.push("AUTH PLAIN".to_owned());
            format!("{auth_reply}\r\n")
        } else if upper.starts_with("QUIT") {
            "221 bye\r\n".to_owned()
        } else {
            "250 ok\r\n".to_owned()
        };
        reply(&mut reader, answer.as_bytes());
        if upper.starts_with("QUIT") || answer.starts_with('5') {
            break;
        }
    }
    lines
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

/// A server certificate the bundled Mozilla roots do not know, the rustls
/// configuration that serves it, and the PEM file a client must trust.
struct TlsFixture {
    dir: TempDir,
    server: std::sync::Arc<rustls::ServerConfig>,
}

impl TlsFixture {
    /// Leaf for 127.0.0.1 signed by a private CA; `ca.pem` holds the CA.
    /// With `self_signed`, the leaf signs itself and `ca.pem` holds the leaf.
    fn new(self_signed: bool) -> Self {
        let dir = TempDir::new().expect("tls dir");
        let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
        let leaf_params =
            rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).expect("leaf params");
        let (leaf, trusted) = if self_signed {
            let leaf = leaf_params
                .self_signed(&leaf_key)
                .expect("self-signed leaf");
            let pem = leaf.pem();
            (leaf, pem)
        } else {
            let ca_key = rcgen::KeyPair::generate().expect("ca key");
            let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca");
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            ca_params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "mail-mcp test CA");
            let ca = ca_params.self_signed(&ca_key).expect("ca cert");
            let issuer = rcgen::Issuer::new(ca_params, ca_key);
            let leaf = leaf_params
                .signed_by(&leaf_key, &issuer)
                .expect("signed leaf");
            (leaf, ca.pem())
        };
        fs::write(dir.path().join("ca.pem"), trusted).expect("write ca.pem");
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());
        let server = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], key)
        .expect("server certificate");
        Self {
            dir,
            server: std::sync::Arc::new(server),
        }
    }

    fn bundle(&self) -> String {
        self.dir
            .path()
            .join("ca.pem")
            .to_str()
            .expect("utf-8 path")
            .to_owned()
    }
}

/// `imap_verify_account` against a TLS server, optionally trusting `bundle`.
fn verify_imaps(fixture: &TlsFixture, bundle: Option<String>) -> Value {
    let (port, _seen) = listen_once(
        Some(fixture.server.clone()),
        imap_session,
        "OK LOGIN completed",
    );
    let mut env = embedded_env(&port.to_string());
    env.retain(|(key, _)| *key != "MAIL_IMAP_WORK_SECURE" && *key != "RUST_LOG");
    env.push(("MAIL_IMAP_WORK_SECURE", "true".to_owned()));
    env.push(("MAIL_IMAP_WORK_PASS", "imap-test-pass".to_owned()));
    if let Some(bundle) = bundle {
        env.push(("MAIL_TLS_CA_BUNDLE", bundle));
    }
    verify_work_account(&env).0
}

#[test]
fn ca_bundle_extends_imap_tls_trust() {
    let fixture = TlsFixture::new(false);
    let envelope = verify_imaps(&fixture, None);
    assert_eq!(envelope["data"]["ok"], json!(false), "{envelope}");
    let message = envelope["data"]["issues"][0]["message"]
        .as_str()
        .expect("issue message");
    assert!(message.contains("UnknownIssuer"), "{message}");

    let envelope = verify_imaps(&fixture, Some(fixture.bundle()));
    assert_eq!(envelope["data"]["ok"], json!(true), "{envelope}");
}

/// A self-signed end-entity certificate (no CA flag) can be trusted as is.
#[test]
fn self_signed_imap_certificate_can_be_trusted_directly() {
    let fixture = TlsFixture::new(true);
    let envelope = verify_imaps(&fixture, None);
    assert_eq!(envelope["data"]["ok"], json!(false), "{envelope}");
    let envelope = verify_imaps(&fixture, Some(fixture.bundle()));
    assert_eq!(envelope["data"]["ok"], json!(true), "{envelope}");
}

#[test]
fn ca_bundle_extends_smtp_tls_trust() {
    let fixture = TlsFixture::new(false);
    for (bundle, trusted) in [(None, false), (Some(fixture.bundle()), true)] {
        let (port, seen) = listen_once(
            Some(fixture.server.clone()),
            smtp_session,
            "235 2.7.0 Accepted",
        );
        let dirs = Dirs::without_config();
        let port = port.to_string();
        let mut env: Vec<(&str, &str)> = vec![
            ("MAIL_CONFIG_FILE", "none"),
            ("MAIL_DOTENV", "false"),
            ("MAIL_UPDATE_CHECK", "false"),
            ("MAIL_SMTP_WORK_HOST", "127.0.0.1"),
            ("MAIL_SMTP_WORK_PORT", &port),
            ("MAIL_SMTP_WORK_SECURE", "tls"),
            ("MAIL_SMTP_WORK_USER", "user@example.invalid"),
            ("MAIL_SMTP_WORK_PASS", "smtp-test-pass"),
            ("MAIL_IMAP_WORK_HOST", "imap.example.invalid"),
            ("MAIL_IMAP_WORK_USER", "user@example.invalid"),
            ("MAIL_IMAP_WORK_PASS", "unused"),
        ];
        if let Some(bundle) = &bundle {
            env.push(("MAIL_TLS_CA_BUNDLE", bundle));
        }
        let mut session = Session::start(server(&dirs, &env));
        session.initialize();
        let response = session.response(
            3,
            "tools/call",
            json!({"name": "smtp_verify_account", "arguments": {"account_id": "work"}}),
        );
        session.finish();
        let lines = seen.recv_timeout(TIMEOUT).unwrap_or_default();
        if trusted {
            assert!(response.get("error").is_none(), "{response}");
            assert_eq!(lines, vec!["AUTH PLAIN".to_owned()], "{response}");
        } else {
            let text = response.to_string();
            assert!(text.contains("UnknownIssuer"), "{text}");
            assert!(lines.is_empty(), "{lines:?}");
        }
    }
}

#[test]
fn unusable_ca_bundle_is_rejected_at_startup() {
    let dirs = Dirs::without_config();
    let missing = dirs.work.path().join("missing-ca.pem");
    let missing = missing.to_str().expect("utf-8 path");
    let output = server(
        &dirs,
        &[
            ("MAIL_CONFIG_FILE", "none"),
            ("MAIL_UPDATE_CHECK", "false"),
            ("MAIL_TLS_CA_BUNDLE", missing),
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
    assert!(stderr.contains("MAIL_TLS_CA_BUNDLE"), "{stderr}");
    assert!(stderr.contains("missing-ca.pem"), "{stderr}");
}

// Sender-policy fixtures use one ordered stream of events for both protocols.
// Never record LOGIN, AUTH or their payloads.
fn identity_imap(
    stream: Box<dyn Stream>,
    source: &str,
    fail: Option<&str>,
    events: &mpsc::Sender<String>,
) {
    let mut reader = BufReader::new(stream);
    reply(&mut reader, b"* OK ready\r\n");
    let mut appended_id = None;
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap() > 0 {
        let (tag, cmd) = line.trim_end().split_once(' ').unwrap();
        let mut status = "OK";
        if !cmd.starts_with("LOGIN ") && !cmd.starts_with("AUTHENTICATE ") {
            events.send(cmd.into()).unwrap();
        }
        if cmd.starts_with("LIST ") {
            reply(
                &mut reader,
                b"* LIST (\\Drafts) \"/\" \"Drafts\"\r\n* LIST (\\Sent) \"/\" \"Sent\"\r\n",
            );
        } else if cmd.starts_with("EXAMINE ") || cmd.starts_with("SELECT ") {
            reply(&mut reader, b"* 2 EXISTS\r\n* OK [UIDVALIDITY 1] valid\r\n");
        } else if cmd.starts_with("UID FETCH 2 ") {
            if fail == Some("MISSING") {
                // No FETCH data. The caller must verify whether this UID still exists.
            } else if let Some((fields, range)) = cmd.split_once("]<") {
                let section = fields.split_once("BODY.PEEK[").unwrap().1;
                let (offset, count) = range.trim_end_matches(">)").split_once('.').unwrap();
                let offset = offset.parse::<usize>().unwrap();
                let count = count.parse::<usize>().unwrap();
                assert!((1..=65_536).contains(&count));
                let source = match section {
                    "HEADER" => &source.as_bytes()[..source.find("\r\n\r\n").unwrap() + 4],
                    "" => source.as_bytes(),
                    other => panic!("unexpected partial section {other}"),
                };
                // Force short reads so the next command must use the actual offset.
                let chunk = if fail == Some("LIMIT") {
                    vec![b'x'; count]
                } else {
                    source[offset..source.len().min(offset + count.min(31))].to_vec()
                };
                let origin = if fail == Some("OFFSET") {
                    offset + 1
                } else {
                    offset
                };
                let mut fetch = format!(
                    "* 2 FETCH (UID 2 BODY[{section}]<{origin}> {{{}}}\r\n",
                    chunk.len()
                )
                .into_bytes();
                fetch.extend(chunk);
                fetch.extend_from_slice(b")\r\n");
                reply(&mut reader, &fetch);
            } else {
                let (section, literal) = if fail == Some("PEEK") && cmd.contains("BODY.PEEK[]") {
                    ("", String::new())
                } else if cmd.contains("HEADER.FIELDS") {
                    (
                        "HEADER.FIELDS (DATE FROM TO CC SUBJECT)",
                        format!("{}\r\n\r\n", source.split("\r\n\r\n").next().unwrap()),
                    )
                } else {
                    assert!(cmd.contains("BODY.PEEK[]") || cmd.contains("BODY[]"));
                    ("", source.to_owned())
                };
                let fetch = format!(
                    "* 2 FETCH (UID 2 BODY[{section}] {{{}}}\r\n{literal})\r\n",
                    literal.len()
                );
                reply(&mut reader, fetch.as_bytes());
            }
        } else if cmd == "UID SEARCH UID 2" {
            if fail == Some("MISSING") {
                reply(&mut reader, b"* SEARCH\r\n");
            } else {
                reply(&mut reader, b"* SEARCH 2\r\n");
            }
        } else if cmd.starts_with("UID SEARCH HEADER Message-ID ") {
            let id = appended_id
                .as_deref()
                .expect("draft appended before lookup");
            assert!(cmd.contains(id));
            reply(&mut reader, b"* SEARCH 3\r\n");
        } else if cmd.starts_with("APPEND ") {
            let len: usize = cmd
                .rsplit_once('{')
                .unwrap()
                .1
                .trim_end_matches('}')
                .parse()
                .unwrap();
            reply(&mut reader, b"+ ready\r\n");
            let mut bytes = vec![0; len + 2];
            reader.read_exact(&mut bytes).unwrap();
            assert_eq!(&bytes[len..], b"\r\n");
            let literal = String::from_utf8(bytes[..len].to_vec()).unwrap();
            appended_id = literal
                .lines()
                .find_map(|line| line.strip_prefix("Message-ID: ").map(str::to_owned));
            events.send(format!("LITERAL {literal}")).unwrap();
            if fail == Some("APPEND") {
                status = "NO";
            }
        } else if cmd.starts_with("UID STORE ") && fail == Some("STORE") {
            status = "NO";
        } else if cmd == "UID EXPUNGE 2" {
            if fail == Some("EXPUNGE") {
                status = "NO";
            } else {
                reply(&mut reader, b"* 2 EXPUNGE\r\n");
            }
        } else if cmd == "LOGOUT" {
            reply(&mut reader, b"* BYE\r\n");
        }
        reply(&mut reader, format!("{tag} {status} done\r\n").as_bytes());
        line.clear();
    }
}

fn identity_smtp(stream: Box<dyn Stream>, events: &mpsc::Sender<String>) {
    let mut reader = BufReader::new(stream);
    reply(&mut reader, b"220 fake ESMTP\r\n");
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap() > 0 {
        let command = line.trim_end();
        if command.starts_with("EHLO ") {
            reply(&mut reader, b"250-fake\r\n250 AUTH PLAIN\r\n");
        } else if command.starts_with("AUTH PLAIN") {
            reply(&mut reader, b"235 accepted\r\n");
        } else if command == "DATA" {
            reply(&mut reader, b"354 enter message\r\n");
            let mut data = String::new();
            while !data.ends_with("\r\n.\r\n") {
                assert!(reader.read_line(&mut data).unwrap() > 0);
            }
            data.truncate(data.len() - 3);
            events.send(format!("DATA {data}")).unwrap();
            reply(&mut reader, b"250 queued\r\n");
        } else if command == "QUIT" {
            reply(&mut reader, b"221 bye\r\n");
            break;
        } else {
            if command.starts_with("MAIL FROM:") || command.starts_with("RCPT TO:") {
                events.send(command.into()).unwrap();
            }
            reply(&mut reader, b"250 OK\r\n");
        }
        line.clear();
    }
}

fn identity_call(
    tool: &str,
    args: Value,
    source: &'static str,
    writes: bool,
) -> (Value, Vec<String>) {
    scripted_call(tool, args, source, writes, None)
}

fn scripted_call(
    tool: &str,
    args: Value,
    source: &'static str,
    writes: bool,
    fail: Option<&str>,
) -> (Value, Vec<String>) {
    identity_exchange(tool, args, source, writes, false, fail)
}

fn identity_exchange(
    tool: &str,
    args: Value,
    source: &'static str,
    writes: bool,
    save_sent: bool,
    fail: Option<&str>,
) -> (Value, Vec<String>) {
    identity_session(
        tool,
        args,
        source,
        writes,
        save_sent,
        fail,
        Some("shop@example.com,notes@example.org"),
    )
}

fn identity_session(
    tool: &str,
    args: Value,
    source: &'static str,
    writes: bool,
    save_sent: bool,
    fail: Option<&str>,
    list: Option<&str>,
) -> (Value, Vec<String>) {
    use std::net::TcpListener;
    use std::thread;

    let imap = TcpListener::bind("127.0.0.1:0").unwrap();
    let smtp = TcpListener::bind("127.0.0.1:0").unwrap();
    imap.set_nonblocking(true).unwrap();
    smtp.set_nonblocking(true).unwrap();
    let dirs = Dirs::without_config();
    let mut command = server(
        &dirs,
        &[
            ("MAIL_CONFIG_FILE", "none"),
            ("MAIL_DOTENV", "false"),
            ("MAIL_UPDATE_CHECK", "false"),
            ("MAIL_DRAFTS_ENABLED", "true"),
            ("MAIL_IMAP_WORK_HOST", "127.0.0.1"),
            (
                "MAIL_IMAP_WORK_PORT",
                &imap.local_addr().unwrap().port().to_string(),
            ),
            ("MAIL_IMAP_WORK_SECURE", "false"),
            ("MAIL_IMAP_WORK_USER", "login@example.net"),
            ("MAIL_IMAP_WORK_PASS", "fixture"),
            ("MAIL_SMTP_WORK_HOST", "127.0.0.1"),
            (
                "MAIL_SMTP_WORK_PORT",
                &smtp.local_addr().unwrap().port().to_string(),
            ),
            ("MAIL_SMTP_WORK_SECURE", "plain"),
            ("MAIL_SMTP_WORK_USER", "login@example.net"),
            ("MAIL_SMTP_WORK_PASS", "fixture"),
            (
                "MAIL_SMTP_WRITE_ENABLED",
                if writes { "true" } else { "false" },
            ),
            (
                "MAIL_SMTP_WORK_SAVE_SENT",
                if save_sent { "true" } else { "false" },
            ),
        ],
    );
    if let Some(list) = list {
        command.env("MAIL_SMTP_WORK_FROM_ADDRESSES", list);
    }
    let mut session = Session::start(command);
    session.initialize();
    let (events, transcript) = mpsc::channel();
    let result = thread::scope(|scope| {
        let call = scope.spawn(move || {
            let response =
                session.response(2, "tools/call", json!({"name":tool, "arguments":args}));
            session.finish();
            response
        });
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let finished = call.is_finished();
            // A Sent copy can open another IMAP connection while the first is still live.
            for (listener, protocol) in [(&imap, "IMAP"), (&smtp, "SMTP")] {
                loop {
                    let tcp = match listener.accept() {
                        Ok((tcp, _)) => tcp,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => panic!("accept: {e}"),
                    };
                    tcp.set_nodelay(true).unwrap();
                    tcp.set_read_timeout(Some(TIMEOUT)).unwrap();
                    tcp.set_write_timeout(Some(TIMEOUT)).unwrap();
                    events.send(format!("CONNECT {protocol}")).unwrap();
                    let tx = events.clone();
                    scope.spawn(move || {
                        if protocol == "IMAP" {
                            identity_imap(Box::new(tcp), source, fail, &tx);
                        } else {
                            identity_smtp(Box::new(tcp), &tx);
                        }
                    });
                }
            }
            if finished {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {tool}");
            thread::sleep(Duration::from_millis(2));
        }
        call.join().unwrap()
    });
    (result, transcript.try_iter().collect())
}

const REPLY_SOURCE: &str = "From: shop@example.com\r\nTo: SHOP@example.com\r\nCc: team@example.net\r\nSubject: Test\r\nMessage-ID: <m@example.org>\r\n\r\nHi";
const REVOKED: &str = "From: revoked@example.net\r\nTo: team@example.net\r\nSubject: Test\r\nMessage-ID: <draft@example.org>\r\n\r\nHi\r\n";
const DRAFT: &str = "imap:work:Drafts:1:2";

#[test]
fn identity_activation_contract() {
    let dirs = Dirs::with_default_config(FILE_ACCOUNT);
    let mut session = Session::start(server(&dirs, &[("MAIL_UPDATE_CHECK", "false")]));
    let init = session.initialize();
    let list = session.request(2, "tools/list", json!({}));
    session.finish();
    assert!(
        init["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("from_email")
    );
    let tools = list["result"]["tools"].as_array().unwrap();
    for name in [
        "smtp_send_message",
        "smtp_reply_message",
        "smtp_forward_message",
        "draft_create",
        "draft_update",
        "draft_send",
    ] {
        let tool = tools.iter().find(|tool| tool["name"] == name).unwrap();
        assert_eq!(
            tool["inputSchema"]["properties"]
                .get("from_email")
                .is_some(),
            tool["name"] != "draft_send",
            "{name}"
        );
    }
}

#[test]
fn identity_activation_wire() {
    let args = json!({"account_id":"work","message_id":"imap:work:INBOX:1:2",
                      "body_text":"Hi","reply_all":true});
    let (r, lines) = identity_call("smtp_reply_message", args.clone(), REPLY_SOURCE, true);
    assert!(r.get("error").is_none(), "{r}");
    assert!(lines.iter().any(|l| l.starts_with("EXAMINE ")));
    if cfg!(mail_reply) {
        one_header_read(&lines, REPLY_SOURCE);
    } else {
        let fetch: Vec<_> = lines
            .iter()
            .filter(|l| l.starts_with("UID FETCH "))
            .collect();
        assert_eq!(fetch.len(), 1);
        assert!(fetch[0].starts_with("UID FETCH 2 ") && fetch[0].contains("BODY.PEEK[]"));
        assert!(!fetch[0].contains("]<"));
    }
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("MAIL FROM:<shop@example.com>"))
    );
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("RCPT TO:")).count(),
        1
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("RCPT TO:<team@example.net>"))
    );
    let data = lines.iter().find(|l| l.starts_with("DATA ")).unwrap();
    assert!(data.contains("From: shop@example.com\r\n"));
    assert!(data.contains("Cc: team@example.net\r\n"));
    assert!(!data.contains("\r\nTo:"));
    let (r, denied) = identity_call("smtp_reply_message", args, REPLY_SOURCE, false);
    assert!(r.get("error").is_some());
    assert!(denied.is_empty());
}

#[test]
fn identity_activation_cc_only() {
    let args = json!({"account_id":"work","message_id":"imap:work:INBOX:1:2","body_text":"Hi"});
    let source = "From: team@example.net\r\nCc: NOTES@example.org\r\nSubject: Test\r\nMessage-ID: <m@example.org>\r\n\r\nHi";
    let (r, lines) = identity_call("smtp_reply_message", args, source, true);
    assert_eq!(tool_data(&r)["status"], "ok");
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("MAIL FROM:<notes@example.org>"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("RCPT TO:<team@example.net>"))
    );
}

#[test]
fn identity_activation_denials() {
    let mail =
        json!({"account_id":"work","to":["team@example.net"],"subject":"Test","body_text":"Hi"});
    let mut unauthorized = mail.clone();
    unauthorized["from_email"] = json!("login@example.net");
    let reply = json!({"account_id":"work","message_id":"imap:work:INBOX:1:2","body_text":"Hi"});
    let mut forward = reply.clone();
    forward["to"] = json!(["team@example.net"]);
    let mut other = reply.clone();
    other["message_id"] = json!("imap:other:INBOX:1:2");
    let draft = json!({"account_id":"work","draft_id":DRAFT});
    for (tool, args, writes) in [
        ("smtp_send_message", unauthorized, true),
        ("smtp_forward_message", forward, true),
        ("draft_create", mail.clone(), true),
        ("smtp_reply_message", other, true),
        ("draft_send", draft.clone(), false),
    ] {
        let (r, lines) = identity_call(tool, args, REPLY_SOURCE, writes);
        assert!(r.get("error").is_some(), "{tool}: {r}");
        assert!(lines.is_empty(), "{tool}: {lines:?}");
    }

    // rmcp reports parameter deserialization failures as MCP tool errors.
    for choice in [Value::Null, json!("shop@example.com")] {
        let args = json!({"account_id":"work","draft_id":DRAFT,"from_email":choice});
        let (r, lines) = identity_call("draft_send", args, REPLY_SOURCE, true);
        assert_eq!(r["result"]["isError"], true);
        let text = r["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("draft_update") && !text.contains('@'));
        assert!(lines.is_empty());
    }

    let mut stale = reply.clone();
    stale["message_id"] = json!("imap:work:INBOX:9:2");
    let mut update = mail;
    update["draft_id"] = json!(DRAFT);
    for (tool, args, source, code) in [
        ("smtp_reply_message", stale, REPLY_SOURCE, "conflict"),
        ("draft_send", draft, REVOKED, "invalid_input"),
        ("draft_update", update, REVOKED, "invalid_input"),
        (
            "smtp_reply_message",
            reply,
            "From: bad\r\nTo: shop@example.com\r\n\r\nHi",
            "invalid_input",
        ),
    ] {
        let (r, lines) = identity_call(tool, args, source, true);
        assert_eq!(r["error"]["data"]["code"], code, "{tool}: {r}, {lines:?}");
        assert!(lines.iter().any(|l| l == "CONNECT IMAP"));
        assert_eq!(
            lines.iter().any(|l| l.starts_with("UID FETCH ")),
            code != "conflict"
        );
        assert!(!lines.iter().any(|l| {
            ["CONNECT SMTP", "MAIL FROM:", "APPEND ", "STORE ", "EXPUNGE"]
                .iter()
                .any(|op| l.contains(op))
        }));
    }
}

#[test]
fn identity_activation_revoked_fallback_is_read_only() {
    let args = json!({"account_id":"work","draft_id":DRAFT});
    let (r, lines) = scripted_call("draft_send", args, REVOKED, true, Some("PEEK"));
    assert_eq!(r["error"]["data"]["code"], "invalid_input", "{r}");
    assert!(
        r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("draft_update")
    );
    let examine = lines
        .iter()
        .position(|l| l == "EXAMINE \"Drafts\"")
        .unwrap();
    let peek = lines
        .iter()
        .position(|l| l.contains("BODY.PEEK[]"))
        .unwrap();
    let fallback = lines.iter().position(|l| l.contains("BODY[]")).unwrap();
    assert!(examine < peek && peek < fallback);
    assert!(
        !lines.iter().any(|l| {
            ["SELECT ", "CONNECT SMTP", "APPEND ", "STORE ", "EXPUNGE"]
                .iter()
                .any(|op| l.contains(op))
        }),
        "{lines:?}"
    );
}

#[test]
fn identity_activation_repair() {
    let args = json!({"account_id":"work","draft_id":DRAFT,"from_email":"NOTES@example.org",
                      "to":["team@example.net"],"subject":"Repaired","body_text":"Hi"});
    let (r, lines) = identity_call("draft_update", args.clone(), REVOKED, true);
    let data = tool_data(&r);
    assert_eq!(data["status"], "ok", "{data}, {lines:?}");
    assert_eq!(data["draft_id"], "imap:work:Drafts:1:3");
    assert!(!lines.iter().any(|l| l.starts_with("UID FETCH ")));
    assert!(lines.iter().any(|l| l == "UID SEARCH UID 2"));
    let append_index = lines.iter().position(|l| l.starts_with("APPEND ")).unwrap();
    let delete_index = lines
        .iter()
        .position(|l| l == r"UID STORE 2 +FLAGS.SILENT (\Deleted)")
        .unwrap();
    assert!(append_index < delete_index);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("LITERAL ") && l.contains("From: notes@example.org\r\n"))
    );
    assert!(lines.iter().any(|l| l == "UID EXPUNGE 2"));

    let (r, lines) = scripted_call("draft_update", args.clone(), REVOKED, true, Some("APPEND"));
    assert!(r.get("error").is_some());
    assert!(lines.iter().any(|l| l.starts_with("APPEND ")));
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("UID STORE") || l.contains("EXPUNGE"))
    );

    for fail in ["STORE", "EXPUNGE"] {
        let (r, lines) = scripted_call("draft_update", args.clone(), REVOKED, true, Some(fail));
        let data = tool_data(&r);
        assert_eq!(data["status"], "partial", "{fail}: {lines:?}");
        assert_eq!(data["previous_draft_removed"], false);
        assert_eq!(data["draft_id"], "imap:work:Drafts:1:3");
        assert_eq!(lines.iter().filter(|l| l.starts_with("APPEND ")).count(), 1);
        assert_eq!(
            lines.iter().any(|l| l.contains("EXPUNGE")),
            fail == "EXPUNGE"
        );
    }
}

#[test]
fn identity_activation_sent() {
    let source = "From: Notes <notes@example.org>\r\nTo: team@example.net\r\nBcc: extra@example.net\r\nSubject: Test\r\nMessage-ID: <draft@example.org>\r\n\r\nHi\r\n";
    let args = json!({"account_id":"work","draft_id":DRAFT,"extra":true});
    for fail in [None, Some("APPEND"), Some("STORE")] {
        let (r, lines) = identity_exchange("draft_send", args.clone(), source, true, true, fail);
        let data = tool_data(&r);
        assert_eq!(
            data["status"],
            if fail.is_some() { "partial" } else { "ok" },
            "{data}"
        );
        assert_eq!(data["saved_to_sent"], fail != Some("APPEND"));
        assert_eq!(data["draft_removed"], fail != Some("STORE"));
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("MAIL FROM:")).count(),
            1
        );
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("MAIL FROM:<notes@example.org>"))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("RCPT TO:<extra@example.net>"))
        );
        let sent = lines.iter().find_map(|l| l.strip_prefix("DATA ")).unwrap();
        assert!(sent.contains("From: Notes <notes@example.org>"));
        assert!(sent.contains("Message-ID: <draft@example.org>"));
        assert!(!sent.contains("Bcc:"));
        let archived = lines
            .iter()
            .find_map(|l| l.strip_prefix("LITERAL "))
            .unwrap();
        assert_eq!(sent, archived);
        let submitted = lines.iter().position(|l| l.starts_with("DATA ")).unwrap();
        let append = lines
            .iter()
            .position(|l| l.starts_with("APPEND \"Sent\""))
            .unwrap();
        let delete = lines
            .iter()
            .position(|l| l == r"UID STORE 2 +FLAGS.SILENT (\Deleted)")
            .unwrap();
        let select = lines.iter().position(|l| l == "SELECT \"Drafts\"").unwrap();
        assert!(submitted < append && append < select && select < delete);
    }
}

fn no_identity_writes(lines: &[String]) {
    let append = lines.iter().filter(|l| l.starts_with("APPEND ")).count();
    let smtp = lines.iter().filter(|l| *l == "CONNECT SMTP").count();
    let delete = lines
        .iter()
        .filter(|l| l.starts_with("UID STORE ") || l.starts_with("UID EXPUNGE "))
        .count();
    assert_eq!((append, smtp, delete), (0, 0, 0));
}

fn one_header_read(lines: &[String], source: &str) {
    let end = source.find("\r\n\r\n").unwrap() + 4;
    let fetches: Vec<_> = lines
        .iter()
        .filter(|l| l.starts_with("UID FETCH "))
        .collect();
    let header_reads = fetches
        .iter()
        .filter(|l| l.contains("BODY.PEEK[HEADER]<0."))
        .count();
    assert_eq!(header_reads, 1);
    let mut offsets: Vec<_> = (0..end).step_by(31).collect();
    offsets.push(end);
    assert_eq!(fetches.len(), offsets.len());
    for (cmd, offset) in fetches.into_iter().zip(offsets) {
        assert_eq!(
            cmd,
            &format!("UID FETCH 2 (UID BODY.PEEK[HEADER]<{offset}.65536>)")
        );
    }
}

fn identity_edit() -> Value {
    json!({"account_id":"work","draft_id":DRAFT,"to":["team@example.net"],"subject":"Edited","body_text":"Hi"})
}

#[test]
fn repair_cannot_skip_old_uid() {
    let mut args = identity_edit();
    args["from_email"] = json!("notes@example.org");
    for (id, fail, expected) in [
        (DRAFT, Some("MISSING"), "not_found"),
        ("imap:work:Drafts:9:2", None, "conflict"),
        ("imap:work:INBOX:1:2", None, "invalid_input"),
        ("imap:other:Drafts:1:2", None, "invalid_input"),
    ] {
        args["draft_id"] = json!(id);
        let (r, lines) = scripted_call("draft_update", args.clone(), REVOKED, true, fail);
        assert_eq!(r["error"]["data"]["code"], expected, "{r}");
        no_identity_writes(&lines);
        assert!(!lines.iter().any(|l| l.starts_with("UID FETCH ")));
        assert_eq!(
            lines.iter().any(|l| l == "UID SEARCH UID 2"),
            fail.is_some()
        );
        if id.contains("other") {
            assert!(lines.is_empty());
        }
    }
}

#[test]
fn identity_header_budget() {
    let mut args = identity_edit();
    args["from_email"] = Value::Null;
    for (fail, expected) in [
        ("LIMIT", "invalid_input"),
        ("OFFSET", "internal"),
        ("MISSING", "not_found"),
    ] {
        let (r, lines) =
            scripted_call("draft_update", args.clone(), REPLY_SOURCE, true, Some(fail));
        assert_eq!(r["error"]["data"]["code"], expected, "{fail}: {r}");
        no_identity_writes(&lines);
        if fail == "LIMIT" {
            assert!(
                lines
                    .iter()
                    .any(|l| l == "UID FETCH 2 (UID BODY.PEEK[HEADER]<41943040.1>)")
            );
        }
    }
    let (r, lines) = identity_call("draft_update", args, REPLY_SOURCE, true);
    assert_eq!(tool_data(&r)["status"], "ok", "{r}");
    one_header_read(&lines, REPLY_SOURCE);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("LITERAL ") && l.contains("From: shop@example.com\r\n"))
    );
}

#[test]
fn identity_inheritance_before_uploads() {
    for source in [
        REVOKED,
        "From: shop@example.com\r\nFrom: shop@example.com\r\n\r\nbody",
        "From: shop@example.com\r\nFrom bad@example.com\r\n\r\nbody",
    ] {
        let mut args = identity_edit();
        args["attachments"] = json!([{"content_base64":"!"}]);
        let (r, lines) = identity_call("draft_update", args, source, true);
        assert_eq!(r["error"]["data"]["code"], "invalid_input", "{r}");
        assert!(
            r["error"]["message"]
                .as_str()
                .unwrap()
                .contains("draft_update")
        );
        no_identity_writes(&lines);
        one_header_read(&lines, source);
    }
}

#[test]
fn identity_cc_only_inheritance_and_repair() {
    let valid = "From: SHOP@example.com\r\nCc: peer@example.net\r\n\r\nbody";
    let revoked = "From: revoked@example.net\r\nCc: peer@example.net\r\n\r\nbody";
    let mut args = identity_edit();
    args["to"] = json!([]);
    args["cc"] = json!(["peer@example.net"]);
    let (r, lines) = identity_call("draft_update", args.clone(), revoked, true);
    assert_eq!(r["error"]["data"]["code"], "invalid_input");
    no_identity_writes(&lines);
    if !cfg!(mail_draft_reply) {
        // Ordinary drafts cannot acquire a Cc-only edit by changing From.
        assert!(lines.is_empty());
        args["from_email"] = json!("notes@example.org");
        let (r, lines) = identity_call("draft_update", args, revoked, true);
        assert_eq!(r["error"]["data"]["code"], "invalid_input");
        assert!(lines.is_empty());
        return;
    }
    one_header_read(&lines, revoked);
    for (choice, source, expected) in [
        (Value::Null, valid, "shop@example.com"),
        (json!("NOTES@example.org"), revoked, "notes@example.org"),
    ] {
        args["from_email"] = choice;
        let (r, lines) = identity_call("draft_update", args.clone(), source, true);
        assert_eq!(tool_data(&r)["status"], "ok", "{r}");
        one_header_read(&lines, source);
        let saved = lines.iter().find(|l| l.starts_with("LITERAL ")).unwrap();
        assert!(saved.contains(&format!("From: {expected}\r\n")));
        assert!(saved.contains("Cc: peer@example.net\r\n"));
        assert!(!saved.contains("\r\nTo:"));
    }
    for (source, fail, expected) in [
        (revoked, Some("MISSING"), "not_found"),
        (REVOKED, None, "invalid_input"),
        (
            "From: revoked@example.net\r\nCc: peer@example.net\r\nBcc:\r\n\r\n",
            None,
            "invalid_input",
        ),
        (
            "From: revoked@example.net\r\nCc: peer@example.net\r\nCc: peer@example.net\r\n\r\n",
            None,
            "invalid_input",
        ),
    ] {
        let (r, lines) = scripted_call("draft_update", args.clone(), source, true, fail);
        assert_eq!(r["error"]["data"]["code"], expected, "{r}");
        no_identity_writes(&lines);
        if fail.is_none() {
            one_header_read(&lines, source);
        } else {
            assert!(lines.iter().any(|l| l == "UID SEARCH UID 2"));
        }
    }
}

#[test]
fn identity_reply_primary_target_follows_tool_support() {
    let source = "From: sender@example.net\r\nReply-To: help@example.net\r\nTo: shop@example.com\r\nSubject: Test\r\nMessage-ID: <m@example.org>\r\n\r\nHi";
    let args = json!({"account_id":"work","message_id":"imap:work:INBOX:1:2","body_text":"Hi","from_email":null});
    let (r, lines) = identity_call("smtp_reply_message", args.clone(), source, true);
    assert_eq!(tool_data(&r)["status"], "ok", "{r}");
    let target = if cfg!(mail_reply) {
        "help@example.net"
    } else {
        "sender@example.net"
    };
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("RCPT TO:")).count(),
        1
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with(&format!("RCPT TO:<{target}>")))
    );
    let data = lines.iter().find(|l| l.starts_with("DATA ")).unwrap();
    assert!(data.contains(&format!("To: {target}\r\n")));
    if cfg!(mail_draft_reply) {
        let (r, lines) = identity_call("draft_reply", args, source, false);
        assert_eq!(tool_data(&r)["status"], "ok", "{r}");
        assert!(lines.iter().any(|l| l.starts_with("LITERAL ")
            && l.contains("To: help@example.net\r\n")
            && l.contains("From: shop@example.com\r\n")));
        assert!(!lines.iter().any(|l| l == "CONNECT SMTP"));
        one_header_read(&lines, source);
    }
}

#[test]
fn identity_forward_selection_and_read_scope() {
    let source = "From: author@example.net\r\nTo: broken\r\nCc: bad\r\nReply-To: invalid\r\nSubject: Test\r\nMessage-ID: <m@example.org>\r\n\r\nHi";
    let args = json!({"account_id":"work","message_id":"imap:work:INBOX:1:2","to":["reader@example.net"],"from_email":"NOTES@example.org"});
    let (r, lines) = identity_call("smtp_forward_message", args.clone(), source, true);
    assert_eq!(tool_data(&r)["status"], "ok", "{r}");
    assert!(lines.iter().any(|l| l.starts_with("EXAMINE ")));
    assert!(!lines.iter().any(|l| l.starts_with("SELECT ")));
    let fetch: Vec<_> = lines
        .iter()
        .filter(|l| l.starts_with("UID FETCH "))
        .collect();
    if cfg!(mail_forward) {
        let mut offsets: Vec<_> = (0..source.len()).step_by(31).collect();
        offsets.push(source.len());
        assert_eq!(fetch.len(), offsets.len());
        for (line, offset) in fetch.into_iter().zip(offsets) {
            assert_eq!(
                line,
                &format!("UID FETCH 2 (UID BODY.PEEK[]<{offset}.65536>)")
            );
        }
    } else {
        assert_eq!(fetch.len(), 1);
        assert!(fetch[0].contains("BODY.PEEK[]") && !fetch[0].contains("]<"));
    }
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("RCPT TO:")).count(),
        1
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("RCPT TO:<reader@example.net>"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("MAIL FROM:<notes@example.org>"))
    );
    let data = lines.iter().find(|l| l.starts_with("DATA ")).unwrap();
    assert!(data.contains("From: notes@example.org\r\n"));
    for choice in [Value::Null, json!(" "), json!("login@example.net")] {
        let mut bad = args.clone();
        bad["from_email"] = choice;
        let (r, lines) = identity_call("smtp_forward_message", bad, source, true);
        assert_eq!(r["error"]["data"]["code"], "invalid_input", "{r}");
        assert!(lines.is_empty());
    }
}

#[test]
fn identity_legacy_default_and_explicit_rejection() {
    let mail =
        json!({"account_id":"work","to":["reader@example.net"],"body_text":"Hi","subject":"Test"});
    let reply = json!({"account_id":"work","message_id":"imap:work:INBOX:1:2","body_text":"Hi"});
    let mut forward = reply.clone();
    forward["to"] = json!(["reader@example.net"]);
    let mut update = mail.clone();
    update["draft_id"] = json!(DRAFT);
    for (tool, mut args) in [
        ("smtp_send_message", mail.clone()),
        ("smtp_reply_message", reply),
        ("smtp_forward_message", forward),
        ("draft_create", mail),
        ("draft_update", update),
    ] {
        let (r, lines) =
            identity_session(tool, args.clone(), REPLY_SOURCE, true, false, None, None);
        assert_eq!(tool_data(&r)["status"], "ok", "{tool}: {r}");
        if tool.starts_with("draft_") {
            assert!(lines.iter().any(|l| l.starts_with("LITERAL ") && l.contains("From: login@example.net\r\n")));
            assert!(!lines.iter().any(|l| l.starts_with("UID FETCH ")));
        } else {
            assert!(
                lines
                    .iter()
                    .any(|l| l.starts_with("MAIL FROM:<login@example.net>"))
            );
        }
        args["from_email"] = json!("login@example.net");
        let (r, lines) = identity_session(tool, args, REPLY_SOURCE, true, false, None, None);
        assert_eq!(r["error"]["data"]["code"], "invalid_input", "{tool}: {r}");
        assert!(lines.is_empty());
    }
}

#[test]
fn identity_read_only_fallback_is_per_tool() {
    for (tool, upgraded) in [
        ("smtp_reply_message", cfg!(mail_reply)),
        ("smtp_forward_message", cfg!(mail_forward)),
    ] {
        let mut args = json!({"account_id":"work","message_id":"imap:work:INBOX:1:2",
            "body_text":"Hi","from_email":"shop@example.com"});
        if tool == "smtp_forward_message" {
            args["to"] = json!(["team@example.net"]);
        }
        let (r, lines) = scripted_call(tool, args, REPLY_SOURCE, true, Some("PEEK"));
        assert_eq!(tool_data(&r)["status"], "ok", "{tool}: {r}");
        let examine = lines
            .iter()
            .position(|l| l.starts_with("EXAMINE "))
            .unwrap();
        assert!(!lines.iter().any(|l| l.starts_with("SELECT ")));
        let fallback = lines.iter().position(|l| l.contains("BODY[]"));
        if upgraded {
            assert!(fallback.is_none());
            assert!(lines.iter().any(|l| l.contains("]<0.")));
        } else {
            let peek = lines
                .iter()
                .position(|l| l.contains("BODY.PEEK[]"))
                .unwrap();
            assert!(examine < peek && peek < fallback.unwrap());
        }
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.starts_with("MAIL FROM:<shop@example.com>"))
                .count(),
            1
        );
    }
}

#[test]
fn identity_send_rejects_invalid_recipients_before_submission_or_deletion() {
    let args = json!({"account_id":"work","draft_id":DRAFT});
    for raw in [
        "From: shop@example.com\r\nTo: ok@example.org\r\nCc: one@example.org\r\ncC: two@example.org\r\n\r\nHi",
        "From: shop@example.com\r\nTo: ok@example.org\r\nCc: bad\r\n\r\nHi",
        "From: shop@example.com\r\nTo: ok@example.org\r\nCc: good@example.org, bad\r\n\r\nHi",
        "From: shop@example.com\r\nTo: ok@example.org\r\nCc: good@example.org,\r\n\r\nHi",
        "From: shop@example.com\r\nTo: ok@example.org\r\nCc:   \r\n\r\nHi",
        "From: shop@example.com\r\nTo: ok@example.org\r\nCc broken@example.org\r\n\r\nHi",
        "From: shop@example.com\r\nTo: ok@example.org\r\nBcc: hidden@example.org\r\nBcc: hidden@example.org\r\n\r\nHi",
        "From: shop@example.com\r\nTo: ok@example.org\r\nBcc: hidden@example.org, bad\r\n\r\nHi",
        "From: shop@example.com\r\nTo: one@example.org\r\nTo: two@example.org\r\nCc: ok@example.org\r\n\r\nHi",
        "From: shop@example.com\r\nTo: bad\r\nCc: ok@example.org\r\n\r\nHi",
    ] {
        let (r, lines) = identity_exchange("draft_send", args.clone(), raw, true, true, None);
        assert_eq!(r["error"]["data"]["code"], "invalid_input", "{r}");
        assert!(!r["error"]["message"].as_str().unwrap().contains('@'));
        assert!(lines.iter().any(|l| l == "EXAMINE \"Drafts\""));
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("UID FETCH ")).count(),
            1
        );
        assert!(!lines.iter().any(|l| l.starts_with("SELECT ")));
        no_identity_writes(&lines);
    }
}

#[test]
fn identity_send_cc_only_and_grouped_recipients_in_wire_order() {
    let args = json!({"account_id":"work","draft_id":DRAFT});
    for (raw, expected) in [
        (
            "From: Shop <SHOP@example.com>\r\nCc: \"West, Team\" <team@example.org>\r\nMessage-ID: <kept@example.com>\r\n\r\nHi\r\n",
            vec!["team@example.org"],
        ),
        (
            "From: Shop <SHOP@example.com>\r\nBcc: hidden@example.org,\r\n next@example.org\r\nCc: Teams: \"One, A\" <First@example.org>, second@example.org;,\r\n third@example.org\r\nTo: FIRST@example.org, last@example.org\r\nMessage-ID: <kept@example.com>\r\n\r\nHi\r\n",
            vec![
                "hidden@example.org",
                "next@example.org",
                "First@example.org",
                "second@example.org",
                "third@example.org",
                "last@example.org",
            ],
        ),
    ] {
        let (r, lines) = identity_call("draft_send", args.clone(), raw, true);
        let data = tool_data(&r);
        assert_eq!(data["status"], "ok", "{r}");
        assert_eq!(data["draft_removed"], true);
        assert_eq!(data["recipients_count"], expected.len());
        assert_eq!(data["message_id"], "<kept@example.com>");
        let recipients: Vec<_> = lines
            .iter()
            .filter_map(|l| {
                l.strip_prefix("RCPT TO:<")?
                    .split_once('>')
                    .map(|pair| pair.0)
            })
            .collect();
        assert_eq!(recipients, expected);
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("MAIL FROM:<SHOP@example.com>"))
        );
        let sent = lines.iter().find(|l| l.starts_with("DATA ")).unwrap();
        assert!(sent.contains("From: Shop <SHOP@example.com>\r\n"));
        assert!(sent.contains("Message-ID: <kept@example.com>\r\n"));
        assert!(sent.contains("\r\nCc: "));
        assert_eq!(sent.contains("\r\nTo: "), expected.len() > 1);
        assert!(!sent.contains("Bcc:") && !sent.contains("hidden@") && !sent.contains("next@"));
        assert!(lines.iter().any(|l| l == "UID EXPUNGE 2"));
    }
}

#[test]
fn identity_legacy_send_keeps_existing_recipient_handling() {
    let args = json!({"account_id":"work","draft_id":DRAFT});
    let raw = "From: legacy@example.com\r\nCc: a@example.org\r\nCc: b@example.org\r\n\r\nHi";
    let (r, lines) = identity_session("draft_send", args, raw, true, false, None, None);
    assert_eq!(tool_data(&r)["status"], "ok");
    assert_eq!(tool_data(&r)["recipients_count"], 2);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("RCPT TO:<a@example.org>"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("RCPT TO:<b@example.org>"))
    );
}
