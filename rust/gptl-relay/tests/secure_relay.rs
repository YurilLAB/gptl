//! Launch the shipped secure-relay process with disposable keys and loopback
//! peers. No external directory, GeoIP service, DNS or remote exit is needed.

use gptl_relay::audit::{AuditLogger, SecurityEvent, TamperEvidentLog};
use gptl_transport::{
    handshake::{client_finish, client_initiate},
    storage, Circuit, RelayConn, RelayStaticKey,
};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(10);

fn command(dir: &Path, settings: &str) -> Command {
    fs::write(dir.join("test.toml"), settings).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_secure-relay"));
    for name in [
        "GPTL_BIND_ADDRESS",
        "GPTL_PORT",
        "GPTL_MFA_REQUIRED",
        "GPTL_SESSION_TTL_MINUTES",
        "GPTL_SECURITY_LEVEL",
    ] {
        cmd.env_remove(name);
    }
    cmd.current_dir(dir)
        .env("GPTL_RELAY_CONFIG", "test.toml")
        .env("RUST_LOG", "info")
        .env("TOKIO_WORKER_THREADS", "2")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

async fn refused_start(cmd: &mut Command, message: &str) {
    let out = timeout(WAIT, cmd.output()).await.unwrap().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(message), "{stderr}");
    assert!(!stderr.contains("panicked"));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("Relay server listening"));
}

async fn start(dir: &Path, options: &str) -> (Child, SocketAddr) {
    let settings = format!(
        r#"[server]
bind_address = "127.0.0.1:1"
identity_key_path = "relay.key"
{options}"#
    );
    start_config(dir, &settings).await
}

async fn start_config(dir: &Path, settings: &str) -> (Child, SocketAddr) {
    start_command(&mut command(dir, settings)).await
}

async fn start_command(cmd: &mut Command) -> (Child, SocketAddr) {
    let mut child = cmd.env("GPTL_PORT", "0").spawn().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let addr = timeout(WAIT, async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if let Some((_, addr)) = line.split_once("Relay server listening on ") {
                return Some(addr.trim().parse::<SocketAddr>().unwrap());
            }
        }
        None
    })
    .await
    .expect("no listener readiness message");
    let Some(addr) = addr else {
        let output = child.wait_with_output().await.unwrap();
        panic!(
            "relay exited early: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    assert!(addr.ip().is_loopback());
    assert_ne!(addr.port(), 0);
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    (child, addr)
}

fn identity(dir: &Path) -> [u8; 32] {
    let key = RelayStaticKey::generate();
    storage::create_key(&dir.join("relay.key"), &key.private).unwrap();
    key.public
}

async fn handshake(addr: SocketAddr, public: &[u8; 32]) -> Circuit {
    timeout(WAIT, async {
        let mut conn = RelayConn::connect(addr).await.unwrap();
        let (create, pending) = client_initiate(1, public).unwrap();
        conn.send(&create).await.unwrap();
        let response = conn.recv().await.unwrap();
        let keys = client_finish(pending, &response).unwrap();
        Circuit::new(1, keys, conn)
    })
    .await
    .expect("relay handshake timed out")
}

async fn closed(addr: SocketAddr) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut byte = [0];
    assert_eq!(
        timeout(WAIT, stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

async fn history(dir: &Path, count: usize) -> TamperEvidentLog {
    timeout(WAIT, async {
        loop {
            let bytes = fs::read(dir.join("events.json")).unwrap();
            let log: TamperEvidentLog = serde_json::from_slice(&bytes).unwrap();
            if log.entries.len() >= count {
                assert_eq!(log.entries.len(), count);
                return log;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("missing admission records")
}

fn decision(log: &TamperEvidentLog, index: usize, expected: Option<&str>) {
    let entry = &log.entries[index];
    assert_eq!(entry.sequence, index as u64);
    assert_eq!(entry.data.context.client_ip, "redacted");
    assert!(entry.data.context.client_fingerprint.is_none());
    let SecurityEvent::SecurityEvent(event) = &entry.data.event else {
        panic!("expected a connection event");
    };
    if let Some(reason) = expected {
        assert_eq!(event.event_type, "connection_rejected");
        assert_eq!(event.details.as_ref().unwrap()["reason"], reason);
    } else {
        assert_eq!(event.event_type, "connection_accepted");
    }
}

#[tokio::test]
async fn peer_ip_logging_requires_opt_in_and_preserves_previous_signed_history() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let public = identity(dir);
    let mut old = None;
    for (index, retain) in [true, false].into_iter().enumerate() {
        let settings = format!("[audit]\nlog_file_path = 'events.json'\nrecord_peer_ip = {retain}");
        let (mut child, addr) = start(dir, &settings).await;
        handshake(addr, &public).await.destroy().await;
        let log = history(dir, index + 1).await;
        child.kill().await.unwrap();
        let first = serde_json::to_value(&log.entries[0]).unwrap();
        if let Some(previous) = &old {
            assert_eq!(previous, &first);
            decision(&log, index, None);
        } else {
            assert_eq!(log.entries[0].data.context.client_ip, "127.0.0.1");
            old = Some(first);
        }
    }
    let logger = AuditLogger::open_persistent(&dir.join("events.json"), None)
        .await
        .unwrap();
    assert_eq!(logger.verify_integrity().await.valid_entries, 2);
}

#[tokio::test]
async fn documented_configuration_works_with_a_persistent_node_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let state = dir.join("relay-state");
    fs::create_dir(&state).unwrap();
    let public = identity(&state);
    let settings = include_str!("../secure-relay.example.toml");
    let (mut child, addr) = start_config(dir, settings).await;
    handshake(addr, &public).await.destroy().await;
    decision(&history(&state, 1).await, 0, None);
    child.kill().await.unwrap();

    let reused = format!("{settings}\nsigning_key_path = 'relay-state/relay.key'");
    refused_start(&mut command(dir, &reused), "separate relay identity").await;
    assert_eq!(history(&state, 1).await.entries.len(), 1);
}

#[tokio::test]
async fn relay_preserves_identity_policy_and_verified_history_across_restarts() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let public = identity(dir);
    let options = r#"
[security]
allowed_cidrs = ["127.0.0.0/8"]
level = "maximum"
[rate_limit]
requests_per_ip_per_minute = 1
[audit]
log_file_path = "events.json"
"#;
    let (mut child, addr) = start(dir, options).await;
    let mut circuit = handshake(addr, &public).await;
    let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = destination.local_addr().unwrap().port();
    let mut request = circuit.open_stream("127.0.0.1", port).await.unwrap();
    timeout(WAIT, circuit.step()).await.unwrap().unwrap();
    let refusal = timeout(WAIT, request.wait_connected())
        .await
        .unwrap()
        .unwrap_err();
    assert!(refusal.to_string().contains("private address blocked"));
    closed(addr).await;
    let log = history(dir, 2).await;
    decision(&log, 0, None);
    decision(&log, 1, Some("rate_limit"));
    let original = fs::read(dir.join("events.json.key")).unwrap();
    circuit.destroy().await;
    child.kill().await.unwrap();

    let (mut child, addr) = start(dir, options).await;
    handshake(addr, &public).await.destroy().await;
    let log = history(dir, 3).await;
    decision(&log, 2, None);
    child.kill().await.unwrap();
    assert_eq!(fs::read(dir.join("events.json.key")).unwrap(), original);
    let path = dir.join("events.json");
    let logger = AuditLogger::open_persistent(&path, None).await.unwrap();
    let report = logger.verify_integrity().await;
    assert!(report.is_valid());
    assert_eq!(report.valid_entries, 3);
    drop(logger);

    let mut saved: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    saved["entries"][0]["data"]["event"]["data"]["description"] = "changed".into();
    let altered = serde_json::to_vec(&saved).unwrap();
    fs::write(&path, &altered).unwrap();
    let mut cmd = command(
        dir,
        "[server]\nbind_address = '127.0.0.1:0'\n[audit]\nlog_file_path = 'events.json'",
    );
    refused_start(&mut cmd, "Invalid saved audit log").await;
    assert_eq!(fs::read(&path).unwrap(), altered);
}

#[tokio::test]
async fn maximum_mode_recovers_without_recording_a_denied_peer_as_accepted() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let public = identity(dir);
    let options = "[security]\nlevel = 'maximum'\n[audit]\nlog_file_path = 'events.json'";
    let (mut child, addr) = start(dir, options).await;
    let path = dir.join("events.json");
    let saved = dir.join("saved.json");

    // Make atomic replacement fail on every platform, even when run as root.
    fs::rename(&path, &saved).unwrap();
    fs::create_dir(&path).unwrap();
    closed(addr).await;
    fs::remove_dir(&path).unwrap();
    fs::rename(saved, &path).unwrap();

    handshake(addr, &public).await.destroy().await;
    child.kill().await.unwrap();
    let log = history(dir, 1).await;
    decision(&log, 0, None);
    let reopened = AuditLogger::open_persistent(&path, None).await.unwrap();
    assert_eq!(reopened.verify_integrity().await.valid_entries, 1);
}

#[tokio::test]
async fn configured_deny_rules_and_offline_feed_apply_before_the_handshake() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    identity(dir);
    fs::write(dir.join("threats.txt"), "# synthetic\n::ffff:127.0.0.1\n").unwrap();
    for (i, rule) in [
        "allowed_cidrs = ['192.0.2.0/24']",
        "allowed_cidrs = ['127.0.0.0/8']\nblocked_cidrs = ['127.0.0.1/32']",
        "threat_blocklist_path = 'threats.txt'",
    ]
    .iter()
    .enumerate()
    {
        let settings = format!(
            "[security]\n{rule}\n[audit]\nlog_file_path = 'events.json'\nlog_level = 'warning'"
        );
        let (mut child, addr) = start(dir, &settings).await;
        closed(addr).await;
        decision(&history(dir, i + 1).await, i, Some("ip_policy"));
        child.kill().await.unwrap();
    }
}

#[tokio::test]
async fn per_peer_capacity_and_handshake_timeout_work_without_minute_quotas() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let public = identity(dir);
    let (mut child, addr) = start(
        dir,
        r#"max_connections_per_ip = 1
request_timeout_secs = 1
[rate_limit]
enabled = false
requests_per_ip_per_minute = 0
[audit]
log_file_path = "events.json"
"#,
    )
    .await;
    let mut circuit = handshake(addr, &public).await;
    closed(addr).await;
    decision(&history(dir, 2).await, 1, Some("capacity"));
    circuit.destroy().await;
    child.kill().await.unwrap();

    let (mut child, addr) = start(
        dir,
        "request_timeout_secs = 1\n[audit]\nlog_to_file = false",
    )
    .await;
    closed(addr).await;
    handshake(addr, &public).await.destroy().await;
    child.kill().await.unwrap();
    assert_eq!(history(dir, 2).await.entries.len(), 2);
}

#[tokio::test]
async fn explicit_config_wins_and_invalid_arguments_never_open_a_listener() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = r#"[server]
bind_address = "127.0.0.1:9443"
[security]
blocked_cidrs = ["127.0.0.1/32"]
[audit]
log_file_path = "events.json"
"#;
    fs::write(dir.join("selected.toml"), config).unwrap();
    let mut cmd = command(dir, "invalid TOML");
    let (mut child, addr) = start_command(cmd.args(["--config", "selected.toml"])).await;
    closed(addr).await;
    decision(&history(dir, 1).await, 0, Some("ip_policy"));
    child.kill().await.unwrap();

    let base = "[server]\nbind_address = '127.0.0.1:0'\n[audit]\nlog_to_file = false";
    refused_start(
        command(dir, base).args(["--config", "absent.toml"]),
        "read config",
    )
    .await;
    refused_start(command(dir, base).arg("--config"), "--config").await;
    refused_start(command(dir, base).arg("--confgi"), "--confgi").await;
    refused_start(
        command(dir, base).args(["--config", "test.toml", "--config", "selected.toml"]),
        "--config",
    )
    .await;
    let mut cmd = command(dir, "invalid TOML");
    let help = cmd.arg("--help").output();
    let help = timeout(WAIT, help).await.unwrap().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--config <PATH>"));
}

#[tokio::test]
async fn malformed_configuration_identifies_the_location_without_echoing_input() {
    let dir = tempfile::tempdir().unwrap();
    for line in [
        "request_timeout_secs = 'private-fixture'",
        "private-fixture = 4",
        "identity_key_path = 'private-fixture",
    ] {
        let options = format!("[server]\nbind_address = '127.0.0.1:0'\n{line}");
        let output = timeout(WAIT, command(dir.path(), &options).output())
            .await
            .unwrap()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("private-fixture"));
        assert!(stderr.contains("line 3, column"), "{stderr}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private-fixture"));
    }
    assert!(!dir.path().join("events.json").exists());
}

#[tokio::test]
async fn policy_files_are_bounded_before_creating_relay_state() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let file = fs::File::create(dir.join("too-large")).unwrap();
    let settings = "[server]\nbind_address = '127.0.0.1:0'\n[audit]\nlog_file_path = 'events.json'";
    file.set_len(1024 * 1024 + 1).unwrap();
    refused_start(
        command(dir, settings).args(["--config", "too-large"]),
        "config file exceeds",
    )
    .await;
    file.set_len(32 * 1024 * 1024 + 1).unwrap();
    let feed = format!("{settings}\n[security]\nthreat_blocklist_path = 'too-large'");
    refused_start(&mut command(dir, &feed), "local threat feed exceeds").await;
    #[cfg(unix)]
    {
        refused_start(
            command(dir, settings).args(["--config", "/dev/null"]),
            "regular file",
        )
        .await;
        let special = format!("{settings}\n[security]\nthreat_blocklist_path = '/dev/null'");
        refused_start(&mut command(dir, &special), "regular file").await;
    }
    for path in ["events.json", "events.json.key", "events.json.lock"] {
        assert!(!dir.join(path).exists());
    }
}

#[tokio::test]
async fn invalid_configuration_never_falls_back_to_a_listener() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("bad.txt"), "192.0.2.1\ninvalid").unwrap();
    for (setting, expected) in [
        ("[security]\nblocked_cidr = []", "Invalid relay configuration"),
        ("[security]\nrequire_client_cert = true", "does not implement TLS"),
        ("[security]\nblocked_cidrs = ['typo']", "Invalid CIDR"),
        ("[security]\nthreat_blocklist_path = 'bad.txt'", "line 2"),
        ("[security]\ngeoblocking_enabled = true\nallowed_countries = ['DE']\ngeoip_database = 'absent.mmdb'", "GeoIP DB"),
        ("[rate_limit]\nrequests_per_ip_per_minute = 0", "rate limit"),
        ("[rate_limit]\nrequests_per_user_per_minute = 0", "requests_per_user_per_minute"),
        ("[rate_limit]\nlogin_attempts_per_ip = 0", "login_attempts_per_ip"),
        ("[rate_limit]\nlogin_attempts_per_user = 0", "login_attempts_per_user"),
        ("[rate_limit]\nmax_backoff_minutes = 999999999", "max_backoff_minutes"),
        ("[auth]\nmax_failed_attempts = 0", "max_failed_attempts"),
        ("[auth]\nlockout_duration_minutes = 1441", "lockout_duration_minutes"),
        ("[session]\nidle_timeout_minutes = 0", "idle_timeout_minutes"),
        ("[session]\nmax_sessions_per_user = 0", "max_sessions_per_user"),
        ("[session]\nrefresh_token_ttl_days = 0", "refresh_token_ttl_days"),
        ("[audit]\nlog_level = 'mistake'", "audit.log_level"),
        ("[audit]\nretention_days = 0", "audit.retention_days"),
        ("identity_key_path = 'missing.key'", "relay identity"),
    ] {
        let cfg = format!("[server]\nbind_address = '127.0.0.1:0'\n{setting}");
        refused_start(&mut command(dir, &cfg), expected).await;
    }
    let base = "[server]\nbind_address = '127.0.0.1:0'\n[audit]\nlog_to_file = false";
    for (name, value) in [
        ("GPTL_PORT", "65536"),
        ("GPTL_MFA_REQUIRED", "typo"),
        ("GPTL_SECURITY_LEVEL", "unclear"),
        ("GPTL_SESSION_TTL_MINUTES", "hours"),
    ] {
        refused_start(command(dir, base).env(name, value), name).await;
    }
    refused_start(
        command(dir, base).env("GPTL_RELAY_CONFIG", "missing.toml"),
        "read config",
    )
    .await;
}

#[tokio::test]
async fn second_hop_checks_its_peer_and_exit_policy_independently() {
    use gptl_relay::{RelayConfig, RelayServer};
    use gptl_transport::{RelayDescriptor, RelayNode, RelayOptions};
    use std::sync::Arc;

    // Only the in-process entry fixture is allowed to reach a loopback next
    // hop. The exit runs the real binary with its normal exit restrictions.
    let entry = Arc::new(RelayNode::new(
        RelayStaticKey::generate(),
        RelayOptions::default().with_allow_private(true),
    ));
    let server = Arc::new(
        RelayServer::new(RelayConfig {
            bind_address: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .with_relay_node(entry.clone()),
    );
    let running = server.clone();
    let listener = tokio::spawn(async move { running.start().await });
    let entry_addr = timeout(WAIT, async {
        loop {
            if let Some(addr) = server.local_addr() {
                return addr;
            }
            assert!(!listener.is_finished());
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let public = identity(dir);
    for denied in [true, false] {
        let rule = if denied {
            "blocked_cidrs"
        } else {
            "allowed_cidrs"
        };
        let config = format!(
            "[security]\n{rule} = ['127.0.0.1/32']\n[audit]\nlog_file_path = 'events.json'"
        );
        let (mut exit, addr) = start(dir, &config).await;
        let descriptor = RelayDescriptor {
            nickname: "local-exit".into(),
            address: addr.to_string(),
            pubkey_hex: hex::encode(public),
        };
        let mut circuit = handshake(entry_addr, &entry.public_key()).await;
        let result = timeout(WAIT, circuit.extend(&descriptor)).await.unwrap();
        if denied {
            assert!(result.is_err());
            assert_eq!(circuit.hop_count(), 1);
            decision(&history(dir, 1).await, 0, Some("ip_policy"));
        } else {
            result.unwrap();
            assert_eq!(circuit.hop_count(), 2);
            decision(&history(dir, 2).await, 1, None);
            let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = destination.local_addr().unwrap().port();
            let mut stream = circuit.open_stream("127.0.0.1", port).await.unwrap();
            timeout(WAIT, circuit.step()).await.unwrap().unwrap();
            let error = timeout(WAIT, stream.wait_connected())
                .await
                .unwrap()
                .unwrap_err();
            assert!(error.to_string().contains("private address blocked"));
        }
        circuit.destroy().await;
        exit.kill().await.unwrap();
    }
    timeout(WAIT, server.shutdown()).await.unwrap().unwrap();
    listener.await.unwrap().unwrap();
    assert_eq!(entry.active_circuit_count(), 0);
}
