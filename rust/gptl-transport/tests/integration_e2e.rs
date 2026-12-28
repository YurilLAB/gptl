//! End-to-end integration test: spawn the real gptl-node and gptl-client
//! binaries, set up a local TCP echo "exit", and drive a full SOCKS5
//! roundtrip through the proxy.  Verifies that:
//!
//!   * The two binaries actually start without panicking on Windows /
//!     macOS / Linux,
//!   * SOCKS5 negotiation completes,
//!   * The client builds a 1-hop circuit through the node,
//!   * Data sent through the proxy reaches the destination,
//!   * Data sent back from the destination reaches the client,
//!   * Closing the SOCKS5 connection tears the circuit down cleanly
//!     (no zombie tasks — verified indirectly via process exit).
//!
//! Cargo builds both binaries for this test, so it never runs an old build.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Generate a 32-byte hex relay key in a fresh tempfile and return the path.
fn make_key_file(dir: &Path) -> PathBuf {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    let path = dir.join("relay.key");
    std::fs::write(&path, hex).expect("write relay.key");
    path
}

/// Run `gptl-node --print-descriptor` and pull out the pubkey_hex from its JSON.
fn fetch_pubkey(node_bin: &Path, key_path: &Path, listen: &str) -> String {
    let out = Command::new(node_bin)
        .args([
            "--key",
            key_path.to_str().unwrap(),
            "--listen",
            listen,
            "--print-descriptor",
        ])
        .output()
        .expect("run gptl-node --print-descriptor");
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Quick-and-dirty parse — the JSON is small and tightly controlled.
    let key_marker = "\"pubkey_hex\":";
    let start = stdout
        .find(key_marker)
        .unwrap_or_else(|| panic!("pubkey_hex not in descriptor output:\n{}", stdout))
        + key_marker.len();
    let after = &stdout[start..];
    let q1 = after.find('"').expect("opening quote") + 1;
    let q2 = q1 + after[q1..].find('"').expect("closing quote");
    after[q1..q2].to_string()
}

/// Bind a free localhost port and return the SocketAddr string.
fn pick_free_port() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    drop(l); // release immediately; small race window but fine for tests
    addr.to_string()
}

/// Each test makes two roundtrips. Stop accepting after the second one.
fn spawn_echo_server() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for mut s in l.incoming().take(2).flatten() {
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = s.shutdown(Shutdown::Both);
            });
        }
    });
    addr.to_string()
}

/// Send `payload` through the SOCKS5 proxy at `proxy_addr` to `target`,
/// expecting the same payload echoed back.  Returns the received bytes.
fn socks5_echo_request(
    proxy_addr: &str,
    target_host: &str,
    target_port: u16,
    payload: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect(proxy_addr)?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;

    // SOCKS5 greeting
    s.write_all(&[0x05, 0x01, 0x00])?; // VER NMETHODS METHODS[NO_AUTH]
    let mut buf = [0u8; 2];
    s.read_exact(&mut buf)?;
    assert_eq!(buf, [0x05, 0x00], "server must select NO_AUTH");

    // CONNECT request with domain name addressing
    let host_bytes = target_host.as_bytes();
    assert!(host_bytes.len() < 255);
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8];
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req)?;

    // Read CONNECT reply: VER REP RSV ATYP=1(IPv4) BND.ADDR(4) BND.PORT(2)
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply)?;
    assert_eq!(reply[0], 0x05, "VER must be 5 in reply");
    assert_eq!(
        reply[1], 0x00,
        "REP must be 0x00 (Succeeded), got 0x{:02x}",
        reply[1]
    );

    // Echo round-trip.
    s.write_all(payload)?;
    let mut received = vec![0u8; payload.len()];
    s.read_exact(&mut received)?;

    // Half-close to let server flush.
    let _ = s.shutdown(Shutdown::Write);
    Ok(received)
}

struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Wait until a TCP connect to `addr` succeeds, or the deadline fires.
fn wait_for_listen(addr: &str, deadline: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < deadline {
        if TcpStream::connect_timeout(
            &addr.parse().expect("parse addr"),
            Duration::from_millis(200),
        )
        .is_ok()
        {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
fn end_to_end_single_hop_socks5_roundtrip() {
    let node_bin = PathBuf::from(env!("CARGO_BIN_EXE_gptl-node"));
    let client_bin = PathBuf::from(env!("CARGO_BIN_EXE_gptl-client"));

    let tmp = tempfile::tempdir().expect("tempdir");
    let key_path = make_key_file(tmp.path());
    let relay_listen = pick_free_port();

    let pubkey = fetch_pubkey(&node_bin, &key_path, &relay_listen);
    let relays_json = tmp.path().join("relays.json");
    std::fs::write(
        &relays_json,
        format!(
            "{{ \"relays\": [{{ \"nickname\": \"itrelay\", \"address\": \"{}\", \"pubkey_hex\": \"{}\" }}] }}",
            relay_listen, pubkey
        ),
    )
    .expect("write relays.json");

    // 1. Start the node.  `--allow-private` permits the echo server we're
    //    about to spawn on 127.0.0.1.  In production this flag must NOT be
    //    set or the relay becomes an LAN proxy.
    let node_log = tmp.path().join("node.log");
    let client_log = tmp.path().join("client.log");
    let node = KillOnDrop(
        Command::new(&node_bin)
            .args([
                "--key",
                key_path.to_str().unwrap(),
                "--listen",
                &relay_listen,
                "--nickname",
                "itrelay",
                "--log",
                "debug",
                "--allow-private",
            ])
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&node_log).unwrap())
            .spawn()
            .expect("spawn gptl-node"),
    );

    assert!(
        wait_for_listen(&relay_listen, Duration::from_secs(5)),
        "gptl-node didn't listen on {} within 5s",
        relay_listen
    );

    // 2. Start an echo "exit" server to act as the proxied destination.
    let echo_addr = spawn_echo_server();
    let (echo_host, echo_port) = {
        let mut parts = echo_addr.rsplitn(2, ':');
        let port: u16 = parts.next().unwrap().parse().unwrap();
        let host = parts.next().unwrap().to_string();
        (host, port)
    };

    // 3. Start the client.
    let proxy_listen = pick_free_port();
    let client = KillOnDrop(
        Command::new(&client_bin)
            .args([
                "--relays",
                relays_json.to_str().unwrap(),
                "--listen",
                &proxy_listen,
                "--hops",
                "1",
                "--log",
                "debug",
                "--selftest-timeout",
                "3",
            ])
            .stdout(std::fs::File::create(&client_log).unwrap())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn gptl-client"),
    );

    assert!(
        wait_for_listen(&proxy_listen, Duration::from_secs(10)),
        "gptl-client didn't listen on {} within 10s (self-test may have failed)",
        proxy_listen
    );

    // 4.  Do a full SOCKS5 → circuit → echo roundtrip.
    let payload = b"hello from integration_e2e!";
    let echoed = socks5_echo_request(&proxy_listen, &echo_host, echo_port, payload)
        .expect("SOCKS5 roundtrip");
    assert_eq!(echoed, payload, "echoed bytes must match what we sent");

    // 5.  A second roundtrip on a fresh SOCKS5 connection — verifies the
    //     circuit-tear-down path from the first request didn't break the
    //     proxy.
    let payload2 = b"second request, fresh circuit";
    let echoed2 = socks5_echo_request(&proxy_listen, &echo_host, echo_port, payload2)
        .expect("second SOCKS5 roundtrip");
    assert_eq!(echoed2, payload2);

    // 6.  Verify the proxy correctly RETURNS A SOCKS5 REPLY on relay
    //     rejection (not just closes the TCP connection).  Aim at an
    //     unresolvable hostname so the relay sends BeginFailed and the
    //     client converts that into REP=0x05 (ConnectionRefused).  Before
    //     the inner-error fix in proxy.rs, this resulted in
    //     `curl: (97) Failed to receive SOCKS response, proxy closed
    //     connection` — the connection just dropped without any reply.
    let mut s = TcpStream::connect(&proxy_listen).expect("connect for refuse test");
    let source_addr = s.local_addr().unwrap().to_string();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut buf = [0u8; 2];
    s.read_exact(&mut buf).unwrap();
    let bogus = "this-host-does-not-exist.invalid";
    let mut req = vec![0x05, 0x01, 0x00, 0x03, bogus.len() as u8];
    req.extend_from_slice(bogus.as_bytes());
    req.extend_from_slice(&80u16.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 0x05, "VER in reply must be 5");
    assert_ne!(
        reply[1], 0x00,
        "REP for an unresolvable target must NOT be Succeeded; got 0x{:02x}",
        reply[1]
    );

    drop(client);
    drop(node);

    // Check both sinks at debug level, including successful and refused streams.
    for file in [node_log, client_log] {
        let log = std::fs::read_to_string(file).unwrap();
        assert!(log.contains("stream"), "expected stream events");
        assert!(!log.contains(bogus), "logged a refused hostname");
        assert!(!log.contains(&echo_addr), "logged the echo destination");
        assert!(!log.contains(&source_addr), "logged the SOCKS peer");
        assert!(!log.contains("itrelay"), "logged relay selection");
        assert!(
            !log.contains("hello from integration_e2e!"),
            "logged stream contents"
        );
        assert!(
            !log.contains("second request, fresh circuit"),
            "logged stream contents"
        );
        for pair in log.split_whitespace().collect::<Vec<_>>().windows(2) {
            if matches!(pair[0], "stream" | "circuit") {
                assert!(
                    pair[1].parse::<u32>().is_err(),
                    "logged a stream or circuit identifier"
                );
            }
        }
    }
}

/// A failed startup probe must not remain eligible for guards, pooled builds
/// or an on-demand fallback. The full directory on disk stays intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_health_controls_guards_pool_and_hop_count() {
    use gptl_transport::{
        BootstrapConfig, GuardSet, RelayDescriptor, RelayNode, RelayOptions, RelayStaticKey,
    };
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::time::timeout;

    let tmp = tempfile::tempdir().unwrap();
    let directory = tmp.path().join("directory.json");
    let guards = tmp.path().join("guards.json");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node = Arc::new(RelayNode::new(
        RelayStaticKey::generate(),
        RelayOptions::default().with_allow_private(true),
    ));
    let good = RelayDescriptor {
        nickname: "ready".into(),
        address: listener.local_addr().unwrap().to_string(),
        pubkey_hex: hex::encode(node.public_key()),
    };
    tokio::spawn(node.clone().run(listener));

    let offline = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad = RelayDescriptor {
        nickname: "offline".into(),
        address: offline.local_addr().unwrap().to_string(),
        pubkey_hex: hex::encode(RelayStaticKey::generate().public),
    };
    let contacts = Arc::new(AtomicUsize::new(0));
    let counter = contacts.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = offline.accept().await {
            counter.fetch_add(1, Ordering::Relaxed);
            drop(stream);
        }
    });
    let config = BootstrapConfig {
        relays: vec![bad, good.clone()],
    };
    let raw = tmp.path().join("raw.json");
    std::fs::write(&raw, serde_json::to_vec(&config).unwrap()).unwrap();
    let authority = env!("CARGO_BIN_EXE_gptl-authority");
    let key_file = tmp.path().join("authority.key");
    let generated = Command::new(authority)
        .args(["keygen", "--key-file"])
        .arg(&key_file)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let pin = String::from_utf8(generated.stdout).unwrap();
    assert_eq!(pin.trim().len(), 64);
    let signed = Command::new(authority)
        .args(["sign", "--key-file"])
        .arg(&key_file)
        .arg("--relays")
        .arg(&raw)
        .arg("--out")
        .arg(&directory)
        .output()
        .unwrap();
    assert!(signed.status.success());
    let secret = std::fs::read_to_string(&key_file).unwrap();
    for output in [&generated.stderr, &signed.stdout, &signed.stderr] {
        assert!(!String::from_utf8_lossy(output).contains(&secret));
    }
    assert!(!pin.contains(&secret));
    let original = std::fs::read(&directory).unwrap();

    let start = |hops: &str, listen: &str| {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_gptl-client"));
        cmd.arg("--relays")
            .arg(&directory)
            .arg("--authority-key")
            .arg(pin.trim())
            .arg("--guards")
            .arg(&guards)
            .args([
                "--pool-size",
                "1",
                "--hops",
                hops,
                "--listen",
                listen,
                "--selftest-timeout",
                "3",
            ])
            .kill_on_drop(true);
        cmd
    };
    let failure = timeout(Duration::from_secs(10), start("2", "127.0.0.1:0").output())
        .await
        .expect("client started with too few healthy relays")
        .unwrap();
    assert!(!failure.status.success());
    assert!(String::from_utf8_lossy(&failure.stderr).contains("cannot build 2-hop circuit"));
    assert!(
        !guards.exists(),
        "failed startup must leave guard state alone"
    );

    let addr = pick_free_port();
    let mut client = start("1", &addr).stdout(Stdio::null()).spawn().unwrap();
    assert!(wait_for_listen(&addr, Duration::from_secs(10)));
    let saved = GuardSet::load(&guards).unwrap();
    assert_eq!(saved.guard_count(), 1);
    assert_eq!(saved.guards[0].descriptor, good);
    assert_eq!(std::fs::read(&directory).unwrap(), original);

    let target: std::net::SocketAddr = spawn_echo_server().parse().unwrap();
    for bytes in [b"first".as_slice(), b"second"] {
        let received = socks5_echo_request(&addr, "127.0.0.1", target.port(), bytes).unwrap();
        assert_eq!(received, bytes);
    }
    assert_eq!(
        node.metrics().streams_opened_total.load(Ordering::Relaxed),
        2
    );
    // Exactly one self-test per startup and no subsequent use.
    assert_eq!(contacts.load(Ordering::Relaxed), 2);
    client.kill().await.unwrap();
}

#[test]
fn startup_errors_keep_input_and_paths_out_of_output() {
    let temp = tempfile::tempdir().unwrap();
    let client = env!("CARGO_BIN_EXE_gptl-client");
    let node = env!("CARGO_BIN_EXE_gptl-node");
    let check = |binary: &str, args: &[&str]| {
        let output = Command::new(binary)
            .args(args)
            .current_dir(temp.path())
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(!output.stderr.is_empty());
        for text in [output.stdout, output.stderr] {
            assert!(!String::from_utf8_lossy(&text).contains("sentinel"));
        }
    };
    check(client, &["--relays", "sentinel-missing"]);
    std::fs::write(
        temp.path().join("directory.json"),
        r#"{"relays":"sentinel-account"}"#,
    )
    .unwrap();
    check(client, &["--relays", "directory.json"]);
    for bin in [node, client] {
        check(bin, &["--listen", "sentinel-address"]);
        check(bin, &["--sentinel-flag"]);
    }
    check(node, &["--listen", "127.0.0.1:9001", "--print-descriptor"]);
    check(
        node,
        &[
            "--max-circuits",
            "0",
            "--print-descriptor",
            "--key",
            "relay.key",
            "--listen",
            "127.0.0.1:9001",
        ],
    );
}

#[test]
fn descriptors_use_explicit_endpoints_and_a_public_key_default_name() {
    let temp = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_gptl-node"))
            .current_dir(temp.path())
            .args(["--print-descriptor", "--key", "relay.key"])
            .args(args)
            .output()
            .unwrap()
    };
    for invalid in ["127.0.0.1:0", "0.0.0.0:9001", "[::]:9001"] {
        let output = run(&["--listen", invalid]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!temp.path().join("relay.key").exists());
    }
    let output = run(&["--listen", "[::1]:9001"]);
    assert!(output.status.success());
    let directory: gptl_transport::BootstrapConfig =
        serde_json::from_slice(&output.stdout).unwrap();
    let relay = &directory.relays[0];
    assert_eq!(relay.address, "[::1]:9001");
    assert_eq!(relay.nickname, relay.pubkey_hex[..16]);
}

#[test]
fn authority_requires_a_key_file_without_printing_private_keys() {
    let temp = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_gptl-authority"))
            .current_dir(temp.path())
            .args(args)
            .output()
            .unwrap()
    };
    let sentinel = "de".repeat(32);
    for output in [
        run(&["keygen"]),
        run(&["sign", "--key", &sentinel, "--relays", "relays.json"]),
    ] {
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("--key-file"));
        assert!(!error.contains(&sentinel));
        assert!(!error
            .split_whitespace()
            .any(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())));
    }
}

#[test]
fn descriptor_requires_a_persisted_identity() {
    let temp = tempfile::tempdir().unwrap();
    let blocker = temp.path().join("file");
    std::fs::write(&blocker, b"preserve").unwrap();
    let run = |path: &Path| {
        Command::new(env!("CARGO_BIN_EXE_gptl-node"))
            .arg("--key")
            .arg(path)
            .args(["--listen", "127.0.0.1:9102", "--print-descriptor"])
            .output()
            .unwrap()
    };
    let failed = run(&blocker.join("relay.key"));
    assert!(!failed.status.success());
    assert!(failed.stdout.is_empty());
    assert_eq!(std::fs::read(&blocker).unwrap(), b"preserve");
    let path = temp.path().join("nested/relay.key");
    let (first, second) = thread::scope(|scope| {
        let concurrent = scope.spawn(|| run(&path));
        (run(&path), concurrent.join().unwrap())
    });
    assert!(first.status.success() && second.status.success());
    assert_eq!(first.stdout, second.stdout);
    let restarted = run(&path);
    assert!(restarted.status.success());
    assert_eq!(first.stdout, restarted.stdout);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
            0
        );
    }

    std::fs::write(&path, b"malformed").unwrap();
    let corrupt = run(&path);
    assert!(!corrupt.status.success());
    assert!(corrupt.stdout.is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), b"malformed");
}

#[test]
fn authority_key_files_are_exclusive_and_never_a_signing_output() {
    let tmp = tempfile::tempdir().unwrap();
    let key_file = tmp.path().join("authority.key");
    let authority = env!("CARGO_BIN_EXE_gptl-authority");
    let generate = || {
        Command::new(authority)
            .args(["keygen", "--key-file"])
            .arg(&key_file)
            .output()
            .unwrap()
    };
    assert!(generate().status.success());
    let original = std::fs::read(&key_file).unwrap();
    let duplicate = generate();
    assert!(!duplicate.status.success());
    assert!(duplicate.stdout.is_empty());

    let sign = |flag: &str, path: &Path| {
        Command::new(authority)
            .args(["sign", "--key-file"])
            .arg(&key_file)
            .arg("--relays")
            .arg(tmp.path().join("relays.json"))
            .arg(flag)
            .arg(path)
            .output()
            .unwrap()
    };
    for (flag, path) in [
        ("--out", key_file.as_path()),
        ("--key", Path::new("not-a-key")),
    ] {
        let result = sign(flag, path);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
    }
    assert!(std::fs::read(&key_file).unwrap() == original);
}

/// A relay can pass its handshake and still have no possible second hop.
/// Exercise the persisted guard set and the real pooled two-hop path together.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pooled_guards_must_have_an_eligible_partner() {
    use gptl_transport::{
        BootstrapConfig, GuardConfig, GuardSet, RelayDescriptor, RelayNode, RelayOptions,
        RelayStaticKey,
    };
    use std::sync::{atomic::Ordering, Arc};

    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("relays.json");
    let guards = temp.path().join("guards.json");
    let mut relays = Vec::new();
    let mut nodes = Vec::new();
    // The first relay shares a subnet with the second and a prefix with the
    // third. Only the second and third can form a valid pair.
    for (nickname, addr) in [
        ("relay001a", "127.0.0.1:0"),
        ("other", "127.0.0.1:0"),
        ("relay001b", "127.0.1.1:0"),
    ] {
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
        let node = Arc::new(RelayNode::new(
            RelayStaticKey::generate(),
            RelayOptions::default().with_allow_private(true),
        ));
        relays.push(RelayDescriptor {
            nickname: nickname.into(),
            address: listener.local_addr().unwrap().to_string(),
            pubkey_hex: hex::encode(node.public_key()),
        });
        tokio::spawn(node.clone().run(listener));
        nodes.push(node);
    }
    let config = BootstrapConfig { relays };
    std::fs::write(&directory, serde_json::to_vec(&config).unwrap()).unwrap();
    GuardSet::select_guards(&config.relays[..1], &GuardConfig::default())
        .save(&guards)
        .unwrap();
    let proxy = pick_free_port();
    let mut client = tokio::process::Command::new(env!("CARGO_BIN_EXE_gptl-client"))
        .arg("--relays")
        .arg(&directory)
        .arg("--guards")
        .arg(&guards)
        .args(["--listen", &proxy, "--hops", "2", "--pool-size", "1"])
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    assert!(wait_for_listen(&proxy, Duration::from_secs(10)));
    let saved = GuardSet::load(&guards).unwrap();
    assert_eq!(saved.guard_count(), 2);
    for guard in &saved.guards {
        assert!(config.relays[1..].contains(&guard.descriptor));
    }

    let target: std::net::SocketAddr = spawn_echo_server().parse().unwrap();
    for bytes in [b"two hops".as_slice(), b"another circuit"] {
        let received = socks5_echo_request(&proxy, "127.0.0.1", target.port(), bytes).unwrap();
        assert_eq!(received, bytes);
    }
    assert_eq!(nodes[0].metrics().extends_total.load(Ordering::Relaxed), 0);
    assert_eq!(
        nodes[0]
            .metrics()
            .streams_opened_total
            .load(Ordering::Relaxed),
        0
    );
    assert!(
        nodes[1..]
            .iter()
            .map(|node| node.metrics().extends_total.load(Ordering::Relaxed))
            .sum::<u64>()
            >= 2
    );
    client.kill().await.unwrap();
}
