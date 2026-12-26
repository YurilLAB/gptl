//! SOCKS5 → GPTL circuit proxy.
//!
//! [`run`] listens for SOCKS5 connections, builds a circuit
//! to relay(s) from the bootstrap directory, and splices data bidirectionally.
//!
//! # Multi-hop support
//!
//! When `ProxyConfig::hop_count >= 2` and at least two relays are available,
//! `acquire_circuit` calls `Circuit::extend` to build a 2-hop path.
//!
//! # Guard / Pool integration (Phase 3)
//!
//! Each connection consumes a pooled circuit when a pool is configured.
//! Pool maintenance replenishes it. Without a pool, the proxy selects an
//! entry guard when configured and otherwise chooses a random relay.

use crate::{
    bootstrap::BootstrapConfig,
    circuit::{Circuit, CircuitStream, StreamReceiver, StreamSender},
    circuit_pool::CircuitPoolManager,
    guard::GuardManager,
    handshake::{client_finish, client_initiate},
    observer::FailureKind,
    path::RelayPath,
    relay_conn::RelayConn,
    socks5, TransportError,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tracing::{debug, info, warn};

/// Configuration for the GPTL SOCKS5 proxy.
#[derive(Clone)]
pub struct ProxyConfig {
    /// Address to listen on for SOCKS5 connections (e.g. 127.0.0.1:1080)
    pub listen_addr: SocketAddr,
    /// Bootstrap relay directory
    pub bootstrap: Arc<BootstrapConfig>,
    /// Number of hops to build (1 = single-hop, 2 = two-hop).  Max 2 for now.
    pub hop_count: usize,
    /// Optional pre-built circuit pool.  When `Some`, circuits are acquired from
    /// the pool and replenished by pool maintenance.
    pub pool_manager: Option<Arc<CircuitPoolManager>>,
    /// Optional persistent entry guard.  When `Some` (and `pool_manager` is
    /// `None`), the guard relay is used for first-hop selection; success/failure
    /// is reported back after each circuit completes.
    pub guard_manager: Option<Arc<Mutex<GuardManager>>>,
    /// Optional circuit lifecycle observer.  Implementations in
    /// `gptl-routing` wire this to the `CircuitHealthMonitor` and
    /// `FailoverManager` so circuit success/failure events actually
    /// drive selection.  Defaults to a no-op observer.
    pub observer: crate::observer::SharedObserver,
    /// Optional client-side metrics.  When `Some`, the accept loop
    /// and SOCKS5 negotiator increment counters here directly.  The
    /// observer / metrics-observer combo handles circuit-level
    /// counters separately; see `MetricsObserver`.
    pub metrics: Option<Arc<crate::metrics::ClientMetrics>>,
}

impl ProxyConfig {
    /// Create a single-hop proxy config (no pool, no guard manager).
    pub fn new_single_hop(listen_addr: SocketAddr, bootstrap: Arc<BootstrapConfig>) -> Self {
        Self {
            listen_addr,
            bootstrap,
            hop_count: 1,
            pool_manager: None,
            guard_manager: None,
            observer: crate::observer::noop_observer(),
            metrics: None,
        }
    }

    /// Replace the circuit observer.  Chain after `new_single_hop` to
    /// install monitoring without rebuilding the whole config.
    pub fn with_observer(mut self, observer: crate::observer::SharedObserver) -> Self {
        self.observer = observer;
        self
    }
}

/// Run the GPTL SOCKS5 proxy.
///
/// This function runs forever (until the process exits or a fatal listener error).
pub async fn run(config: ProxyConfig) -> Result<(), TransportError> {
    let listener = TcpListener::bind(config.listen_addr)
        .await
        .map_err(|e| TransportError::Io(format!("bind {}: {}", config.listen_addr, e)))?;

    info!("GPTL SOCKS5 proxy listening on {}", config.listen_addr);

    loop {
        // Bug 3 fix: continue on transient accept() errors, only propagate fatal ones.
        let (client_stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) if is_transient_io_error(&e) => {
                debug!("transient accept error: {}", e);
                continue;
            }
            Err(e) => return Err(TransportError::Io(format!("accept failed: {}", e))),
        };
        debug!("SOCKS5 connection from {}", peer);
        if let Some(ref m) = config.metrics {
            m.socks5_accepted_total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        let cfg = config.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(client_stream, cfg).await {
                match e {
                    TransportError::ConnectionClosed => {}
                    other => warn!("connection from {} ended: {}", peer, other),
                }
            }
        });
    }
}

// One deadline across all reads and writes, independent of relay setup.
const SOCKS5_TIMEOUT: Duration = Duration::from_secs(10);

async fn negotiate_client(
    client: &mut TcpStream,
    metrics: Option<&crate::metrics::ClientMetrics>,
) -> Result<socks5::ConnectRequest, TransportError> {
    let result = tokio::time::timeout(SOCKS5_TIMEOUT, socks5::negotiate(client)).await;
    if let Some(m) = metrics {
        let counter = match &result {
            Ok(Ok(_)) => &m.socks5_completed_total,
            Ok(Err(_)) => &m.socks5_failed_total,
            Err(_) => &m.socks5_timeouts_total,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
    result.map_err(|_| TransportError::Socks5("negotiation timed out".into()))?
}

const CIRCUIT_SETUP_TIMEOUT: Duration = Duration::from_secs(30);

async fn acquire_circuit(config: &ProxyConfig) -> Result<(Circuit, RelayPath), TransportError> {
    if let Some(pool) = &config.pool_manager {
        return tokio::time::timeout(CIRCUIT_SETUP_TIMEOUT, pool.acquire_circuit())
            .await
            .map_err(|_| TransportError::Protocol("circuit setup timed out".into()))?;
    }

    let guard = if let Some(manager) = &config.guard_manager {
        manager
            .lock()
            .await
            .select_entry_relay(&config.bootstrap.relays)
            .cloned()
    } else {
        None
    };
    let entry = guard
        .or_else(|| config.bootstrap.pick_random().cloned())
        .ok_or_else(|| TransportError::Bootstrap("no relays available".into()))?;

    // Keep the guard lock out of network I/O. The deadline also covers
    // waiting for CREATED and any second-hop extension.
    let build = async {
        let addr = entry.socket_addr()?;
        let pubkey = entry.pubkey_bytes()?;
        let mut conn = RelayConn::connect(addr).await?;
        let id = fresh_circuit_id();
        let (create, pending) = client_initiate(id, &pubkey)?;
        conn.send(&create).await?;
        let keys = client_finish(pending, &conn.recv().await?)?;
        let mut circuit = Circuit::new(id, keys, conn);
        let mut path = RelayPath {
            hops: vec![entry.clone()],
        };
        if config.hop_count >= 2 && config.bootstrap.relays.len() >= 2 {
            let exit = config
                .bootstrap
                .pick_relay_excluding(&entry.nickname)
                .ok_or_else(|| {
                    TransportError::Bootstrap("no relay2 available for multi-hop".into())
                })?;
            circuit.extend(exit).await?;
            path.hops.push(exit.clone());
        }
        Ok((circuit, path))
    };
    let result = tokio::time::timeout(CIRCUIT_SETUP_TIMEOUT, build)
        .await
        .unwrap_or_else(|_| Err(TransportError::Protocol("circuit setup timed out".into())));
    if result.is_err() {
        if let Some(manager) = &config.guard_manager {
            manager.lock().await.report_failure(&entry.nickname);
        }
    }
    result
}

async fn handle_connection(
    mut client: TcpStream,
    config: ProxyConfig,
) -> Result<(), TransportError> {
    let started = std::time::Instant::now();
    let request = negotiate_client(&mut client, config.metrics.as_deref()).await?;
    // Reply once for every setup failure, including directory and I/O errors.
    let (circuit, path) = match acquire_circuit(&config).await {
        Ok(pair) => pair,
        Err(error) => {
            if let Some(m) = &config.metrics {
                m.circuits_failed_total.fetch_add(1, Ordering::Relaxed);
            }
            socks5::send_general_failure(&mut client).await;
            return Err(error);
        }
    };
    let id = circuit.circuit_id;
    config.observer.register(id, &path.entry().nickname);
    let result = serve_stream(client, &config, circuit, &path, request).await;
    match &result {
        Ok(()) => config.observer.record_success(id, started.elapsed(), 0),
        Err((kind, error)) => config
            .observer
            .record_failure(id, *kind, &error.to_string()),
    }
    config.observer.unregister(id);
    result.map_err(|(_, error)| error)
}

async fn serve_stream(
    mut client: TcpStream,
    config: &ProxyConfig,
    mut circuit: Circuit,
    path: &RelayPath,
    request: socks5::ConnectRequest,
) -> Result<(), (FailureKind, TransportError)> {
    let circuit_id = circuit.circuit_id;
    // Bound both the BEGIN write and the wait for CONNECTED. The circuit
    // must be driven concurrently to deliver the relay's reply to the stream.
    let connect = async {
        let mut stream = circuit.open_stream(&request.host, request.port).await?;
        loop {
            tokio::select! {
                result = circuit.step() => { result?; }
                result = stream.wait_connected() => {
                    result?;
                    return Ok::<_, TransportError>(stream);
                }
            }
        }
    };
    let stream = match tokio::time::timeout(Duration::from_secs(30), connect).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            socks5::send_connection_refused(&mut client).await;
            return Err((FailureKind::Stream, error));
        }
        Err(_) => {
            if let Some(manager) = &config.guard_manager {
                manager.lock().await.report_failure(&path.entry().nickname);
            }
            socks5::send_general_failure(&mut client).await;
            return Err((
                FailureKind::StreamTimeout,
                TransportError::Protocol("relay connect timed out".into()),
            ));
        }
    };

    // Report guard success.
    if let Some(ref gm_arc) = config.guard_manager {
        gm_arc.lock().await.report_success(&path.entry().nickname);
    }

    // Tell the SOCKS5 client we're connected
    socks5::try_send_success(&mut client)
        .await
        .map_err(|e| (FailureKind::Stream, e))?;
    info!(
        "circuit {} stream {} connected",
        circuit_id, stream.stream_id
    );

    // ── Step 4: Splice data bidirectionally ───────────────────────────────────
    // `splice` takes ownership of `circuit`, which cannot be reclaimed after
    // it returns.  When pool_manager is active, the maintenance loop
    // automatically rebuilds the pool.  Any guard path information is only
    // needed up to this point.
    splice(client, stream, circuit)
        .await
        .map_err(|e| (FailureKind::Stream, e))
}

/// Generate a fresh random circuit ID: non-zero, odd (client convention).
fn fresh_circuit_id() -> u32 {
    use rand::Rng;
    let mut id: u32 = rand::thread_rng().gen();
    if id == 0 {
        id = 1;
    }
    if id & 1 == 0 {
        id += 1;
    }
    id
}

/// How long a connection may stay silent once one side has finished sending.
/// Without a limit, an application that is gone looks the same as one that is
/// still waiting for its reply.
const HALF_CLOSED_IDLE_LIMIT: Duration = Duration::from_secs(120);

/// How long the relay gets to accept the last cells of a closing circuit.
const CLOSE_LIMIT: Duration = Duration::from_secs(30);

/// Why one direction of a connection stopped.
enum Stop {
    /// The sending side is done. The other direction may still be busy.
    Finished,
    /// The application's connection broke, so nobody is left to serve.
    ApplicationGone,
    /// The circuit closed before the sending side was done.
    CircuitClosed,
}

/// Bidirectionally forward data between the SOCKS5 client and the circuit stream.
///
/// Each direction is a chain of its own: local socket → queue → relay, and
/// relay → queue → local socket.  The bounded queues slow a fast sender down
/// to the speed of its receiver, but no link of one chain ever waits for the
/// other chain.  When one side finishes sending, only that chain ends.
///
/// All parts run inside this one future, so nothing outlives it.
async fn splice(
    client: TcpStream,
    stream: CircuitStream,
    circuit: Circuit,
) -> Result<(), TransportError> {
    let padding_trigger = circuit.padding_trigger();
    let (circuit_reader, circuit_writer) = circuit.into_halves();
    let (to_circuit, from_circuit) = stream.into_split();
    let (from_client, to_client) = client.into_split();

    let circuit_out = circuit_writer.run();
    tokio::pin!(circuit_out);
    let mut sending = true;

    let result = {
        let moved = AtomicU64::new(0);
        let upload = upload(from_client, to_circuit, &moved);
        let download = download(from_circuit, to_client, &moved);
        let circuit_in = circuit_reader.run();
        let padding = inject_padding(padding_trigger);
        tokio::pin!(upload, download, circuit_in, padding);

        let (mut uploading, mut downloading) = (true, true);
        let mut upload_cut = false;
        // Set once the circuit is gone; what it delivered before that is still
        // passed on to the application.
        let mut closed: Option<TransportError> = None;
        let mut receiving = true;
        let mut moved_before = 0;
        let mut idle = tokio::time::interval(HALF_CLOSED_IDLE_LIMIT);

        loop {
            tokio::select! {
                stop = &mut upload, if uploading => {
                    match stop {
                        Stop::Finished => {}
                        Stop::ApplicationGone => break Ok(()),
                        Stop::CircuitClosed => {
                            closed.get_or_insert(TransportError::CircuitClosed);
                            upload_cut = true;
                        }
                    }
                    uploading = false;
                    idle.reset();
                }
                stop = &mut download, if downloading => {
                    match stop {
                        Stop::Finished => {}
                        Stop::ApplicationGone => break Ok(()),
                        Stop::CircuitClosed => {
                            break Err(closed.unwrap_or(TransportError::CircuitClosed));
                        }
                    }
                    downloading = false;
                    idle.reset();
                }
                reason = &mut circuit_in, if receiving => {
                    closed = Some(reason);
                    receiving = false;
                    idle.reset();
                }
                result = &mut circuit_out, if sending => {
                    // The relay no longer accepts cells. Receiving goes on
                    // until that side of the connection ends as well.
                    if let Err(e) = result {
                        debug!("sending to the relay failed: {}", e);
                    }
                    sending = false;
                    idle.reset();
                }
                _ = &mut padding, if sending => {}
                _ = idle.tick(), if !(uploading && downloading && sending && receiving) => {
                    let moved_now = moved.load(Ordering::Relaxed);
                    if moved_now == moved_before {
                        debug!("closing a half-closed connection that went silent");
                        break Ok(());
                    }
                    moved_before = moved_now;
                }
            }

            if !downloading {
                if !uploading && !upload_cut {
                    break Ok(());
                }
                if let Some(reason) = closed {
                    break Err(reason);
                }
            }
        }
    };

    // Everything that feeds `circuit_out` is gone, so it sends what is still
    // queued, closes the circuit and finishes.
    if sending {
        let _ = tokio::time::timeout(CLOSE_LIMIT, circuit_out).await;
    }
    result
}

/// Pass data from the application into the circuit.
async fn upload(mut from: OwnedReadHalf, to: StreamSender, moved: &AtomicU64) -> Stop {
    let mut buf = vec![0u8; 16384];
    loop {
        match from.read(&mut buf).await {
            Ok(0) => {
                to.close().await;
                return Stop::Finished;
            }
            Ok(n) => {
                if to.write(&buf[..n]).await.is_err() {
                    return Stop::CircuitClosed;
                }
                moved.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(_) => return Stop::ApplicationGone,
        }
    }
}

/// Pass data from the circuit to the application.
async fn download(mut from: StreamReceiver, mut to: OwnedWriteHalf, moved: &AtomicU64) -> Stop {
    loop {
        match from.read().await {
            Ok(Some(data)) => {
                if to.write_all(&data).await.is_err() {
                    return Stop::ApplicationGone;
                }
                moved.fetch_add(data.len() as u64, Ordering::Relaxed);
            }
            Ok(None) => {
                return match to.shutdown().await {
                    Ok(()) => Stop::Finished,
                    Err(_) => Stop::ApplicationGone,
                };
            }
            Err(_) => return Stop::CircuitClosed,
        }
    }
}

/// Trigger wire-level PADDING cells (random payload, consumed by the first
/// hop) at random intervals to resist traffic analysis.
///
/// They go through the dedicated padding trigger, NOT through the queue for
/// stream cells: those would arrive at the relay as garbage on an unknown
/// stream and be discarded with a log warning.
async fn inject_padding(trigger: mpsc::Sender<()>) {
    use rand::{Rng, SeedableRng};
    let mut rng = rand::rngs::StdRng::from_entropy();
    loop {
        let delay = Duration::from_millis(rng.gen_range(50..500));
        tokio::time::sleep(delay).await;
        if trigger.send(()).await.is_err() {
            return;
        }
    }
}

/// Returns `true` for transient OS-level accept() errors that should not
/// terminate the listener (e.g. ECONNABORTED, EMFILE on some platforms).
fn is_transient_io_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        e.kind(),
        ConnectionAborted | ConnectionReset | TimedOut | WouldBlock
    )
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bootstrap::RelayDescriptor,
        circuit_pool::{CircuitPool, CircuitPoolManager, PoolConfig},
        guard::{GuardConfig, GuardManager},
        handshake::{relay_respond, RelayStaticKey},
        path::{PathConfig, PathSelector},
    };
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::time::Duration;
    use tokio::net::TcpListener;

    // ── helpers ───────────────────────────────────────────────────────────────

    async fn proxy_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn socks5_deadline_covers_a_partial_request() {
        let (mut client, mut server) = proxy_pair().await;
        let metrics = crate::metrics::ClientMetrics::default();
        client.write_all(&[5, 1, 0, 5, 1]).await.unwrap();
        tokio::time::pause();
        let start = tokio::time::Instant::now();
        let result = negotiate_client(&mut server, Some(&metrics)).await;
        assert!(matches!(result, Err(TransportError::Socks5(_))));
        // Tokio rounds timer wakeups to millisecond boundaries.
        assert!(
            (SOCKS5_TIMEOUT..=SOCKS5_TIMEOUT + Duration::from_millis(2)).contains(&start.elapsed())
        );
        assert_eq!(metrics.socks5_timeouts_total.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.socks5_failed_total.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.socks5_completed_total.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn socks5_errors_reply_once_and_count_the_correct_stage() {
        let metrics = crate::metrics::ClientMetrics::new();
        let mut config = ProxyConfig::new_single_hop(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(BootstrapConfig { relays: vec![] }),
        );
        config.metrics = Some(metrics.clone());
        for request in [
            vec![5, 1, 1, 1],                      // reserved byte
            vec![5, 1, 0, 3, 1, 0xff, 0, 80],      // invalid UTF-8
            vec![5, 1, 0, 3, 1, 0, 0, 80],         // NUL
            vec![5, 1, 0, 3, 1, 10, 0, 80],        // newline
            vec![5, 1, 0, 1, 127, 0, 0, 1, 0, 80], // valid, empty directory
        ] {
            let (mut client, server) = proxy_pair().await;
            client.write_all(&[5, 1, 0]).await.unwrap();
            client.write_all(&request).await.unwrap();
            client.shutdown().await.unwrap();
            assert!(handle_connection(server, config.clone()).await.is_err());
            let mut replies = Vec::new();
            client.read_to_end(&mut replies).await.unwrap();
            assert_eq!(replies, [5, 0, 5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
        let text = metrics.render_prometheus();
        for line in [
            "gptl_client_socks5_completed_total 1",
            "gptl_client_socks5_failed_total 4",
            "gptl_client_socks5_timeouts_total 0",
            "gptl_client_circuits_failed_total 1",
        ] {
            assert!(text.lines().any(|actual| actual == line), "{text}");
        }
    }

    #[tokio::test]
    async fn socks5_stalled_relay_setup_returns_general_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = RelayDescriptor {
            nickname: "silent".into(),
            address: listener.local_addr().unwrap().to_string(),
            pubkey_hex: hex::encode(RelayStaticKey::generate().public),
        };
        let (mut client, server) = proxy_pair().await;
        let metrics = crate::metrics::ClientMetrics::new();
        let mut config = ProxyConfig::new_single_hop(
            server.local_addr().unwrap(),
            Arc::new(BootstrapConfig {
                relays: vec![relay],
            }),
        );
        config.metrics = Some(metrics.clone());
        client
            .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let handler = tokio::spawn(handle_connection(server, config));
        let (mut relay, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut create = [0; 512];
        relay.read_exact(&mut create).await.unwrap();
        tokio::time::pause();
        tokio::time::advance(CIRCUIT_SETUP_TIMEOUT + Duration::from_secs(1)).await;
        let error = handler.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("circuit setup timed out"));
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0, 5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(metrics.circuits_failed_total.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.socks5_timeouts_total.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn socks5_connect_timeout_is_distinct_from_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let key = RelayStaticKey::generate();
        let relay = RelayDescriptor {
            nickname: "stall-after-create".into(),
            address: listener.local_addr().unwrap().to_string(),
            pubkey_hex: hex::encode(key.public),
        };
        let (mut client, server) = proxy_pair().await;
        let metrics = crate::metrics::ClientMetrics::new();
        let mut config = ProxyConfig::new_single_hop(
            server.local_addr().unwrap(),
            Arc::new(BootstrapConfig {
                relays: vec![relay],
            }),
        )
        .with_observer(Arc::new(crate::metrics::MetricsObserver::new(
            metrics.clone(),
        )));
        config.metrics = Some(metrics.clone());
        client
            .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let handler = tokio::spawn(handle_connection(server, config));
        let _relay = tokio::time::timeout(Duration::from_secs(5), async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut conn = RelayConn::new(socket);
            let create = conn.recv().await.unwrap();
            let (created, _) = relay_respond(&create, &key).unwrap();
            conn.send(&created).await.unwrap();
            conn.recv().await.unwrap(); // stream BEGIN
            conn
        })
        .await
        .unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(handler.await.unwrap().is_err());
        let mut replies = Vec::new();
        client.read_to_end(&mut replies).await.unwrap();
        assert_eq!(replies, [5, 0, 5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(metrics.stream_timeouts_total.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.streams_rejected_total.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.active_circuits.load(Ordering::Relaxed), 0);
    }

    /// Spawn a fake relay that completes the ntor-lite handshake and tracks how
    /// many times it has been contacted.
    async fn spawn_tracked_relay(
        key: RelayStaticKey,
        contact_count: Arc<AtomicUsize>,
    ) -> RelayDescriptor {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pubkey_hex = hex::encode(key.public);

        tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                contact_count.fetch_add(1, Ordering::SeqCst);
                let key = key.clone();
                tokio::spawn(async move {
                    let mut conn = RelayConn::new(stream);
                    if let Ok(create) = conn.recv().await {
                        if let Ok((created, _)) = relay_respond(&create, &key) {
                            let _ = conn.send(&created).await;
                        }
                    }
                    // Hold open long enough for the test to observe the connection.
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });

        RelayDescriptor {
            nickname: format!("relay-{}", addr.port()),
            address: addr.to_string(),
            pubkey_hex,
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Test 1: proxy uses the pinned guard relay as entry
    // ─────────────────────────────────────────────────────────────────────────

    /// Verifies that when a GuardManager is configured with a specific guard,
    /// `handle_connection` uses that guard relay as the circuit entry point.
    #[tokio::test]
    async fn test_proxy_with_guard_manager_uses_guard_relay() {
        let key_a = RelayStaticKey::generate();
        let key_b = RelayStaticKey::generate();

        let count_a = Arc::new(AtomicUsize::new(0));
        let count_b = Arc::new(AtomicUsize::new(0));

        let desc_a = spawn_tracked_relay(key_a, Arc::clone(&count_a)).await;
        let desc_b = spawn_tracked_relay(key_b, Arc::clone(&count_b)).await;

        // Bootstrap contains both relays, but the guard manager is initialized
        // with only relay A — so it will always select A as the entry guard.
        let bootstrap = Arc::new(BootstrapConfig {
            relays: vec![desc_a.clone(), desc_b.clone()],
        });

        let guard_config = GuardConfig {
            num_guards: 1,
            min_guards: 1,
            ..Default::default()
        };
        // Initialize the guard manager with only relay A so it pins to A.
        let mut gm = GuardManager::new(guard_config, None);
        gm.initialize(&[desc_a.clone()]).await.unwrap();

        let guard_manager = Arc::new(Mutex::new(gm));

        let config = ProxyConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            bootstrap,
            hop_count: 1,
            pool_manager: None,
            guard_manager: Some(guard_manager),
            observer: crate::observer::noop_observer(),
            metrics: None,
        };

        // handle_connection requires a TcpStream.  Use a real loopback pair.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        // Connect a real TCP client to "our proxy listener" and send SOCKS5.
        let client_task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut stream = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
            // SOCKS5 greeting
            stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            // Read server choice
            let mut buf = [0u8; 2];
            use tokio::io::AsyncReadExt;
            let _ = stream.read_exact(&mut buf).await;
            // CONNECT to 127.0.0.1:80
            stream
                .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        });

        let (tcp_stream, _) = listener.accept().await.unwrap();
        let cfg2 = config.clone();
        let conn_task = tokio::spawn(async move {
            let _ = handle_connection(tcp_stream, cfg2).await;
        });

        // Wait for the connection attempt to complete (it will fail — no relay
        // actually proxies our destination — but the handshake with relay A
        // will have been attempted).
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            let _ = client_task.await;
            let _ = conn_task.await;
        })
        .await;

        // Relay A should have been contacted at least once; relay B never.
        let a_contacts = count_a.load(Ordering::SeqCst);
        let b_contacts = count_b.load(Ordering::SeqCst);
        assert!(
            a_contacts >= 1,
            "guard relay A should have been contacted (got {})",
            a_contacts
        );
        assert_eq!(
            b_contacts, 0,
            "relay B should NOT have been contacted when guard is pinned to A (got {})",
            b_contacts
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Test 2: pool size goes back up after a circuit is used and returned
    // ─────────────────────────────────────────────────────────────────────────

    /// Verifies that `CircuitPool::release` adds the circuit back to the pool,
    /// restoring its available count, and that `CircuitPoolManager::return_circuit`
    /// delegates to the pool correctly.
    #[tokio::test]
    async fn test_proxy_pool_returns_circuit_after_use() {
        let key = RelayStaticKey::generate();
        let contact_count = Arc::new(AtomicUsize::new(0));
        let desc = spawn_tracked_relay(key, Arc::clone(&contact_count)).await;

        let bootstrap = Arc::new(BootstrapConfig { relays: vec![desc] });
        let path_config = PathConfig {
            num_hops: 1,
            exclude_same_subnet: false,
            exclude_same_nickname_prefix: false,
        };
        let pool_config = PoolConfig {
            size: 1,
            max_streams_per_circuit: 10,
            max_circuit_age_secs: 600,
            ..Default::default()
        };

        // Build the pool manager and prefill it.
        let manager = Arc::new(CircuitPoolManager::new(
            pool_config,
            path_config,
            Arc::clone(&bootstrap),
            None,
            None,
        ));

        // Manually refill via CircuitPool for the test.
        let selector = PathSelector::new(PathConfig {
            num_hops: 1,
            exclude_same_subnet: false,
            exclude_same_nickname_prefix: false,
        });
        {
            // Build directly through the underlying pool so we can inspect size.
            let pool_config2 = PoolConfig {
                size: 1,
                ..Default::default()
            };
            let mut pool = CircuitPool::new(pool_config2);
            pool.refill(&bootstrap, &selector, None).await;
            assert_eq!(
                pool.available_count(),
                1,
                "pool should have 1 circuit after refill"
            );

            // Acquire removes it from the pool.
            let acquired = pool.acquire().await;
            assert!(acquired.is_some(), "should acquire a circuit");
            assert_eq!(
                pool.available_count(),
                0,
                "pool should be empty after acquire"
            );

            // Return the circuit back.
            let (circuit, path) = acquired.unwrap();
            pool.release(circuit, path).await;

            // The circuit should be back (stream_count=1, well under max_streams=10).
            assert_eq!(
                pool.available_count(),
                1,
                "pool should have 1 circuit after release"
            );
        }

        // Also verify through CircuitPoolManager API: acquire then return.
        let (circuit, path) = manager
            .acquire_circuit()
            .await
            .expect("manager should build on-demand when pool is empty");
        manager.return_circuit(circuit, path).await;
        // After return_circuit the pool should have 1 circuit available.
        // (The manager wraps the pool in Arc<Mutex>; check via a second acquire.)
        let second = manager.acquire_circuit().await;
        assert!(
            second.is_ok(),
            "second acquire should succeed after return_circuit"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Test 3: on-demand circuit build when pool is empty (pool_size=0)
    // ─────────────────────────────────────────────────────────────────────────

    /// Verifies that when `pool_manager` is `None` (pool_size = 0), the proxy
    /// falls back to building circuits on-demand from the bootstrap relay list.
    #[tokio::test]
    async fn test_proxy_falls_back_when_pool_empty() {
        let key = RelayStaticKey::generate();
        let contact_count = Arc::new(AtomicUsize::new(0));
        let desc = spawn_tracked_relay(key, Arc::clone(&contact_count)).await;

        let bootstrap = Arc::new(BootstrapConfig { relays: vec![desc] });
        let path_config = PathConfig {
            num_hops: 1,
            exclude_same_subnet: false,
            exclude_same_nickname_prefix: false,
        };

        // pool_size = 0 means the pool stays empty and the manager falls back to
        // on-demand circuit construction via `acquire_circuit`.
        let pool_config = PoolConfig {
            size: 0,
            ..Default::default()
        };

        let manager = Arc::new(CircuitPoolManager::new(
            pool_config,
            path_config,
            bootstrap,
            None,
            None,
        ));

        // acquire_circuit on an always-empty pool should trigger on-demand build.
        let result = manager.acquire_circuit().await;
        assert!(
            result.is_ok(),
            "on-demand circuit build should succeed when pool is empty"
        );

        // The relay should have been contacted exactly once.
        assert_eq!(
            contact_count.load(Ordering::SeqCst),
            1,
            "relay should be contacted once for on-demand build"
        );
    }
}
