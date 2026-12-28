//! Relay-node runtime — the cell-protocol logic that powers `gptl-node`
//! and (with security gates layered in front) the `secure-relay` binary
//! in `gptl-relay`.
//!
//! This module owns:
//!   * the per-client accept loop ([`RelayNode::run`])
//!   * the per-connection handler ([`RelayNode::handle_connection`])
//!   * the circuit driver (CREATE handshake → one independent loop per direction)
//!   * stream multiplexing and the relay-side exit policy
//!
//! Previously all of this lived in `bin/gptl-node.rs`, so reusing it
//! from a different binary (e.g. `secure-relay`) was impossible.

use crate::{
    cell::{
        Cell, CellType, RelayCell, RelayCommand, RELAY_INNER_CT_LEN, RELAY_INNER_MAX_DATA,
        RELAY_MAX_DATA,
    },
    crypto::{CellCipher, RelayCiphers},
    handshake::{relay_respond, RelayStaticKey},
    metrics::RelayMetrics,
    relay_conn::{CellReader, CellWriter, RelayConn},
    TransportError,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::task::{AbortHandle, JoinSet};
use tracing::{debug, error, info, warn};

// ── Public configuration ────────────────────────────────────────────────────

/// Tunables for a [`RelayNode`].  All fields have sensible production
/// defaults; for tests / local-network setups, override individual
/// fields with the builder methods.
#[derive(Debug, Clone)]
pub struct RelayOptions {
    /// Maximum concurrent circuits before the accept loop starts
    /// rejecting connections.  Default: 1000.
    pub max_circuits: usize,
    /// Maximum concurrent streams within a single circuit.  Default: 256.
    pub max_streams_per_circuit: u16,
    /// How long to wait for the initial CREATE cell after TCP accept.
    /// Default: 15 s.  Kept short so a connection that never completes the
    /// handshake (a slowloris-style probe) cannot tie up resources for long.
    pub handshake_timeout: Duration,
    /// Maximum concurrent connections from a single peer IP. Bounds a single
    /// source's ability to occupy connection/circuit slots with idle or
    /// slow-handshake connections.  Default: 16.
    pub max_conns_per_ip: usize,
    /// Hard cap on a single circuit's lifetime.  Default: 3600 s (1 h).
    pub max_circuit_lifetime: Duration,
    /// When `true`, the relay connects to loopback / RFC1918 addresses, both
    /// as destinations and as the next relay.  For local testing only — do NOT enable in
    /// production; doing so turns the relay into an open LAN proxy.
    pub allow_private: bool,
    /// Destination ports the relay refuses to exit to (typical: SMTP).
    pub blocked_ports: Vec<u16>,
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self {
            max_circuits: 1000,
            max_streams_per_circuit: 256,
            handshake_timeout: Duration::from_secs(15),
            max_conns_per_ip: 16,
            max_circuit_lifetime: Duration::from_secs(3600),
            allow_private: false,
            // SMTP submission ports — a common open-relay abuse vector.
            blocked_ports: vec![25, 587, 465],
        }
    }
}

impl RelayOptions {
    /// Convenience: enable `allow_private` (testing only).
    pub fn with_allow_private(mut self, allow: bool) -> Self {
        self.allow_private = allow;
        self
    }
    /// Override the per-instance circuit cap.
    pub fn with_max_circuits(mut self, n: usize) -> Self {
        self.max_circuits = n;
        self
    }
}

/// The relay's identity + operational state.  Cheaply cloneable via
/// `Arc<RelayNode>`; share one instance across all incoming connections.
pub struct RelayNode {
    static_key: Arc<RelayStaticKey>,
    counts: Arc<Mutex<ConnectionCounts>>,
    options: RelayOptions,
    metrics: Arc<RelayMetrics>,
}

#[derive(Default)]
struct ConnectionCounts {
    active: usize,
    per_ip: HashMap<IpAddr, usize>,
}

// Never hold the counts lock across I/O. A reservation owns both budgets
// until it is dropped, including if a task is cancelled before its first poll.
struct ConnectionSlot {
    ip: IpAddr,
    counts: Arc<Mutex<ConnectionCounts>>,
    metrics: Arc<RelayMetrics>,
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap();
        counts.active -= 1;
        if let Some(n) = counts.per_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                counts.per_ip.remove(&self.ip);
            }
        }
        self.metrics.active_circuits.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A TCP stream with capacity reserved on its relay. Dropping it releases
/// capacity and closes the stream even if the handshake has not started.
pub struct AdmittedConnection {
    node: Arc<RelayNode>,
    stream: TcpStream,
    _slot: ConnectionSlot,
}

impl AdmittedConnection {
    /// Start the handshake on this connection and drive its circuit.
    pub async fn serve(self) -> Result<(), TransportError> {
        let _slot = self._slot;
        self.node.serve_connection(self.stream).await
    }
}

impl std::fmt::Debug for RelayNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayNode")
            .field("fingerprint", &hex::encode(self.static_key.fingerprint))
            .field("active_circuits", &self.active_circuit_count())
            .field("max_circuits", &self.options.max_circuits)
            .field("allow_private", &self.options.allow_private)
            .finish()
    }
}

impl RelayNode {
    /// Build a new relay node from a static key and options.  Uses a
    /// fresh default-zero metrics struct.  Call [`Self::with_metrics`] to
    /// share counters with an external `/metrics` HTTP endpoint.
    pub fn new(static_key: RelayStaticKey, options: RelayOptions) -> Self {
        Self {
            static_key: Arc::new(static_key),
            counts: Arc::default(),
            options,
            metrics: RelayMetrics::new(),
        }
    }

    /// Replace the internal metrics object so a Prometheus endpoint
    /// can read counters without holding a reference to the node.
    pub fn with_metrics(mut self, metrics: Arc<RelayMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Borrow the metrics object for use by an external HTTP exposer.
    pub fn metrics(&self) -> Arc<RelayMetrics> {
        Arc::clone(&self.metrics)
    }

    /// SHA-256 of the static public key — what clients use as a
    /// long-term relay identifier in their bootstrap directory.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.static_key.fingerprint
    }

    /// The static X25519 public key for this relay.  Clients hash this
    /// into their handshake to verify they're talking to the right relay.
    pub fn public_key(&self) -> [u8; 32] {
        self.static_key.public
    }

    /// Number of circuits currently being served.
    pub fn active_circuit_count(&self) -> usize {
        self.counts.lock().unwrap().active
    }

    /// Read-only view of the configured options.
    pub fn options(&self) -> &RelayOptions {
        &self.options
    }

    fn reserve(&self, peer: SocketAddr) -> Result<ConnectionSlot, TransportError> {
        self.metrics
            .connections_total
            .fetch_add(1, Ordering::Relaxed);
        let ip = peer.ip().to_canonical();
        let mut counts = self.counts.lock().unwrap();
        if counts.active >= self.options.max_circuits
            || counts.per_ip.get(&ip).copied().unwrap_or(0) >= self.options.max_conns_per_ip
        {
            self.metrics
                .circuits_rejected_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(TransportError::Protocol(
                "relay connection limit reached".into(),
            ));
        }
        counts.active += 1;
        *counts.per_ip.entry(ip).or_default() += 1;
        self.metrics.active_circuits.fetch_add(1, Ordering::Relaxed);
        Ok(ConnectionSlot {
            ip,
            counts: self.counts.clone(),
            metrics: self.metrics.clone(),
        })
    }

    /// Reserve global and per-address capacity together before spawning a
    /// task or recording an acceptance. The socket determines the peer.
    pub fn try_accept(
        self: &Arc<Self>,
        stream: TcpStream,
    ) -> Result<AdmittedConnection, TransportError> {
        let peer = stream
            .peer_addr()
            .map_err(|e| TransportError::Io(e.to_string()))?;
        Ok(AdmittedConnection {
            _slot: self.reserve(peer)?,
            node: self.clone(),
            stream,
        })
    }

    /// Accept connections and reserve capacity before scheduling their tasks.
    pub async fn run(self: Arc<Self>, listener: TcpListener) -> Result<(), TransportError> {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    error!(error = ?e.kind(), "relay accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let connection = match self.try_accept(stream) {
                Ok(connection) => connection,
                Err(e) => {
                    warn!(error = e.category(), "relay admission rejected");
                    continue;
                }
            };
            debug!("relay connection accepted");
            tokio::spawn(async move {
                if let Err(e) = connection.serve().await {
                    match e {
                        TransportError::ConnectionClosed | TransportError::CircuitClosed => {}
                        other => warn!(error = other.category(), "relay connection ended"),
                    }
                }
            });
        }
    }

    /// Serve a stream from another listener with the same capacity checks.
    /// Use [`Self::try_accept`] to reserve a slot before spawning a task.
    pub async fn handle_connection(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
    ) -> Result<(), TransportError> {
        let actual = stream
            .peer_addr()
            .map_err(|e| TransportError::Io(e.to_string()))?;
        if actual != peer {
            return Err(TransportError::Protocol("socket peer mismatch".into()));
        }
        let _slot = self.reserve(actual)?;
        self.serve_connection(stream).await
    }

    async fn serve_connection(&self, stream: TcpStream) -> Result<(), TransportError> {
        let _ = stream.set_nodelay(true);
        let mut conn = RelayConn::new(stream);

        // Wait for the CREATE cell with a bounded timeout so a quiet
        // attacker can't tie up a circuit slot indefinitely.
        let create = match tokio::time::timeout(self.options.handshake_timeout, conn.recv()).await {
            Ok(Ok(cell)) => cell,
            Ok(Err(e)) => {
                self.metrics
                    .handshakes_failed_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
            Err(_) => {
                self.metrics
                    .handshakes_failed_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(TransportError::Protocol(format!(
                    "handshake timeout: no CREATE cell within {}s",
                    self.options.handshake_timeout.as_secs()
                )));
            }
        };
        if !matches!(create.cell_type, CellType::Create) {
            self.metrics
                .handshakes_failed_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(TransportError::Protocol(format!(
                "expected CREATE, got {:?}",
                create.cell_type
            )));
        }

        let circuit_id = create.circuit_id;
        let (created, keys) = match relay_respond(&create, &self.static_key) {
            Ok(v) => v,
            Err(e) => {
                self.metrics
                    .handshakes_failed_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };
        conn.send(&created).await?;
        self.metrics
            .handshakes_total
            .fetch_add(1, Ordering::Relaxed);
        debug!("circuit established");

        let ciphers = RelayCiphers::new(&keys.forward_key, &keys.backward_key);
        relay_circuit(conn, circuit_id, ciphers, &self.options, &self.metrics).await
    }
}

// ── Internal: per-circuit driver ─────────────────────────────────────────────
//
// The two directions of a circuit are independent:
//
//   * `Forward` handles what the client sends: it decrypts each cell and writes
//     the data to a destination or to the next relay, waiting as long as the
//     receiver needs.
//   * `send_outbound` handles everything that goes to the client. Replies, data
//     from destinations and cells from the next relay all pass through one
//     bounded queue, which keeps them in order and slows their sources down
//     when the client cannot keep up.
//
// Neither may wait for the other. A destination often stops reading until its
// own output has been read; if that output waited for `Forward`, and `Forward`
// for the destination, the circuit would stand still forever.

/// Max time to push a relayed cell into a destination's socket before the relay
/// gives up on that stream (bounds resource-holding by a stalled destination).
const DEST_WRITE_TIMEOUT: Duration = Duration::from_secs(120);

/// The same for the next relay. Longer, so that the next relay gets to drop a
/// stalled stream before the whole circuit is given up here.
const NEXT_HOP_WRITE_TIMEOUT: Duration = Duration::from_secs(150);

/// Max time to reach a destination, or to reach the next relay and complete
/// its handshake. Clients give up after 30 s as well.
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the client gets to accept the last cells of a closing circuit.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

async fn relay_circuit(
    conn: RelayConn,
    circuit_id: u32,
    ciphers: RelayCiphers,
    options: &RelayOptions,
    metrics: &Arc<RelayMetrics>,
) -> Result<(), TransportError> {
    let (from_client, to_client) = conn.into_split();
    let (queue, queued) = mpsc::channel(256);

    let outbound = send_outbound(queued, ciphers.outbound, to_client, circuit_id);
    tokio::pin!(outbound);

    let mut forward = Forward {
        circuit_id,
        from_client,
        cipher: ciphers.inbound,
        to_client: ToClient {
            queue,
            inner_hop: false,
        },
        streams: HashMap::new(),
        stream_slots: Arc::new(Semaphore::new(options.max_streams_per_circuit as usize)),
        next_hop: None,
        tasks: JoinSet::new(),
        options,
        metrics,
    };

    let result = tokio::select! {
        result = forward.run() => result,
        // Ends early only if the client cannot be reached any more.
        result = &mut outbound => return result,
        _ = tokio::time::sleep(options.max_circuit_lifetime) => {
            info!("circuit reached maximum lifetime");
            Ok(())
        }
    };

    // Closes the destinations and the next relay and stops their tasks. That
    // leaves nobody to fill the queue, so `outbound` sends what is still in it,
    // closes the circuit and finishes.
    drop(forward);
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, outbound).await;

    result
}

/// A cell on its way to the client.
struct Outbound {
    cell: RelayCell,
    /// Whether to seal it as an inner-hop cell, for relay1 to pass on.
    inner_hop: bool,
}

/// Queues cells for the client.
#[derive(Clone)]
struct ToClient {
    queue: mpsc::Sender<Outbound>,
    /// Set when this relay is the second hop of the circuit.
    inner_hop: bool,
}

impl ToClient {
    /// Queue a cell that belongs to a stream.
    async fn send(
        &self,
        command: RelayCommand,
        stream_id: u16,
        data: Vec<u8>,
    ) -> Result<(), TransportError> {
        self.enqueue(command, stream_id, data, self.inner_hop).await
    }

    /// Queue a cell about the circuit itself, which never uses the inner-hop
    /// format.
    async fn send_circuit_level(
        &self,
        command: RelayCommand,
        data: Vec<u8>,
    ) -> Result<(), TransportError> {
        self.enqueue(command, 0, data, false).await
    }

    async fn enqueue(
        &self,
        command: RelayCommand,
        stream_id: u16,
        data: Vec<u8>,
        inner_hop: bool,
    ) -> Result<(), TransportError> {
        let cell = RelayCell {
            command,
            stream_id,
            data,
        };
        self.queue
            .send(Outbound { cell, inner_hop })
            .await
            .map_err(|_| TransportError::CircuitClosed)
    }

    /// The most data one cell can carry on this circuit.
    fn max_data(&self) -> usize {
        if self.inner_hop {
            RELAY_INNER_MAX_DATA
        } else {
            RELAY_MAX_DATA
        }
    }
}

/// Encrypt and send queued cells until nothing can queue any more, then close
/// the circuit.
async fn send_outbound(
    mut queued: mpsc::Receiver<Outbound>,
    mut cipher: CellCipher,
    mut to_client: CellWriter,
    circuit_id: u32,
) -> Result<(), TransportError> {
    while let Some(Outbound { cell, inner_hop }) = queued.recv().await {
        let sealed = if inner_hop {
            let ct = cipher.encrypt_inner(&cell.encode_inner()?)?;
            let mut sealed = Cell::new(circuit_id, CellType::RelayInner);
            sealed.payload[..RELAY_INNER_CT_LEN].copy_from_slice(&ct);
            sealed
        } else {
            let ct = cipher.encrypt(&cell.encode()?)?;
            let mut sealed = Cell::new(circuit_id, CellType::Relay);
            sealed.payload.copy_from_slice(&ct);
            sealed
        };
        to_client.send(&sealed).await?;
    }
    to_client
        .send(&Cell::new(circuit_id, CellType::Destroy))
        .await?;
    to_client.shutdown().await;
    Ok(())
}

/// The client → destination half of a stream.
struct Destination {
    /// Dropping it tells the destination that no more data will follow.
    writer: OwnedWriteHalf,
    /// The task that passes the destination's data to the client.
    reader: AbortHandle,
    /// Shared with the reader: a stream counts until both halves are done.
    _slot: Arc<OwnedSemaphorePermit>,
}

/// The connection to the second relay of a circuit.
struct NextHop {
    writer: CellWriter,
    /// Resolves when the next relay has closed its side.
    closed: oneshot::Receiver<()>,
}

/// Handles everything the client sends on one circuit.
struct Forward<'a> {
    circuit_id: u32,
    from_client: CellReader,
    cipher: CellCipher,
    to_client: ToClient,
    /// Streams the client can still send on.
    streams: HashMap<u16, Destination>,
    stream_slots: Arc<Semaphore>,
    next_hop: Option<NextHop>,
    /// Readers of the destinations and of the next relay. Dropping the set
    /// stops them all.
    tasks: JoinSet<()>,
    options: &'a RelayOptions,
    metrics: &'a Arc<RelayMetrics>,
}

impl Forward<'_> {
    /// Process cells until the client or the next relay closes the circuit.
    async fn run(&mut self) -> Result<(), TransportError> {
        loop {
            let received = tokio::select! {
                received = self.from_client.recv() => received,
                _ = next_hop_closed(&mut self.next_hop) => {
                    debug!("circuit closed by the next relay");
                    return Ok(());
                }
            };
            let cell = match received {
                Ok(cell) => cell,
                Err(TransportError::ConnectionClosed) => return Ok(()),
                Err(e) => return Err(e),
            };
            match cell.cell_type {
                CellType::Relay => {
                    let pt = self.cipher.decrypt(&cell.payload)?;
                    let inner = RelayCell::decode(&pt)?;
                    match inner.command {
                        RelayCommand::Extend => self.extend(inner).await?,
                        RelayCommand::Forward => self.forward(inner).await?,
                        _ => self.handle_stream_cell(inner).await?,
                    }
                }
                CellType::RelayInner => {
                    self.to_client.inner_hop = true;
                    let ct: &[u8; RELAY_INNER_CT_LEN] =
                        cell.payload[..RELAY_INNER_CT_LEN].try_into().map_err(|_| {
                            TransportError::Protocol("RelayInner payload too short".into())
                        })?;
                    let pt = self.cipher.decrypt_inner(ct)?;
                    self.handle_stream_cell(RelayCell::decode_inner(&pt)?)
                        .await?;
                }
                CellType::Destroy => {
                    debug!("circuit destroyed by client");
                    return Ok(());
                }
                CellType::Padding => {}
                other => warn!(kind = ?other, "unexpected cell"),
            }
        }
    }

    async fn handle_stream_cell(&mut self, inner: RelayCell) -> Result<(), TransportError> {
        match inner.command {
            RelayCommand::Begin => self.begin_stream(inner).await,
            RelayCommand::Data => self.write_to_destination(inner).await,
            RelayCommand::End => {
                // The client is done sending; what the destination still has
                // to say goes on.
                self.streams.remove(&inner.stream_id);
                Ok(())
            }
            other => {
                warn!(command = ?other, "unhandled relay command");
                Ok(())
            }
        }
    }

    async fn write_to_destination(&mut self, inner: RelayCell) -> Result<(), TransportError> {
        let stream_id = inner.stream_id;
        let Some(destination) = self.streams.get_mut(&stream_id) else {
            debug!("discarding data for unknown stream");
            return Ok(());
        };
        let write = destination.writer.write_all(&inner.data);
        match tokio::time::timeout(DEST_WRITE_TIMEOUT, write).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                // The destination closed the connection. The reader notices as
                // well, passes on what arrived before that and ends the stream.
                debug!(error = ?e.kind(), "stream write failed");
                self.streams.remove(&stream_id);
                Ok(())
            }
            Err(_) => {
                debug!("stream stalled");
                if let Some(destination) = self.streams.remove(&stream_id) {
                    destination.reader.abort();
                }
                self.to_client
                    .send(RelayCommand::End, stream_id, vec![])
                    .await
            }
        }
    }

    /// Pass an inner cell on to the next relay.
    async fn forward(&mut self, inner: RelayCell) -> Result<(), TransportError> {
        let Some(next_hop) = &mut self.next_hop else {
            warn!("forward received before circuit extension");
            return Ok(());
        };
        let len = inner.data.len().min(RELAY_INNER_CT_LEN);
        let mut cell = Cell::new(self.circuit_id, CellType::RelayInner);
        cell.payload[..len].copy_from_slice(&inner.data[..len]);
        match tokio::time::timeout(NEXT_HOP_WRITE_TIMEOUT, next_hop.writer.send(&cell)).await {
            Ok(result) => result,
            Err(_) => Err(TransportError::Io("the next relay stalled".into())),
        }
    }

    /// Expose fixed policy categories and keep detailed failures local.
    async fn refuse_stream(
        &self,
        stream_id: u16,
        reason: &'static str,
    ) -> Result<(), TransportError> {
        debug!(reason, "stream refused");
        self.to_client
            .send(
                RelayCommand::BeginFailed,
                stream_id,
                crate::cell::refusal_reason(reason.as_bytes())
                    .as_bytes()
                    .to_vec(),
            )
            .await
    }

    async fn block_stream(
        &self,
        stream_id: u16,
        reason: &'static str,
    ) -> Result<(), TransportError> {
        self.metrics
            .streams_blocked_total
            .fetch_add(1, Ordering::Relaxed);
        self.refuse_stream(stream_id, reason).await
    }

    async fn begin_stream(&mut self, inner: RelayCell) -> Result<(), TransportError> {
        let stream_id = inner.stream_id;

        if self.streams.contains_key(&stream_id) {
            return self.refuse_stream(stream_id, "stream ID in use").await;
        }
        let Ok(slot) = Arc::clone(&self.stream_slots).try_acquire_owned() else {
            return self.block_stream(stream_id, "max streams exceeded").await;
        };

        let Some((host, port)) = parse_stream_target(&inner.data) else {
            return self.refuse_stream(stream_id, "invalid target").await;
        };

        if is_private_address(host) && !self.options.allow_private {
            return self
                .block_stream(stream_id, "exit policy: private address blocked")
                .await;
        }

        if self.options.blocked_ports.contains(&port) {
            return self
                .block_stream(stream_id, "exit policy: port blocked")
                .await;
        }

        debug!("stream opening");

        let deadline = tokio::time::Instant::now() + SETUP_TIMEOUT;

        // The literal is_private_address() check above is necessary but not
        // sufficient: a hostname can resolve to a private/reserved address.
        // A root dot prevents resolver search domains from expanding the
        // requested name. Literal IPs never go through name resolution.
        let absolute;
        let target = if host.parse::<IpAddr>().is_ok() {
            host
        } else {
            absolute = format!("{host}.");
            &absolute
        };
        let lookup = self.resolve_allowed((target, port));
        let allowed = match tokio::time::timeout_at(deadline, lookup).await {
            Ok(Ok(addrs)) => addrs,
            Ok(Err(_)) => return self.refuse_stream(stream_id, "resolve failed").await,
            Err(_) => return self.refuse_stream(stream_id, "resolve timed out").await,
        };

        if allowed.is_empty() {
            return self
                .block_stream(stream_id, "exit policy: private address blocked")
                .await;
        }

        let connect = TcpStream::connect(&allowed[..]);
        let tcp = match tokio::time::timeout_at(deadline, connect).await {
            Ok(Ok(s)) => s,
            Ok(Err(_)) => return self.refuse_stream(stream_id, "connect failed").await,
            Err(_) => return self.refuse_stream(stream_id, "connect timed out").await,
        };

        self.to_client
            .send(RelayCommand::Connected, stream_id, vec![])
            .await?;
        self.metrics
            .streams_opened_total
            .fetch_add(1, Ordering::Relaxed);

        let (mut from_destination, writer) = tcp.into_split();
        let to_client = self.to_client.clone();
        let slot = Arc::new(slot);
        let reader_slot = Arc::clone(&slot);
        while self.tasks.try_join_next().is_some() {} // forget finished readers
        let reader = self.tasks.spawn(async move {
            let _slot = reader_slot;
            let mut buf = vec![0u8; 4096];
            while let Ok(n @ 1..) = from_destination.read(&mut buf).await {
                for chunk in buf[..n].chunks(to_client.max_data()) {
                    let data = chunk.to_vec();
                    let sent = to_client.send(RelayCommand::Data, stream_id, data).await;
                    if sent.is_err() {
                        return;
                    }
                }
            }
            let _ = to_client.send(RelayCommand::End, stream_id, vec![]).await;
        });
        self.streams.insert(
            stream_id,
            Destination {
                writer,
                reader,
                _slot: slot,
            },
        );

        Ok(())
    }

    /// Resolve `target` and keep only the addresses this relay may connect to.
    ///
    /// EVERY candidate IP is checked, or a client could use the relay to reach
    /// loopback, RFC1918 hosts or the cloud metadata endpoint
    /// (169.254.169.254). Connect to the returned addresses, never to the name:
    /// a second lookup could give a different answer (DNS rebinding).
    async fn resolve_allowed(
        &self,
        target: impl ToSocketAddrs,
    ) -> std::io::Result<Vec<SocketAddr>> {
        let resolved = tokio::net::lookup_host(target).await?;
        Ok(resolved
            .filter(|sa| self.options.allow_private || !is_private_ip(sa.ip()))
            .collect())
    }

    /// Handle RELAY_EXTEND: connect this circuit to a second relay.
    ///
    /// The client gets the same answer whatever went wrong. The reason would
    /// tell it which addresses near the relay exist and which ports are open.
    async fn extend(&mut self, inner: RelayCell) -> Result<(), TransportError> {
        let setup = async {
            if self.next_hop.is_some() {
                return Err("the circuit has a second relay already");
            }
            match tokio::time::timeout(SETUP_TIMEOUT, self.connect_next_hop(&inner.data)).await {
                Ok(result) => result,
                Err(_) => Err("the second relay did not answer in time"),
            }
        };
        let (conn, handshake) = match setup.await {
            Ok(connected) => connected,
            Err(reason) => {
                warn!(reason, "circuit extension failed");
                self.metrics
                    .extends_failed_total
                    .fetch_add(1, Ordering::Relaxed);
                let answer = b"the relay could not extend the circuit".to_vec();
                return self
                    .to_client
                    .send_circuit_level(RelayCommand::ExtendFailed, answer)
                    .await;
            }
        };

        self.to_client
            .send_circuit_level(RelayCommand::Extended, handshake)
            .await?;
        self.metrics.extends_total.fetch_add(1, Ordering::Relaxed);

        let (mut from_next_hop, writer) = conn.into_split();
        let to_client = self.to_client.clone();
        let (closed_tx, closed) = oneshot::channel();
        self.tasks.spawn(async move {
            // Dropped when the task ends, which resolves `closed`.
            let _closed_tx = closed_tx;
            while let Ok(cell) = from_next_hop.recv().await {
                match cell.cell_type {
                    CellType::RelayInner => {
                        let inner_ct = cell.payload[..RELAY_INNER_CT_LEN].to_vec();
                        let sent = to_client.send_circuit_level(RelayCommand::Forward, inner_ct);
                        if sent.await.is_err() {
                            return;
                        }
                    }
                    CellType::Destroy => return,
                    _ => {}
                }
            }
        });
        self.next_hop = Some(NextHop { writer, closed });
        Ok(())
    }

    /// Connect to the relay named in a RELAY_EXTEND payload and pass the
    /// client's handshake on. Returns the connection and the relay's answer,
    /// or the reason for the log why it failed.
    async fn connect_next_hop(&self, data: &[u8]) -> Result<(RelayConn, Vec<u8>), &'static str> {
        if data.len() < 4 {
            return Err("payload too short");
        }
        let addr_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        let required = 4usize.saturating_add(addr_len).saturating_add(96);
        if data.len() < required {
            return Err("payload truncated");
        }
        // Directory entries are numeric sockets. Never send a next-hop
        // descriptor to the relay's DNS resolver.
        let addr = std::str::from_utf8(&data[4..4 + addr_len])
            .ok()
            .and_then(|addr| addr.parse::<SocketAddr>().ok())
            .filter(|addr| addr.port() != 0)
            .ok_or("invalid next relay address")?;
        // [relay2 fingerprint || client ephemeral key || client nonce]
        let handshake = &data[4 + addr_len..required];

        debug!("extending circuit");
        let allowed = self
            .resolve_allowed(addr)
            .await
            .map_err(|_| "resolve failed")?;
        if allowed.is_empty() {
            return Err("next relay disallowed by exit policy");
        }
        let tcp = TcpStream::connect(&allowed[..])
            .await
            .map_err(|_| "connect failed")?;
        let _ = tcp.set_nodelay(true);
        let mut conn = RelayConn::new(tcp);

        let mut create = Cell::new(self.circuit_id, CellType::Create);
        create.payload[..96].copy_from_slice(handshake);
        conn.send(&create)
            .await
            .map_err(|_| "next relay send failed")?;
        let created = conn.recv().await.map_err(|_| "next relay receive failed")?;
        if !matches!(created.cell_type, CellType::Created) {
            return Err("unexpected response to extension");
        }
        debug!("circuit extended");
        Ok((conn, created.payload[..96].to_vec()))
    }
}

/// Resolves when the next relay closes the circuit; never if there is none.
async fn next_hop_closed(next_hop: &mut Option<NextHop>) {
    match next_hop {
        Some(next_hop) => {
            let _ = (&mut next_hop.closed).await;
        }
        None => std::future::pending().await,
    }
}

/// Exit policy for a concrete IP address: `true` for any address that must not
/// be reachable through the relay (loopback, RFC1918, CGNAT, link-local,
/// multicast, documentation, unspecified/broadcast, IPv6 ULA/link-local, and
/// IPv4-mapped forms of all of the above).
pub fn is_private_ip(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr};

    fn v4_blocked(v4: Ipv4Addr) -> bool {
        let o = v4.octets();
        v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_unspecified()
            || v4.is_broadcast()
            || v4.is_documentation()
            || v4.is_multicast()
            || o[0] == 0 // this network (0/8)
            || o[0] >= 240 // reserved (240/4)
            || (o[0] == 198 && matches!(o[1], 18 | 19)) // benchmarking (198.18/15)
            // 100.64.0.0/10 — carrier-grade NAT (RFC 6598)
            || (o[0] == 100 && (o[1] & 0xc0) == 64)
    }

    match ip {
        IpAddr::V4(v4) => v4_blocked(v4),
        IpAddr::V6(v6) => {
            // IPv4-mapped addresses (::ffff:a.b.c.d) must be checked as IPv4 so a
            // request to ::ffff:127.0.0.1 cannot bypass the v4 rules. Use
            // to_ipv4_mapped (not to_ipv4) so genuine v6 addresses like ::1 are
            // not mis-mapped and instead fall through to the v6 checks below.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4_blocked(v4);
            }
            let [seg0, seg1, seg2, ..] = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 == 0x2001 && seg1 == 0x0db8) // documentation (RFC 3849)
                || (seg0 == 0x3fff && seg1 < 0x1000) // documentation (RFC 9637)
                || (seg0 == 0x2001 && seg1 == 2 && seg2 == 0) // benchmarking (RFC 5180)
                || (seg0 & 0xfe00) == 0xfc00 // unique-local fc00::/7
                || (seg0 & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

/// Validate RELAY_BEGIN independently of the SOCKS5 client.
fn parse_stream_target(data: &[u8]) -> Option<(&str, u16)> {
    let (host, port) = std::str::from_utf8(data).ok()?.rsplit_once(':')?;
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port.parse::<std::num::NonZeroU16>().ok()?.get();
    Some((crate::stream_host(host)?, port))
}

/// Exit policy for a target string: `true` for a private/reserved literal IP or
/// a name that does not meet the [external DNS policy](crate::public_dns_name).
///
/// NOTE: a `false` result for a hostname does NOT mean the connection is safe —
/// the name may still resolve to a private address. Callers must resolve the
/// host and re-check every candidate IP with [`is_private_ip`] before
/// connecting (see `Forward::begin_stream`).
pub fn is_private_address(host: &str) -> bool {
    let cleaned = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = cleaned.parse::<std::net::IpAddr>() {
        return is_private_ip(ip);
    }
    crate::public_dns_name(host).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_privacy_local_names_never_become_external_queries() {
        use rand::{rngs::StdRng, Rng, SeedableRng};
        let seed = std::env::var("GPTL_PRIVACY_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(7_331_006);
        let iters = std::env::var("GPTL_FUZZ_ITERS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(4096)
            .clamp(1, 300_000);
        eprintln!("DNS privacy seed {seed}, {iters} iterations");
        let mut rng = StdRng::seed_from_u64(seed);
        let suffixes = [
            "local",
            "localhost",
            "INTERNAL",
            "localdomain",
            "home",
            "test",
            "invalid",
            "onion",
            "i2p",
            "alt",
            "home.arpa",
            "lan",
            "corp",
            "example",
        ];
        for _ in 0..iters {
            let len = rng.gen_range(1..=70);
            let label: String = (0..len)
                .map(|_| rng.gen_range(b'a'..=b'z') as char)
                .collect();
            let suffix = suffixes[rng.gen_range(0..suffixes.len())];
            let mut host = format!("{label}.{suffix}");
            host.make_ascii_lowercase();
            if rng.gen_bool(0.5) {
                host.make_ascii_uppercase();
            }
            if rng.gen_bool(0.5) {
                host.push('.');
            }
            for private in [&host, &label] {
                assert!(crate::public_dns_name(private).is_none());
                assert!(crate::stream_host(private).is_none());
                assert!(is_private_address(private));
                assert!(parse_stream_target(format!("{private}:443").as_bytes()).is_none());
            }
            let public = format!("{label}.example.org.");
            assert_eq!(crate::public_dns_name(&public).is_some(), len <= 63);
        }
    }

    #[test]
    fn stream_target_validation_precedes_exit_policy() {
        assert_eq!(
            parse_stream_target(b"example.org:443"),
            Some(("example.org", 443))
        );
        assert_eq!(parse_stream_target(b"[::1]:80"), Some(("::1", 80)));
        assert_eq!(parse_stream_target(b"::1:80"), Some(("::1", 80)));
        assert!(is_private_address(
            parse_stream_target(b"[::1]:80").unwrap().0
        ));
        for invalid in [
            &b":80"[..],
            b"bad host:80",
            b"bad\x00host:80",
            b"\xff:80",
            b"host:0",
            b"host:+1",
            b"host:65536",
            b"host:80:80",
            b"[host]:80",
            b"[::1:80",
            b"printer:80",
            b"user@host.com:80",
            b"box.local.:80",
            b"x.home.arpa:80",
            b"x.onion:80",
            b"x.I2p.:80",
            b"x.test:80",
            b"x.INTERNAL:80",
            b"x..net:80",
            b"x.net..:80",
        ] {
            assert_eq!(parse_stream_target(invalid), None);
        }
    }

    #[test]
    fn reservations_share_limits_and_release_both_budgets() {
        let node = RelayNode::new(
            RelayStaticKey::generate(),
            RelayOptions {
                max_circuits: 2,
                max_conns_per_ip: 1,
                ..Default::default()
            },
        );
        let a = "127.0.0.1:42".parse().unwrap();
        let b = "[::1]:42".parse().unwrap();
        let c = "192.0.2.1:42".parse().unwrap();
        let first = node.reserve(a).unwrap();
        assert!(node
            .reserve("[::ffff:127.0.0.1]:43".parse().unwrap())
            .is_err());
        let second = node.reserve(b).unwrap();
        assert!(node.reserve(c).is_err());
        assert_eq!(node.active_circuit_count(), 2);
        drop(first);
        let replacement = node.reserve(a).unwrap();
        drop((replacement, second));
        assert!(node.counts.lock().unwrap().per_ip.is_empty());
        assert_eq!(node.active_circuit_count(), 0);
        let metrics = node.metrics();
        assert_eq!(metrics.connections_total.load(Ordering::Relaxed), 5);
        assert_eq!(metrics.circuits_rejected_total.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.active_circuits.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn separate_listeners_share_slots_even_before_the_task_is_polled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let node = Arc::new(RelayNode::new(
            RelayStaticKey::generate(),
            RelayOptions::default().with_max_circuits(1),
        ));
        let _client = TcpStream::connect(addr).await.unwrap();
        let task = node
            .try_accept(listener.accept().await.unwrap().0)
            .unwrap()
            .serve();
        let _other = TcpStream::connect(addr).await.unwrap();
        let (socket, peer) = listener.accept().await.unwrap();
        assert!(matches!(
            node.handle_connection(socket, peer).await,
            Err(TransportError::Protocol(_))
        ));
        assert_eq!(node.active_circuit_count(), 1);
        drop(task);
        assert_eq!(node.active_circuit_count(), 0);

        let _client = TcpStream::connect(addr).await.unwrap();
        let conn = node.try_accept(listener.accept().await.unwrap().0).unwrap();
        let task = tokio::spawn(conn.serve());
        tokio::task::yield_now().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(node.active_circuit_count(), 0);
        assert_eq!(node.metrics().active_circuits.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn test_per_ip_connection_cap_rejects_excess() {
        // A single source must not be able to occupy more than max_conns_per_ip
        // connection slots with idle (un-handshaked) connections.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let key = RelayStaticKey::generate();
        let opts = RelayOptions {
            max_conns_per_ip: 2,
            ..Default::default()
        };
        let node = Arc::new(RelayNode::new(key, opts));
        let node_for_run = Arc::clone(&node);
        tokio::spawn(async move {
            let _ = node_for_run.run(listener).await;
        });
        // Two idle connections from this IP fill the per-IP budget.
        let mut c1 = TcpStream::connect(relay_addr).await.unwrap();
        let _c2 = TcpStream::connect(relay_addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while node.active_circuit_count() != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both connections must be admitted");

        // The third is accepted at TCP level but the relay closes it promptly.
        let mut c3 = TcpStream::connect(relay_addr).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), c3.read(&mut buf))
            .await
            .expect("relay must close the over-limit connection promptly")
            .unwrap();
        assert_eq!(
            n, 0,
            "over-limit connection must be closed (EOF) by the relay"
        );

        // A within-limit connection stays open (no handshake timeout yet).
        let mut b = [0u8; 1];
        assert!(
            tokio::time::timeout(Duration::from_millis(200), c1.read(&mut b))
                .await
                .is_err(),
            "within-limit connection should remain open"
        );
    }

    #[test]
    fn test_is_private_address_blocks_loopback_and_rfc1918() {
        assert!(is_private_address("127.0.0.1"));
        assert!(is_private_address("10.0.0.1"));
        assert!(is_private_address("192.168.1.1"));
        assert!(is_private_address("172.16.0.1"));
        assert!(is_private_address("localhost"));
        assert!(is_private_address("foo.local"));
        assert!(is_private_address("foo.internal"));
        assert!(is_private_address("[::1]"));
        assert!(is_private_address("169.254.1.1"));
    }

    #[test]
    fn test_is_private_address_allows_public() {
        assert!(!is_private_address("8.8.8.8"));
        assert!(!is_private_address("1.1.1.1"));
        assert!(!is_private_address("example.com"));
        assert!(!is_private_address("[2606:4700:4700::1111]"));
    }

    #[test]
    fn test_is_private_ip_blocks_reserved_ranges() {
        use std::net::IpAddr;
        let blocked = [
            "127.0.0.1",        // loopback
            "169.254.169.254",  // cloud metadata (link-local)
            "100.64.0.1",       // CGNAT (RFC 6598)
            "::1",              // IPv6 loopback
            "::ffff:127.0.0.1", // IPv4-mapped loopback (bypass attempt)
            "::ffff:10.0.0.1",  // IPv4-mapped RFC1918
            "fc00::1",          // IPv6 unique-local
            "fe80::1",          // IPv6 link-local
            "224.0.0.1",        // multicast
            "0.1.2.3",
            "::ffff:198.19.255.255",
            "240.0.0.1",
            "2001:db8::1",
            "3fff:fff::1",
            "2001:2::1",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_private_ip(ip), "{} must be blocked", s);
        }

        let allowed = ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"];
        for s in allowed {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_private_ip(ip), "{} must be allowed", s);
        }
    }

    #[test]
    fn test_default_options_have_reasonable_caps() {
        let o = RelayOptions::default();
        assert_eq!(o.max_circuits, 1000);
        assert_eq!(o.max_streams_per_circuit, 256);
        assert!(!o.allow_private, "default must NOT permit private targets");
        assert!(
            o.blocked_ports.contains(&25),
            "SMTP must be blocked by default to discourage open-relay abuse"
        );
    }

    #[test]
    fn test_relay_node_exposes_identity() {
        let key = RelayStaticKey::generate();
        let fp = key.fingerprint;
        let pk = key.public;
        let node = RelayNode::new(key, RelayOptions::default());
        assert_eq!(node.fingerprint(), fp);
        assert_eq!(node.public_key(), pk);
        assert_eq!(node.active_circuit_count(), 0);
    }

    /// A one-hop circuit through a new relay with these options.
    async fn circuit_through(options: RelayOptions) -> crate::circuit::Circuit {
        use crate::handshake::{client_finish, client_initiate};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let node = Arc::new(RelayNode::new(RelayStaticKey::generate(), options));
        let relay_key = node.public_key();
        tokio::spawn(node.run(listener));

        let mut conn = RelayConn::connect(relay_addr).await.unwrap();
        let (create, pending) = client_initiate(7, &relay_key).unwrap();
        conn.send(&create).await.unwrap();
        let keys = client_finish(pending, &conn.recv().await.unwrap()).unwrap();
        crate::circuit::Circuit::new(7, keys, conn)
    }

    /// Ask for a second hop at `address` and return the reason for the refusal.
    async fn refused_extend(circuit: &mut crate::circuit::Circuit, address: &str) -> String {
        let relay2 = crate::bootstrap::RelayDescriptor {
            nickname: "relay2".into(),
            address: address.into(),
            pubkey_hex: hex::encode(RelayStaticKey::generate().public),
        };
        circuit.extend(&relay2).await.unwrap_err().to_string()
    }

    #[tokio::test]
    async fn test_extend_does_not_connect_to_private_addresses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap().port();
        let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = unused.local_addr().unwrap().port();
        drop(unused);

        let mut circuit = circuit_through(RelayOptions::default()).await;
        let mut reasons = Vec::new();
        for address in [
            format!("127.0.0.1:{open}"),
            format!("localhost:{open}"),
            format!("[::ffff:127.0.0.1]:{open}"),
            format!("127.0.0.1:{closed}"),
        ] {
            tokio::select! {
                reason = refused_extend(&mut circuit, &address) => reasons.push(reason),
                _ = listener.accept() => panic!("the relay connected to {address}"),
            }
        }
        let late = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(late.is_err(), "the relay connected to the listener");

        // Nothing in the answer tells an open port from a closed one.
        assert!(reasons.iter().all(|r| *r == reasons[0]), "{reasons:?}");
    }

    #[tokio::test]
    async fn test_extend_gives_the_client_the_same_reason_for_every_failure() {
        // A service that is there but is not a relay.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap().port();
        tokio::spawn(async move { while listener.accept().await.is_ok() {} });
        let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = unused.local_addr().unwrap().port();
        drop(unused);

        let mut circuit = circuit_through(RelayOptions::default().with_allow_private(true)).await;
        let not_a_relay = refused_extend(&mut circuit, &format!("127.0.0.1:{open}")).await;
        let nothing_there = refused_extend(&mut circuit, &format!("127.0.0.1:{closed}")).await;
        let not_an_address = refused_extend(&mut circuit, "nonsense").await;
        assert_eq!(not_a_relay, nothing_there);
        assert_eq!(not_a_relay, not_an_address);

        let mut circuit = circuit_through(RelayOptions::default()).await;
        let private = refused_extend(&mut circuit, &format!("127.0.0.1:{open}")).await;
        assert_eq!(not_a_relay, private);
    }

    #[tokio::test]
    async fn test_relay_node_handles_one_full_circuit_with_loopback_exit() {
        use crate::cell::{Cell, CellType, RelayCommand, RELAY_MAX_DATA};
        use crate::handshake::client_finish;
        use crate::handshake::client_initiate;
        use std::io::{Read, Write};

        // Spawn a local echo server that the relay will exit to.
        let echo = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut s in echo.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 1024];
                    loop {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        // Spin up the relay node bound to a random port with allow_private.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let key = RelayStaticKey::generate();
        let static_pub = key.public;
        let node = Arc::new(RelayNode::new(
            key,
            RelayOptions::default().with_allow_private(true),
        ));
        let node_for_run = Arc::clone(&node);
        tokio::spawn(async move {
            let _ = node_for_run.run(listener).await;
        });

        // Build a 1-hop circuit by hand.
        let mut conn = RelayConn::connect(relay_addr).await.unwrap();
        let circuit_id = 0x1234_5678u32 | 1;
        let (create, pending) = client_initiate(circuit_id, &static_pub).unwrap();
        conn.send(&create).await.unwrap();
        let created = conn.recv().await.unwrap();
        let session = client_finish(pending, &created).unwrap();
        let mut ciphers =
            crate::crypto::CircuitCiphers::new(&session.forward_key, &session.backward_key);

        // Send a RELAY_BEGIN inside an encrypted RELAY cell.
        let begin = RelayCell {
            command: RelayCommand::Begin,
            stream_id: 1,
            data: format!("127.0.0.1:{}", echo_addr.port()).into_bytes(),
        };
        let pt = begin.encode().unwrap();
        let ct = ciphers.outbound.encrypt(&pt).unwrap();
        let mut cell = Cell::new(circuit_id, CellType::Relay);
        cell.payload.copy_from_slice(&ct);
        conn.send(&cell).await.unwrap();

        // Read responses until we see Connected, then send Data, then read echo back.
        let mut got_connected = false;
        let mut echoed = Vec::new();
        for _ in 0..10 {
            let resp = conn.recv().await.unwrap();
            if !matches!(resp.cell_type, CellType::Relay) {
                continue;
            }
            let pt = ciphers.inbound.decrypt(&resp.payload).unwrap();
            let inner = RelayCell::decode(&pt).unwrap();
            match inner.command {
                RelayCommand::Connected => {
                    got_connected = true;
                    // Send a RELAY_DATA echo request.
                    let payload = b"ping123";
                    assert!(payload.len() <= RELAY_MAX_DATA);
                    let data = RelayCell {
                        command: RelayCommand::Data,
                        stream_id: 1,
                        data: payload.to_vec(),
                    };
                    let pt = data.encode().unwrap();
                    let ct = ciphers.outbound.encrypt(&pt).unwrap();
                    let mut cell = Cell::new(circuit_id, CellType::Relay);
                    cell.payload.copy_from_slice(&ct);
                    conn.send(&cell).await.unwrap();
                }
                RelayCommand::Data if inner.stream_id == 1 => {
                    echoed.extend_from_slice(&inner.data);
                    if echoed.len() >= 7 {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(got_connected, "must receive Connected before data");
        assert_eq!(
            &echoed[..],
            b"ping123",
            "relay must round-trip data through the echo server"
        );
    }
}
