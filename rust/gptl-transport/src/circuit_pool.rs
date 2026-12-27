//! Pre-built circuit pool.
//!
//! The pool maintains `N` pre-handshaked circuits so that an incoming
//! connection can be served without paying handshake latency.  A background
//! task periodically expires stale circuits and refills the pool.

use crate::{
    bootstrap::BootstrapConfig,
    circuit::Circuit,
    guard::{GuardConfig, GuardManager},
    handshake::{client_finish, client_initiate},
    path::{PathConfig, PathSelector, RelayPath},
    relay_conn::RelayConn,
    TransportError,
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

pub(crate) const CIRCUIT_SETUP_TIMEOUT: Duration = Duration::from_secs(30);

// ── Configuration ─────────────────────────────────────────────────────────────

/// Tuning parameters for the circuit pool.
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// Target number of ready circuits to maintain.
    pub size: usize,
    /// Retire a circuit once it has served this many streams.
    pub max_streams_per_circuit: usize,
    /// Retire a circuit once it is this many seconds old.
    pub max_circuit_age_secs: u64,
    /// How often (seconds) the maintenance task checks and refills the pool.
    pub refill_interval_secs: u64,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            size: 3,
            max_streams_per_circuit: 10,
            max_circuit_age_secs: 600,
            refill_interval_secs: 30,
        }
    }
}

// ── PooledCircuit ─────────────────────────────────────────────────────────────

/// A pre-built circuit sitting in the pool.
struct PooledCircuit {
    circuit: Circuit,
    path: RelayPath,
}

impl PooledCircuit {
    fn new(circuit: Circuit, path: RelayPath) -> Self {
        Self { circuit, path }
    }

    fn is_expired(&self, max_age_secs: u64) -> bool {
        self.circuit.created_at.elapsed() >= Duration::from_secs(max_age_secs)
    }

    fn is_full(&self, max_streams: usize) -> bool {
        self.circuit.pool_uses >= max_streams
    }
}

// ── CircuitPool ───────────────────────────────────────────────────────────────

/// A pool of pre-built circuits.
///
/// Normally accessed through [`CircuitPoolManager`], which wraps the pool in an
/// `Arc<Mutex<_>>` and runs a background maintenance task.
pub struct CircuitPool {
    config: PoolConfig,
    circuits: Vec<PooledCircuit>,
}

impl CircuitPool {
    /// Create an empty pool with the given configuration.
    pub fn new(config: PoolConfig) -> Self {
        Self {
            config,
            circuits: Vec::new(),
        }
    }

    // ── Build ─────────────────────────────────────────────────────────────────

    /// Apply the same guard selection, deadlines and failure accounting to
    /// direct proxy connections, pool refills and on-demand pool builds.
    pub(crate) async fn build_for_client(
        bootstrap: &BootstrapConfig,
        selector: &PathSelector,
        guards: Option<&Mutex<GuardManager>>,
    ) -> Result<(Circuit, RelayPath), TransportError> {
        let relays = &bootstrap.relays;
        let guard = if let Some(manager) = guards {
            let mut manager = manager.lock().await;
            // The backwards-compatible constructor accepts a config and a
            // path rather than a manager already initialized by the client.
            if manager.guard_set().guard_count() == 0 {
                manager.initialize(relays).await?;
            }
            manager.select_entry_relay(relays).cloned()
        } else {
            None
        };
        let path = selector.select_for_circuit(relays, guard.as_ref())?;
        match CircuitPool::build_circuit(&path).await {
            Ok(circuit) => Ok((circuit, path)),
            Err(error) => {
                if let Some(manager) = guards {
                    manager.lock().await.report_failure(&path.entry().nickname);
                }
                Err(error)
            }
        }
    }

    /// The deadline covers entry setup and extension, including background
    /// refills that have no SOCKS5 client waiting on them.
    async fn build_circuit(path: &RelayPath) -> Result<Circuit, TransportError> {
        tokio::time::timeout(CIRCUIT_SETUP_TIMEOUT, Self::connect(path))
            .await
            .map_err(|_| TransportError::Protocol("circuit setup timed out".into()))?
    }

    async fn connect(path: &RelayPath) -> Result<Circuit, TransportError> {
        let entry = path.entry();
        let relay_addr = entry.socket_addr()?;
        let relay_pubkey = entry.pubkey_bytes()?;

        // Connect.
        let mut relay_conn = RelayConn::connect(relay_addr).await?;

        // A client circuit ID is nonzero and odd.
        let circuit_id = rand::random::<u32>() | 1;

        // Handshake with entry relay.
        let (create_cell, pending) = client_initiate(circuit_id, &relay_pubkey)?;
        relay_conn.send(&create_cell).await?;
        let created = relay_conn.recv().await?;
        let keys = client_finish(pending, &created)?;

        debug!(
            "handshake complete with entry relay '{}' (circuit {})",
            entry.nickname, circuit_id
        );

        let mut circuit = Circuit::new(circuit_id, keys, relay_conn);

        for hop in path.hops.iter().skip(1) {
            circuit.extend(hop).await.map_err(|e| {
                TransportError::Protocol(format!("extend to '{}' failed: {}", hop.nickname, e))
            })?;
            debug!(
                "extended circuit {} to relay '{}'",
                circuit_id, hop.nickname
            );
        }

        Ok(circuit)
    }

    // ── Acquire / Release ─────────────────────────────────────────────────────

    /// Remove and return a usable circuit from the pool.
    ///
    /// Returns `None` if the pool is empty.
    pub async fn acquire(&mut self) -> Option<(Circuit, RelayPath)> {
        // Find the first non-expired, non-full circuit.
        let pos = self.circuits.iter().position(|c| {
            !c.is_expired(self.config.max_circuit_age_secs)
                && !c.is_full(self.config.max_streams_per_circuit)
        });
        if let Some(i) = pos {
            let pc = self.circuits.remove(i);
            debug!(
                "pool: acquired circuit (pool size now {})",
                self.circuits.len()
            );
            Some((pc.circuit, pc.path))
        } else {
            None
        }
    }

    /// Return a circuit to the pool if it is still usable.
    pub async fn release(&mut self, mut circuit: Circuit, path: RelayPath) {
        // Maintenance can refill a slot while its previous user is active.
        if self.circuits.len() >= self.config.size || circuit.hop_count() != path.len() {
            return;
        }
        circuit.pool_uses = circuit.pool_uses.saturating_add(1);
        let pc = PooledCircuit::new(circuit, path);
        if pc.is_expired(self.config.max_circuit_age_secs)
            || pc.is_full(self.config.max_streams_per_circuit)
        {
            debug!("pool: returned circuit is stale; discarding");
            return;
        }
        self.circuits.push(pc);
        debug!(
            "pool: circuit returned to pool (size {})",
            self.circuits.len()
        );
    }

    // ── Maintenance ───────────────────────────────────────────────────────────

    /// Build circuits until the pool reaches its target size.
    pub async fn refill(
        &mut self,
        bootstrap: &BootstrapConfig,
        path_selector: &PathSelector,
        guard: Option<&crate::bootstrap::RelayDescriptor>,
    ) {
        while self.circuits.len() < self.config.size {
            match path_selector.select_for_circuit(&bootstrap.relays, guard) {
                Err(e) => {
                    warn!("pool: path selection failed during refill: {}", e);
                    break;
                }
                Ok(path) => match Self::build_circuit(&path).await {
                    Ok(circuit) => {
                        info!(
                            "pool: built circuit via '{}' (pool size {})",
                            path.entry().nickname,
                            self.circuits.len() + 1
                        );
                        self.circuits.push(PooledCircuit::new(circuit, path));
                    }
                    Err(e) => {
                        warn!("pool: failed to build circuit during refill: {}", e);
                        break;
                    }
                },
            }
        }
    }

    /// Remove expired/full circuits then refill.
    pub async fn maintain(
        &mut self,
        bootstrap: &BootstrapConfig,
        path_selector: &PathSelector,
        guard: Option<&crate::bootstrap::RelayDescriptor>,
    ) {
        self.evict_stale();
        self.refill(bootstrap, path_selector, guard).await;
    }

    fn evict_stale(&mut self) {
        let before = self.circuits.len();
        self.circuits.retain(|c| {
            !c.is_expired(self.config.max_circuit_age_secs)
                && !c.is_full(self.config.max_streams_per_circuit)
        });
        let evicted = before - self.circuits.len();
        if evicted > 0 {
            debug!("pool: evicted {} stale circuit(s)", evicted);
        }
    }

    /// Number of ready circuits in the pool.
    pub fn available_count(&self) -> usize {
        self.circuits.len()
    }
}

// ── CircuitPoolManager ────────────────────────────────────────────────────────

/// High-level pool manager: acquires circuits, returns them, and drives
/// the background maintenance loop.
pub struct CircuitPoolManager {
    pool: Arc<Mutex<CircuitPool>>,
    bootstrap: Arc<BootstrapConfig>,
    path_selector: PathSelector,
    guard_manager: Option<Arc<Mutex<GuardManager>>>,
}

impl CircuitPoolManager {
    /// Create a new manager.  Call [`Self::start_maintenance`] to begin background refilling.
    pub fn new(
        config: PoolConfig,
        path_config: PathConfig,
        bootstrap: Arc<BootstrapConfig>,
        guard_config: Option<GuardConfig>,
        guard_persist_path: Option<PathBuf>,
    ) -> Self {
        let guards =
            guard_config.map(|gc| Arc::new(Mutex::new(GuardManager::new(gc, guard_persist_path))));
        Self::with_guard_manager(config, path_config, bootstrap, guards)
    }

    /// Share the same guard selection, failure history and persisted state
    /// with the client and its periodic state writer.
    pub fn with_guard_manager(
        config: PoolConfig,
        path_config: PathConfig,
        bootstrap: Arc<BootstrapConfig>,
        guard_manager: Option<Arc<Mutex<GuardManager>>>,
    ) -> Self {
        Self {
            pool: Arc::new(Mutex::new(CircuitPool::new(config))),
            bootstrap,
            path_selector: PathSelector::new(path_config),
            guard_manager,
        }
    }

    async fn build_one(&self) -> Result<(Circuit, RelayPath), TransportError> {
        CircuitPool::build_for_client(
            &self.bootstrap,
            &self.path_selector,
            self.guard_manager.as_deref(),
        )
        .await
    }

    /// Acquire a circuit, building one on demand if the pool is empty.
    pub async fn acquire_circuit(&self) -> Result<(Circuit, RelayPath), TransportError> {
        if let Some(pair) = self.pool.lock().await.acquire().await {
            return Ok(pair);
        }
        self.build_one().await
    }

    // Limit work to the deficit at the start of this pass. Never hold the
    // pool lock across a network operation, even if another relay stalls.
    async fn replenish(&self) -> Result<(), TransportError> {
        let missing = {
            let mut pool = self.pool.lock().await;
            pool.evict_stale();
            pool.config.size.saturating_sub(pool.circuits.len())
        };
        for _ in 0..missing {
            let (circuit, path) = self.build_one().await?;
            let mut pool = self.pool.lock().await;
            if pool.circuits.len() >= pool.config.size {
                break;
            }
            pool.circuits.push(PooledCircuit::new(circuit, path));
        }
        Ok(())
    }

    /// Return a circuit to the pool (for potential reuse).
    pub async fn return_circuit(&self, circuit: Circuit, path: RelayPath) {
        let mut pool = self.pool.lock().await;
        pool.release(circuit, path).await;
    }

    /// Start the background maintenance task.
    ///
    /// Returns a `JoinHandle` that can be aborted to stop the task.
    pub fn start_maintenance(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(maintenance_loop(self))
    }
}

/// Background task: periodically evict stale circuits and refill the pool.
async fn maintenance_loop(manager: Arc<CircuitPoolManager>) {
    let interval = {
        let pool = manager.pool.lock().await;
        pool.config.refill_interval_secs
    };

    let mut ticker = tokio::time::interval(Duration::from_secs(interval.max(1)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        ticker.tick().await;

        if let Err(error) = manager.replenish().await {
            warn!("pool refill failed: {error}");
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bootstrap::RelayDescriptor,
        handshake::{relay_respond, RelayStaticKey},
    };
    use std::sync::Arc;
    use tokio::net::TcpListener;

    // ── helpers ───────────────────────────────────────────────────────────────

    /// Spawn a fake relay that completes one ntor-lite handshake then idles.
    async fn spawn_fake_relay(key: RelayStaticKey) -> RelayDescriptor {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pubkey_hex = hex::encode(key.public);

        tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let key = key.clone();
                tokio::spawn(async move {
                    let mut conn = RelayConn::new(stream);
                    // Respond to one handshake.
                    if let Ok(create) = conn.recv().await {
                        if let Ok((created, _)) = relay_respond(&create, &key) {
                            let _ = conn.send(&created).await;
                        }
                    }
                    // Hold the connection open indefinitely.
                    tokio::time::sleep(Duration::from_secs(60)).await;
                });
            }
        });

        RelayDescriptor {
            nickname: "test-relay".into(),
            address: addr.to_string(),
            pubkey_hex,
        }
    }

    // ── pool builds a circuit ─────────────────────────────────────────────────

    #[tokio::test]
    async fn test_pool_builds_circuit() {
        let key = RelayStaticKey::generate();
        let desc = spawn_fake_relay(key).await;

        let bootstrap = Arc::new(BootstrapConfig { relays: vec![desc] });
        let path_config = PathConfig {
            num_hops: 1,
            exclude_same_subnet: false,
            exclude_same_nickname_prefix: false,
        };
        let pool_config = PoolConfig {
            size: 1,
            ..Default::default()
        };

        let mut pool = CircuitPool::new(pool_config);
        let selector = PathSelector::new(path_config);
        pool.refill(&bootstrap, &selector, None).await;

        assert_eq!(pool.available_count(), 1);
    }

    // ── release preserves age and accumulates stream count ────────────────────

    #[tokio::test]
    async fn test_release_preserves_age_and_accumulates_streams() {
        let key = RelayStaticKey::generate();
        let desc = spawn_fake_relay(key).await;

        let bootstrap = Arc::new(BootstrapConfig { relays: vec![desc] });
        let path_config = PathConfig {
            num_hops: 1,
            exclude_same_subnet: false,
            exclude_same_nickname_prefix: false,
        };
        let pool_config = PoolConfig {
            size: 1,
            max_streams_per_circuit: 3,
            max_circuit_age_secs: 3600,
            ..Default::default()
        };

        let mut pool = CircuitPool::new(pool_config);
        let selector = PathSelector::new(path_config);
        pool.refill(&bootstrap, &selector, None).await;

        let initial_created = pool.circuits[0].circuit.created_at;

        // Each acquire/release lease must accumulate the stream count and keep
        // the original creation time (regression: release reset both, so a
        // circuit never aged out and its stream counter never passed 1).
        for expected in 1..=2usize {
            let (c, p) = pool.acquire().await.unwrap();
            pool.release(c, p).await;
            assert_eq!(pool.circuits.len(), 1);
            assert_eq!(
                pool.circuits[0].circuit.pool_uses, expected,
                "stream_count must accumulate across leases"
            );
            assert_eq!(
                pool.circuits[0].circuit.created_at, initial_created,
                "created_at must be preserved across release"
            );
        }

        // The third lease reaches the stream cap (3) → the circuit retires.
        let (c, p) = pool.acquire().await.unwrap();
        pool.release(c, p).await;
        assert_eq!(
            pool.circuits.len(),
            0,
            "circuit must retire once it reaches the stream cap"
        );
    }

    // ── acquire removes from pool ─────────────────────────────────────────────

    #[tokio::test]
    async fn test_pool_acquire_returns_circuit() {
        let key = RelayStaticKey::generate();
        let desc = spawn_fake_relay(key).await;

        let bootstrap = Arc::new(BootstrapConfig { relays: vec![desc] });
        let path_config = PathConfig {
            num_hops: 1,
            exclude_same_subnet: false,
            exclude_same_nickname_prefix: false,
        };
        let pool_config = PoolConfig {
            size: 1,
            ..Default::default()
        };

        let mut pool = CircuitPool::new(pool_config);
        let selector = PathSelector::new(path_config);
        pool.refill(&bootstrap, &selector, None).await;

        assert_eq!(pool.available_count(), 1);
        let result = pool.acquire().await;
        assert!(result.is_some());
        assert_eq!(pool.available_count(), 0);
    }

    // ── refill after acquire ──────────────────────────────────────────────────

    #[tokio::test]
    async fn test_pool_refills_after_acquire() {
        let key = RelayStaticKey::generate();
        let desc = spawn_fake_relay(key).await;

        let bootstrap = Arc::new(BootstrapConfig { relays: vec![desc] });
        let path_config = PathConfig {
            num_hops: 1,
            exclude_same_subnet: false,
            exclude_same_nickname_prefix: false,
        };
        let pool_config = PoolConfig {
            size: 1,
            ..Default::default()
        };

        let mut pool = CircuitPool::new(pool_config);
        let selector = PathSelector::new(path_config);
        pool.refill(&bootstrap, &selector, None).await;

        let _ = pool.acquire().await;
        assert_eq!(pool.available_count(), 0);

        pool.refill(&bootstrap, &selector, None).await;
        assert_eq!(pool.available_count(), 1);
    }

    // ── expired circuits are discarded ────────────────────────────────────────

    #[tokio::test]
    async fn test_pool_expires_old_circuits() {
        let key = RelayStaticKey::generate();
        let desc = spawn_fake_relay(key).await;

        let bootstrap = Arc::new(BootstrapConfig { relays: vec![desc] });
        let path_config = PathConfig {
            num_hops: 1,
            exclude_same_subnet: false,
            exclude_same_nickname_prefix: false,
        };
        // Set a 0-second max age so every circuit expires immediately.
        let pool_config = PoolConfig {
            size: 1,
            max_circuit_age_secs: 0,
            ..Default::default()
        };

        let mut pool = CircuitPool::new(pool_config);
        let selector = PathSelector::new(path_config.clone());
        pool.refill(&bootstrap, &selector, None).await;
        assert_eq!(pool.available_count(), 1);

        // Use a pool_config that won't try to refill (size 0) just to test eviction.
        pool.config.size = 0;
        pool.maintain(&bootstrap, &selector, None).await;
        assert_eq!(
            pool.available_count(),
            0,
            "expired circuit should be evicted"
        );
    }

    // ── acquire_circuit falls back to on-demand build ─────────────────────────

    #[tokio::test]
    async fn stalled_refill_leaves_ready_circuit_available_and_reports_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let key = RelayStaticKey::generate();
        let desc = RelayDescriptor {
            nickname: "primary".into(),
            address: listener.local_addr().unwrap().to_string(),
            pubkey_hex: hex::encode(key.public),
        };
        let directory = Arc::new(BootstrapConfig { relays: vec![desc] });
        let mut guards = GuardManager::new(GuardConfig::default(), None);
        guards.initialize(&directory.relays).await.unwrap();
        let guards = Arc::new(Mutex::new(guards));
        let manager = Arc::new(CircuitPoolManager::with_guard_manager(
            PoolConfig {
                size: 2,
                ..Default::default()
            },
            PathConfig::for_proxy(1, true),
            directory,
            Some(guards.clone()),
        ));
        let task = tokio::spawn({
            let manager = manager.clone();
            async move { manager.replenish().await }
        });

        // Complete the first handshake. Leave the second waiting for CREATED.
        let (_ready, _stalled, id) = tokio::time::timeout(Duration::from_secs(5), async {
            let mut ready = RelayConn::new(listener.accept().await.unwrap().0);
            let first = ready.recv().await.unwrap();
            let (created, _) = relay_respond(&first, &key).unwrap();
            ready.send(&created).await.unwrap();
            let mut stalled = RelayConn::new(listener.accept().await.unwrap().0);
            stalled.recv().await.unwrap();
            (ready, stalled, first.circuit_id)
        })
        .await
        .unwrap();

        assert_eq!(manager.pool.try_lock().unwrap().available_count(), 1);
        let (circuit, _) = manager.acquire_circuit().await.unwrap();
        assert_eq!(circuit.circuit_id, id);
        tokio::time::pause();
        tokio::time::advance(CIRCUIT_SETUP_TIMEOUT + Duration::from_secs(1)).await;
        let result = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, Err(TransportError::Protocol(_))));
        assert_eq!(
            guards.lock().await.guard_set().guards[0].consecutive_failures,
            1
        );
        assert_eq!(manager.pool.lock().await.available_count(), 0);
    }

    #[tokio::test]
    async fn pool_reports_corrupt_guard_state_before_connecting() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("guards.json");
        std::fs::write(&file, "invalid").unwrap();
        let relay = spawn_fake_relay(RelayStaticKey::generate()).await;
        let manager = CircuitPoolManager::new(
            PoolConfig::default(),
            PathConfig::for_proxy(1, true),
            Arc::new(BootstrapConfig {
                relays: vec![relay],
            }),
            Some(GuardConfig::default()),
            Some(file),
        );
        assert!(matches!(
            manager.acquire_circuit().await,
            Err(TransportError::Bootstrap(_))
        ));
    }

    #[tokio::test]
    async fn no_shorter_circuit_when_pool_cannot_select_two_relays() {
        let desc = spawn_fake_relay(RelayStaticKey::generate()).await;
        let bootstrap = Arc::new(BootstrapConfig { relays: vec![desc] });
        let config = PoolConfig {
            size: 1,
            ..Default::default()
        };
        let mut pool = CircuitPool::new(config.clone());
        pool.refill(&bootstrap, &PathSelector::new(PathConfig::default()), None)
            .await;
        assert_eq!(pool.available_count(), 0);
        let manager = CircuitPoolManager::new(config, PathConfig::default(), bootstrap, None, None);
        assert!(matches!(
            manager.acquire_circuit().await,
            Err(TransportError::Bootstrap(_))
        ));
    }

    #[tokio::test]
    async fn returns_cannot_overfill_the_pool_after_refill() {
        let desc = spawn_fake_relay(RelayStaticKey::generate()).await;
        let bootstrap = BootstrapConfig { relays: vec![desc] };
        let selector = PathSelector::new(PathConfig {
            num_hops: 1,
            ..Default::default()
        });
        let mut pool = CircuitPool::new(PoolConfig {
            size: 1,
            ..Default::default()
        });
        pool.refill(&bootstrap, &selector, None).await;
        let (leased, path) = pool.acquire().await.unwrap();
        pool.refill(&bootstrap, &selector, None).await;
        pool.release(leased, path).await;
        assert_eq!(pool.available_count(), 1);
    }

    #[tokio::test]
    async fn test_manager_acquire_builds_on_empty_pool() {
        let key = RelayStaticKey::generate();
        let desc = spawn_fake_relay(key).await;

        let bootstrap = Arc::new(BootstrapConfig { relays: vec![desc] });
        let path_config = PathConfig {
            num_hops: 1,
            exclude_same_subnet: false,
            exclude_same_nickname_prefix: false,
        };
        let pool_config = PoolConfig {
            size: 0,
            ..Default::default()
        }; // pool stays empty

        let manager = Arc::new(CircuitPoolManager::new(
            pool_config,
            path_config,
            bootstrap,
            None,
            None,
        ));

        let result = manager.acquire_circuit().await;
        assert!(result.is_ok(), "on-demand build should succeed");
    }
}
