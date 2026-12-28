//! Main Relay Server with Multi-Layer Security
//!
//! The secure relay server integrating all authentication and access control layers:
//! - Multi-factor authentication
//! - IP-based restrictions
//! - Rate limiting
//! - Session management
//! - API key system
//! - Audit logging

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::api_key::RateLimitQuota;
use crate::{
    api_key::ApiKeyManager, audit::AuditLogger, auth::MfaAuthenticator,
    ip_restriction::IpAllowlist, rate_limit::AuthRateLimiter, session::SessionManager,
    SecurityContext,
};
use gptl_transport::{RelayNode, TransportError};

mod accounts;
mod configured;

#[cfg(test)]
mod account_tests;

#[derive(Debug)]
struct Lifecycle {
    state: ServerState,
    started: Option<Instant>,
    address: Option<SocketAddr>,
    stop: Option<watch::Sender<bool>>,
}

// Reset status even when the caller cancels start() while the listener runs.
struct RunGuard<'a> {
    lifecycle: &'a Mutex<Lifecycle>,
    failed: bool,
}

impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        let mut service = self.lifecycle.lock().unwrap();
        service.state = if self.failed {
            ServerState::Error
        } else {
            ServerState::Stopped
        };
        service.started = None;
        service.address = None;
        service.stop = None;
    }
}

private_debug!(RelayServer, RelayConfig);

/// Secure relay server
pub struct RelayServer {
    /// Server configuration
    config: RelayConfig,
    /// Multi-factor authenticator
    auth: Arc<MfaAuthenticator>,
    /// Limit WebAuthn continuations to the relay that checked the password.
    #[cfg(feature = "webauthn")]
    login_scope: uuid::Uuid,
    /// IP allowlist/blocklist
    ip_allowlist: Arc<IpAllowlist>,
    /// Additional factor requirements when built from ServerConfig.
    auth_policy: Option<Arc<crate::config::AuthConfig>>,
    /// Anonymous connections may have a different budget from credentials.
    connection_limiter: Arc<AuthRateLimiter>,
    rate_limiter: Arc<AuthRateLimiter>,
    /// Shared by API key authorizations and session-backed requests.
    user_requests: Option<Arc<crate::rate_limit::requests::UserRequests>>,
    /// Session manager
    session_manager: Arc<SessionManager>,
    /// API key manager
    api_key_manager: Arc<ApiKeyManager>,
    api_key_quota: RateLimitQuota,
    /// Audit logger
    audit_logger: Arc<AuditLogger>,
    /// Backing relay node — handles the actual GPTL relay protocol once
    /// the security layers above have approved an inbound connection.
    /// Configured via [`Self::with_relay_node`].  When `None`, accepted
    /// connections still pass the IP / rate-limit checks and emit an
    /// audit event but the TCP stream is dropped (the legacy "log-only"
    /// behavior, retained for use cases that only want the audit layer).
    relay_node: Option<Arc<RelayNode>>,
    /// Caps the number of connections being handled concurrently
    /// (`config.max_connections`). Without this the accept loop spawned an
    /// unbounded task per connection, so a connection flood could exhaust
    /// memory / file descriptors / tasks regardless of the RelayNode caps.
    conn_semaphore: Arc<tokio::sync::Semaphore>,
    /// Listener state shared with shutdown and status callers.
    lifecycle: Arc<Mutex<Lifecycle>>,
    limit_connections: bool,
    audit_connections: bool,
}

impl RelayServer {
    /// Create a new relay server.
    ///
    /// The session-token signing key is generated randomly per instance. A
    /// fixed/known key would let anyone forge valid session tokens, so there is
    /// deliberately no insecure default. Use [`RelayServer::with_session_manager`]
    /// to share an existing manager. Active sessions live only in memory.
    pub fn new(config: RelayConfig) -> Self {
        Self::build(config, SessionManager::new(Self::session_key().as_ref()))
    }

    fn session_key() -> zeroize::Zeroizing<[u8; 32]> {
        let mut signing_key = zeroize::Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), signing_key.as_mut());
        signing_key
    }

    fn build(config: RelayConfig, sessions: SessionManager) -> Self {
        let rate_limiter: Arc<AuthRateLimiter> = Arc::default();
        // Reject invalid limits in initialize(), before opening a socket.
        let max_conns = config.max_connections.min(Semaphore::MAX_PERMITS);
        Self {
            config,
            #[cfg(feature = "webauthn")]
            login_scope: uuid::Uuid::new_v4(),
            auth: Arc::new(MfaAuthenticator::new(
                crate::auth::PasswordHasher,
                crate::auth::TotpManager::default(),
            )),
            ip_allowlist: Arc::default(),
            auth_policy: None,
            connection_limiter: rate_limiter.clone(),
            rate_limiter,
            user_requests: None,
            session_manager: Arc::new(sessions),
            api_key_manager: Arc::default(),
            api_key_quota: RateLimitQuota::default(),
            audit_logger: Arc::default(),
            relay_node: None,
            conn_semaphore: Arc::new(tokio::sync::Semaphore::new(max_conns)),
            lifecycle: Arc::new(Mutex::new(Lifecycle {
                state: ServerState::Stopped,
                started: None,
                address: None,
                stop: None,
            })),
            limit_connections: true,
            audit_connections: true,
        }
    }

    /// Plug in the GPTL relay-protocol handler.  Once set, accepted
    /// connections that pass the security gates are handed off to
    /// [`RelayNode::try_accept`] for capacity checks and the relay handshake.
    pub fn with_relay_node(mut self, node: Arc<RelayNode>) -> Self {
        self.relay_node = Some(node);
        self
    }

    /// Configure the authenticator. Pass a shared instance to update accounts at runtime.
    pub fn with_auth(mut self, auth: impl Into<Arc<MfaAuthenticator>>) -> Self {
        self.auth = auth.into();
        self
    }

    /// Share peer policy across the listener, accounts and embedding application.
    pub fn with_ip_allowlist(mut self, allowlist: impl Into<Arc<IpAllowlist>>) -> Self {
        self.ip_allowlist = allowlist.into();
        self
    }

    /// Explicitly share one rate limiter for connections and credentials.
    /// This overrides both budgets installed by [`Self::from_config`].
    pub fn with_rate_limiter(mut self, limiter: impl Into<Arc<AuthRateLimiter>>) -> Self {
        self.rate_limiter = limiter.into();
        self.connection_limiter = self.rate_limiter.clone();
        self
    }

    /// Enable the per-minute peer budget. Concurrent connection caps always apply.
    pub fn with_connection_rate_limit(mut self, enabled: bool) -> Self {
        self.limit_connections = enabled;
        self
    }

    /// Enable audit records for relay admission decisions.
    pub fn with_connection_audit(mut self, enabled: bool) -> Self {
        self.audit_connections = enabled;
        self
    }

    /// Pass an owned manager or an `Arc` to retain access for revocation and cleanup.
    pub fn with_session_manager(mut self, manager: impl Into<Arc<SessionManager>>) -> Self {
        self.session_manager = manager.into();
        self
    }

    /// Share a manager with the application to rotate or revoke keys while serving.
    pub fn with_api_key_manager(mut self, manager: impl Into<Arc<ApiKeyManager>>) -> Self {
        self.api_key_manager = manager.into();
        self
    }

    /// Set the per-key budget applied by both API-key entry points.
    pub fn with_api_key_quota(mut self, quota: RateLimitQuota) -> Self {
        self.api_key_quota = quota;
        self
    }

    /// Configure a logger, optionally sharing one writer with the application.
    pub fn with_audit_logger(mut self, logger: impl Into<Arc<AuditLogger>>) -> Self {
        self.audit_logger = logger.into();
        self
    }

    async fn check_settings(&self) -> crate::Result<SocketAddr> {
        if !(1..=Semaphore::MAX_PERMITS).contains(&self.config.max_connections)
            || !(1..=3600).contains(&self.config.request_timeout_secs)
        {
            return Err(crate::RelayError::ConfigError(
                "Invalid relay limits".into(),
            ));
        }
        if self.config.mtls_enabled
            || self.config.mtls_ca_path.is_some()
            || self.config.tls_cert_path.is_some()
            || self.config.tls_key_path.is_some()
        {
            return Err(crate::RelayError::ConfigError(
                "The GPTL listener does not implement TLS or client certificate checks".into(),
            ));
        }
        let report = self.audit_logger.verify_integrity().await;
        if !report.is_valid() {
            return Err(crate::RelayError::AuditError(
                "Invalid audit history".into(),
            ));
        }
        self.config
            .bind_address
            .parse()
            .map_err(|e| crate::RelayError::ConfigError(format!("Invalid bind address: {e}")))
    }

    /// Verify configuration and in-memory audit history without binding a socket.
    pub async fn initialize(&self) -> crate::Result<()> {
        self.check_settings().await?;
        let mut service = self.lifecycle.lock().unwrap();
        if service.stop.is_some() {
            return Err(crate::RelayError::ConfigError(
                "Relay already running".into(),
            ));
        }
        service.state = ServerState::Initialized;
        Ok(())
    }

    /// Start the listener. Returns after shutdown has closed all connection tasks.
    pub async fn start(&self) -> crate::Result<()> {
        let (tx, mut stop) = watch::channel(false);
        {
            let mut service = self.lifecycle.lock().unwrap();
            if service.stop.is_some() {
                return Err(crate::RelayError::ConfigError(
                    "Relay already running".into(),
                ));
            }
            service.stop = Some(tx);
            service.state = ServerState::Initializing;
        }
        let mut guard = RunGuard {
            lifecycle: &self.lifecycle,
            failed: false,
        };
        let result = self.listen(&mut stop).await;
        guard.failed = result.is_err();
        result
    }

    async fn listen(&self, stop: &mut watch::Receiver<bool>) -> crate::Result<()> {
        let addr = self.check_settings().await?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| crate::RelayError::Internal(format!("Failed to bind {addr}: {e}")))?;
        let addr = listener.local_addr().map_err(|e| {
            crate::RelayError::Internal(format!("Cannot determine listener address: {e}"))
        })?;
        {
            let mut service = self.lifecycle.lock().unwrap();
            if *stop.borrow() {
                return Ok(());
            }
            service.state = ServerState::Running;
            service.address = Some(addr);
            service.started = Some(Instant::now());
        }
        tracing::info!("Relay server listening on {}", addr);

        let mut connections = JoinSet::new();
        loop {
            let (stream, peer) = tokio::select! {
                biased;
                _ = stop.changed() => break,
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(e) = result {
                        tracing::error!(panicked = e.is_panic(), "Relay task failed");
                    }
                    continue;
                }
                accept = listener.accept() => match accept {
                    Ok(socket) => socket,
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::Interrupted) => continue,
                    Err(e) => return Err(crate::RelayError::Internal(format!("Accept failed: {e}"))),
                }
            };

            // Never allocate a task or wait for storage on the overload path.
            let Ok(permit) = self.conn_semaphore.clone().try_acquire_owned() else {
                tracing::warn!("Global relay connection limit reached");
                continue;
            };
            let server = self.clone_ref();
            connections.spawn(async move {
                let _permit = permit;
                if let Err(e) = server.handle_connection(stream, peer).await {
                    let reason = match &e {
                        crate::RelayError::Transport(err) => err.category(),
                        crate::RelayError::IpBlocked(_) => "ip_policy",
                        crate::RelayError::RateLimitExceeded(_) => "rate_limit",
                        crate::RelayError::AuditError(_) => "audit",
                        _ => "internal",
                    };
                    tracing::debug!(reason, "Relay connection ended");
                }
            });
        }
        drop(listener);
        connections.shutdown().await;
        Ok(())
    }

    async fn check_peer(&self, ip: IpAddr) -> crate::Result<()> {
        self.ip_allowlist.is_allowed(ip).await?;
        if self.limit_connections {
            self.connection_limiter.check_ip(ip).await?;
        }
        Ok(())
    }

    async fn audit_decision(
        &self,
        ctx: &SecurityContext,
        rejection: Option<&str>,
    ) -> crate::Result<()> {
        if !self.audit_connections {
            return Ok(());
        }
        use crate::audit::{SecurityEvent, SecurityEventType, SecuritySeverity};
        let event = match rejection {
            Some(reason) => SecurityEventType {
                event_type: "connection_rejected".into(),
                severity: SecuritySeverity::Medium,
                description: "Relay admission denied".into(),
                details: Some(serde_json::json!({ "reason": reason })),
            },
            None => SecurityEventType {
                event_type: "connection_accepted".into(),
                severity: SecuritySeverity::Low,
                description: "Relay admission granted".into(),
                details: None,
            },
        };
        let logger = &self.audit_logger;
        if logger.records(event.level()) {
            let required = self.config.strict_mode && rejection.is_none();
            let result = if required {
                let event = SecurityEvent::SecurityEvent(event);
                logger.log_grant(event, ctx).await
            } else {
                logger.log_security_event(event, ctx).await
            };
            if let Err(e) = result {
                tracing::warn!("Relay audit failed");
                if required {
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    async fn handle_connection(
        &self,
        stream: tokio::net::TcpStream,
        peer_addr: SocketAddr,
    ) -> crate::Result<()> {
        let ip = peer_addr.ip().to_canonical();
        let ctx = SecurityContext::new(ip);
        let deadline = Duration::from_secs(self.config.request_timeout_secs);
        let rejection = match tokio::time::timeout(deadline, self.check_peer(ip)).await {
            Ok(Ok(())) => None,
            Ok(Err(e @ crate::RelayError::RateLimitExceeded(_))) => Some(("rate_limit", e)),
            Ok(Err(e)) => Some(("ip_policy", e)),
            Err(_) => Some((
                "timeout",
                crate::RelayError::Internal("Admission timed out".into()),
            )),
        };
        if let Some((reason, error)) = rejection {
            drop(stream);
            self.audit_decision(&ctx, Some(reason)).await?;
            return Err(error);
        }
        let Some(node) = &self.relay_node else {
            return self.audit_decision(&ctx, None).await;
        };
        let connection = match node.try_accept(stream) {
            Ok(connection) => connection,
            Err(e) => {
                self.audit_decision(&ctx, Some("capacity")).await?;
                return Err(e.into());
            }
        };
        self.audit_decision(&ctx, None).await?;
        // A local block added during a slow audit write must take effect
        // before the handshake. Never hold the policy lock during transport.
        if let Err(error) = self.ip_allowlist.admit_local(ip).await.map(drop) {
            drop(connection);
            self.audit_decision(&ctx, Some("ip_policy")).await?;
            return Err(error);
        }
        match connection.serve().await {
            Ok(()) | Err(TransportError::ConnectionClosed | TransportError::CircuitClosed) => {
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Address actually bound by the running listener, including an OS-assigned port.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.lifecycle.lock().unwrap().address
    }

    /// Current uptime and live tasks, including clients awaiting admission.
    pub async fn status(&self) -> ServerStatus {
        let service = self.lifecycle.lock().unwrap();
        ServerStatus {
            state: service.state,
            uptime: service.started.map(|instant| instant.elapsed()),
            connections: self
                .config
                .max_connections
                .min(Semaphore::MAX_PERMITS)
                .saturating_sub(self.conn_semaphore.available_permits()),
        }
    }

    /// Stop accepting, cancel active tasks and wait for the listener to exit.
    pub async fn shutdown(&self) -> crate::Result<()> {
        let stop = {
            let mut service = self.lifecycle.lock().unwrap();
            let Some(tx) = service.stop.clone() else {
                service.state = ServerState::Stopped;
                return Ok(());
            };
            service.state = ServerState::Stopping;
            tx
        };
        stop.send_replace(true);
        stop.closed().await;
        Ok(())
    }

    /// Clone internal references for use in spawned tasks
    fn clone_ref(&self) -> Self {
        Self {
            config: self.config.clone(),
            #[cfg(feature = "webauthn")]
            login_scope: self.login_scope,
            auth: self.auth.clone(),
            ip_allowlist: self.ip_allowlist.clone(),
            auth_policy: self.auth_policy.clone(),
            connection_limiter: self.connection_limiter.clone(),
            rate_limiter: self.rate_limiter.clone(),
            user_requests: self.user_requests.clone(),
            session_manager: self.session_manager.clone(),
            api_key_manager: self.api_key_manager.clone(),
            api_key_quota: self.api_key_quota.clone(),
            audit_logger: self.audit_logger.clone(),
            relay_node: self.relay_node.clone(),
            conn_semaphore: self.conn_semaphore.clone(),
            lifecycle: self.lifecycle.clone(),
            limit_connections: self.limit_connections,
            audit_connections: self.audit_connections,
        }
    }
}

/// Relay server configuration
#[derive(Clone)]
pub struct RelayConfig {
    /// Bind address
    pub bind_address: String,
    /// TLS certificate path
    pub tls_cert_path: Option<String>,
    /// TLS key path
    pub tls_key_path: Option<String>,
    /// Enable mTLS
    pub mtls_enabled: bool,
    /// mTLS CA certificate path
    pub mtls_ca_path: Option<String>,
    /// Request timeout
    pub request_timeout_secs: u64,
    /// Maximum connections
    pub max_connections: usize,
    /// Refuse a new connection if a required acceptance record cannot be saved.
    pub strict_mode: bool,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            bind_address: "0.0.0.0:8443".to_string(),
            tls_cert_path: None,
            tls_key_path: None,
            mtls_enabled: false,
            mtls_ca_path: None,
            request_timeout_secs: 30,
            max_connections: 1000,
            strict_mode: true,
        }
    }
}

/// Server state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerState {
    /// The relay is not accepting connections.
    Stopped,
    /// Startup checks are in progress.
    Initializing,
    /// Startup checks completed successfully.
    Initialized,
    /// The relay is accepting connections.
    Running,
    /// The relay is shutting down.
    Stopping,
    /// The relay encountered an operational failure.
    Error,
}

/// Server status
#[derive(Debug, Clone)]
pub struct ServerStatus {
    /// Lifecycle state at the time of the status query.
    pub state: ServerState,
    /// Time since startup, when available.
    pub uptime: Option<std::time::Duration>,
    /// Reported number of active connections.
    pub connections: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use gptl_transport::cell::{Cell, CellType, RelayCell, RelayCommand};
    use gptl_transport::handshake::RelayStaticKey;
    use gptl_transport::handshake::{client_finish, client_initiate};
    use gptl_transport::relay_conn::RelayConn;
    use gptl_transport::relay_node::RelayOptions;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;
    use tokio::time::timeout;

    const WAIT: Duration = Duration::from_secs(5);

    pub(super) async fn launch(
        server: &Arc<RelayServer>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let running = server.clone();
        let task = tokio::spawn(async move { running.start().await.unwrap() });
        let address = timeout(WAIT, async {
            loop {
                if let Some(addr) = server.local_addr() {
                    return addr;
                }
                assert!(!task.is_finished());
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("relay never bound its socket");
        (address, task)
    }

    #[tokio::test]
    async fn invalid_and_occupied_listeners_fail_before_serving() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        for limit in [0, 1, usize::MAX] {
            let server = RelayServer::new(RelayConfig {
                bind_address: addr.to_string(),
                max_connections: limit,
                ..Default::default()
            });
            let error = server.start().await.unwrap_err();
            if limit == 1 {
                assert!(matches!(error, crate::RelayError::Internal(_)));
            } else {
                assert!(matches!(error, crate::RelayError::ConfigError(_)));
            }
            assert_eq!(server.status().await.state, ServerState::Error);
            assert!(server.local_addr().is_none());
        }
    }

    #[tokio::test]
    async fn a_peer_block_during_audit_cancels_tcp_admission_before_handshake() {
        use crate::audit::{LogFilter, SecurityEvent};
        let dir = tempfile::tempdir().unwrap();
        let logger = AuditLogger::default().with_persistent_storage(dir.path().join("audit"));
        let node = Arc::new(RelayNode::new(
            RelayStaticKey::generate(),
            RelayOptions {
                max_circuits: 1,
                max_conns_per_ip: 1,
                ..Default::default()
            },
        ));
        let server = RelayServer::new(RelayConfig::default())
            .with_audit_logger(logger)
            .with_relay_node(node.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, peer) = listener.accept().await.unwrap();
        let logger = &server.audit_logger;
        let result = logger
            .during_write(server.handle_connection(stream, peer), async {
                server
                    .ip_allowlist
                    .block_ip(peer.ip(), "maintenance", None)
                    .await
                    .unwrap();
            })
            .await;
        assert!(matches!(result, Err(crate::RelayError::IpBlocked(_))));
        assert_eq!(
            timeout(WAIT, client.read(&mut [0])).await.unwrap().unwrap(),
            0
        );
        assert_eq!(node.active_circuit_count(), 0);
        let entries = logger.query(LogFilter::default()).await;
        assert_eq!(entries.len(), 2);
        assert!(
            matches!(&entries[1].data.event, SecurityEvent::SecurityEvent(e)
            if e.event_type == "connection_rejected" && e.details.as_ref().unwrap()["reason"] == "ip_policy")
        );
        assert!(logger.verify_integrity().await.is_valid());
        // A late denial must return both the per-peer and global permits.
        assert!(server.ip_allowlist.unblock_ip(peer.ip()).await);
        let _next = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (retry, _) = listener.accept().await.unwrap();
        drop(node.try_accept(retry).unwrap());
    }

    #[tokio::test]
    async fn strict_audit_failure_releases_capacity_before_handshake() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-directory");
        std::fs::write(&file, "untouched").unwrap();
        let node = Arc::new(RelayNode::new(
            RelayStaticKey::generate(),
            Default::default(),
        ));
        let server = RelayServer::new(RelayConfig::default())
            .with_audit_logger(AuditLogger::default().with_persistent_storage(file.join("events")))
            .with_relay_node(node.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, peer) = listener.accept().await.unwrap();
        let result = timeout(WAIT, server.handle_connection(stream, peer))
            .await
            .unwrap();
        assert!(matches!(result, Err(crate::RelayError::AuditError(_))));
        assert_eq!(node.active_circuit_count(), 0);
        assert_eq!(std::fs::read(&file).unwrap(), b"untouched");
    }

    #[tokio::test]
    async fn test_max_connections_cap_is_config_sized_and_sheds() {
        // The accept loop's concurrency cap must come from config.max_connections
        // and shed (reject) once exhausted, bounding a connection flood.
        let server = RelayServer::new(RelayConfig {
            max_connections: 2,
            ..RelayConfig::default()
        });
        let p1 = Arc::clone(&server.conn_semaphore).try_acquire_owned();
        let p2 = Arc::clone(&server.conn_semaphore).try_acquire_owned();
        assert!(
            p1.is_ok() && p2.is_ok(),
            "first max_connections permits available"
        );

        let p3 = Arc::clone(&server.conn_semaphore).try_acquire_owned();
        assert!(p3.is_err(), "a connection beyond the cap must be shed");

        drop(p1);
        assert!(
            Arc::clone(&server.conn_semaphore)
                .try_acquire_owned()
                .is_ok(),
            "a permit frees when its connection finishes"
        );
    }

    /// Full listener, admission checks, relay protocol and echo destination.
    #[tokio::test]
    async fn test_secure_relay_actually_carries_circuits_after_security_pipeline() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let (mut reader, mut writer) = stream.split();
            tokio::io::copy(&mut reader, &mut writer).await
        });

        let static_key = RelayStaticKey::generate();
        let static_pub = static_key.public;
        let relay_node = Arc::new(RelayNode::new(
            static_key,
            RelayOptions::default()
                .with_allow_private(true)
                .with_max_circuits(1),
        ));
        let server = Arc::new(
            RelayServer::new(RelayConfig {
                bind_address: "127.0.0.1:0".into(),
                ..Default::default()
            })
            .with_relay_node(relay_node.clone()),
        );
        let (relay_addr, task) = launch(&server).await;
        assert!(server.start().await.is_err());
        assert_eq!(server.status().await.state, ServerState::Running);

        // Drive a full circuit handshake + RELAY_BEGIN + RELAY_DATA + echo.
        let mut conn = RelayConn::connect(relay_addr).await.unwrap();
        let circuit_id = 0xA5A5_A5A5u32 | 1;
        let (create, pending) = client_initiate(circuit_id, &static_pub).unwrap();
        conn.send(&create).await.unwrap();
        let created = tokio::time::timeout(Duration::from_secs(5), conn.recv())
            .await
            .expect("CREATED must arrive within 5s")
            .unwrap();
        let session = client_finish(pending, &created).unwrap();
        let mut ciphers = gptl_transport::crypto::CircuitCiphers::new(
            &session.forward_key,
            &session.backward_key,
        );

        // RELAY_BEGIN to the echo server.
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

        // Round-trip a payload.
        let mut got_connected = false;
        let mut echoed = Vec::new();
        for _ in 0..10 {
            let resp = timeout(WAIT, conn.recv()).await.unwrap().unwrap();
            if !matches!(resp.cell_type, CellType::Relay) {
                continue;
            }
            let pt = ciphers.inbound.decrypt(&resp.payload).unwrap();
            let inner = RelayCell::decode(&pt).unwrap();
            match inner.command {
                RelayCommand::Connected => {
                    got_connected = true;
                    let data = RelayCell {
                        command: RelayCommand::Data,
                        stream_id: 1,
                        data: b"secure-relay-roundtrip".to_vec(),
                    };
                    let pt = data.encode().unwrap();
                    let ct = ciphers.outbound.encrypt(&pt).unwrap();
                    let mut cell = Cell::new(circuit_id, CellType::Relay);
                    cell.payload.copy_from_slice(&ct);
                    conn.send(&cell).await.unwrap();
                }
                RelayCommand::Data if inner.stream_id == 1 => {
                    echoed.extend_from_slice(&inner.data);
                    if echoed.len() >= 22 {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(got_connected, "secure-relay must complete RELAY_BEGIN");
        assert_eq!(
            &echoed[..],
            b"secure-relay-roundtrip",
            "secure-relay must round-trip data through the configured RelayNode"
        );
        let status = server.status().await;
        assert!(status.uptime.is_some());
        assert_eq!(status.connections, 1);
        assert_eq!(relay_node.active_circuit_count(), 1);
        let mut excess = TcpStream::connect(relay_addr).await.unwrap();
        let mut byte = [0];
        assert_eq!(
            timeout(WAIT, excess.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(relay_node.active_circuit_count(), 1);

        timeout(WAIT, server.shutdown()).await.unwrap().unwrap();
        timeout(WAIT, task).await.unwrap().unwrap();
        timeout(WAIT, echo_task).await.unwrap().unwrap().unwrap();
        assert!(server.local_addr().is_none());
        assert_eq!(server.status().await.state, ServerState::Stopped);
        assert_eq!(server.status().await.connections, 0);
        assert_eq!(relay_node.active_circuit_count(), 0);
        assert!(TcpStream::connect(relay_addr).await.is_err());

        // Reuse the same server after shutdown, with no stale stop notification.
        let (_, second) = launch(&server).await;
        timeout(WAIT, server.shutdown()).await.unwrap().unwrap();
        second.await.unwrap();
    }
}
