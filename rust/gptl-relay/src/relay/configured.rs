//! Shared setup for secure-relay and applications embedding the same listener.

use crate::{
    config::{AuditSettings, ServerConfig},
    rate_limit::RateLimitConfig,
    AuditLogger, AuthRateLimiter, IpAllowlist, RelayConfig, RelayError, RelayServer, SecurityLevel,
    SessionManager,
};
use gptl_transport::{storage, RelayNode, RelayOptions, RelayStaticKey};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

fn validate_listener(config: &ServerConfig) -> crate::Result<()> {
    if config.security.require_client_cert
        || config.server.tls_cert_path.is_some()
        || config.server.tls_key_path.is_some()
    {
        return Err(RelayError::ConfigError(
            "The GPTL listener does not implement TLS or client certificate checks".into(),
        ));
    }
    if config.audit.log_to_syslog {
        return Err(RelayError::ConfigError(
            "Syslog forwarding is not supported by secure-relay".into(),
        ));
    }
    if config.security.level == SecurityLevel::Maximum
        && (!config.audit.enabled
            || !config.audit.log_to_file
            || config.audit.level()? > crate::audit::AuditLevel::Info
            || !config.rate_limit.enabled)
    {
        return Err(RelayError::ConfigError(
            "Maximum mode requires rate limiting and file audit at info or debug".into(),
        ));
    }
    if config.audit.signing_key_path.is_some()
        && !(config.audit.enabled && config.audit.log_to_file)
    {
        return Err(RelayError::ConfigError(
            "An audit signing key requires file logging".into(),
        ));
    }
    Ok(())
}

fn identity(config: &ServerConfig) -> crate::Result<RelayStaticKey> {
    let Some(path) = &config.server.identity_key_path else {
        warn!("Using an ephemeral identity. Set server.identity_key_path for a stable relay.");
        return Ok(RelayStaticKey::generate());
    };
    let bytes = storage::read_private_key(Path::new(path))
        .map_err(|e| RelayError::ConfigError(format!("Cannot read relay identity: {e}")))?;
    if config.audit.enabled && config.audit.log_to_file {
        let key_path = config
            .audit
            .signing_key_path
            .clone()
            .unwrap_or_else(|| format!("{}.key", config.audit.log_file_path));
        match storage::read_private_key(Path::new(&key_path)) {
            Ok(key) if key == bytes => {
                return Err(RelayError::ConfigError(
                    "Use separate relay identity and audit keys".into(),
                ));
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(RelayError::ConfigError(format!(
                    "Cannot read audit key: {e}"
                )));
            }
            _ => {}
        }
    }
    Ok(RelayStaticKey::from_bytes(*bytes))
}

async fn audit_logger(settings: &AuditSettings) -> crate::Result<AuditLogger> {
    if !settings.enabled {
        warn!("Connection and account auditing disabled");
        return Ok(AuditLogger::disabled());
    }
    let logger = if settings.log_to_file {
        let path = Path::new(&settings.log_file_path);
        let key = settings.signing_key_path.as_deref().map(Path::new);
        let logger = AuditLogger::open_persistent(path, key).await?;
        info!("Verified audit storage");
        logger
    } else {
        info!("Connection audit is in memory only");
        AuditLogger::default()
    };
    if settings.record_peer_ip {
        warn!("Audit records include peer IP addresses");
    }
    Ok(logger
        .with_min_level(settings.level()?)
        .with_retention_days(settings.retention()?)
        .with_peer_ip_logging(settings.record_peer_ip))
}

impl RelayServer {
    /// Apply a validated listener, audit, account and session configuration.
    ///
    /// Loads local policy and key files and opens audit storage. The listener
    /// is not bound until [`Self::start`]. Supply accounts via [`Self::with_auth`].
    /// The configured credential budgets are independent of anonymous traffic.
    /// No credentials or new login endpoints are added to the wire protocol.
    pub async fn from_config(config: &ServerConfig) -> crate::Result<Self> {
        config.validate()?;
        validate_listener(config)?;
        let sessions =
            SessionManager::from_settings(Self::session_key().as_ref(), &config.session)?;
        let credentials = AuthRateLimiter::from_login_settings(&config.auth, &config.rate_limit)?;
        let policy = IpAllowlist::from_settings(&config.security).await?;
        let key = identity(config)?;
        let logger = audit_logger(&config.audit).await?;
        let connections = AuthRateLimiter::with_config(RateLimitConfig {
            max_requests_per_ip: config.rate_limit.requests_per_ip_per_minute,
            ..Default::default()
        });

        let limits = &config.server;
        let options = RelayOptions {
            max_circuits: limits.max_connections,
            max_conns_per_ip: limits.max_connections_per_ip,
            handshake_timeout: Duration::from_secs(limits.request_timeout_secs),
            ..Default::default()
        };
        info!(
            "Relay identity fingerprint: {}",
            hex::encode(key.fingerprint)
        );
        info!("Relay static pubkey: {}", hex::encode(key.public));
        info!(
            "Concurrent connections: {} total, {} per IP. Initial handshake timeout: {}s",
            limits.max_connections, limits.max_connections_per_ip, limits.request_timeout_secs
        );
        if config.rate_limit.enabled {
            info!(
                "Connections per IP per minute: {}",
                config.rate_limit.requests_per_ip_per_minute
            );
        } else {
            warn!("Per-minute connection limit disabled. Concurrent limits remain active.");
        }
        info!(
            "Network rules: {} allowed, {} blocked. Country policy: {}. Local threat list: {}",
            config.security.allowed_cidrs.len(),
            config.security.blocked_cidrs.len(),
            config.security.geoblocking_enabled,
            config.security.threat_blocklist_path.is_some()
        );
        info!("Private exits and SMTP ports are denied. No account login endpoint is exposed.");

        let mut server = Self::build(
            RelayConfig {
                bind_address: limits.bind_address.clone(),
                max_connections: limits.max_connections,
                request_timeout_secs: limits.request_timeout_secs,
                strict_mode: config.security.level == SecurityLevel::Maximum,
                ..Default::default()
            },
            sessions,
        )
        .with_ip_allowlist(policy)
        .with_connection_rate_limit(config.rate_limit.enabled)
        .with_connection_audit(config.audit.enabled)
        .with_audit_logger(logger)
        .with_relay_node(Arc::new(RelayNode::new(key, options)));

        server.auth_policy = Some(Arc::new(config.auth.clone()));
        server.rate_limiter = Arc::new(credentials);
        server.user_requests = Some(Arc::new(crate::rate_limit::requests::UserRequests::new(
            config.rate_limit.requests_per_user_per_minute,
        )));
        server.connection_limiter = Arc::new(connections);
        Ok(server)
    }
}
