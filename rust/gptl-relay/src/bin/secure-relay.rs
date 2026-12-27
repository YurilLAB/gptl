//! GPTL relay with admission controls for anonymous TCP peers.
//!
//! Account authentication, sessions and API keys are library functions.
//! They are never a substitute for the relay's network admission policy.

use clap::Parser;
use gptl_relay::{
    config::{AuditSettings, ServerConfig},
    load_config,
    rate_limit::RateLimitConfig,
    AuditLogger, AuthRateLimiter, IpAllowlist, RelayConfig, RelayError, RelayServer, SecurityLevel,
};
use gptl_transport::{storage, RelayNode, RelayOptions, RelayStaticKey};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

#[derive(Parser)]
#[command(version, about = "Run a GPTL relay with TCP admission controls")]
struct Arguments {
    /// Read this TOML file instead of GPTL_RELAY_CONFIG or the default paths.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(filter)
        .init();

    match run(Arguments::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("secure-relay: {e}");
            ExitCode::FAILURE
        }
    }
}

fn validate_listener(config: &ServerConfig) -> gptl_relay::Result<()> {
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
            || config.audit.level()? > gptl_relay::audit::AuditLevel::Info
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

fn identity(config: &ServerConfig) -> gptl_relay::Result<RelayStaticKey> {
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

async fn audit_logger(settings: &AuditSettings) -> gptl_relay::Result<AuditLogger> {
    if !settings.enabled {
        warn!("Connection auditing disabled");
        return Ok(AuditLogger::default());
    }
    let logger = if settings.log_to_file {
        let path = Path::new(&settings.log_file_path);
        let key = settings.signing_key_path.as_deref().map(Path::new);
        let logger = AuditLogger::open_persistent(path, key).await?;
        info!("Verified audit storage at {}", path.display());
        logger
    } else {
        info!("Connection audit is in memory only");
        AuditLogger::default()
    };
    Ok(logger.with_min_level(settings.level()?))
}

// Register both signals before the listener can report readiness.
#[cfg(unix)]
fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = std::io::Result<()>>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            event = interrupt.recv() => event,
            event = terminate.recv() => event,
        }
        .ok_or_else(|| std::io::Error::other("Shutdown signal stream closed"))
    })
}

async fn run(args: Arguments) -> gptl_relay::Result<()> {
    let config = match args.config {
        Some(path) => ServerConfig::from_file_with_env(path)?,
        None => load_config()?,
    };
    validate_listener(&config)?;
    let policy = IpAllowlist::from_settings(&config.security).await?;
    let key = identity(&config)?;
    let logger = audit_logger(&config.audit).await?;
    let limiter = AuthRateLimiter::with_config(RateLimitConfig {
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

    let server = RelayServer::new(RelayConfig {
        bind_address: limits.bind_address.clone(),
        max_connections: limits.max_connections,
        request_timeout_secs: limits.request_timeout_secs,
        strict_mode: config.security.level == SecurityLevel::Maximum,
        ..Default::default()
    })
    .with_ip_allowlist(policy)
    .with_rate_limiter(limiter)
    .with_connection_rate_limit(config.rate_limit.enabled)
    .with_connection_audit(config.audit.enabled)
    .with_audit_logger(logger)
    .with_relay_node(Arc::new(RelayNode::new(key, options)));

    let signal_error = |e| RelayError::Internal(format!("Cannot monitor shutdown signal: {e}"));
    #[cfg(unix)]
    let signal = shutdown_signal().map_err(signal_error)?;
    #[cfg(not(unix))]
    let signal = tokio::signal::ctrl_c();
    let started = server.start();
    tokio::pin!(started);
    tokio::select! {
        biased;
        result = &mut started => result,
        received = signal => {
            let (result, shutdown) = tokio::join!(started, server.shutdown());
            shutdown?;
            result?;
            received.map_err(signal_error)
        }
    }
}
