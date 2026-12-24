//! GPTL Secure Relay Server
//!
//! Runs the GPTL relay protocol behind connection-level access control.
//!
//! ## Applied to every relay connection
//!
//! - IP allow and block rules, geo-blocking and threat intelligence, as far as
//!   rules, a GeoIP database or feeds have been configured
//! - Per-IP rate limit and a cap on concurrent connections
//! - Audit log entry for every accepted connection
//! - The relay's own exit policy and resource limits
//!
//! ## Available in the library, but not applied to relay connections
//!
//! Relay clients are anonymous, and this server has no login or management
//! endpoint. The components for users and operators are therefore set up but
//! never consulted:
//!
//! - Multi-factor authentication (password, TOTP, WebAuthn, client certificates)
//! - Account lockout and CAPTCHA challenges
//! - Sessions (JWT) and API keys
//!
//! TLS settings are not used either: the relay protocol does its own encryption.

use gptl_relay::{
    api_key::ApiKeyManager,
    audit::AuditLogger,
    auth::{ClientCertVerifier, MfaAuthenticator, PasswordHasher, TotpManager, WebAuthnManager},
    config::{load_config, ServerConfig},
    ip_restriction::{GeoBlocker, IpAllowlist, ThreatIntelligence},
    rate_limit::AuthRateLimiter,
    relay::{RelayConfig, RelayServer},
    session::SessionManager,
};
use gptl_transport::handshake::RelayStaticKey;
use gptl_transport::relay_node::{RelayNode, RelayOptions};
use std::sync::Arc;
use tracing::{error, info, warn};

const AUDIT_LOG_PATH: &str = "/var/log/gptl/audit.log";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize logging.  The previous filter `"gptl_relay=info,warn,error"`
    // excluded the secure-relay binary's own `info!` logs (its target is
    // `secure_relay`, not `gptl_relay`), so the startup security-features
    // summary printed nothing.  Honor RUST_LOG when set, default to `info`.
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    info!("Starting GPTL Secure Relay Server");
    info!("Version: {}", gptl_relay::VERSION);

    // Load configuration
    let config = match load_config() {
        Ok(cfg) => {
            info!("Configuration loaded successfully");
            cfg
        }
        Err(e) => {
            warn!("Failed to load configuration: {}. Using defaults.", e);
            ServerConfig::default()
        }
    };

    // Initialize security components
    info!("Initializing security components...");

    // 1. Multi-Factor Authentication
    let password_hasher = PasswordHasher::secure();
    let totp_manager = TotpManager::default();
    let mut auth = MfaAuthenticator::new(password_hasher, totp_manager);

    // Add WebAuthn support if configured
    if config.auth.webauthn_enabled {
        match WebAuthnManager::new(
            "GPTL Secure Relay",
            "relay.gptl.local",
            "https://relay.gptl.local",
        ) {
            Ok(webauthn) => {
                auth = auth.with_webauthn(webauthn);
            }
            Err(e) => {
                warn!("failed to initialize WebAuthn: {}", e);
            }
        }
    }

    // Add client certificate support if configured
    if config.auth.client_cert_enabled {
        let cert_verifier = ClientCertVerifier::new();
        auth = auth.with_client_certs(cert_verifier);
    }

    // 2. IP Restrictions
    let mut ip_allowlist = IpAllowlist::new();

    if config.security.geoblocking_enabled {
        let geo_blocker = GeoBlocker::new()
            .block_tor_exit_nodes()
            .block_vpns_and_proxies();
        ip_allowlist = ip_allowlist.with_geoblocking(geo_blocker);
    }

    if config.security.threat_intel_enabled {
        let threat_intel = ThreatIntelligence::new();
        ip_allowlist = ip_allowlist.with_threat_intel(threat_intel);
    }

    // 3. Rate Limiting
    let rate_limiter = AuthRateLimiter::new();

    // 4. Session Management
    let session_manager = SessionManager::new(&generate_signing_key())
        .with_access_ttl(config.session.access_token_ttl_minutes)
        .with_refresh_ttl(config.session.refresh_token_ttl_days);

    // 5. API Key Management
    let api_key_manager = ApiKeyManager::new();

    // 6. Audit Logging
    let audit_logger =
        AuditLogger::new(generate_signing_key()).with_persistent_storage(AUDIT_LOG_PATH);

    // Create relay server
    let relay_config = RelayConfig {
        bind_address: config.server.bind_address.clone(),
        tls_cert_path: config.server.tls_cert_path.clone(),
        tls_key_path: config.server.tls_key_path.clone(),
        mtls_enabled: config.security.require_client_cert,
        mtls_ca_path: config
            .security
            .require_client_cert
            .then(|| "/etc/gptl/ca.crt".to_string()),
        request_timeout_secs: config.server.request_timeout_secs,
        max_connections: config.server.max_connections,
        strict_mode: config.security.level == gptl_relay::SecurityLevel::Maximum,
    };

    // ── Build the underlying GPTL relay node ──────────────────────────────
    // The secure-relay now actually carries circuits: after the IP /
    // rate-limit / audit checks above pass, accepted connections are
    // handed to RelayNode for the ntor-lite handshake and per-cell
    // routing.  Without this the binary just logged connections and
    // closed them.
    //
    // For Phase 1 we generate an ephemeral relay static key on each
    // startup; persisted keys (so the relay keeps the same identity
    // across restarts) belong in a future config field — generating
    // one is more honest than refusing to start.
    let relay_static_key = RelayStaticKey::generate();
    info!(
        "relay identity fingerprint: {}",
        hex::encode(relay_static_key.fingerprint)
    );
    info!(
        "relay static pubkey:        {}",
        hex::encode(relay_static_key.public)
    );
    let relay_node = Arc::new(RelayNode::new(relay_static_key, RelayOptions::default()));

    let server = RelayServer::new(relay_config)
        .with_auth(auth)
        .with_ip_allowlist(ip_allowlist)
        .with_rate_limiter(rate_limiter)
        .with_relay_node(relay_node)
        .with_session_manager(session_manager)
        .with_api_key_manager(api_key_manager)
        .with_audit_logger(audit_logger);

    print_security_summary(&config);

    // Start server
    info!("Relay server starting on {}", config.server.bind_address);

    if let Err(e) = server.start().await {
        error!("Server error: {}", e);
        return Err(Box::new(e) as Box<dyn std::error::Error>);
    }

    Ok(())
}

/// Say what is applied to relay connections, and what is not.
fn print_security_summary(config: &ServerConfig) {
    info!("Applied to every relay connection:");
    info!("  - per-IP rate limit");
    info!(
        "  - at most {} concurrent connections",
        config.server.max_connections
    );
    info!(
        "  - audit log entry, saved to {} if that is writable",
        AUDIT_LOG_PATH
    );
    info!("  - exit policy: private addresses and SMTP ports are refused");

    info!("Applied, but with nothing to match against yet:");
    info!("  - IP allow and block rules (none are set)");
    if config.security.geoblocking_enabled {
        info!("  - geo-blocking (no GeoIP database is loaded)");
    }
    if config.security.threat_intel_enabled {
        info!("  - threat intelligence (no feed is configured)");
    }

    info!("Not applied to relay connections:");
    info!("  - multi-factor authentication, client certificates, sessions, API keys,");
    info!("    account lockout and CAPTCHA: this server has no login endpoint");
    if config.server.tls_cert_path.is_some() {
        warn!("tls_cert_path is set, but this server does not use TLS");
    }
    if config.security.require_client_cert {
        warn!("require_client_cert is set, but client certificates are not checked");
    }
}

/// Generate a secure signing key
fn generate_signing_key() -> Vec<u8> {
    use rand::RngCore;

    let mut key = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    key
}
