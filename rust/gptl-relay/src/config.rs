//! Configuration Management
//!
//! Server configuration with environment variable support and validation:
//! - TOML configuration files
//! - Environment variable overrides
//! - Configuration validation
//! - Secure defaults

private_debug!(ServerSettings, SecurityConfig, AuditSettings);

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;

const MAX_CONFIG_BYTES: usize = 1024 * 1024;

fn invalid(message: impl Into<String>) -> crate::RelayError {
    crate::RelayError::ConfigError(message.into())
}

/// Check the opened file and limit the read even if the file grows.
pub(crate) fn read_policy_file(path: &Path, kind: &str, limit: usize) -> crate::Result<String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO must not suspend startup before we can inspect its type.
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let read_error = |e| invalid(format!("Failed to read {kind}: {e}"));
    let oversized = || invalid(format!("{kind} exceeds {limit} bytes"));
    let file = options.open(path).map_err(read_error)?;
    let metadata = file.metadata().map_err(read_error)?;
    if !metadata.is_file() {
        return Err(invalid(format!("Expected a regular file for {kind}")));
    }
    if metadata.len() > limit as u64 {
        return Err(oversized());
    }
    let mut contents = String::new();
    file.take(limit as u64 + 1)
        .read_to_string(&mut contents)
        .map_err(read_error)?;
    if contents.len() > limit {
        return Err(oversized());
    }
    Ok(contents)
}

fn setting(name: &str) -> crate::Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(invalid(format!("Invalid Unicode in {name}"))),
    }
}

/// Server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Server settings
    pub server: ServerSettings,
    /// Security settings
    pub security: SecurityConfig,
    /// Authentication settings
    pub auth: AuthConfig,
    /// Rate limiting settings
    pub rate_limit: RateLimitSettings,
    /// Session settings
    pub session: SessionSettings,
    /// Audit log settings
    pub audit: AuditSettings,
}

impl ServerConfig {
    /// Load configuration from file
    pub fn from_file<P: AsRef<Path>>(path: P) -> crate::Result<Self> {
        let contents = read_policy_file(path.as_ref(), "config file", MAX_CONFIG_BYTES)?;
        Self::from_toml(&contents)
    }

    /// Load configuration from TOML string
    pub fn from_toml(toml: &str) -> crate::Result<Self> {
        if toml.len() > MAX_CONFIG_BYTES {
            return Err(invalid(format!(
                "config file exceeds {MAX_CONFIG_BYTES} bytes"
            )));
        }
        toml::from_str(toml).map_err(|error| {
            // Even the parser's short message may contain rejected keys and
            // values. Report a fixed category and a location, never the input.
            let category = [
                "unknown field",
                "duplicate key",
                "invalid type",
                "unknown variant",
            ]
            .into_iter()
            .find(|prefix| error.message().starts_with(prefix))
            .unwrap_or("invalid TOML");
            let location = error
                .span()
                .and_then(|span| toml.get(..span.start))
                .map(|prefix| {
                    let mut lines = prefix.split('\n');
                    let column = lines.next_back().unwrap_or_default().chars().count() + 1;
                    let line = lines.count() + 1;
                    format!(" at line {line}, column {column}")
                })
                .unwrap_or_default();
            invalid(format!("Invalid relay configuration{location}: {category}"))
        })
    }

    /// Load with environment variable overrides
    pub fn from_file_with_env<P: AsRef<Path>>(path: P) -> crate::Result<Self> {
        let mut config = Self::from_file(path)?;
        config.apply_env_overrides()?;
        config.validate()?;
        Ok(config)
    }

    fn apply_env_overrides(&mut self) -> crate::Result<()> {
        if let Some(addr) = setting("GPTL_BIND_ADDRESS")? {
            self.server.bind_address = addr;
        }
        if let Some(port) = setting("GPTL_PORT")? {
            // A port override must preserve the operator's bind interface.
            let mut addr = self.bind_address()?;
            addr.set_port(port.parse().map_err(|_| invalid("Invalid GPTL_PORT"))?);
            self.server.bind_address = addr.to_string();
        }
        if let Some(level) = setting("GPTL_SECURITY_LEVEL")? {
            self.security.level = match level.as_str() {
                "maximum" => SecurityLevel::Maximum,
                "enhanced" => SecurityLevel::Enhanced,
                "standard" => SecurityLevel::Standard,
                _ => return Err(invalid("Invalid GPTL_SECURITY_LEVEL")),
            };
        }
        if let Some(value) = setting("GPTL_MFA_REQUIRED")? {
            self.auth.mfa_required = value
                .parse()
                .map_err(|_| invalid("Invalid GPTL_MFA_REQUIRED"))?;
        }
        if let Some(ttl) = setting("GPTL_SESSION_TTL_MINUTES")? {
            self.session.access_token_ttl_minutes = ttl
                .parse()
                .map_err(|_| invalid("Invalid GPTL_SESSION_TTL_MINUTES"))?;
        }
        Ok(())
    }

    fn bind_address(&self) -> crate::Result<SocketAddr> {
        self.server
            .bind_address
            .parse()
            .map_err(|_| invalid("Expected an IP address and port in server.bind_address"))
    }

    /// Validate configuration before constructing a listener or writing state.
    pub fn validate(&self) -> crate::Result<()> {
        self.bind_address()?;
        if !(1..=tokio::sync::Semaphore::MAX_PERMITS).contains(&self.server.max_connections)
            || self.server.max_connections_per_ip == 0
        {
            return Err(invalid("Invalid relay connection limits"));
        }
        if !(1..=3600).contains(&self.server.request_timeout_secs) {
            return Err(invalid("server.request_timeout_secs must be in 1..=3600"));
        }
        if self.rate_limit.enabled && self.rate_limit.requests_per_ip_per_minute == 0 {
            return Err(invalid("An enabled per-IP rate limit must be positive"));
        }
        if self.rate_limit.requests_per_user_per_minute == 0 {
            return Err(invalid(
                "rate_limit.requests_per_user_per_minute must be positive",
            ));
        }
        self.security.validate()?;
        if self.audit.enabled {
            self.audit.level()?;
            self.audit.retention()?;
            if self.audit.log_to_file && self.audit.log_file_path.trim().is_empty() {
                return Err(invalid("Missing audit.log_file_path"));
            }
        }

        // Validate auth settings
        if self.auth.password_min_length < 8 {
            return Err(crate::RelayError::ConfigError(
                "Password minimum length must be at least 8".to_string(),
            ));
        }

        crate::rate_limit::RateLimitConfig::from_login_settings(&self.auth, &self.rate_limit)?;
        self.session.validate()
    }

    /// Get default configuration
    pub fn default_config() -> Self {
        Self {
            server: ServerSettings::default(),
            security: SecurityConfig::default(),
            auth: AuthConfig::default(),
            rate_limit: RateLimitSettings::default(),
            session: SessionSettings::default(),
            audit: AuditSettings::default(),
        }
    }

    /// Save configuration to file
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> crate::Result<()> {
        let toml = toml::to_string_pretty(self).map_err(|e| {
            crate::RelayError::ConfigError(format!("Failed to serialize config: {}", e))
        })?;
        if toml.len() > MAX_CONFIG_BYTES {
            return Err(invalid(format!(
                "config file exceeds {MAX_CONFIG_BYTES} bytes"
            )));
        }

        std::fs::write(path, toml).map_err(|e| {
            crate::RelayError::ConfigError(format!("Failed to write config file: {}", e))
        })
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self::default_config()
    }
}

/// Server settings
#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerSettings {
    /// Host and port on which to accept connections.
    pub bind_address: String,
    /// Requested worker count for hosts that configure their own runtime.
    pub workers: usize,
    /// Deadline in seconds for the initial relay handshake.
    pub request_timeout_secs: u64,
    /// Maximum simultaneous inbound connections.
    pub max_connections: usize,
    /// Maximum simultaneous handshakes and circuits from one address.
    pub max_connections_per_ip: usize,
    /// Existing 32-byte hex relay identity file. Omit for an ephemeral identity.
    pub identity_key_path: Option<String>,
    /// Optional certificate path for a TLS frontend.
    pub tls_cert_path: Option<String>,
    /// Optional private key path for a TLS frontend.
    pub tls_key_path: Option<String>,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            bind_address: "0.0.0.0:8443".to_string(),
            workers: num_cpus::get(),
            request_timeout_secs: 15,
            max_connections: 10000,
            max_connections_per_ip: 16,
            identity_key_path: None,
            tls_cert_path: None,
            tls_key_path: None,
        }
    }
}

/// Security configuration
#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    /// Security profile selected for the server.
    pub level: SecurityLevel,
    /// Request IP allowlist checks where an allowlist is configured.
    pub ip_allowlist_enabled: bool,
    /// When nonempty, admit only peers matching an allowed network.
    pub allowed_cidrs: Vec<String>,
    /// Networks to deny, including peers also covered by an allow rule.
    pub blocked_cidrs: Vec<String>,
    /// Country or city database used for country policy.
    pub geoip_database: Option<String>,
    /// Country codes to allow. Unknown locations fail a nonempty allowlist.
    pub allowed_countries: Vec<String>,
    /// Country codes to deny, including matches on the allowlist.
    pub blocked_countries: Vec<String>,
    /// Optional local threat feed with one IP address per line.
    pub threat_blocklist_path: Option<String>,
    /// Request location checks using the configured GeoIP database.
    pub geoblocking_enabled: bool,
    /// Request lookups against configured threat feeds.
    pub threat_intel_enabled: bool,
    /// Require client certificates on endpoints supporting mutual TLS.
    pub require_client_cert: bool,
    /// Request security headers on HTTP responses.
    pub strict_headers: bool,
    /// Lifetime in seconds advertised in the HTTP Strict Transport Security header.
    pub hsts_max_age: u64,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            level: SecurityLevel::Enhanced,
            ip_allowlist_enabled: true,
            allowed_cidrs: Vec::new(),
            blocked_cidrs: Vec::new(),
            geoip_database: None,
            allowed_countries: Vec::new(),
            blocked_countries: Vec::new(),
            threat_blocklist_path: None,
            geoblocking_enabled: false,
            threat_intel_enabled: true,
            require_client_cert: false,
            strict_headers: true,
            hsts_max_age: 31536000, // 1 year
        }
    }
}

impl SecurityConfig {
    pub(crate) fn validate(&self) -> crate::Result<()> {
        if !self.ip_allowlist_enabled && !self.allowed_cidrs.is_empty() {
            return Err(invalid(
                "Allow rules configured with ip_allowlist_enabled = false",
            ));
        }
        for rule in self.allowed_cidrs.iter().chain(&self.blocked_cidrs) {
            let net = rule
                .parse::<ipnet::IpNet>()
                .map_err(|_| invalid("Invalid CIDR rule"))?;
            if net.addr() != net.network() || net.addr() != net.addr().to_canonical() {
                return Err(invalid("Use a canonical network address in CIDR rules"));
            }
        }
        let countries = !self.allowed_countries.is_empty() || !self.blocked_countries.is_empty();
        if self.geoblocking_enabled {
            if !countries || self.geoip_database.is_none() {
                return Err(invalid(
                    "Geo-blocking requires a database and country rules",
                ));
            }
            for code in self.allowed_countries.iter().chain(&self.blocked_countries) {
                crate::GeoBlocker::country_code(code)?;
            }
        } else if countries || self.geoip_database.is_some() {
            return Err(invalid(
                "Country policy configured with geoblocking_enabled = false",
            ));
        }
        if !self.threat_intel_enabled && self.threat_blocklist_path.is_some() {
            return Err(invalid(
                "Threat feed configured with threat_intel_enabled = false",
            ));
        }
        Ok(())
    }
}

/// Security level
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SecurityLevel {
    /// Standard security (balanced)
    Standard,
    /// Enhanced security (recommended)
    Enhanced,
    /// Maximum security (paranoid)
    Maximum,
}

impl SecurityLevel {
    /// Get features for this security level
    pub fn features(&self) -> crate::SecurityFeatures {
        match self {
            SecurityLevel::Standard => crate::SecurityFeatures::balanced(),
            SecurityLevel::Enhanced => crate::SecurityFeatures::default(),
            SecurityLevel::Maximum => crate::SecurityFeatures::maximum(),
        }
    }
}

/// Authentication configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// Require a second factor for account sign-in.
    pub mfa_required: bool,
    /// Permit authenticator apps that produce time-based codes.
    pub totp_enabled: bool,
    /// Allow WebAuthn when the feature is compiled in.
    pub webauthn_enabled: bool,
    /// Enable certificate-based account authentication.
    pub client_cert_enabled: bool,
    /// Minimum configured length of a new password.
    pub password_min_length: usize,
    /// Require a special character in new passwords.
    pub password_require_special: bool,
    /// Number of sign-in failures that triggers a lockout.
    pub max_failed_attempts: u32,
    /// Configured account lockout interval in minutes.
    pub lockout_duration_minutes: i64,
    /// Number of sign-in failures before requesting a CAPTCHA.
    pub captcha_after_failures: u32,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            mfa_required: true,
            totp_enabled: true,
            webauthn_enabled: true,
            client_cert_enabled: false,
            password_min_length: 12,
            password_require_special: true,
            max_failed_attempts: 5,
            lockout_duration_minutes: 15,
            captcha_after_failures: 3,
        }
    }
}

/// Rate limit settings
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitSettings {
    /// Request rate limiting for the configured service.
    pub enabled: bool,
    /// Request budget per client IP per minute.
    pub requests_per_ip_per_minute: u32,
    /// Combined access-token and API key authorizations per account per minute.
    pub requests_per_user_per_minute: u32,
    /// Sign-in attempt budget for a client IP.
    pub login_attempts_per_ip: u32,
    /// Sign-in attempt budget for an account.
    pub login_attempts_per_user: u32,
    /// Increase the retry delay after repeated failures.
    pub exponential_backoff: bool,
    /// Upper bound on the configured retry delay, in minutes.
    pub max_backoff_minutes: u64,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            // Match the former effective default of AuthRateLimiter.
            requests_per_ip_per_minute: 10,
            requests_per_user_per_minute: 60,
            login_attempts_per_ip: 10,
            login_attempts_per_user: 5,
            exponential_backoff: true,
            max_backoff_minutes: 60,
        }
    }
}

/// Session settings
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionSettings {
    /// Lifetime in minutes requested for an access token.
    pub access_token_ttl_minutes: i64,
    /// Maximum session lifetime in days.
    pub refresh_token_ttl_days: i64,
    /// Bind sessions to the originating IP and optional device fingerprint.
    pub session_binding_enabled: bool,
    /// Configured limit on concurrent sessions for one account.
    pub max_sessions_per_user: usize,
    /// Configured inactivity interval in minutes.
    pub idle_timeout_minutes: i64,
}

impl SessionSettings {
    /// Reject unusable limits before opening a listener or issuing tokens.
    pub fn validate(&self) -> crate::Result<()> {
        if self.max_sessions_per_user == 0 {
            return Err(invalid("session.max_sessions_per_user must be positive"));
        }
        if self.access_token_ttl_minutes < 5 {
            return Err(invalid(
                "session.access_token_ttl_minutes must be at least 5",
            ));
        }
        let now = time::OffsetDateTime::now_utc();
        for (field, value, scale) in [
            (
                "access_token_ttl_minutes",
                self.access_token_ttl_minutes,
                60,
            ),
            (
                "refresh_token_ttl_days",
                self.refresh_token_ttl_days,
                86_400,
            ),
            ("idle_timeout_minutes", self.idle_timeout_minutes, 60),
        ] {
            let seconds = value
                .checked_mul(scale)
                .filter(|seconds| *seconds > 0)
                .ok_or_else(|| invalid(format!("Invalid session.{field}")))?;
            crate::checked_expiration(now, time::SignedDuration::seconds(seconds))
                .map_err(|_| invalid(format!("Deadline out of range for session.{field}")))?;
        }
        Ok(())
    }
}

impl Default for SessionSettings {
    fn default() -> Self {
        Self {
            access_token_ttl_minutes: 15,
            refresh_token_ttl_days: 7,
            session_binding_enabled: true,
            max_sessions_per_user: 5,
            idle_timeout_minutes: 30,
        }
    }
}

/// Audit log settings
#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditSettings {
    /// Request audit logging for the service.
    pub enabled: bool,
    /// Include the canonical peer IP in new audit records. Defaults to false.
    pub record_peer_ip: bool,
    /// Lowest configured severity to record.
    pub log_level: String,
    /// Request on-disk storage of audit events.
    pub log_to_file: bool,
    /// Configured location of the audit log.
    pub log_file_path: String,
    /// Pre-provisioned 32-byte hex key. Otherwise use a private .key sidecar.
    pub signing_key_path: Option<String>,
    /// Request forwarding of audit events to syslog.
    pub log_to_syslog: bool,
    /// Request integrity checks for retained audit entries.
    pub tamper_evident: bool,
    /// Positive number of days to retain when appending new events.
    pub retention_days: u32,
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            record_peer_ip: false,
            log_level: "info".to_string(),
            log_to_file: true,
            log_file_path: "/var/log/gptl-relay/audit.log".to_string(),
            signing_key_path: None,
            log_to_syslog: false,
            tamper_evident: true,
            retention_days: 365,
        }
    }
}

impl AuditSettings {
    pub(crate) fn retention(&self) -> crate::Result<std::num::NonZeroU32> {
        std::num::NonZeroU32::new(self.retention_days)
            .ok_or_else(|| invalid("audit.retention_days must be positive"))
    }

    /// Parse the configured severity without silently accepting unknown levels.
    pub fn level(&self) -> crate::Result<crate::audit::AuditLevel> {
        use crate::audit::AuditLevel;
        match self.log_level.to_ascii_lowercase().as_str() {
            "debug" => Ok(AuditLevel::Debug),
            "info" => Ok(AuditLevel::Info),
            "warn" | "warning" => Ok(AuditLevel::Warning),
            "error" => Ok(AuditLevel::Error),
            "critical" => Ok(AuditLevel::Critical),
            _ => Err(invalid("Invalid audit.log_level")),
        }
    }
}

/// Load an explicit path or the first existing configuration file, then
/// apply environment settings. Only absent optional files are skipped.
pub fn load_config() -> crate::Result<ServerConfig> {
    if let Some(path) = std::env::var_os("GPTL_RELAY_CONFIG") {
        return ServerConfig::from_file_with_env(path);
    }

    for path in [
        "gptl-relay.toml",
        "/etc/gptl-relay/config.toml",
        "/etc/gptl/gptl-relay.toml",
    ] {
        match std::fs::symlink_metadata(path) {
            Ok(_) => return ServerConfig::from_file_with_env(path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(invalid(format!("Cannot inspect {path}: {e}"))),
        }
    }

    let mut config = ServerConfig::default();
    config.apply_env_overrides()?;
    config.validate()?;
    Ok(config)
}

/// Generate example configuration
pub fn generate_example_config() -> String {
    let config = ServerConfig::default();
    toml::to_string_pretty(&config).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = ServerConfig::default();
        assert_eq!(config.server.bind_address, "0.0.0.0:8443");
        assert!(config.auth.mfa_required);
        assert!(config.rate_limit.enabled);
    }

    #[test]
    fn test_config_from_toml() {
        let toml = r#"
[server]
bind_address = "127.0.0.1:8080"

[security]
level = "maximum"

[auth]
mfa_required = true
password_min_length = 16
"#;

        let config = ServerConfig::from_toml(toml).unwrap();
        assert_eq!(config.server.bind_address, "127.0.0.1:8080");
        assert_eq!(config.security.level, SecurityLevel::Maximum);
        assert_eq!(config.auth.password_min_length, 16);
    }

    #[test]
    fn test_config_validation() {
        let mut config = ServerConfig::default();
        assert!(config.validate().is_ok());

        // Invalid password length
        config.auth.password_min_length = 4;
        assert!(config.validate().is_err());

        // Reset and test invalid session TTL
        config.auth.password_min_length = 12;
        config.session.access_token_ttl_minutes = 1;
        assert!(config.validate().is_err());
    }

    #[test]
    fn reject_inactive_and_invalid_relay_policy() {
        for source in [
            "[server]\nmax_connections = 0",
            "[server]\nmax_connections_per_ip = 0",
            "[server]\nrequest_timeout_secs = 0",
            "[server]\nbind_address = 'not an address'",
            "[security]\nblocked_cidrs = ['192.0.2.1/24']",
            "[security]\nallowed_cidrs = ['bad']",
            "[security]\nallowed_cidrs = ['192.0.2.0/24']\nip_allowlist_enabled = false",
            "[security]\ngeoblocking_enabled = true",
            "[security]\nblocked_countries = ['XX']",
            "[security]\nthreat_intel_enabled = false\nthreat_blocklist_path = 'list'",
            "[rate_limit]\nrequests_per_ip_per_minute = 0",
            "[session]\nmax_sessions_per_user = 0",
            "[session]\nidle_timeout_minutes = 0",
            "[session]\nrefresh_token_ttl_days = -1",
            "[session]\naccess_token_ttl_minutes = 9223372036854775807",
            "[session]\nrefresh_token_ttl_days = 9223372036854775807",
            "[session]\nidle_timeout_minutes = 9223372036854775807",
            "[audit]\nlog_level = 'mistyped'",
            "[audit]\nlog_file_path = ''",
        ] {
            assert!(ServerConfig::from_toml(source).unwrap().validate().is_err());
        }
        assert!(ServerConfig::from_toml("[security]\nblocked_cidr = ['::/0']").is_err());
        let config = ServerConfig::from_toml(&generate_example_config()).unwrap();
        config.validate().unwrap();
        assert_eq!(config.rate_limit.requests_per_ip_per_minute, 10);
    }

    #[test]
    fn test_security_level_features() {
        let standard = SecurityLevel::Standard;
        let enhanced = SecurityLevel::Enhanced;
        let maximum = SecurityLevel::Maximum;

        assert!(!standard.features().hardware_tokens);
        assert!(enhanced.features().mfa_enabled);
        assert!(maximum.features().tamper_evident);
    }
}
