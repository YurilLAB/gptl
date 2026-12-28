//! Session Management
//!
//! Access tokens have short lifetimes. Refresh tokens are single-use and
//! never outlive the original session. Both paths check revocation, idle
//! time and the configured peer and device binding.

use crate::auth::AccountBinding;
use crate::config::SessionSettings;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::time::Duration as IdleDuration;
use time::{OffsetDateTime, SignedDuration as Duration};
use tokio::sync::RwLock;
use tokio::time::Instant;

// Both locally issued token formats have fixed-size identifiers. Bound
// untrusted inputs before the decoder allocates for any of the JWT parts.
const MAX_BEARER_BYTES: usize = 4096;

/// Session manager for creating and validating sessions
pub struct SessionManager {
    /// JWT encoding key
    encoding_key: EncodingKey,
    /// JWT decoding key
    decoding_key: DecodingKey,
    /// Access token TTL
    access_token_ttl: Duration,
    /// Refresh token TTL
    refresh_token_ttl: Duration,
    sessions: RwLock<SessionStore>,
    max_sessions_per_user: usize,
    idle_timeout: IdleDuration,
    /// Session binding enforcement
    enforce_binding: bool,
    /// Issuer claim
    issuer: String,
    /// Audience claim
    audience: String,
}

impl std::fmt::Debug for SessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionManager")
            .field("access_token_ttl", &self.access_token_ttl)
            .field("refresh_token_ttl", &self.refresh_token_ttl)
            .field("max_sessions_per_user", &self.max_sessions_per_user)
            .field("idle_timeout", &self.idle_timeout)
            .field("enforce_binding", &self.enforce_binding)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("encoding_key", &"[REDACTED]")
            .field("decoding_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl SessionManager {
    /// Apply the default session settings, including the idle timeout and user cap.
    pub fn new(secret: &[u8]) -> Self {
        Self::build(secret, &SessionSettings::default())
    }

    /// Build a manager using a validated `[session]` configuration.
    pub fn from_settings(secret: &[u8], settings: &SessionSettings) -> crate::Result<Self> {
        settings.validate()?;
        Ok(Self::build(secret, settings))
    }

    fn build(secret: &[u8], settings: &SessionSettings) -> Self {
        Self {
            encoding_key: EncodingKey::from_secret(secret),
            decoding_key: DecodingKey::from_secret(secret),
            access_token_ttl: Duration::minutes(settings.access_token_ttl_minutes),
            refresh_token_ttl: Duration::days(settings.refresh_token_ttl_days),
            sessions: RwLock::default(),
            max_sessions_per_user: settings.max_sessions_per_user,
            idle_timeout: IdleDuration::from_secs((settings.idle_timeout_minutes * 60) as u64),
            enforce_binding: settings.session_binding_enabled,
            issuer: "gptl-relay".to_string(),
            audience: "gptl-client".to_string(),
        }
    }

    /// Set access token TTL
    pub fn with_access_ttl(mut self, minutes: i64) -> Self {
        self.access_token_ttl = Duration::seconds(minutes.saturating_mul(60));
        self
    }

    /// Set refresh token TTL
    pub fn with_refresh_ttl(mut self, days: i64) -> Self {
        self.refresh_token_ttl = Duration::seconds(days.saturating_mul(86_400));
        self
    }

    /// Disable session binding
    pub fn without_binding(mut self) -> Self {
        self.enforce_binding = false;
        self
    }

    /// Create a standalone session. The caller owns revocation. Sign in via
    /// `RelayServer` for automatic invalidation on account replacement.
    pub async fn create_session(
        &self,
        user_id: &str,
        client_ip: IpAddr,
        fingerprint: Option<String>,
        metadata: SessionMetadata,
    ) -> crate::Result<SessionTokens> {
        let pending = self
            .prepare_session(user_id, client_ip, fingerprint, metadata, None)
            .await?;
        self.activate(pending).await
    }

    // Reserve capacity before auditing. No lock is held across the audit write.
    pub(crate) async fn prepare_session(
        &self,
        user_id: &str,
        client_ip: IpAddr,
        fingerprint: Option<String>,
        metadata: SessionMetadata,
        account: Option<AccountBinding>,
    ) -> crate::Result<PendingSession> {
        if !self.access_token_ttl.is_positive() || !self.refresh_token_ttl.is_positive() {
            return Err(crate::RelayError::ConfigError(
                "Token lifetimes must be positive".into(),
            ));
        }
        let now = OffsetDateTime::now_utc();
        let session = Arc::new(Session {
            id: uuid::Uuid::new_v4().to_string(),
            subject: uuid::Uuid::new_v4().to_string(),
            user_id: user_id.to_owned(),
            account,
            created_at: now,
            expires_at: crate::checked_expiration(now, self.refresh_token_ttl)?,
            last_activity: now,
            last_seen: Instant::now(),
            refresh_id: uuid::Uuid::new_v4().to_string(),
            renewal: Weak::new(),
            client_ip: client_ip.to_canonical(),
            fingerprint,
            metadata,
            revoked: false,
        });

        let tokens = self.issue_tokens(&session, now)?;
        let mut store = self.sessions.write().await;
        if session.is_revoked() {
            return Err(crate::RelayError::InvalidSession);
        }
        store.cleanup(self.idle_timeout);
        let active = store
            .entries
            .values()
            .filter(|s| s.user_id == user_id)
            .count();
        let pending = store
            .pending
            .values()
            .filter_map(Weak::upgrade)
            .filter(|s| s.user_id == user_id)
            .count();
        if active + pending >= self.max_sessions_per_user {
            return Err(crate::RelayError::SessionLimitReached);
        }
        store
            .pending
            .insert(session.id.clone(), Arc::downgrade(&session));
        Ok(PendingSession { session, tokens })
    }

    pub(crate) async fn activate(&self, pending: PendingSession) -> crate::Result<SessionTokens> {
        self.activate_with_limiter(pending, None).await
    }

    pub(crate) async fn activate_with_limiter(
        &self,
        pending: PendingSession,
        limiter: Option<&crate::AuthRateLimiter>,
    ) -> crate::Result<SessionTokens> {
        let PendingSession { session, tokens } = pending;
        let mut store = self.sessions.write().await;
        // Lock order is local peer rules, session store, then sign-in attempts.
        // No further await between the final checks and delivery.
        let mut attempts = match limiter {
            Some(limiter) => Some(limiter.login_guard().await),
            None => None,
        };
        let now = OffsetDateTime::now_utc();
        if store.pending.remove(&session.id).is_none()
            || !session.active(now, self.idle_timeout)
            || now.unix_timestamp()
                >= session.created_at.unix_timestamp() + tokens.expires_in as i64
        {
            return Err(crate::RelayError::InvalidSession);
        }
        if let Some(ref mut attempts) = attempts {
            attempts.accept_login(session.client_ip, &session.user_id)?;
        }
        store
            .entries
            .insert(session.id.clone(), Arc::unwrap_or_clone(session));
        Ok(tokens)
    }

    /// Validate an access token
    pub async fn validate_access_token(
        &self,
        token: &str,
        client_ip: IpAddr,
        fingerprint: Option<&str>,
    ) -> crate::Result<TokenClaims> {
        self.validate_with_limits(token, client_ip, fingerprint, None)
            .await
    }

    pub(crate) async fn validate_with_limits(
        &self,
        token: &str,
        client_ip: IpAddr,
        fingerprint: Option<&str>,
        limits: Option<&crate::rate_limit::requests::UserRequests>,
    ) -> crate::Result<TokenClaims> {
        if token.len() > MAX_BEARER_BYTES {
            return Err(crate::RelayError::InvalidSession);
        }
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);

        let token_data = decode::<TokenClaims>(token, &self.decoding_key, &validation)
            .map_err(|_| crate::RelayError::InvalidSession)?;

        let mut claims = token_data.claims;

        let mut store = self.sessions.write().await;
        let session = store
            .entries
            .get_mut(&claims.sid)
            .ok_or(crate::RelayError::InvalidSession)?;
        let now = OffsetDateTime::now_utc();
        if claims.typ != "access"
            || claims.exp <= now.unix_timestamp()
            || session.subject != claims.sub
            || !session.active(now, self.idle_timeout)
        {
            return Err(crate::RelayError::InvalidSession);
        }
        if self.enforce_binding {
            session.check_binding(client_ip, fingerprint)?;
        }
        // Rejected requests must neither consume a user slot nor extend
        // the session's idle timeout.
        if let Some(limits) = limits {
            limits.reserve(&session.user_id)?.commit();
        }
        session.touch(now);
        // Resolve the authenticated account and binding only after all checks.
        // These fields are for the trusted caller, never taken from a bearer.
        claims.sub.clone_from(&session.user_id);
        claims.ip = session.client_ip.to_string();
        claims.fp.clone_from(&session.fingerprint);
        Ok(claims)
    }

    /// Consume the refresh token and return a new pair. Persist the new
    /// refresh token before attempting another renewal.
    pub async fn refresh_access_token(
        &self,
        refresh_token: &str,
        client_ip: IpAddr,
        fingerprint: Option<String>,
    ) -> crate::Result<SessionTokens> {
        let pending = self
            .prepare_refresh(refresh_token, client_ip, fingerprint)
            .await?;
        self.commit_refresh(pending).await
    }

    // Prepare the replacement before a required audit write. Only one
    // caller can reserve this token, and dropping its reservation cancels
    // the operation without consuming the token or extending idle time.
    pub(crate) async fn prepare_refresh(
        &self,
        refresh_token: &str,
        client_ip: IpAddr,
        fingerprint: Option<String>,
    ) -> crate::Result<PendingRefresh> {
        if refresh_token.len() > MAX_BEARER_BYTES {
            return Err(crate::RelayError::InvalidSession);
        }
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);

        let token_data = decode::<RefreshClaims>(refresh_token, &self.decoding_key, &validation)
            .map_err(|_| crate::RelayError::InvalidSession)?;

        let claims = token_data.claims;

        let mut store = self.sessions.write().await;
        let session = store
            .entries
            .get_mut(&claims.sid)
            .ok_or(crate::RelayError::InvalidSession)?;
        let now = OffsetDateTime::now_utc();
        if claims.typ != "refresh"
            || claims.exp <= now.unix_timestamp()
            || session.subject != claims.sub
            || session.refresh_id != claims.jti
            || session.renewal.upgrade().is_some()
            || !session.active(now, self.idle_timeout)
        {
            return Err(crate::RelayError::InvalidSession);
        }
        if self.enforce_binding {
            session.check_binding(client_ip, fingerprint.as_deref())?;
        }

        let mut updated = session.clone();
        updated.renewal = Weak::new();
        updated.touch(now);
        updated.refresh_id = uuid::Uuid::new_v4().to_string();
        updated.client_ip = client_ip.to_canonical();
        if fingerprint.is_some() {
            updated.fingerprint = fingerprint;
        }
        let tokens = self.issue_tokens(&updated, now)?;
        let reservation = Arc::new(());
        session.renewal = Arc::downgrade(&reservation);
        Ok(PendingRefresh {
            updated,
            tokens,
            reservation,
        })
    }

    pub(crate) async fn commit_refresh(
        &self,
        pending: PendingRefresh,
    ) -> crate::Result<SessionTokens> {
        let PendingRefresh {
            mut updated,
            tokens,
            reservation,
        } = pending;
        let mut store = self.sessions.write().await;
        let session = store
            .entries
            .get_mut(&updated.id)
            .ok_or(crate::RelayError::InvalidSession)?;
        let now = OffsetDateTime::now_utc();
        // Revocation or expiry while storage was busy always wins. A
        // successful access in the meantime must not move activity backwards.
        if !session.renewal.ptr_eq(&Arc::downgrade(&reservation))
            || !session.active(now, self.idle_timeout)
            || now.unix_timestamp()
                >= updated.last_activity.unix_timestamp() + tokens.expires_in as i64
        {
            return Err(crate::RelayError::InvalidSession);
        }
        updated.touch(now);
        *session = updated;
        Ok(tokens)
    }

    /// Revoke a session
    pub async fn revoke_session(&self, session_id: &str) -> crate::Result<()> {
        let mut sessions = self.sessions.write().await;

        if let Some(session) = sessions.entries.get_mut(session_id) {
            session.revoked = true;
            Ok(())
        } else {
            Err(crate::RelayError::InvalidSession)
        }
    }

    /// Revoke all sessions for a user
    pub async fn revoke_all_user_sessions(&self, user_id: &str) -> crate::Result<u64> {
        let mut sessions = self.sessions.write().await;
        let mut revoked_count = 0;

        sessions
            .pending
            .retain(|_, pending| pending.upgrade().is_some_and(|s| s.user_id != user_id));
        for session in sessions.entries.values_mut() {
            if session.user_id == user_id && !session.is_revoked() {
                session.revoked = true;
                revoked_count += 1;
            }
        }

        Ok(revoked_count)
    }

    /// Get session information
    pub async fn get_session(&self, session_id: &str) -> Option<SessionInfo> {
        let sessions = self.sessions.read().await;

        sessions.entries.get(session_id).map(|s| SessionInfo {
            id: s.id.clone(),
            user_id: s.user_id.clone(),
            created_at: s.created_at,
            expires_at: s.expires_at,
            last_activity: s.last_activity,
            client_ip: s.client_ip,
            fingerprint: s.fingerprint.clone(),
            revoked: s.is_revoked(),
        })
    }

    /// Get the client-supplied metadata for an active session.
    /// It is kept separate from token claims and display summaries.
    pub async fn get_session_metadata(&self, session_id: &str) -> Option<SessionMetadata> {
        let sessions = self.sessions.read().await;
        let session = sessions.entries.get(session_id)?;
        session
            .active(OffsetDateTime::now_utc(), self.idle_timeout)
            .then(|| session.metadata.clone())
    }

    /// List active sessions for a user
    pub async fn list_user_sessions(&self, user_id: &str) -> Vec<SessionInfo> {
        let sessions = self.sessions.read().await;

        let now = OffsetDateTime::now_utc();
        sessions
            .entries
            .values()
            .filter(|s| s.user_id == user_id && s.active(now, self.idle_timeout))
            .map(|s| SessionInfo {
                id: s.id.clone(),
                user_id: s.user_id.clone(),
                created_at: s.created_at,
                expires_at: s.expires_at,
                last_activity: s.last_activity,
                client_ip: s.client_ip,
                fingerprint: s.fingerprint.clone(),
                revoked: s.revoked,
            })
            .collect()
    }

    /// Cleanup expired sessions
    pub async fn cleanup_expired(&self) {
        self.sessions.write().await.cleanup(self.idle_timeout);
    }

    /// Both tokens expire no later than the original session deadline.
    fn issue_tokens(&self, session: &Session, now: OffsetDateTime) -> crate::Result<SessionTokens> {
        let iat = now.unix_timestamp();
        let exp = crate::checked_expiration(now, self.access_token_ttl)?
            .min(session.expires_at)
            .unix_timestamp();
        if exp <= iat {
            return Err(crate::RelayError::InvalidSession);
        }
        let access_id = uuid::Uuid::new_v4().to_string();
        let access = IssuedClaims {
            sub: &session.subject,
            sid: &session.id,
            iss: &self.issuer,
            aud: &self.audience,
            iat,
            exp,
            nbf: Some(iat),
            jti: &access_id,
            typ: "access",
        };
        let refresh = IssuedClaims {
            jti: &session.refresh_id,
            exp: session.expires_at.unix_timestamp(),
            nbf: None,
            typ: "refresh",
            ..access
        };
        let header = Header::new(Algorithm::HS256);
        let generation_error =
            |e| crate::RelayError::Internal(format!("Token generation failed: {e}"));
        Ok(SessionTokens {
            access_token: encode(&header, &access, &self.encoding_key).map_err(generation_error)?,
            refresh_token: encode(&header, &refresh, &self.encoding_key)
                .map_err(generation_error)?,
            token_type: "Bearer".to_owned(),
            expires_in: (exp - iat) as u64,
            session_id: session.id.clone(),
        })
    }
}

// Keep a positive list of fields for both signed payloads. Tokens are
// readable by the holder. Never serialize a Session or validated identity.
#[derive(Serialize)]
struct IssuedClaims<'a> {
    sub: &'a str,
    sid: &'a str,
    iss: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    nbf: Option<i64>,
    jti: &'a str,
    typ: &'static str,
}

/// Access claims. Call [`SessionManager::validate_access_token`] to resolve
/// the session-scoped subject to the account and its server-side binding.
#[derive(Serialize, Deserialize)]
pub struct TokenClaims {
    /// Account ID after validation. Raw JWTs use a per-session opaque subject.
    #[serde(default, skip_serializing)]
    pub sub: String,
    /// Session ID
    pub sid: String,
    /// Issuer
    pub iss: String,
    /// Audience
    pub aud: String,
    /// Issued at
    pub iat: i64,
    /// Expiration
    pub exp: i64,
    /// Not valid before
    pub nbf: i64,
    /// JWT ID
    pub jti: String,
    /// Token type
    pub typ: String,
    /// IP address binding, available only after server-side validation.
    #[serde(skip)]
    pub ip: String,
    /// Device binding, available only after server-side validation.
    #[serde(skip)]
    pub fp: Option<String>,
}

/// JWT claims for refresh tokens
#[derive(Serialize, Deserialize)]
pub struct RefreshClaims {
    /// Only the latest refresh identifier for the session can be consumed.
    pub jti: String,
    /// Opaque subject scoped to this session.
    pub sub: String,
    /// Session ID
    pub sid: String,
    /// Issuer
    pub iss: String,
    /// Audience
    pub aud: String,
    /// Issued at
    pub iat: i64,
    /// Expiration
    pub exp: i64,
    /// Token type
    pub typ: String,
}

pub(crate) struct PendingSession {
    session: Arc<Session>,
    tokens: SessionTokens,
}

pub(crate) struct PendingRefresh {
    updated: Session,
    tokens: SessionTokens,
    reservation: Arc<()>,
}

impl PendingRefresh {
    pub(crate) fn user_id(&self) -> &str {
        &self.updated.user_id
    }

    pub(crate) fn session_id(&self) -> &str {
        &self.updated.id
    }
}

#[derive(Default)]
struct SessionStore {
    entries: HashMap<String, Session>,
    // Dropping a failed or cancelled login releases its slot immediately.
    // Prune abandoned reservations on the next admission or cleanup.
    pending: HashMap<String, Weak<Session>>,
}

impl SessionStore {
    fn cleanup(&mut self, idle_timeout: IdleDuration) {
        let now = OffsetDateTime::now_utc();
        self.entries.retain(|_, s| s.active(now, idle_timeout));
        self.pending.retain(|_, pending| {
            pending
                .upgrade()
                .is_some_and(|s| s.active(now, idle_timeout))
        });
    }
}

/// Session stored in memory
#[derive(Clone)]
struct Session {
    id: String,
    subject: String,
    user_id: String,
    account: Option<AccountBinding>,
    created_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    last_activity: OffsetDateTime,
    last_seen: Instant,
    refresh_id: String,
    renewal: Weak<()>,
    client_ip: IpAddr,
    fingerprint: Option<String>,
    metadata: SessionMetadata,
    revoked: bool,
}

impl Session {
    fn is_revoked(&self) -> bool {
        self.revoked || self.account.as_ref().is_some_and(|a| !a.current())
    }

    fn active(&self, now: OffsetDateTime, idle_timeout: IdleDuration) -> bool {
        !self.is_revoked()
            && self.expires_at.unix_timestamp() > now.unix_timestamp()
            && self.last_seen.elapsed() < idle_timeout
    }

    fn touch(&mut self, now: OffsetDateTime) {
        self.last_seen = Instant::now();
        self.last_activity = now;
    }

    fn check_binding(&self, ip: IpAddr, fingerprint: Option<&str>) -> crate::Result<()> {
        if ip.to_canonical() != self.client_ip {
            return Err(crate::RelayError::SessionBindingMismatch(
                "IP address mismatch".into(),
            ));
        }
        if self.fingerprint.is_some() && fingerprint != self.fingerprint.as_deref() {
            return Err(crate::RelayError::SessionBindingMismatch(
                "Device fingerprint mismatch".into(),
            ));
        }
        Ok(())
    }
}

/// Session metadata
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct SessionMetadata {
    /// User-Agent string supplied by the client.
    pub user_agent: Option<String>,
    /// Client-reported device class.
    pub device_type: Option<String>,
    /// Client-reported operating system.
    pub os: Option<String>,
    /// Client-reported browser name.
    pub browser: Option<String>,
}

/// Session tokens returned to client
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionTokens {
    /// Bearer credential for authenticated requests. Keep it confidential.
    pub access_token: String,
    /// Credential used to renew access before the session ends.
    pub refresh_token: String,
    /// Authorization scheme for the access token.
    pub token_type: String,
    /// Seconds of access granted at issuance, capped by the session deadline.
    pub expires_in: u64,
    /// Identifier used to look up or revoke the session.
    pub session_id: String,
}

impl std::fmt::Debug for SessionTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionTokens")
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

/// Session information for display
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    /// Identifier of this session.
    pub id: String,
    /// Account to which the session belongs.
    pub user_id: String,
    /// Time the session was issued.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Absolute expiry that also bounds refreshed tokens.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Most recent recorded activity, including token refresh.
    #[serde(with = "time::serde::rfc3339")]
    pub last_activity: OffsetDateTime,
    /// Client address associated with the session.
    pub client_ip: IpAddr,
    /// Optional device identifier for session binding.
    pub fingerprint: Option<String>,
    /// Whether the session was explicitly invalidated.
    pub revoked: bool,
}

/// Session binding information
#[derive(Clone)]
pub struct SessionBinding {
    /// Client address associated with this binding.
    pub ip_address: IpAddr,
    /// Optional device identifier checked with the IP address.
    pub fingerprint: Option<String>,
}

private_debug!(
    TokenClaims,
    RefreshClaims,
    SessionMetadata,
    SessionInfo,
    SessionBinding
);

impl SessionBinding {
    /// Create a new session binding
    pub fn new(ip_address: IpAddr, fingerprint: Option<String>) -> Self {
        Self {
            ip_address: ip_address.to_canonical(),
            fingerprint,
        }
    }

    /// Check if request matches binding
    pub fn matches(&self, ip: IpAddr, fingerprint: Option<&str>) -> bool {
        self.ip_address.to_canonical() == ip.to_canonical()
            && self.fingerprint.as_deref() == fingerprint
    }
}

/// Token type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenType {
    /// Credential authorizing a request.
    Access,
    /// Credential used to obtain a new access token.
    Refresh,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_reservation_is_invisible_and_released_on_cancellation_or_revocation() {
        let settings = SessionSettings {
            max_sessions_per_user: 1,
            ..SessionSettings::default()
        };
        let manager = SessionManager::from_settings(&[4; 32], &settings).unwrap();
        let ip = "192.0.2.5".parse().unwrap();
        let reserve =
            || manager.prepare_session("user", ip, None, SessionMetadata::default(), None);
        let pending = reserve().await.unwrap();
        assert!(manager.get_session(&pending.session.id).await.is_none());
        assert!(manager.list_user_sessions("user").await.is_empty());
        assert!(matches!(
            reserve().await,
            Err(crate::RelayError::SessionLimitReached)
        ));
        drop(pending);
        let pending = reserve().await.unwrap();
        assert_eq!(manager.revoke_all_user_sessions("user").await.unwrap(), 0);
        assert!(matches!(
            manager.activate(pending).await,
            Err(crate::RelayError::InvalidSession)
        ));
        let active = manager.activate(reserve().await.unwrap()).await.unwrap();
        assert!(manager.get_session(&active.session_id).await.is_some());
    }

    #[tokio::test]
    async fn token_issue_failure_does_not_consume_the_current_refresh() {
        let ip = "192.0.2.10".parse().unwrap();
        let manager = SessionManager::new(&[6; 32]);
        let tokens = manager
            .create_session("user", ip, None, Default::default())
            .await
            .unwrap();
        let manager = manager.with_access_ttl(0);
        assert!(manager
            .refresh_access_token(&tokens.refresh_token, ip, None)
            .await
            .is_err());
        let manager = manager.with_access_ttl(15);
        manager
            .refresh_access_token(&tokens.refresh_token, ip, None)
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn pending_renewals_respect_cancellation_revocation_and_idle_expiry() {
        let settings = SessionSettings {
            idle_timeout_minutes: 1,
            ..Default::default()
        };
        let manager = SessionManager::from_settings(&[5; 32], &settings).unwrap();
        let ip = "192.0.2.3".parse().unwrap();
        for revoke in [false, true] {
            let tokens = manager
                .create_session("fixture", ip, None, Default::default())
                .await
                .unwrap();
            let reserve = || manager.prepare_refresh(&tokens.refresh_token, ip, None);
            tokio::time::advance(IdleDuration::from_secs(59)).await;
            let pending = reserve().await.unwrap();
            assert!(matches!(
                reserve().await,
                Err(crate::RelayError::InvalidSession)
            ));
            drop(pending);
            let pending = reserve().await.unwrap();
            if revoke {
                manager.revoke_session(&tokens.session_id).await.unwrap();
            } else {
                tokio::time::advance(IdleDuration::from_secs(1)).await;
            }
            assert!(matches!(
                manager.commit_refresh(pending).await,
                Err(crate::RelayError::InvalidSession)
            ));
            assert!(manager.list_user_sessions("fixture").await.is_empty());
            assert!(reserve().await.is_err());
        }
    }

    #[tokio::test]
    async fn dual_stack_peers_keep_the_same_session_binding_on_refresh() {
        let manager = SessionManager::new(&[3; 32]);
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.9".parse().unwrap();
        let other: IpAddr = "::ffff:192.0.2.10".parse().unwrap();
        let device = Some("phone".to_owned());
        let binding = SessionBinding::new(mapped, device.clone());
        assert_eq!(binding.ip_address, ip);
        assert!(binding.matches(mapped, device.as_deref()));
        assert!(!binding.matches(other, device.as_deref()));
        assert!(!binding.matches(mapped, None));
        let tokens = manager
            .create_session("user", mapped, device.clone(), Default::default())
            .await
            .unwrap();
        manager
            .validate_access_token(&tokens.access_token, ip, device.as_deref())
            .await
            .unwrap();
        let refreshed = manager
            .refresh_access_token(&tokens.refresh_token, mapped, device.clone())
            .await
            .unwrap();
        let claims = manager
            .validate_access_token(&refreshed.access_token, mapped, device.as_deref())
            .await
            .unwrap();
        assert_eq!(claims.ip, ip.to_string());
        assert!(manager
            .refresh_access_token(&refreshed.refresh_token, other, device)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn invalid_token_deadlines_leave_no_session() {
        let ip = "192.0.2.1".parse().unwrap();
        for manager in [
            SessionManager::new(&[1; 32]).with_access_ttl(i64::MAX),
            SessionManager::new(&[1; 32]).with_refresh_ttl(i64::MAX),
            SessionManager::new(&[1; 32]).with_access_ttl(0),
            SessionManager::new(&[1; 32]).with_refresh_ttl(i64::MIN),
        ] {
            assert!(matches!(
                manager
                    .create_session("user", ip, None, SessionMetadata::default())
                    .await,
                Err(crate::RelayError::ConfigError(_))
            ));
            assert!(manager.sessions.read().await.entries.is_empty());
        }
    }

    #[tokio::test]
    async fn refresh_preserves_binding_metadata_and_original_expiry() {
        let manager = SessionManager::new(&[2; 32])
            .with_access_ttl(2 * 1440)
            .with_refresh_ttl(1);
        let ip = "192.0.2.1".parse().unwrap();
        let device = Some("device".to_owned());
        let metadata = SessionMetadata {
            browser: Some("fixture".into()),
            ..Default::default()
        };
        let tokens = manager
            .create_session("user", ip, device.clone(), metadata)
            .await
            .unwrap();
        assert_eq!(tokens.expires_in, 86_400);
        let other_ip = "192.0.2.2".parse().unwrap();
        for (addr, fp) in [
            (other_ip, device.clone()),
            (ip, None),
            (ip, Some("other".into())),
        ] {
            assert!(matches!(
                manager
                    .refresh_access_token(&tokens.refresh_token, addr, fp)
                    .await,
                Err(crate::RelayError::SessionBindingMismatch(_))
            ));
        }
        let refreshed = manager
            .refresh_access_token(&tokens.refresh_token, ip, device.clone())
            .await
            .unwrap();
        let claims = manager
            .validate_access_token(&refreshed.access_token, ip, device.as_deref())
            .await
            .unwrap();
        let session = manager.get_session(&tokens.session_id).await.unwrap();
        assert_eq!(claims.exp, session.expires_at.unix_timestamp());
        assert_eq!(
            manager
                .get_session_metadata(&tokens.session_id)
                .await
                .unwrap()
                .browser
                .as_deref(),
            Some("fixture")
        );
        manager.revoke_session(&tokens.session_id).await.unwrap();
        assert!(manager
            .get_session_metadata(&tokens.session_id)
            .await
            .is_none());
        assert!(manager
            .refresh_access_token(&refreshed.refresh_token, ip, device)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn test_session_creation() {
        let manager = SessionManager::new(b"test_secret_key_for_testing_purposes");
        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        let tokens = manager
            .create_session(
                "user123",
                ip,
                Some("device_fingerprint".to_string()),
                SessionMetadata::default(),
            )
            .await
            .unwrap();

        assert!(!tokens.access_token.is_empty());
        assert!(!tokens.refresh_token.is_empty());
        assert_eq!(tokens.token_type, "Bearer");
        assert!(!tokens.session_id.is_empty());
    }

    #[tokio::test]
    async fn test_token_validation() {
        let manager = SessionManager::new(b"test_secret_key_for_testing_purposes");
        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        let tokens = manager
            .create_session(
                "user123",
                ip,
                Some("device_fingerprint".to_string()),
                SessionMetadata::default(),
            )
            .await
            .unwrap();

        // Valid validation
        let claims = manager
            .validate_access_token(&tokens.access_token, ip, Some("device_fingerprint"))
            .await
            .unwrap();

        assert_eq!(claims.sub, "user123");
        assert_eq!(claims.typ, "access");

        // Wrong IP should fail
        let wrong_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let result = manager
            .validate_access_token(&tokens.access_token, wrong_ip, Some("device_fingerprint"))
            .await;
        assert!(result.is_err());

        // A token bound to a fingerprint must NOT validate when the caller
        // omits the fingerprint (regression: this previously skipped the check).
        let result = manager
            .validate_access_token(&tokens.access_token, ip, None)
            .await;
        assert!(
            result.is_err(),
            "omitting a bound fingerprint must be rejected"
        );

        // Wrong fingerprint must also fail.
        let result = manager
            .validate_access_token(&tokens.access_token, ip, Some("wrong_fingerprint"))
            .await;
        assert!(result.is_err(), "mismatched fingerprint must be rejected");
    }

    #[tokio::test]
    async fn test_session_revocation() {
        let manager = SessionManager::new(b"test_secret_key_for_testing_purposes");
        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        let tokens = manager
            .create_session("user123", ip, None, SessionMetadata::default())
            .await
            .unwrap();

        // Revoke session
        manager.revoke_session(&tokens.session_id).await.unwrap();

        // Token should be invalid now
        let result = manager
            .validate_access_token(&tokens.access_token, ip, None)
            .await;
        assert!(result.is_err());
    }
}
