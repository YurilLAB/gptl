//! API Key Management System
//!
//! Implements scoped API key authentication inspired by AWS IAM and GitHub:
//! - Scoped permissions (read-only, admin, relay, etc.)
//! - Automatic key rotation support
//! - Key expiration with configurable TTL
//! - Usage tracking and rate limiting per key

private_debug!(KeyMetadata, ApiKeyValidation, ApiKeyInfo);

use crate::auth::password::{run_hash, MAX_PASSWORD_LEN};
use crate::rate_limit::requests::{RequestBudget, Reservation};
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use time::{OffsetDateTime, SignedDuration as Duration};
use tokio::sync::RwLock;

/// API key manager
pub struct ApiKeyManager {
    /// Stored API keys (key_id -> ApiKey)
    keys: Arc<RwLock<HashMap<String, ApiKey>>>,
    /// Key prefix for identification
    key_prefix: String,
    /// Default key TTL
    default_ttl: Option<Duration>,
    /// Maximum keys per user
    max_keys_per_user: usize,
}

impl std::fmt::Debug for ApiKeyManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiKeyManager")
            .field("max_keys_per_user", &self.max_keys_per_user)
            .finish_non_exhaustive()
    }
}

impl ApiKeyManager {
    /// Create a new API key manager
    pub fn new() -> Self {
        Self {
            keys: Arc::new(RwLock::new(HashMap::new())),
            key_prefix: "gptl".to_string(),
            default_ttl: Some(Duration::days(365)),
            max_keys_per_user: 10,
        }
    }

    /// Set key prefix
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.key_prefix = prefix.into();
        self
    }

    /// Set the default key lifetime in days. Issuance and rotation reject
    /// nonpositive lifetimes. Use [`Self::without_expiration`] for no deadline.
    pub fn with_default_ttl(mut self, days: i64) -> Self {
        self.default_ttl = Some(Duration::seconds(days.saturating_mul(86_400)));
        self
    }

    /// Disable key expiration
    pub fn without_expiration(mut self) -> Self {
        self.default_ttl = None;
        self
    }

    /// Set maximum keys per user
    pub fn with_max_keys_per_user(mut self, max: usize) -> Self {
        self.max_keys_per_user = max;
        self
    }

    /// Generate a new API key
    pub async fn create_key(
        &self,
        user_id: &str,
        name: impl Into<String>,
        scopes: Vec<ApiKeyScope>,
        expires_in: Option<Duration>,
        metadata: Option<KeyMetadata>,
    ) -> crate::Result<ApiKeyCredentials> {
        let (key, credentials) = self
            .prepare_key(
                user_id,
                name.into(),
                scopes,
                expires_in,
                metadata.unwrap_or_default(),
            )
            .await?;
        let mut keys = self.keys.write().await;
        let now = OffsetDateTime::now_utc();
        // A short TTL may have elapsed during hashing or lock contention.
        key.check_active(now)?;
        let active = keys
            .values()
            .filter(|k| k.user_id == user_id && k.check_active(now).is_ok())
            .count();
        if active >= self.max_keys_per_user {
            return Err(crate::RelayError::AuthorizationFailed(format!(
                "Maximum {} API keys allowed per user",
                self.max_keys_per_user
            )));
        }
        keys.insert(key.id.clone(), key);
        Ok(credentials)
    }

    async fn prepare_key(
        &self,
        user_id: &str,
        name: String,
        scopes: Vec<ApiKeyScope>,
        expires_in: Option<Duration>,
        metadata: KeyMetadata,
    ) -> crate::Result<(ApiKey, ApiKeyCredentials)> {
        let networks = metadata
            .ip_restrictions
            .iter()
            .map(|rule| {
                if let Ok(ip) = rule.parse::<IpAddr>() {
                    return Ok(IpNet::from(ip.to_canonical()));
                }
                crate::ip_restriction::parse_network(rule)
            })
            .collect::<crate::Result<Vec<_>>>()?;

        let now = OffsetDateTime::now_utc();
        let expires_at = expires_in
            .or(self.default_ttl)
            .map(|ttl| crate::checked_expiration(now, ttl))
            .transpose()?;

        let key_id = generate_key_id(&self.key_prefix);
        let key_secret = generate_key_secret();
        let secret = zeroize::Zeroizing::new(key_secret.clone());
        let hashed_secret = run_hash(move || hash_secret(&secret)).await?;
        let api_key = ApiKey {
            id: key_id.clone(),
            user_id: user_id.to_string(),
            name,
            scopes: scopes.clone(),
            hashed_secret,
            networks,
            created_at: now,
            expires_at,
            last_used: None,
            usage_count: 0,
            budget: RequestBudget::default(),
            revoked: false,
            metadata,
            rotation_parent: None,
        };

        let credentials = ApiKeyCredentials {
            key_id: key_id.clone(),
            prefix: self.key_prefix.clone(),
            full_key: format!("{}_{}_{}", self.key_prefix, key_id, key_secret),
            key_secret,
            scopes,
            created_at: now,
            expires_at,
        };
        Ok((api_key, credentials))
    }

    /// Validate an unrestricted key. A key with network restrictions needs a
    /// peer address, so it can only be used via [`Self::authorize_key`].
    pub async fn validate_key(&self, full_key: &str) -> crate::Result<ApiKeyValidation> {
        let pending = self.prepare_request(full_key, None, &[], None).await?;
        self.commit_use(pending).await
    }

    /// Check the credential, originating address, all required scopes and
    /// the per-key quota before recording a successful use.
    pub async fn authorize_key(
        &self,
        full_key: &str,
        client_ip: IpAddr,
        required: &[ApiKeyScope],
        quota: &RateLimitQuota,
    ) -> crate::Result<ApiKeyValidation> {
        let pending = self
            .prepare_authorization(full_key, client_ip, required, quota)
            .await?;
        self.commit_use(pending).await
    }

    pub(crate) async fn prepare_authorization(
        &self,
        full_key: &str,
        client_ip: IpAddr,
        required: &[ApiKeyScope],
        quota: &RateLimitQuota,
    ) -> crate::Result<PendingKeyUse> {
        self.prepare_request(
            full_key,
            Some(client_ip.to_canonical()),
            required,
            Some(quota),
        )
        .await
    }

    async fn prepare_request(
        &self,
        full_key: &str,
        peer: Option<IpAddr>,
        required: &[ApiKeyScope],
        quota: Option<&RateLimitQuota>,
    ) -> crate::Result<PendingKeyUse> {
        // The ID contains the prefix and a 32-character UUID. Reject
        // overlong credentials before scanning them or running a hash.
        let max = self
            .key_prefix
            .len()
            .saturating_mul(2)
            .saturating_add(35 + MAX_PASSWORD_LEN);
        if full_key.len() > max {
            return Err(crate::RelayError::InvalidApiKey);
        }
        let (key_id, provided_secret) = full_key
            .strip_prefix(&self.key_prefix)
            .and_then(|s| s.strip_prefix('_'))
            .and_then(|s| s.rsplit_once('_'))
            .ok_or(crate::RelayError::InvalidApiKey)?;
        if provided_secret.is_empty() || provided_secret.len() > MAX_PASSWORD_LEN {
            return Err(crate::RelayError::InvalidApiKey);
        }
        let hash = {
            let keys = self.keys.read().await;
            let key = keys.get(key_id).ok_or(crate::RelayError::InvalidApiKey)?;
            key.check_active(OffsetDateTime::now_utc())?;
            key.hashed_secret.clone()
        };
        let secret = zeroize::Zeroizing::new(provided_secret.to_owned());
        if !run_hash(move || Ok(verify_secret(&secret, &hash))).await? {
            return Err(crate::RelayError::InvalidApiKey);
        }

        // Rotation or revocation may have happened during verification.
        let keys = self.keys.read().await;
        let key = keys.get(key_id).ok_or(crate::RelayError::InvalidApiKey)?;
        key.check_active(OffsetDateTime::now_utc())?;
        if !(key.networks.is_empty()
            || peer.is_some_and(|ip| key.networks.iter().any(|net| net.contains(&ip))))
            || !self.has_all_scopes(&key.scopes, required)
        {
            return Err(crate::RelayError::AuthorizationFailed(
                "API key policy denied".into(),
            ));
        }
        let slot = quota.map(|quota| quota.reserve(&key.budget)).transpose()?;
        Ok(PendingKeyUse {
            validation: ApiKeyValidation {
                key_id: key.id.clone(),
                user_id: key.user_id.clone(),
                scopes: key.scopes.clone(),
                name: key.name.clone(),
            },
            slot,
        })
    }

    /// Recheck status after any required audit write, then publish the
    /// charge and usage record without another cancellation point.
    pub(crate) async fn commit_use(
        &self,
        pending: PendingKeyUse,
    ) -> crate::Result<ApiKeyValidation> {
        let mut keys = self.keys.write().await;
        let key = keys
            .get_mut(&pending.validation.key_id)
            .ok_or(crate::RelayError::InvalidApiKey)?;
        let now = OffsetDateTime::now_utc();
        key.check_active(now)?;
        if let Some(slot) = pending.slot {
            slot.commit();
        }
        key.last_used = Some(now);
        key.usage_count = key.usage_count.saturating_add(1);
        Ok(pending.validation)
    }

    /// Check if key has required scope.
    ///
    /// `Admin` grants all scopes.  `ReadWrite` implies `ReadOnly`.
    pub fn has_scope(&self, scopes: &[ApiKeyScope], required: ApiKeyScope) -> bool {
        if scopes.contains(&ApiKeyScope::Admin) {
            return true;
        }
        if scopes.contains(&required) {
            return true;
        }
        // Hierarchical: ReadWrite grants ReadOnly access
        if required == ApiKeyScope::ReadOnly && scopes.contains(&ApiKeyScope::ReadWrite) {
            return true;
        }
        false
    }

    /// Check if key has all required scopes
    pub fn has_all_scopes(&self, scopes: &[ApiKeyScope], required: &[ApiKeyScope]) -> bool {
        required.iter().all(|req| self.has_scope(scopes, *req))
    }

    /// Revoke an API key
    pub async fn revoke_key(&self, key_id: &str) -> crate::Result<()> {
        let mut keys = self.keys.write().await;

        if let Some(key) = keys.get_mut(key_id) {
            key.revoked = true;
            Ok(())
        } else {
            Err(crate::RelayError::InvalidApiKey)
        }
    }

    /// Revoke all keys already issued to this user in a single update.
    /// Returns the number that were active. This also stops pending uses
    /// and rotations. Stop any separate provisioning work before offboarding
    /// a user, as this operation does not disable future issuance.
    pub async fn revoke_all_user_keys(&self, user_id: &str) -> u64 {
        let mut keys = self.keys.write().await;
        let now = OffsetDateTime::now_utc();
        let mut count = 0;
        for key in keys.values_mut().filter(|key| key.user_id == user_id) {
            if key.check_active(now).is_ok() {
                count += 1;
            }
            key.revoked = true;
        }
        count
    }

    /// Replace one active key atomically, preserving its restrictions and
    /// never extending an existing expiry. A rotation uses the same key slot.
    pub async fn rotate_key(&self, key_id: &str) -> crate::Result<ApiKeyCredentials> {
        let old = self
            .keys
            .read()
            .await
            .get(key_id)
            .cloned()
            .ok_or(crate::RelayError::InvalidApiKey)?;
        old.check_active(OffsetDateTime::now_utc())?;
        let (mut replacement, mut credentials) = self
            .prepare_key(
                &old.user_id,
                format!("{} (rotated)", old.name),
                old.scopes,
                self.default_ttl,
                old.metadata,
            )
            .await?;
        if let Some(deadline) = old.expires_at {
            let end = replacement.expires_at.unwrap_or(deadline).min(deadline);
            replacement.expires_at = Some(end);
            credentials.expires_at = Some(end);
        }
        replacement.rotation_parent = Some(key_id.to_owned());
        let mut keys = self.keys.write().await;
        let old = keys
            .get_mut(key_id)
            .ok_or(crate::RelayError::InvalidApiKey)?;
        let now = OffsetDateTime::now_utc();
        old.check_active(now)?;
        replacement.check_active(now)?;
        replacement.budget = old.budget.after_rotation();
        old.revoked = true;
        old.metadata.rotation_replaced_by = Some(replacement.id.clone());
        keys.insert(replacement.id.clone(), replacement);
        Ok(credentials)
    }

    /// List API keys for a user
    pub async fn list_user_keys(&self, user_id: &str) -> Vec<ApiKeyInfo> {
        let keys = self.keys.read().await;

        keys.values()
            .filter(|k| k.user_id == user_id)
            .map(|k| ApiKeyInfo {
                id: k.id.clone(),
                name: k.name.clone(),
                scopes: k.scopes.clone(),
                created_at: k.created_at,
                expires_at: k.expires_at,
                last_used: k.last_used,
                usage_count: k.usage_count,
                revoked: k.revoked,
                metadata: k.metadata.clone(),
            })
            .collect()
    }

    /// Get API key details
    pub async fn get_key(&self, key_id: &str) -> Option<ApiKeyInfo> {
        let keys = self.keys.read().await;

        keys.get(key_id).map(|k| ApiKeyInfo {
            id: k.id.clone(),
            name: k.name.clone(),
            scopes: k.scopes.clone(),
            created_at: k.created_at,
            expires_at: k.expires_at,
            last_used: k.last_used,
            usage_count: k.usage_count,
            revoked: k.revoked,
            metadata: k.metadata.clone(),
        })
    }

    /// Charge one quota slot for an active, issued key. This does not
    /// validate a secret. Use `authorize_key` to grant access.
    pub async fn check_rate_limit(
        &self,
        key_id: &str,
        quota: &RateLimitQuota,
    ) -> crate::Result<()> {
        let keys = self.keys.read().await;
        let key = keys.get(key_id).ok_or(crate::RelayError::InvalidApiKey)?;
        key.check_active(OffsetDateTime::now_utc())?;
        quota.reserve(&key.budget)?.commit();
        Ok(())
    }

    /// Remove expired and revoked keys together with their quota state.
    pub async fn cleanup_expired(&self) {
        let mut keys = self.keys.write().await;
        let now = OffsetDateTime::now_utc();
        keys.retain(|_, key| key.check_active(now).is_ok());
    }

    /// Get API key statistics
    pub async fn get_stats(&self) -> ApiKeyStats {
        let keys = self.keys.read().await;

        let now = OffsetDateTime::now_utc();
        let total = keys.len() as u64;
        let active = keys
            .values()
            .filter(|k| k.check_active(now).is_ok())
            .count() as u64;
        let revoked = keys.values().filter(|k| k.revoked).count() as u64;
        let expired = keys
            .values()
            .filter(|k| k.expires_at.is_some_and(|end| end <= now))
            .count() as u64;

        ApiKeyStats {
            total_keys: total,
            active_keys: active,
            revoked_keys: revoked,
            expired_keys: expired,
        }
    }
}

impl Default for ApiKeyManager {
    fn default() -> Self {
        Self::new()
    }
}

/// API key scope/permission
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiKeyScope {
    /// Read-only access
    ReadOnly,
    /// Read-write access
    ReadWrite,
    /// Relay operations
    Relay,
    /// Administrative operations
    Admin,
    /// Audit log access
    Audit,
    /// User management
    Users,
    /// Configuration management
    Config,
}

impl ApiKeyScope {
    /// Get human-readable description
    pub fn description(&self) -> &'static str {
        match self {
            ApiKeyScope::ReadOnly => "Read-only access to resources",
            ApiKeyScope::ReadWrite => "Read and write access to resources",
            ApiKeyScope::Relay => "Relay operations",
            ApiKeyScope::Admin => "Full administrative access",
            ApiKeyScope::Audit => "Access to audit logs",
            ApiKeyScope::Users => "User management",
            ApiKeyScope::Config => "Configuration management",
        }
    }
}

/// API key stored in the system
#[derive(Debug, Clone)]
struct ApiKey {
    id: String,
    user_id: String,
    name: String,
    scopes: Vec<ApiKeyScope>,
    hashed_secret: String,
    networks: Vec<IpNet>,
    created_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
    last_used: Option<OffsetDateTime>,
    usage_count: u64,
    budget: RequestBudget,
    revoked: bool,
    metadata: KeyMetadata,
    rotation_parent: Option<String>,
}

impl ApiKey {
    fn check_active(&self, now: OffsetDateTime) -> crate::Result<()> {
        if self.revoked {
            return Err(crate::RelayError::InvalidApiKey);
        }
        if self.expires_at.is_some_and(|expiry| expiry <= now) {
            return Err(crate::RelayError::ApiKeyExpired);
        }
        Ok(())
    }
}

/// API key metadata
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct KeyMetadata {
    /// Purpose of the key, as supplied by its owner.
    pub description: Option<String>,
    /// Optional permitted peer IP addresses or canonical CIDR networks.
    pub ip_restrictions: Vec<String>,
    /// Identifier of the replacement key after rotation.
    pub rotation_replaced_by: Option<String>,
    /// Application-specific labels associated with the key.
    pub custom_data: HashMap<String, String>,
}

/// API key credentials (returned once on creation)
#[derive(Clone)]
pub struct ApiKeyCredentials {
    /// Identifier for looking up, rotating or revoking this key.
    pub key_id: String,
    /// Secret component returned at creation. Keep it out of logs.
    pub key_secret: String,
    /// Namespace used to recognize this service's keys.
    pub prefix: String,
    /// Complete credential to present to the API. Store it securely.
    pub full_key: String,
    /// Permissions granted to the new key.
    pub scopes: Vec<ApiKeyScope>,
    /// UTC time of issuance.
    pub created_at: OffsetDateTime,
    /// Expiration deadline, or `None` for a non-expiring key.
    pub expires_at: Option<OffsetDateTime>,
}

impl std::fmt::Debug for ApiKeyCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiKeyCredentials")
            .field("scopes", &self.scopes)
            .finish_non_exhaustive()
    }
}

/// API key validation result
#[derive(Clone)]
pub struct ApiKeyValidation {
    /// Identifier of the key that was validated.
    pub key_id: String,
    /// Account that owns the validated key.
    pub user_id: String,
    /// Permissions to check before authorizing the requested action.
    pub scopes: Vec<ApiKeyScope>,
    /// Owner-supplied label for this key.
    pub name: String,
}

/// Administrative key information. May contain owner labels and network policy.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ApiKeyInfo {
    /// Stable key identifier for administrative operations.
    pub id: String,
    /// Owner-supplied label for this key.
    pub name: String,
    /// Permissions assigned at issuance.
    pub scopes: Vec<ApiKeyScope>,
    /// Time the key was issued.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Time the key stops being accepted, if a deadline is set.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// Most recent successful validation, if any.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_used: Option<OffsetDateTime>,
    /// Number of successful validations recorded.
    pub usage_count: u64,
    /// Whether the owner or an administrator has disabled this key.
    pub revoked: bool,
    /// Descriptive fields and rotation history.
    pub metadata: KeyMetadata,
}

/// Rate limit quota
#[derive(Debug, Clone)]
pub struct RateLimitQuota {
    /// Maximum requests accepted per key in one window.
    pub requests: u32,
    /// Positive duration over which requests are counted.
    pub window: Duration,
}

impl Default for RateLimitQuota {
    fn default() -> Self {
        Self {
            requests: 1000,
            window: Duration::hours(1),
        }
    }
}

impl RateLimitQuota {
    fn reserve(&self, budget: &RequestBudget) -> crate::Result<Reservation> {
        let width = std::time::Duration::try_from(self.window).map_err(|_| {
            crate::RelayError::ConfigError("Rate limit window must be positive".into())
        })?;
        budget.reserve(self.requests, width)
    }
}

pub(crate) struct PendingKeyUse {
    pub(crate) validation: ApiKeyValidation,
    slot: Option<Reservation>,
}

/// API key statistics
#[derive(Debug, Clone, Default)]
pub struct ApiKeyStats {
    /// Number of keys still held by the manager.
    pub total_keys: u64,
    /// Keys that are neither expired nor revoked.
    pub active_keys: u64,
    /// Keys explicitly disabled, including those since expired.
    pub revoked_keys: u64,
    /// Keys past their expiry time, including revoked keys.
    pub expired_keys: u64,
}

/// Generate a unique key ID
fn generate_key_id(prefix: &str) -> String {
    format!("{}_{}", prefix, uuid::Uuid::new_v4().simple())
}

/// Generate a secure random key secret
fn generate_key_secret() -> String {
    use rand::Rng;
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const LEN: usize = 48;

    let mut rng = rand::thread_rng();
    (0..LEN)
        .map(|_| CHARSET[rng.gen_range(0..CHARSET.len())] as char)
        .collect()
}

/// Only return credentials if their secret was successfully hashed.
fn hash_secret(secret: &str) -> crate::Result<String> {
    crate::auth::PasswordHasher.hash(secret)
}

/// Verify a secret against a stored hash in constant time.
///
/// Accepts:
///   * PHC strings (`$argon2id$...`) produced by [`hash_secret`],
///   * legacy unsalted SHA-256 hex digests (64 lowercase hex chars) — only
///     for backward compatibility with previously-stored keys; new writes
///     always go through Argon2id.
fn verify_secret(secret: &str, hash: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    use argon2::Argon2;

    // Modern PHC string path.
    if hash.starts_with("$argon2") {
        return PasswordHash::new(hash)
            .ok()
            .map(|parsed| {
                Argon2::default()
                    .verify_password(secret.as_bytes(), &parsed)
                    .is_ok()
            })
            .unwrap_or(false);
    }

    // Legacy unsalted-SHA path — constant-time compare to limit timing leakage.
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    let computed = format!("{:x}", hasher.finalize());
    if computed.len() != hash.len() {
        return false;
    }
    computed.as_bytes().ct_eq(hash.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn expire(manager: &ApiKeyManager, key_id: &str) {
        manager
            .keys
            .write()
            .await
            .get_mut(key_id)
            .unwrap()
            .expires_at = Some(OffsetDateTime::now_utc());
    }

    #[tokio::test]
    async fn key_use_waiting_on_audit_cannot_outlive_rotation_or_revocation() {
        let keys = ApiKeyManager::new();
        let first = keys
            .create_key("owner", "worker", vec![], None, None)
            .await
            .unwrap();
        let quota = RateLimitQuota {
            requests: 2,
            ..Default::default()
        };
        let peer = "192.0.2.11".parse().unwrap();
        keys.authorize_key(&first.full_key, peer, &[], &quota)
            .await
            .unwrap();
        let pending = keys
            .prepare_authorization(&first.full_key, peer, &[], &quota)
            .await
            .unwrap();
        assert!(matches!(
            keys.check_rate_limit(&first.key_id, &quota).await,
            Err(crate::RelayError::RateLimitExceeded(_))
        ));
        let next = keys.rotate_key(&first.key_id).await.unwrap();
        assert!(matches!(
            keys.commit_use(pending).await,
            Err(crate::RelayError::InvalidApiKey)
        ));
        assert_eq!(keys.get_key(&first.key_id).await.unwrap().usage_count, 1);

        // The committed charge transfers, the outstanding one does not.
        let reserve = || keys.prepare_authorization(&next.full_key, peer, &[], &quota);
        let pending = reserve().await.unwrap();
        assert!(matches!(
            keys.check_rate_limit(&next.key_id, &quota).await,
            Err(crate::RelayError::RateLimitExceeded(_))
        ));
        drop(pending);
        let pending = reserve().await.unwrap();
        keys.revoke_key(&next.key_id).await.unwrap();
        assert!(matches!(
            keys.commit_use(pending).await,
            Err(crate::RelayError::InvalidApiKey)
        ));
        let retired = keys.get_key(&next.key_id).await.unwrap();
        assert_eq!(retired.usage_count, 0);
        assert!(retired.last_used.is_none());
    }

    #[tokio::test]
    async fn a_key_that_expires_during_audit_cannot_finish_its_grant() {
        let keys = ApiKeyManager::new();
        let first = keys
            .create_key("owner", "worker", vec![], None, None)
            .await
            .unwrap();
        let peer = "192.0.2.12".parse().unwrap();
        let quota = RateLimitQuota::default();
        let pending = keys
            .prepare_authorization(&first.full_key, peer, &[], &quota)
            .await
            .unwrap();
        expire(&keys, &first.key_id).await;
        assert!(matches!(
            keys.commit_use(pending).await,
            Err(crate::RelayError::ApiKeyExpired)
        ));
        assert!(matches!(
            keys.check_rate_limit(&first.key_id, &quota).await,
            Err(crate::RelayError::ApiKeyExpired)
        ));
        assert_eq!(keys.get_key(&first.key_id).await.unwrap().usage_count, 0);
    }

    #[tokio::test]
    async fn test_api_key_creation() {
        let manager = ApiKeyManager::new();

        let credentials = manager
            .create_key(
                "user123",
                "Test Key",
                vec![ApiKeyScope::ReadOnly],
                None,
                None,
            )
            .await
            .unwrap();

        assert!(!credentials.key_id.is_empty());
        assert!(!credentials.key_secret.is_empty());
        assert!(credentials.full_key.starts_with("gptl_"));
        assert_eq!(credentials.scopes, vec![ApiKeyScope::ReadOnly]);
    }

    #[tokio::test]
    async fn test_api_key_validation() {
        let manager = ApiKeyManager::new();

        let credentials = manager
            .create_key(
                "user123",
                "Test Key",
                vec![ApiKeyScope::ReadWrite],
                None,
                None,
            )
            .await
            .unwrap();

        // Valid key
        let validation = manager.validate_key(&credentials.full_key).await.unwrap();
        assert_eq!(validation.user_id, "user123");
        assert_eq!(validation.scopes, vec![ApiKeyScope::ReadWrite]);

        // Invalid key
        let result = manager.validate_key("invalid_key").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_api_key_revocation() {
        let manager = ApiKeyManager::new();

        let credentials = manager
            .create_key(
                "user123",
                "Test Key",
                vec![ApiKeyScope::ReadOnly],
                None,
                None,
            )
            .await
            .unwrap();

        // Revoke key
        manager.revoke_key(&credentials.key_id).await.unwrap();

        // Should be invalid now
        let result = manager.validate_key(&credentials.full_key).await;
        assert!(result.is_err());
    }

    #[test]
    fn test_scope_checking() {
        let manager = ApiKeyManager::new();

        let scopes = vec![ApiKeyScope::ReadWrite];

        assert!(manager.has_scope(&scopes, ApiKeyScope::ReadOnly));
        assert!(manager.has_scope(&scopes, ApiKeyScope::ReadWrite));
        assert!(!manager.has_scope(&scopes, ApiKeyScope::Admin));

        // Admin scope grants all permissions
        let admin_scopes = vec![ApiKeyScope::Admin];
        assert!(manager.has_scope(&admin_scopes, ApiKeyScope::ReadOnly));
        assert!(manager.has_scope(&admin_scopes, ApiKeyScope::Config));
    }

    #[tokio::test]
    async fn restricted_keys_require_an_allowed_peer_and_all_scopes_before_use() {
        let manager = ApiKeyManager::new().with_max_keys_per_user(1);
        let restrictions = |rule: &str| KeyMetadata {
            ip_restrictions: vec![rule.to_owned()],
            ..Default::default()
        };
        for invalid in ["not an IP", "192.0.2.1/24"] {
            let result = manager
                .create_key(
                    "owner",
                    "invalid",
                    vec![],
                    None,
                    Some(restrictions(invalid)),
                )
                .await;
            assert!(matches!(result, Err(crate::RelayError::ConfigError(_))));
        }
        let creds = manager
            .create_key(
                "owner",
                "service",
                vec![ApiKeyScope::ReadWrite],
                Some(Duration::hours(1)),
                Some(restrictions("192.0.2.0/24")),
            )
            .await
            .unwrap();
        let secret = &creds.full_key;
        assert!(!format!("{creds:?}").contains(&creds.key_secret));
        let allowed = "::ffff:192.0.2.3".parse().unwrap();
        let other = "192.0.3.3".parse().unwrap();
        let read = &[ApiKeyScope::ReadOnly, ApiKeyScope::ReadWrite];
        let quota = RateLimitQuota {
            requests: 1,
            window: Duration::hours(1),
        };
        assert!(manager.validate_key(secret).await.is_err());
        assert!(manager
            .authorize_key(secret, other, read, &quota)
            .await
            .is_err());
        assert!(manager
            .authorize_key(secret, allowed, &[ApiKeyScope::Admin], &quota)
            .await
            .is_err());
        assert_eq!(manager.get_key(&creds.key_id).await.unwrap().usage_count, 0);

        let (first, second) = tokio::join!(
            manager.authorize_key(secret, allowed, read, &quota),
            manager.authorize_key(secret, allowed, read, &quota)
        );
        assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
        assert!(matches!(
            first.err().or_else(|| second.err()),
            Some(crate::RelayError::RateLimitExceeded(_))
        ));
        assert_eq!(manager.get_key(&creds.key_id).await.unwrap().usage_count, 1);
        let replacement = manager.rotate_key(&creds.key_id).await.unwrap();
        assert_eq!(replacement.expires_at, creds.expires_at);
        assert!(manager.validate_key(&replacement.full_key).await.is_err());
        assert!(matches!(
            manager
                .authorize_key(&replacement.full_key, allowed, read, &quota)
                .await,
            Err(crate::RelayError::RateLimitExceeded(_))
        ));
        assert!(matches!(
            manager.authorize_key(secret, allowed, read, &quota).await,
            Err(crate::RelayError::InvalidApiKey)
        ));
    }

    #[tokio::test]
    async fn competing_creations_and_rotations_publish_only_one_active_key() {
        let manager = ApiKeyManager::new().with_max_keys_per_user(1);
        let create = || manager.create_key("alice", "test", vec![], None, None);
        let (first, second) = tokio::join!(create(), create());
        assert_ne!(first.is_ok(), second.is_ok());
        let key = first.or(second).unwrap();
        let (left, right) = tokio::join!(
            manager.rotate_key(&key.key_id),
            manager.rotate_key(&key.key_id)
        );
        assert_ne!(left.is_ok(), right.is_ok());
        let replacement = left.or(right).unwrap();
        assert_eq!(manager.get_stats().await.active_keys, 1);
        assert!(manager.validate_key(&key.full_key).await.is_err());
        manager.validate_key(&replacement.full_key).await.unwrap();
    }

    #[tokio::test]
    async fn test_key_rotation() {
        let manager = ApiKeyManager::new();

        let credentials = manager
            .create_key(
                "user123",
                "Test Key",
                vec![ApiKeyScope::ReadOnly],
                None,
                None,
            )
            .await
            .unwrap();

        // Rotate key
        let new_credentials = manager.rotate_key(&credentials.key_id).await.unwrap();

        // Old key should be revoked
        assert!(manager.validate_key(&credentials.full_key).await.is_err());

        // New key should work
        let validation = manager
            .validate_key(&new_credentials.full_key)
            .await
            .unwrap();
        assert_eq!(validation.user_id, "user123");
    }

    #[tokio::test]
    async fn test_max_keys_per_user() {
        let manager = ApiKeyManager::new().with_max_keys_per_user(2);

        // Create 2 keys (should succeed)
        manager
            .create_key("user123", "Key 1", vec![], None, None)
            .await
            .unwrap();
        manager
            .create_key("user123", "Key 2", vec![], None, None)
            .await
            .unwrap();

        // 3rd key should fail
        let result = manager
            .create_key("user123", "Key 3", vec![], None, None)
            .await;
        assert!(result.is_err());
    }

    #[test]
    fn test_key_generation() {
        let id = generate_key_id("gptl");
        assert!(id.starts_with("gptl_"));
        assert_eq!(id.len(), 4 + 1 + 32); // "gptl"(4) + "_"(1) + uuid-simple(32)

        let secret = generate_key_secret();
        assert_eq!(secret.len(), 48);
        assert!(secret.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[tokio::test]
    async fn key_expiry_and_quota_boundaries_return_errors_without_partial_state() {
        let manager = ApiKeyManager::new().with_default_ttl(i64::MAX);
        assert!(matches!(
            manager.create_key("user", "test", vec![], None, None).await,
            Err(crate::RelayError::ConfigError(_))
        ));
        assert!(manager.list_user_keys("user").await.is_empty());
        let issued = manager
            .create_key("user", "valid", vec![], Some(Duration::hours(1)), None)
            .await
            .unwrap();
        let mut quota = RateLimitQuota {
            requests: 1,
            window: Duration::ZERO,
        };
        assert!(matches!(
            manager.check_rate_limit(&issued.key_id, &quota).await,
            Err(crate::RelayError::ConfigError(_))
        ));
        quota.window = Duration::MAX;
        manager
            .check_rate_limit(&issued.key_id, &quota)
            .await
            .unwrap();
        assert!(matches!(
            manager.check_rate_limit(&issued.key_id, &quota).await,
            Err(crate::RelayError::RateLimitExceeded(_))
        ));
    }

    #[tokio::test]
    async fn test_key_expiration() {
        let manager = ApiKeyManager::new();

        let credentials = manager
            .create_key(
                "user123",
                "Test Key",
                vec![ApiKeyScope::ReadOnly],
                None,
                None,
            )
            .await
            .unwrap();
        expire(&manager, &credentials.key_id).await;
        let result = manager.validate_key(&credentials.full_key).await;
        assert!(matches!(result, Err(crate::RelayError::ApiKeyExpired)));
        assert!(matches!(
            manager.rotate_key(&credentials.key_id).await,
            Err(crate::RelayError::ApiKeyExpired)
        ));
    }

    #[tokio::test]
    async fn test_list_user_keys() {
        let manager = ApiKeyManager::new();

        manager
            .create_key("user123", "Key 1", vec![], None, None)
            .await
            .unwrap();
        manager
            .create_key("user123", "Key 2", vec![], None, None)
            .await
            .unwrap();
        manager
            .create_key("user456", "Key 3", vec![], None, None)
            .await
            .unwrap();

        let keys = manager.list_user_keys("user123").await;
        assert_eq!(keys.len(), 2);

        let keys = manager.list_user_keys("user456").await;
        assert_eq!(keys.len(), 1);
    }

    #[tokio::test]
    async fn test_rate_limiting() {
        let manager = ApiKeyManager::new();

        let credentials = manager
            .create_key("user123", "Test Key", vec![], None, None)
            .await
            .unwrap();

        let quota = RateLimitQuota {
            requests: 2,
            window: Duration::seconds(10),
        };

        // First 2 requests should succeed
        assert!(manager
            .check_rate_limit(&credentials.key_id, &quota)
            .await
            .is_ok());
        assert!(manager
            .check_rate_limit(&credentials.key_id, &quota)
            .await
            .is_ok());

        // 3rd request should fail
        let result = manager.check_rate_limit(&credentials.key_id, &quota).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_cleanup_expired() {
        let manager = ApiKeyManager::new();

        let expired = manager
            .create_key("user123", "Expired Key", vec![], None, None)
            .await
            .unwrap();
        expire(&manager, &expired.key_id).await;

        // Create valid key
        manager
            .create_key("user123", "Valid Key", vec![], None, None)
            .await
            .unwrap();

        manager.cleanup_expired().await;

        let keys = manager.list_user_keys("user123").await;
        // Only valid key should remain
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "Valid Key");
    }

    #[tokio::test]
    async fn test_api_key_stats() {
        let manager = ApiKeyManager::new();

        manager
            .create_key("user1", "Key 1", vec![], None, None)
            .await
            .unwrap();
        let creds = manager
            .create_key("user2", "Key 2", vec![], None, None)
            .await
            .unwrap();

        manager.revoke_key(&creds.key_id).await.unwrap();

        let stats = manager.get_stats().await;
        assert_eq!(stats.total_keys, 2);
        assert_eq!(stats.active_keys, 1);
        assert_eq!(stats.revoked_keys, 1);
    }

    #[tokio::test]
    async fn test_scope_descriptions() {
        assert!(!ApiKeyScope::ReadOnly.description().is_empty());
        assert!(!ApiKeyScope::Admin.description().is_empty());
    }

    #[tokio::test]
    async fn test_has_all_scopes() {
        let manager = ApiKeyManager::new();

        let scopes = vec![ApiKeyScope::ReadWrite, ApiKeyScope::Audit];
        let required = vec![ApiKeyScope::ReadWrite, ApiKeyScope::Audit];

        assert!(manager.has_all_scopes(&scopes, &required));

        let required_missing = vec![ApiKeyScope::ReadWrite, ApiKeyScope::Admin];
        assert!(!manager.has_all_scopes(&scopes, &required_missing));
    }

    #[test]
    fn test_hash_secret_uses_random_salt() {
        // Argon2id derives a fresh random salt for every call, so the SAME
        // input must produce DIFFERENT PHC strings.  The previous unsalted-SHA
        // implementation made the same secret hash to the same value — which
        // is exactly the property that makes precomputed table attacks work.
        let secret = "test_secret";
        let h1 = hash_secret(secret).unwrap();
        let h2 = hash_secret(secret).unwrap();
        assert!(
            h1.starts_with("$argon2"),
            "hash must be a PHC string, got {:?}",
            h1
        );
        assert_ne!(h1, h2, "Argon2id must use a fresh random salt per call");
    }

    #[test]
    fn test_verify_secret_round_trip() {
        let secret = "test_secret";
        let hash = hash_secret(secret).unwrap();
        assert!(verify_secret(secret, &hash));
        assert!(!verify_secret("wrong_secret", &hash));
    }

    #[test]
    fn test_verify_secret_accepts_legacy_sha256() {
        // For migration: legacy unsalted-SHA hex digests must still verify
        // until their owners rotate, but new writes always use Argon2id.
        let secret = "legacy_secret";
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(secret.as_bytes());
        let legacy_hex = format!("{:x}", h.finalize());
        assert!(
            verify_secret(secret, &legacy_hex),
            "verifier must accept legacy SHA-256 hex digests for backward compat"
        );
        assert!(!verify_secret("wrong", &legacy_hex));
    }
}
