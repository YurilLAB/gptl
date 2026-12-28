//! WebAuthn/FIDO2 Hardware Token Support
//!
//! Implements passwordless authentication using FIDO2/WebAuthn:
//! - Hardware security keys (YubiKey, Titan, etc.)
//! - Platform authenticators (Windows Hello, Touch ID, Face ID)
//! - Passkeys (synced credentials)
//! - Attestation verification
//! - Counter-based replay protection
//!
//! Based on W3C WebAuthn Level 2 specification and FIDO2 CTAP2 protocol.
//!
//! # Feature Flag
//! This module requires the `webauthn` feature to be enabled.
//! On platforms without OpenSSL (e.g., Windows without Perl), enable it with:
//! `cargo build --features webauthn`

#[cfg(feature = "webauthn")]
mod inner {
    private_debug!(
        RegistrationChallenge,
        AuthChallenge,
        RegistrationResult,
        AuthenticationResult,
        CredentialInfo
    );
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde::{Deserialize, Serialize};
    use std::collections::HashMap;
    use std::sync::Arc;
    use time::OffsetDateTime;
    use tokio::sync::RwLock;
    use tokio::time::{Duration, Instant};
    use webauthn_rs::prelude::*;

    struct PendingChallenge<T> {
        user_id: String,
        state: T,
        expires_at: Instant,
    }

    type PendingChallenges<T> = Arc<RwLock<HashMap<String, PendingChallenge<T>>>>;

    async fn remember<T>(
        challenges: &PendingChallenges<T>,
        user_id: &str,
        state: T,
        ttl: Duration,
    ) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let mut pending = challenges.write().await;
        let now = Instant::now();
        pending.retain(|_, challenge| challenge.expires_at > now);
        pending.insert(
            id.clone(),
            PendingChallenge {
                user_id: user_id.to_owned(),
                state,
                expires_at: now + ttl,
            },
        );
        id
    }

    async fn consume<T>(
        challenges: &PendingChallenges<T>,
        user_id: &str,
        challenge_id: &str,
    ) -> crate::Result<T> {
        challenges
            .write()
            .await
            .remove(challenge_id)
            .filter(|c| c.user_id == user_id && c.expires_at > Instant::now())
            .map(|c| c.state)
            .ok_or_else(|| {
                crate::RelayError::AuthenticationFailed(
                    "Invalid or expired WebAuthn challenge".into(),
                )
            })
    }

    /// WebAuthn manager for FIDO2 authentication
    #[derive(Clone)]
    pub struct WebAuthnManager {
        /// WebAuthn instance
        webauthn: Arc<Webauthn>,
        /// Stored credentials per user
        credentials: Arc<RwLock<HashMap<String, Vec<StoredCredential>>>>,
        /// Active registration challenges
        registration_challenges: PendingChallenges<PasskeyRegistration>,
        /// Active authentication challenges
        auth_challenges: PendingChallenges<PasskeyAuthentication>,
        /// Challenge timeout
        challenge_timeout: Duration,
    }

    impl WebAuthnManager {
        /// Create new WebAuthn manager
        ///
        /// # Arguments
        /// * `rp_name` - Relying Party name (e.g., "GPTL Secure Relay")
        /// * `rp_id` - Relying Party ID (domain, e.g., "relay.gptl.local")
        /// * `origin` - Origin URL (e.g., `https://relay.gptl.local`)
        pub fn new(
            rp_name: impl Into<String>,
            rp_id: impl Into<String>,
            origin: impl Into<String>,
        ) -> crate::Result<Self> {
            let rp_name = rp_name.into();
            let rp_id_str = rp_id.into();
            let origin_str = origin.into();

            let origin_url = Url::parse(&origin_str).map_err(|e| {
                crate::RelayError::ConfigError(format!("Invalid origin URL: {}", e))
            })?;

            let rp_origin = origin_url.clone();
            let builder = WebauthnBuilder::new(&rp_id_str, &rp_origin).map_err(|e| {
                crate::RelayError::ConfigError(format!("WebAuthn builder error: {}", e))
            })?;

            let builder = builder.rp_name(&rp_name);

            let webauthn = builder.build().map_err(|e| {
                crate::RelayError::ConfigError(format!("WebAuthn build error: {}", e))
            })?;

            Ok(Self {
                webauthn: Arc::new(webauthn),
                credentials: Arc::new(RwLock::new(HashMap::new())),
                registration_challenges: Arc::new(RwLock::new(HashMap::new())),
                auth_challenges: Arc::new(RwLock::new(HashMap::new())),
                challenge_timeout: Duration::from_secs(300),
            })
        }

        /// Start credential registration (returns challenge for client)
        pub async fn start_registration(
            &self,
            user_id: &str,
            username: &str,
            display_name: &str,
        ) -> crate::Result<RegistrationChallenge> {
            // An authenticator that is registered already must not register again.
            let existing_creds = {
                let creds = self.credentials.read().await;
                creds
                    .get(user_id)
                    .map(|v| v.iter().map(|c| c.passkey.cred_id().clone()).collect())
                    .unwrap_or_default()
            };

            let user_unique_id = Uuid::parse_str(user_id).unwrap_or_else(|_| Uuid::new_v4());

            let (ccr, reg_state) = self
                .webauthn
                .start_passkey_registration(
                    user_unique_id,
                    username,
                    display_name,
                    Some(existing_creds),
                )
                .map_err(|e| {
                    crate::RelayError::Internal(format!("Registration start failed: {}", e))
                })?;

            let challenge_id = remember(
                &self.registration_challenges,
                user_id,
                reg_state,
                self.challenge_timeout,
            )
            .await;

            Ok(RegistrationChallenge {
                challenge_id,
                public_key: ccr,
            })
        }

        /// Complete credential registration
        pub async fn finish_registration(
            &self,
            user_id: &str,
            challenge_id: &str,
            credential: RegisterPublicKeyCredential,
        ) -> crate::Result<RegistrationResult> {
            let reg_state = consume(&self.registration_challenges, user_id, challenge_id).await?;

            let passkey = self
                .webauthn
                .finish_passkey_registration(&credential, &reg_state)
                .map_err(|e| {
                    crate::RelayError::AuthenticationFailed(format!(
                        "Registration verification failed: {}",
                        e
                    ))
                })?;

            let stored = StoredCredential {
                credential_id: STANDARD.encode(passkey.cred_id()),
                passkey: passkey.clone(),
                created_at: OffsetDateTime::now_utc(),
                last_used: None,
                counter: 0,
                name: None,
            };

            let mut creds = self.credentials.write().await;
            if creds
                .values()
                .flatten()
                .any(|c| c.credential_id == stored.credential_id)
            {
                return Err(crate::RelayError::AuthenticationFailed(
                    "This credential is already registered".into(),
                ));
            }
            creds
                .entry(user_id.to_string())
                .or_default()
                .push(stored.clone());

            Ok(RegistrationResult {
                credential_id: stored.credential_id,
                created_at: stored.created_at,
            })
        }

        /// Start authentication (returns challenge for client)
        pub async fn start_authentication(&self, user_id: &str) -> crate::Result<AuthChallenge> {
            let user_creds: Vec<Passkey> = {
                let creds = self.credentials.read().await;
                creds
                    .get(user_id)
                    .map(|v| v.iter().map(|c| c.passkey.clone()).collect())
                    .ok_or_else(|| {
                        crate::RelayError::AuthenticationFailed(
                            "No credentials registered for user".to_string(),
                        )
                    })?
            };

            let (rcr, auth_state) = self
                .webauthn
                .start_passkey_authentication(&user_creds)
                .map_err(|e| {
                    crate::RelayError::Internal(format!("Authentication start failed: {}", e))
                })?;

            let challenge_id = remember(
                &self.auth_challenges,
                user_id,
                auth_state,
                self.challenge_timeout,
            )
            .await;

            Ok(AuthChallenge {
                challenge_id,
                public_key: rcr,
            })
        }

        /// Complete authentication
        pub async fn finish_authentication(
            &self,
            user_id: &str,
            challenge_id: &str,
            credential: PublicKeyCredential,
        ) -> crate::Result<AuthenticationResult> {
            let auth_state = consume(&self.auth_challenges, user_id, challenge_id).await?;

            let auth_result = self
                .webauthn
                .finish_passkey_authentication(&credential, &auth_state)
                .map_err(|e| {
                    crate::RelayError::AuthenticationFailed(format!(
                        "Authentication verification failed: {}",
                        e
                    ))
                })?;

            if !auth_result.user_verified() {
                return Err(crate::RelayError::AuthenticationFailed(
                    "Passkey user verification is required".into(),
                ));
            }
            let mut creds = self.credentials.write().await;
            if let Some(user_creds) = creds.get_mut(user_id) {
                for stored in user_creds.iter_mut() {
                    // Keeps the counter that the next login is checked against.
                    if stored.passkey.update_credential(&auth_result).is_some() {
                        stored.counter = auth_result.counter();
                        stored.last_used = Some(OffsetDateTime::now_utc());

                        return Ok(AuthenticationResult {
                            credential_id: stored.credential_id.clone(),
                            counter: stored.counter,
                            user_verified: auth_result.user_verified(),
                        });
                    }
                }
            }

            Err(crate::RelayError::AuthenticationFailed(
                "Credential not found after verification".to_string(),
            ))
        }

        /// List user's registered credentials
        pub async fn list_credentials(&self, user_id: &str) -> Vec<CredentialInfo> {
            let creds = self.credentials.read().await;
            creds
                .get(user_id)
                .map(|v| {
                    v.iter()
                        .map(|c| CredentialInfo {
                            credential_id: c.credential_id.clone(),
                            created_at: c.created_at,
                            last_used: c.last_used,
                            counter: c.counter,
                            name: c.name.clone(),
                        })
                        .collect()
                })
                .unwrap_or_default()
        }

        /// Remove a credential
        pub async fn remove_credential(
            &self,
            user_id: &str,
            credential_id: &str,
        ) -> crate::Result<()> {
            let mut creds = self.credentials.write().await;

            if let Some(user_creds) = creds.get_mut(user_id) {
                let original_len = user_creds.len();
                user_creds.retain(|c| c.credential_id != credential_id);

                if user_creds.len() < original_len {
                    return Ok(());
                }
            }

            Err(crate::RelayError::AuthenticationFailed(
                "Credential not found".to_string(),
            ))
        }

        /// Update credential name
        pub async fn update_credential_name(
            &self,
            user_id: &str,
            credential_id: &str,
            name: String,
        ) -> crate::Result<()> {
            let mut creds = self.credentials.write().await;

            if let Some(user_creds) = creds.get_mut(user_id) {
                for stored in user_creds.iter_mut() {
                    if stored.credential_id == credential_id {
                        stored.name = Some(name);
                        return Ok(());
                    }
                }
            }

            Err(crate::RelayError::AuthenticationFailed(
                "Credential not found".to_string(),
            ))
        }

        /// Cleanup expired challenges
        pub async fn cleanup_expired_challenges(&self) {
            let now = Instant::now();
            self.registration_challenges
                .write()
                .await
                .retain(|_, c| c.expires_at > now);
            self.auth_challenges
                .write()
                .await
                .retain(|_, c| c.expires_at > now);
        }
    }

    impl std::fmt::Debug for WebAuthnManager {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WebAuthnManager")
                .field(
                    "credentials_count",
                    &self.credentials.try_read().map(|c| c.len()).unwrap_or(0),
                )
                .finish()
        }
    }

    /// Stored credential (internal)
    #[derive(Debug, Clone)]
    struct StoredCredential {
        credential_id: String,
        passkey: Passkey,
        created_at: OffsetDateTime,
        last_used: Option<OffsetDateTime>,
        counter: u32,
        name: Option<String>,
    }

    /// Registration challenge returned to client
    #[derive(Clone, Serialize, Deserialize)]
    pub struct RegistrationChallenge {
        /// Identifier that binds the response to the pending challenge.
        pub challenge_id: String,
        /// WebAuthn options for the browser's credential operation.
        pub public_key: CreationChallengeResponse,
    }

    /// Authentication challenge returned to client
    #[derive(Clone, Serialize, Deserialize)]
    pub struct AuthChallenge {
        /// Identifier that binds the response to the pending challenge.
        pub challenge_id: String,
        /// WebAuthn options for the browser's credential operation.
        pub public_key: RequestChallengeResponse,
    }

    /// Registration result
    #[derive(Clone, Serialize, Deserialize)]
    pub struct RegistrationResult {
        /// Base64 identifier of the registered credential.
        pub credential_id: String,
        /// Time when the credential was registered.
        #[serde(with = "time::serde::rfc3339")]
        pub created_at: OffsetDateTime,
    }

    /// Authentication result
    #[derive(Clone, Serialize, Deserialize)]
    pub struct AuthenticationResult {
        /// Base64 identifier of the registered credential.
        pub credential_id: String,
        /// Authenticator signature counter recorded for this credential.
        pub counter: u32,
        /// Whether the authenticator verified the user locally.
        pub user_verified: bool,
    }

    /// Credential information
    #[derive(Clone, Serialize, Deserialize)]
    pub struct CredentialInfo {
        /// Base64 identifier of the registered credential.
        pub credential_id: String,
        /// Time when the credential was registered.
        #[serde(with = "time::serde::rfc3339")]
        pub created_at: OffsetDateTime,
        /// Most recent successful use, if any.
        #[serde(default, with = "time::serde::rfc3339::option")]
        pub last_used: Option<OffsetDateTime>,
        /// Authenticator signature counter recorded for this credential.
        pub counter: u32,
        /// Optional user-assigned label for this credential.
        pub name: Option<String>,
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const USER: &str = "6f1c1b5e-0f0b-4c1e-9d43-1a2b3c4d5e6f";
        const CREDENTIAL_ID: &str = "Z3B0bC10ZXN0LWNyZWRlbnRpYWw";

        async fn manager_with_a_passkey() -> WebAuthnManager {
            manager_with_key(
                "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
                "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
            )
            .await
        }

        async fn manager_with_key(x: &str, y: &str) -> WebAuthnManager {
            let manager = WebAuthnManager::new("Test", "localhost", "http://localhost").unwrap();
            let passkey = serde_json::json!({ "cred": {
                "cred_id": CREDENTIAL_ID,
                "cred": { "type_": "ES256", "key": { "EC_EC2": {
                    "curve": "SECP256R1",
                    "x": x,
                    "y": y,
                }}},
                "counter": 0,
                "transports": null,
                "user_verified": true,
                "backup_eligible": false,
                "backup_state": false,
                "registration_policy": "required",
                "extensions": {},
                "attestation": { "data": "None", "metadata": "None" },
                "attestation_format": "none",
            }});
            let stored = StoredCredential {
                credential_id: CREDENTIAL_ID.to_string(),
                passkey: serde_json::from_value(passkey).unwrap(),
                created_at: OffsetDateTime::now_utc(),
                last_used: None,
                counter: 0,
                name: None,
            };
            let mut credentials = manager.credentials.write().await;
            credentials.insert(USER.to_string(), vec![stored]);
            drop(credentials);
            manager
        }

        // A test-only localhost authenticator. Only its freshly generated
        // public key is installed in the in-memory registration fixture.
        fn assertion(
            key: &ring::signature::EcdsaKeyPair,
            request: &AuthChallenge,
            counter: u32,
        ) -> PublicKeyCredential {
            use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
            use ring::digest::{digest, SHA256};
            let options = serde_json::to_value(&request.public_key).unwrap();
            let data = serde_json::to_vec(&serde_json::json!({
                "type": "webauthn.get",
                "challenge": options["publicKey"]["challenge"],
                "origin": "http://localhost",
                "crossOrigin": false
            }))
            .unwrap();
            let mut authenticator = digest(&SHA256, b"localhost").as_ref().to_vec();
            authenticator.push(0x05); // User present and verified.
            authenticator.extend_from_slice(&counter.to_be_bytes());
            let mut message = authenticator.clone();
            message.extend_from_slice(digest(&SHA256, &data).as_ref());
            let signature = key
                .sign(&ring::rand::SystemRandom::new(), &message)
                .unwrap();
            serde_json::from_value(serde_json::json!({
                "id": CREDENTIAL_ID,
                "rawId": CREDENTIAL_ID,
                "type": "public-key",
                "response": {
                    "authenticatorData": B64.encode(authenticator),
                    "clientDataJSON": B64.encode(data),
                    "signature": B64.encode(signature.as_ref()),
                    "userHandle": null
                },
                "extensions": {}
            }))
            .unwrap()
        }

        #[tokio::test(start_paused = true)]
        async fn a_verified_passkey_finishes_only_the_matching_login() {
            use crate::auth::{MfaAuthenticator, MfaConfig, PasswordHasher, TotpManager};
            use crate::rate_limit::RateLimitConfig;
            use crate::{AuthRateLimiter, RelayConfig, RelayError, RelayServer};
            use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
            use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

            let rng = ring::rand::SystemRandom::new();
            let algorithm = &ECDSA_P256_SHA256_ASN1_SIGNING;
            let bytes = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).unwrap();
            let key = EcdsaKeyPair::from_pkcs8(algorithm, bytes.as_ref(), &rng).unwrap();
            let public = key.public_key().as_ref();
            let manager =
                manager_with_key(&B64.encode(&public[1..33]), &B64.encode(&public[33..])).await;
            let auth = MfaAuthenticator::new(PasswordHasher, TotpManager::default())
                .with_webauthn(manager.clone());
            let password = "fixture-only";
            auth.configure_user(
                USER,
                MfaConfig {
                    password_hash: PasswordHasher.hash(password).unwrap(),
                    totp_enabled: false,
                    totp_secret: String::new(),
                    webauthn_enabled: true,
                    webauthn_credentials: vec![CREDENTIAL_ID.into()],
                    client_cert_required: false,
                    allowed_client_certs: Vec::new(),
                },
            )
            .await
            .unwrap();
            let limiter = Arc::new(AuthRateLimiter::with_config(RateLimitConfig {
                max_requests_per_ip: 1,
                max_requests_per_account: 1,
                backoff_threshold: 1,
                account_lockout_threshold: 2,
                ..Default::default()
            }));
            let auth = Arc::new(auth);
            let other_relay = RelayServer::new(RelayConfig::default()).with_auth(auth.clone());
            let policy = Arc::new(crate::IpAllowlist::new());
            let server = RelayServer::new(RelayConfig::default())
                .with_auth(auth)
                .with_ip_allowlist(policy.clone())
                .with_rate_limiter(limiter.clone());
            let ip = "192.0.2.1".parse().unwrap();
            let challenge = server
                .begin_passkey_login(USER, password, None, ip, Some("device"))
                .await
                .unwrap();
            let finish = || {
                server.finish_passkey_login(
                    USER,
                    &challenge.challenge_id,
                    assertion(&key, &challenge, 1),
                    ip,
                    Some("device".into()),
                )
            };
            // Sharing an account provider must not transfer a login attempt.
            let elsewhere = other_relay
                .finish_passkey_login(
                    USER,
                    &challenge.challenge_id,
                    assertion(&key, &challenge, 1),
                    ip,
                    Some("device".into()),
                )
                .await;
            assert!(matches!(
                elsewhere,
                Err(RelayError::AuthenticationFailed(_))
            ));
            limiter.record_failure(ip, "another account").await;
            assert!(matches!(
                finish().await,
                Err(RelayError::RateLimitExceeded(2))
            ));
            tokio::time::advance(Duration::from_secs(2)).await;
            let other_ip = "192.0.2.2".parse().unwrap();
            limiter.record_failure(other_ip, USER).await;
            limiter.record_failure(other_ip, USER).await;
            assert!(matches!(finish().await, Err(RelayError::AccountLocked(_))));
            limiter.unlock_account(USER).await.unwrap();
            assert_eq!(manager.list_credentials(USER).await[0].counter, 0);

            let (a, b) = tokio::join!(finish(), finish());
            let session = match (a, b) {
                (Ok(session), Err(RelayError::RateLimitExceeded(_)))
                | (Err(RelayError::RateLimitExceeded(_)), Ok(session)) => session,
                _ => panic!("one bound assertion should complete"),
            };
            assert!(!session.access_token.is_empty());
            assert_eq!(manager.list_credentials(USER).await[0].counter, 1);
            // The challenge and assertion constitute one attempt. A second
            // attempt (including a stale assertion) still needs a fresh budget.
            assert!(matches!(
                finish().await,
                Err(RelayError::RateLimitExceeded(_))
            ));
            tokio::time::advance(Duration::from_secs(60)).await;
            assert!(matches!(
                finish().await,
                Err(RelayError::AuthenticationFailed(_))
            ));
            tokio::time::advance(Duration::from_secs(60)).await;

            let other = server
                .begin_passkey_login(USER, password, None, ip, Some("device"))
                .await
                .unwrap();
            let result = server
                .finish_passkey_login(
                    USER,
                    &other.challenge_id,
                    assertion(&key, &other, 2),
                    ip,
                    Some("other".into()),
                )
                .await;
            assert!(matches!(result, Err(RelayError::RateLimitExceeded(_))));
            policy.block_ip(ip, "test", None).await.unwrap();
            let denied = server
                .finish_passkey_login(
                    USER,
                    &other.challenge_id,
                    assertion(&key, &other, 2),
                    ip,
                    Some("device".into()),
                )
                .await;
            assert!(matches!(denied, Err(RelayError::IpBlocked(_))));
            assert_eq!(manager.list_credentials(USER).await[0].counter, 1);
        }

        #[tokio::test(start_paused = true)]
        async fn challenges_are_account_bound_expiring_and_single_use() {
            let pending: PendingChallenges<u8> = Arc::default();
            let id = remember(&pending, USER, 1, Duration::from_secs(60)).await;
            assert!(consume(&pending, "unrelated", &id).await.is_err());
            assert!(consume(&pending, USER, &id).await.is_err());
            let expired = remember(&pending, USER, 2, Duration::from_secs(60)).await;
            tokio::time::advance(Duration::from_secs(60)).await;
            assert!(consume(&pending, USER, &expired).await.is_err());
            let fresh = remember(&pending, USER, 3, Duration::from_secs(60)).await;
            tokio::time::advance(Duration::from_millis(59_999)).await;
            assert_eq!(consume(&pending, USER, &fresh).await.unwrap(), 3);
            assert!(consume(&pending, USER, &fresh).await.is_err());
        }

        #[tokio::test]
        async fn registration_excludes_known_credentials() {
            let manager = manager_with_a_passkey().await;
            let challenge = manager.start_registration(USER, "a", "A").await.unwrap();
            let request = serde_json::to_value(challenge.public_key).unwrap();
            let excluded = &request["publicKey"]["excludeCredentials"];
            assert_eq!(excluded.as_array().unwrap().len(), 1);
            assert_eq!(excluded[0]["id"], CREDENTIAL_ID);
        }

        #[tokio::test]
        async fn login_asks_for_the_registered_credential() {
            let manager = manager_with_a_passkey().await;
            let challenge = manager.start_authentication(USER).await.unwrap();
            let request = serde_json::to_value(challenge.public_key).unwrap();
            let allowed = &request["publicKey"]["allowCredentials"];
            assert_eq!(allowed.as_array().unwrap().len(), 1);
            assert_eq!(allowed[0]["id"], CREDENTIAL_ID);

            assert!(manager.start_authentication("someone else").await.is_err());
        }
    }
}

#[cfg(feature = "webauthn")]
pub use inner::{
    AuthChallenge, AuthenticationResult, CredentialInfo, RegistrationChallenge, RegistrationResult,
    WebAuthnManager,
};

#[cfg(not(feature = "webauthn"))]
pub mod stub {
    //! Stub types when webauthn feature is disabled.
    //! Enable with `--features webauthn` (requires OpenSSL/Perl on the build system).

    private_debug!(CredentialInfo);

    use serde::{Deserialize, Serialize};
    use time::OffsetDateTime;

    /// Stub WebAuthn manager — not functional without `webauthn` feature
    #[derive(Debug, Clone)]
    pub struct WebAuthnManager;

    impl WebAuthnManager {
        /// Report that WebAuthn is unavailable in this build.
        pub fn new(
            _rp_name: impl Into<String>,
            _rp_id: impl Into<String>,
            _origin: impl Into<String>,
        ) -> crate::Result<Self> {
            Err(crate::RelayError::ConfigError(
                "WebAuthn is not available: build with --features webauthn".to_string(),
            ))
        }

        /// Return an empty list when WebAuthn support is disabled.
        pub async fn list_credentials(&self, _user_id: &str) -> Vec<CredentialInfo> {
            vec![]
        }

        /// No operation is needed because this build cannot issue challenges.
        pub async fn cleanup_expired_challenges(&self) {}
    }

    /// Credential summary type for builds without WebAuthn support.
    #[derive(Clone, Serialize, Deserialize)]
    pub struct CredentialInfo {
        /// Base64 identifier of the registered credential.
        pub credential_id: String,
        /// Time when the credential was registered.
        #[serde(with = "time::serde::rfc3339")]
        pub created_at: OffsetDateTime,
        /// Most recent successful use, if any.
        #[serde(default, with = "time::serde::rfc3339::option")]
        pub last_used: Option<OffsetDateTime>,
        /// Last recorded authenticator signature counter.
        pub counter: u32,
        /// Optional user-assigned label for this credential.
        pub name: Option<String>,
    }
}

#[cfg(not(feature = "webauthn"))]
pub use stub::WebAuthnManager;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_webauthn_stub_not_available() {
        #[cfg(not(feature = "webauthn"))]
        {
            let result = stub::WebAuthnManager::new("Test", "localhost", "http://localhost");
            assert!(result.is_err());
            let err_msg = result.unwrap_err().to_string();
            assert!(err_msg.contains("webauthn"));
        }

        #[cfg(feature = "webauthn")]
        {
            // With feature enabled, creation may succeed
            let _ = WebAuthnManager::new("Test", "localhost", "http://localhost");
        }
    }
}
