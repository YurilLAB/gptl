//! Multi-Factor Authentication Module
//!
//! Implements layered authentication inspired by SSH and enterprise systems:
//! - Knowledge factor: Password (Argon2id)
//! - Possession factor: TOTP (RFC 6238) or hardware tokens (FIDO2/WebAuthn)
//! - Inherence factor: Client certificates (mTLS)

private_debug!(AuthStep);

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use tokio::sync::RwLock;
use tokio::time::{Duration, Instant};

pub mod client_cert;
pub mod password;
pub mod totp;
pub mod webauthn;

pub use client_cert::ClientCertVerifier;
pub use password::PasswordHasher;
pub use totp::TotpManager;
pub use webauthn::WebAuthnManager;

#[cfg(feature = "webauthn")]
pub use webauthn::{
    AuthChallenge, AuthenticationResult, CredentialInfo, RegistrationChallenge, RegistrationResult,
};

/// Multi-factor authentication manager
pub struct MfaAuthenticator {
    /// Password hasher for knowledge factor
    password_hasher: PasswordHasher,
    /// TOTP manager for time-based codes
    totp_manager: TotpManager,
    /// WebAuthn manager for hardware tokens
    webauthn_manager: Option<WebAuthnManager>,
    /// Client certificate verifier
    cert_verifier: Option<ClientCertVerifier>,
    /// User MFA configurations
    user_configs: RwLock<HashMap<String, Arc<MfaConfig>>>,
    /// Pending authentication attempts
    pending_auths: Arc<RwLock<HashMap<String, PendingAuth>>>,
}

/// A grant is valid only while the authenticator retains the exact account
/// that approved it. The account map is the sole strong owner. No session
/// retains the password hash or second-factor material.
#[derive(Clone, Debug)]
pub(crate) struct AccountBinding(Weak<MfaConfig>);

impl AccountBinding {
    pub(crate) fn current(&self) -> bool {
        self.0.strong_count() != 0
    }
}

impl std::fmt::Debug for MfaAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaAuthenticator")
            .field("webauthn", &self.webauthn_manager.is_some())
            .finish_non_exhaustive()
    }
}

fn rejected(reason: &str) -> crate::RelayError {
    crate::RelayError::AuthenticationFailed(reason.into())
}

impl MfaAuthenticator {
    /// Create a new MFA authenticator
    pub fn new(password_hasher: PasswordHasher, totp_manager: TotpManager) -> Self {
        Self {
            password_hasher,
            totp_manager,
            webauthn_manager: None,
            cert_verifier: None,
            user_configs: RwLock::default(),
            pending_auths: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Enable WebAuthn hardware token support
    pub fn with_webauthn(mut self, manager: WebAuthnManager) -> Self {
        self.webauthn_manager = Some(manager);
        self
    }

    /// Enable client certificate authentication
    pub fn with_client_certs(mut self, verifier: ClientCertVerifier) -> Self {
        self.cert_verifier = Some(verifier);
        self
    }

    /// Replace the account and invalidate its pending sign-ins and relay sessions.
    /// A replacement is a new authorization even if all the fields are identical.
    pub async fn configure_user(&self, user_id: &str, config: MfaConfig) -> crate::Result<()> {
        // Take the configuration lock before the pending lock in every path.
        let mut configs = self.user_configs.write().await;
        let mut pending = self.pending_auths.write().await;
        pending.retain(|_, entry| entry.user_id != user_id);
        configs.insert(user_id.to_string(), Arc::new(config));
        Ok(())
    }

    /// Remove an account, cancel its challenges and end sessions issued by
    /// relays using this authenticator. Independently managed API keys are separate.
    pub async fn remove_user(&self, user_id: &str) -> bool {
        let mut configs = self.user_configs.write().await;
        let mut pending = self.pending_auths.write().await;
        pending.retain(|_, entry| entry.user_id != user_id);
        configs.remove(user_id).is_some()
    }

    /// Start authentication process (Step 1: Verify password)
    pub async fn start_authentication(
        &self,
        username: &str,
        password: &str,
    ) -> crate::Result<AuthStep> {
        self.start_with_policy(username, password, None)
            .await
            .map(|(step, _)| step)
    }

    pub(crate) async fn start_with_policy(
        &self,
        username: &str,
        password: &str,
        policy: Option<&crate::config::AuthConfig>,
    ) -> crate::Result<(AuthStep, AccountBinding)> {
        const INVALID: &str = "Invalid username or password";
        if password.len() > password::MAX_PASSWORD_LEN {
            return Err(rejected(INVALID));
        }
        let stored = self
            .user_configs
            .read()
            .await
            .get(username)
            .map(|u| (u.password_hash.clone(), AccountBinding(Arc::downgrade(u))));
        let password = zeroize::Zeroizing::new(password.to_owned());
        let hasher = self.password_hasher.clone();
        let binding = password::run_hash(move || match stored {
            Some((hash, binding)) if hasher.verify(&password, &hash)? => Ok(binding),
            Some(_) => Err(rejected(INVALID)),
            None => {
                // Keep the unknown-account path comparable in cost.
                hasher.hash(&password)?;
                Err(rejected(INVALID))
            }
        })
        .await?;

        // Recheck the current configuration after the blocking work completes.
        let configs = self.user_configs.read().await;
        let config = configs
            .get(username)
            .filter(|_| binding.current())
            .ok_or_else(|| rejected(INVALID))?;
        // Evaluate the current account under the same read guard used to
        // create the next step. Disabling a factor must never skip it.
        if policy.is_some_and(|policy| {
            (policy.mfa_required && !config.totp_enabled && !config.webauthn_enabled)
                || (config.totp_enabled && !policy.totp_enabled)
                || (config.webauthn_enabled && !policy.webauthn_enabled)
        }) {
            return Err(crate::RelayError::AuthorizationFailed(
                "Account factors do not meet the sign-in policy".into(),
            ));
        }
        if config.client_cert_required {
            return Err(rejected("Client certificate required"));
        }
        if config.webauthn_enabled
            && (!cfg!(feature = "webauthn") || self.webauthn_manager.is_none())
        {
            return Err(rejected("Required WebAuthn service is unavailable"));
        }
        let now = Instant::now();
        let user_id = username.to_owned();
        let factor = if config.totp_enabled {
            PendingFactor::Totp
        } else if config.webauthn_enabled {
            PendingFactor::WebAuthn
        } else {
            return Ok((AuthStep::Complete { user_id }, binding));
        };
        let auth_id = uuid::Uuid::new_v4().to_string();
        let mut pending = self.pending_auths.write().await;
        pending.retain(|_, entry| entry.expires_at > now);
        pending.insert(
            auth_id.clone(),
            PendingAuth {
                user_id,
                expires_at: now + Duration::from_secs(300),
                factor,
            },
        );
        if config.totp_enabled {
            Ok((AuthStep::TotpRequired { auth_id }, binding))
        } else {
            Ok((AuthStep::WebAuthnChallenge { auth_id }, binding))
        }
    }

    /// Consume a pending TOTP step once, including on an invalid response.
    pub async fn verify_totp(&self, auth_id: &str, code: &str) -> crate::Result<AuthStep> {
        let configs = self.user_configs.read().await;
        let mut pending = self.pending_auths.write().await;
        let mut step = pending
            .remove(auth_id)
            .filter(|entry| entry.expires_at > Instant::now())
            .ok_or_else(|| rejected("Invalid or expired authentication session"))?;
        let user = configs
            .get(&step.user_id)
            .ok_or_else(|| rejected("Account changed"))?;
        if !matches!(step.factor, PendingFactor::Totp)
            || !user.totp_enabled
            || !self.totp_manager.verify(&user.totp_secret, code)?
        {
            return Err(rejected("Invalid TOTP response"));
        }
        if user.webauthn_enabled {
            step.factor = PendingFactor::WebAuthn;
            let auth_id = uuid::Uuid::new_v4().to_string();
            pending.insert(auth_id.clone(), step);
            Ok(AuthStep::WebAuthnChallenge { auth_id })
        } else {
            Ok(AuthStep::Complete {
                user_id: step.user_id,
            })
        }
    }

    pub(crate) async fn cancel(&self, auth_id: &str) {
        self.pending_auths.write().await.remove(auth_id);
    }

    /// Bind a browser assertion request to a completed password step and
    /// any required TOTP step. The original deadline continues to apply.
    #[cfg(feature = "webauthn")]
    pub async fn request_webauthn(
        &self,
        auth_id: &str,
        peer: std::net::IpAddr,
        fingerprint: Option<&str>,
    ) -> crate::Result<AuthChallenge> {
        self.request_bound_webauthn(auth_id, peer, fingerprint, None)
            .await
    }

    #[cfg(feature = "webauthn")]
    pub(crate) async fn request_bound_webauthn(
        &self,
        auth_id: &str,
        peer: std::net::IpAddr,
        fingerprint: Option<&str>,
        scope: Option<uuid::Uuid>,
    ) -> crate::Result<AuthChallenge> {
        let configs = self.user_configs.read().await;
        let mut pending = self.pending_auths.write().await;
        let mut step = pending
            .remove(auth_id)
            .filter(|step| matches!(step.factor, PendingFactor::WebAuthn))
            .filter(|step| step.expires_at > Instant::now())
            .ok_or_else(|| rejected("Invalid WebAuthn step"))?;
        if !configs
            .get(&step.user_id)
            .is_some_and(|u| u.webauthn_enabled)
        {
            return Err(rejected("Account changed"));
        }
        let manager = self
            .webauthn_manager
            .as_ref()
            .ok_or_else(|| rejected("WebAuthn unavailable"))?;
        let challenge = manager.start_authentication(&step.user_id).await?;
        step.factor = PendingFactor::Assertion {
            scope,
            peer: peer.to_canonical(),
            fingerprint: fingerprint.map(str::to_owned),
        };
        pending.insert(challenge.challenge_id.clone(), step);
        Ok(challenge)
    }

    /// Complete one assertion with the same account and caller binding.
    #[cfg(feature = "webauthn")]
    pub async fn verify_webauthn(
        &self,
        username: &str,
        challenge_id: &str,
        credential: webauthn_rs::prelude::PublicKeyCredential,
        peer: std::net::IpAddr,
        fingerprint: Option<&str>,
    ) -> crate::Result<AuthStep> {
        self.take_assertion(username, challenge_id, peer, fingerprint, None)
            .await?
            .verify(credential)
            .await
            .map(|(step, _)| step)
    }

    /// Consume only the matching assertion. The returned guard keeps account
    /// changes serialized with verification, without holding the pending lock.
    #[cfg(feature = "webauthn")]
    pub(crate) async fn take_assertion(
        &self,
        username: &str,
        challenge_id: &str,
        peer: std::net::IpAddr,
        fingerprint: Option<&str>,
        scope: Option<uuid::Uuid>,
    ) -> crate::Result<PendingAssertion<'_>> {
        let configs = self.user_configs.read().await;
        let mut pending = self.pending_auths.write().await;
        let invalid = || rejected("Invalid or expired WebAuthn step");
        let entry = pending.get(challenge_id).ok_or_else(invalid)?;
        let PendingFactor::Assertion {
            peer: bound,
            fingerprint: device,
            scope: owner,
        } = &entry.factor
        else {
            return Err(invalid());
        };
        if entry.user_id != username
            || entry.expires_at <= Instant::now()
            || *bound != peer.to_canonical()
            || device.as_deref() != fingerprint
            || *owner != scope
        {
            return Err(invalid());
        }
        let (challenge_id, step) = pending.remove_entry(challenge_id).ok_or_else(invalid)?;
        let config = tokio::sync::RwLockReadGuard::try_map(configs, |users| users.get(username))
            .map_err(|_| rejected("Account changed"))?;
        let manager = self
            .webauthn_manager
            .as_ref()
            .ok_or_else(|| rejected("WebAuthn unavailable"))?;
        Ok(PendingAssertion {
            manager,
            config,
            user_id: step.user_id,
            challenge_id,
        })
    }

    /// Authenticate with client certificate directly
    pub async fn authenticate_with_certificate(
        &self,
        certificate: &client_cert::ClientCertificate,
    ) -> crate::Result<String> {
        let verifier = self.cert_verifier.as_ref().ok_or_else(|| {
            crate::RelayError::AuthenticationFailed(
                "Client certificate authentication not configured".to_string(),
            )
        })?;

        verifier.verify_certificate(certificate).await
    }

    /// Cleanup expired pending authentications
    pub async fn cleanup_expired(&self) {
        let mut pending_auths = self.pending_auths.write().await;
        let now = Instant::now();
        pending_auths.retain(|_, auth| auth.expires_at > now);
        drop(pending_auths);
        if let Some(manager) = &self.webauthn_manager {
            manager.cleanup_expired_challenges().await;
        }
    }
}

#[cfg(feature = "webauthn")]
pub(crate) struct PendingAssertion<'a> {
    manager: &'a WebAuthnManager,
    config: tokio::sync::RwLockReadGuard<'a, Arc<MfaConfig>>,
    user_id: String,
    challenge_id: String,
}

#[cfg(feature = "webauthn")]
impl PendingAssertion<'_> {
    pub(crate) async fn verify(
        self,
        credential: webauthn_rs::prelude::PublicKeyCredential,
    ) -> crate::Result<(AuthStep, AccountBinding)> {
        let proof = self
            .manager
            .finish_authentication(&self.user_id, &self.challenge_id, credential)
            .await?;
        if !proof.user_verified
            || !self.config.webauthn_enabled
            || (!self.config.webauthn_credentials.is_empty()
                && !self
                    .config
                    .webauthn_credentials
                    .contains(&proof.credential_id))
        {
            return Err(rejected("WebAuthn policy denied"));
        }
        Ok((
            AuthStep::Complete {
                user_id: self.user_id,
            },
            AccountBinding(Arc::downgrade(&self.config)),
        ))
    }
}

/// MFA configuration for a user
#[derive(Clone)]
pub struct MfaConfig {
    /// Argon2id password hash
    pub password_hash: String,
    /// Whether TOTP is enabled
    pub totp_enabled: bool,
    /// Base32 TOTP secret. The embedding application must protect it at rest.
    pub totp_secret: String,
    /// Whether WebAuthn is enabled
    pub webauthn_enabled: bool,
    /// Registered WebAuthn credential IDs
    pub webauthn_credentials: Vec<String>,
    /// Whether client certificate is required
    pub client_cert_required: bool,
    /// Allowed client certificate fingerprints
    pub allowed_client_certs: Vec<String>,
}

impl std::fmt::Debug for MfaConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaConfig")
            .field("totp_enabled", &self.totp_enabled)
            .field("webauthn_enabled", &self.webauthn_enabled)
            .field("client_cert_required", &self.client_cert_required)
            .finish_non_exhaustive()
    }
}

enum PendingFactor {
    Totp,
    WebAuthn,
    #[cfg(feature = "webauthn")]
    Assertion {
        scope: Option<uuid::Uuid>,
        peer: std::net::IpAddr,
        fingerprint: Option<String>,
    },
}

struct PendingAuth {
    user_id: String,
    expires_at: Instant,
    factor: PendingFactor,
}

/// Authentication step result
#[derive(Clone)]
pub enum AuthStep {
    /// TOTP code required
    TotpRequired {
        /// Pending authentication identifier to submit with the TOTP code.
        auth_id: String,
    },
    /// WebAuthn challenge required
    WebAuthnChallenge {
        /// Pending authentication identifier for the WebAuthn exchange.
        auth_id: String,
    },
    /// Authentication complete
    Complete {
        /// Identifier of the authenticated account.
        user_id: String,
    },
}

/// Authentication method
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    /// Password only (not recommended)
    Password,
    /// Password + TOTP
    PasswordTotp,
    /// Password + WebAuthn
    PasswordWebAuthn,
    /// Password + TOTP + WebAuthn (maximum security)
    PasswordTotpWebAuthn,
    /// Client certificate only
    ClientCertificate,
    /// Client certificate + TOTP
    ClientCertificateTotp,
}

impl AuthMethod {
    /// Get the number of factors
    pub fn factor_count(&self) -> u8 {
        match self {
            AuthMethod::Password => 1,
            AuthMethod::PasswordTotp => 2,
            AuthMethod::PasswordWebAuthn => 2,
            AuthMethod::PasswordTotpWebAuthn => 3,
            AuthMethod::ClientCertificate => 1,
            AuthMethod::ClientCertificateTotp => 2,
        }
    }

    /// Check if this method satisfies MFA requirements
    pub fn is_mfa(&self) -> bool {
        self.factor_count() >= 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_method_factors() {
        assert_eq!(AuthMethod::Password.factor_count(), 1);
        assert_eq!(AuthMethod::PasswordTotp.factor_count(), 2);
        assert_eq!(AuthMethod::PasswordTotpWebAuthn.factor_count(), 3);

        assert!(!AuthMethod::Password.is_mfa());
        assert!(AuthMethod::PasswordTotp.is_mfa());
        assert!(AuthMethod::PasswordWebAuthn.is_mfa());
    }
}
