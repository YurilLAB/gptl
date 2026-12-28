//! Account operations for library callers. These methods are independent
//! of the anonymous relay protocol and do not expose a network login.

use super::RelayServer;
use crate::api_key::{ApiKeyScope, ApiKeyValidation};
use crate::auth::{AccountBinding, AuthStep};
use crate::session::SessionTokens;
use crate::SecurityContext;
use std::net::IpAddr;

impl RelayServer {
    // Anonymous connection settings never switch off credential rate limits.
    async fn check_credential_peer(&self, ip: IpAddr) -> crate::Result<()> {
        self.ip_allowlist.is_allowed(ip).await?;
        self.rate_limiter.check_ip(ip).await
    }

    async fn check_account(&self, username: &str, ip: IpAddr) -> crate::Result<()> {
        self.check_credential_peer(ip).await?;
        self.rate_limiter.check_account(username).await
    }

    async fn login_event(
        &self,
        username: &str,
        ip: IpAddr,
        method: &str,
        success: bool,
    ) -> crate::Result<SecurityContext> {
        let mut ctx = SecurityContext::new(ip);
        if success {
            ctx = ctx.with_user(username);
        }
        let event = crate::audit::AuthEvent {
            user_id: ctx.user_id.clone(),
            // The verified account ID already identifies successful grants.
            username: None,
            auth_method: method.to_owned(),
            success,
            failure_reason: (!success).then(|| "Sign-in denied".into()),
            mfa_used: success && method != "password",
            client_cert: false,
        };
        let logger = &self.audit_logger;
        if logger.records(event.level()) {
            if success {
                let event = crate::audit::SecurityEvent::AuthAttempt(event);
                logger.log_grant(event, &ctx).await?;
            } else {
                logger.log_auth_attempt(event, &ctx).await?;
            }
        }
        Ok(ctx)
    }

    // A grant records the decision before delivery. Recheck local policy
    // under a short read lock, then log any withdrawal with the same request
    // ID. Release pending slots and locks before writing a denial.
    async fn publish_grant<T>(
        &self,
        ctx: &SecurityContext,
        operation: &'static str,
        publish: impl std::future::Future<Output = crate::Result<T>>,
    ) -> crate::Result<T> {
        use crate::audit::{SecurityEventType, SecuritySeverity};
        let result = match self.ip_allowlist.admit_local(ctx.client_ip).await {
            Ok(_peer) => publish.await,
            Err(e) => {
                drop(publish);
                Err(e)
            }
        };
        if result.is_err() {
            let event = SecurityEventType {
                event_type: "grant_withdrawn".into(),
                severity: SecuritySeverity::Medium,
                description: "Access withdrawn before delivery".into(),
                details: Some(serde_json::json!({ "operation": operation })),
            };
            let logger = &self.audit_logger;
            if logger.records(event.level()) {
                if let Err(e) = logger.log_security_event(event, ctx).await {
                    tracing::warn!("Cannot audit grant withdrawal: {e}");
                }
            }
        }
        result
    }

    async fn denied_login(&self, username: &str, ip: IpAddr, method: &str, failed_factor: bool) {
        if failed_factor {
            self.rate_limiter.record_failure(ip, username).await;
        }
        if let Err(e) = self.login_event(username, ip, method, false).await {
            tracing::warn!("Cannot audit rejected sign-in: {e}");
        }
    }

    async fn password_step(
        &self,
        username: &str,
        password: &str,
        code: Option<&str>,
        ip: IpAddr,
        method: &str,
    ) -> crate::Result<(AuthStep, AccountBinding)> {
        if let Err(e) = self.check_account(username, ip).await {
            self.denied_login(username, ip, method, false).await;
            return Err(e);
        }
        let result = async {
            let auth = &self.auth;
            let (step, binding) = auth
                .start_with_policy(username, password, self.auth_policy.as_deref())
                .await?;
            let next = match (step, code) {
                (AuthStep::TotpRequired { auth_id }, Some(code)) => {
                    auth.verify_totp(&auth_id, code).await
                }
                (AuthStep::TotpRequired { auth_id }, None) => {
                    auth.cancel(&auth_id).await;
                    Err(crate::RelayError::AuthenticationFailed(
                        "TOTP required".into(),
                    ))
                }
                (step, None) => Ok(step),
                (step, Some(_)) => {
                    if let AuthStep::WebAuthnChallenge { auth_id } = step {
                        auth.cancel(&auth_id).await;
                    }
                    Err(crate::RelayError::AuthenticationFailed(
                        "TOTP not configured".into(),
                    ))
                }
            }?;
            Ok((next, binding))
        }
        .await;
        if let Err(ref e) = result {
            self.denied_login(
                username,
                ip,
                method,
                matches!(e, crate::RelayError::AuthenticationFailed(_)),
            )
            .await;
        }
        result
    }

    async fn grant_session(
        &self,
        user_id: &str,
        binding: AccountBinding,
        ip: IpAddr,
        fingerprint: Option<String>,
        method: &str,
    ) -> crate::Result<SessionTokens> {
        let manager = &self.session_manager;
        let pending = match manager
            .prepare_session(user_id, ip, fingerprint, Default::default(), Some(binding))
            .await
        {
            Ok(pending) => pending,
            Err(error) => {
                self.denied_login(user_id, ip, method, false).await;
                return Err(error);
            }
        };
        let ctx = self.login_event(user_id, ip, method, true).await?;
        self.publish_grant(
            &ctx,
            "login",
            manager.activate_with_limiter(pending, Some(&self.rate_limiter)),
        )
        .await
    }

    /// Sign in with a password only if the account requires no further factors.
    pub async fn authenticate(
        &self,
        username: &str,
        password: &str,
        client_ip: IpAddr,
        fingerprint: Option<String>,
    ) -> crate::Result<SessionTokens> {
        self.password_login(username, password, None, client_ip, fingerprint)
            .await
    }

    /// Complete a password and TOTP sign-in, including the peer, rate,
    /// account lockout and audit checks used for password-only accounts.
    pub async fn authenticate_with_totp(
        &self,
        username: &str,
        password: &str,
        code: &str,
        client_ip: IpAddr,
        fingerprint: Option<String>,
    ) -> crate::Result<SessionTokens> {
        self.password_login(username, password, Some(code), client_ip, fingerprint)
            .await
    }

    async fn password_login(
        &self,
        username: &str,
        password: &str,
        code: Option<&str>,
        client_ip: IpAddr,
        fingerprint: Option<String>,
    ) -> crate::Result<SessionTokens> {
        let ip = client_ip.to_canonical();
        let method = if code.is_some() {
            "password+totp"
        } else {
            "password"
        };
        let (step, binding) = self
            .password_step(username, password, code, ip, method)
            .await?;
        match step {
            AuthStep::Complete { user_id } => {
                self.grant_session(&user_id, binding, ip, fingerprint, method)
                    .await
            }
            AuthStep::TotpRequired { auth_id } | AuthStep::WebAuthnChallenge { auth_id } => {
                self.auth.cancel(&auth_id).await;
                self.denied_login(username, ip, method, false).await;
                Err(crate::RelayError::AuthenticationFailed(
                    "Additional factor required".into(),
                ))
            }
        }
    }

    /// Verify the password and any required TOTP, then request the browser assertion.
    /// Supply the same account, peer and device at completion.
    #[cfg(feature = "webauthn")]
    pub async fn begin_passkey_login(
        &self,
        username: &str,
        password: &str,
        totp: Option<&str>,
        client_ip: IpAddr,
        fingerprint: Option<&str>,
    ) -> crate::Result<crate::auth::AuthChallenge> {
        let ip = client_ip.to_canonical();
        let (step, _) = self
            .password_step(username, password, totp, ip, "passkey")
            .await?;
        let result = match step {
            AuthStep::WebAuthnChallenge { auth_id } => {
                self.auth
                    .request_bound_webauthn(&auth_id, ip, fingerprint, Some(self.login_scope))
                    .await
            }
            _ => Err(crate::RelayError::AuthenticationFailed(
                "WebAuthn not configured".into(),
            )),
        };
        if result.is_err() {
            self.denied_login(username, ip, "passkey", false).await;
        }
        result
    }

    /// Recheck peer policy and issue a session only for a verified, single-use assertion.
    #[cfg(feature = "webauthn")]
    pub async fn finish_passkey_login(
        &self,
        username: &str,
        challenge_id: &str,
        credential: webauthn_rs::prelude::PublicKeyCredential,
        client_ip: IpAddr,
        fingerprint: Option<String>,
    ) -> crate::Result<SessionTokens> {
        let ip = client_ip.to_canonical();
        let result = async {
            self.ip_allowlist.is_allowed(ip).await?;
            self.rate_limiter.check_continuation(ip, username).await?;
            let assertion = self
                .auth
                .take_assertion(
                    username,
                    challenge_id,
                    ip,
                    fingerprint.as_deref(),
                    Some(self.login_scope),
                )
                .await;
            match assertion {
                Ok(pending) => pending.verify(credential).await,
                Err(e) => {
                    // No matching challenge. Charge a new request, including
                    // on replay, before returning the authentication failure.
                    self.rate_limiter.check_ip(ip).await?;
                    self.rate_limiter.check_account(username).await?;
                    Err(e)
                }
            }
        }
        .await;
        match result {
            Ok((AuthStep::Complete { user_id }, binding)) => {
                self.grant_session(&user_id, binding, ip, fingerprint, "passkey")
                    .await
            }
            Err(e) if !matches!(e, crate::RelayError::AuthenticationFailed(_)) => {
                self.denied_login(username, ip, "passkey", false).await;
                Err(e)
            }
            _ => {
                self.denied_login(username, ip, "passkey", true).await;
                Err(crate::RelayError::AuthenticationFailed(
                    "WebAuthn verification failed".into(),
                ))
            }
        }
    }

    /// Validate a session against both current peer policy and its original binding.
    /// Ordinary authenticated requests do not consume the sign-in budget.
    pub async fn validate_access_token(
        &self,
        token: &str,
        client_ip: IpAddr,
        fingerprint: Option<&str>,
    ) -> crate::Result<crate::session::TokenClaims> {
        let ip = client_ip.to_canonical();
        let _peer = self.ip_allowlist.admit(ip).await?;
        self.session_manager
            .validate_with_limits(token, ip, fingerprint, self.user_requests.as_deref())
            .await
    }

    /// Recheck peer policy and the credential rate limit. Commit any required
    /// audit grant before replacing the caller's single-use refresh token.
    pub async fn refresh_access_token(
        &self,
        token: &str,
        client_ip: IpAddr,
        fingerprint: Option<String>,
    ) -> crate::Result<SessionTokens> {
        let ip = client_ip.to_canonical();
        use crate::audit::{
            SecurityEvent, SecurityEventType, SecuritySeverity, SessionEvent, SessionEventType,
        };
        let manager = &self.session_manager;
        let attempt = async {
            self.check_credential_peer(ip).await?;
            manager.prepare_refresh(token, ip, fingerprint).await
        }
        .await;
        let logger = &self.audit_logger;
        let mut ctx = SecurityContext::new(ip);
        let pending = match attempt {
            Ok(pending) => pending,
            Err(error) => {
                // Never log unverified claims, token contents or device data.
                let event = SecurityEventType {
                    event_type: "session_refresh_rejected".into(),
                    severity: SecuritySeverity::Medium,
                    description: "Session renewal denied".into(),
                    details: None,
                };
                if logger.records(event.level()) {
                    if let Err(e) = logger.log_security_event(event, &ctx).await {
                        tracing::warn!("Cannot audit rejected session renewal: {e}");
                    }
                }
                return Err(error);
            }
        };
        let event = SecurityEvent::SessionEvent(SessionEvent {
            user_id: pending.user_id().to_owned(),
            session_id: pending.session_id().to_owned(),
            event_type: SessionEventType::Refreshed,
        });
        if logger.records(event.level()) {
            ctx = ctx.with_user(pending.user_id());
            ctx.session_id = Some(pending.session_id().to_owned());
            logger.log_grant(event, &ctx).await?;
        }
        self.publish_grant(&ctx, "session_refresh", manager.commit_refresh(pending))
            .await
    }

    /// Authenticate a key and check its originating address and quota.
    /// Use [`Self::authorize_api_key`] to require permissions for an action.
    pub async fn authenticate_api_key(
        &self,
        api_key: &str,
        client_ip: IpAddr,
    ) -> crate::Result<ApiKeyValidation> {
        self.authorize_api_key(api_key, client_ip, &[]).await
    }

    /// Check both the server's peer policy and the key's own restrictions.
    pub async fn authorize_api_key(
        &self,
        api_key: &str,
        client_ip: IpAddr,
        required: &[ApiKeyScope],
    ) -> crate::Result<ApiKeyValidation> {
        use crate::audit::{SecurityEvent, SecurityEventType, SecuritySeverity};
        let ip = client_ip.to_canonical();
        let result: crate::Result<_> = async {
            self.check_credential_peer(ip).await?;
            let pending = self
                .api_key_manager
                .prepare_authorization(api_key, ip, required, &self.api_key_quota)
                .await?;
            let user_slot = self
                .user_requests
                .as_ref()
                .map(|limits| limits.reserve(&pending.validation.user_id))
                .transpose()?;
            Ok((pending, user_slot))
        }
        .await;

        let mut ctx = SecurityContext::new(ip);
        let event = match &result {
            Ok((pending, _)) => {
                let key = &pending.validation;
                ctx = ctx.with_user(&key.user_id).with_api_key(&key.key_id);
                SecurityEventType {
                    event_type: "api_key_auth".into(),
                    severity: SecuritySeverity::Low,
                    description: "API key accepted".into(),
                    details: Some(serde_json::json!({ "required_scopes": required })),
                }
            }
            Err(_) => SecurityEventType {
                event_type: "api_key_rejected".into(),
                severity: SecuritySeverity::Medium,
                description: "API key denied".into(),
                details: None,
            },
        };
        let logger = &self.audit_logger;
        if logger.records(event.level()) {
            if result.is_ok() {
                let event = SecurityEvent::SecurityEvent(event);
                logger.log_grant(event, &ctx).await?;
            } else if let Err(e) = logger.log_security_event(event, &ctx).await {
                tracing::warn!("Cannot audit denied API key: {e}");
            }
        }
        let (pending, user_slot) = result?;
        self.publish_grant(&ctx, "api_key", async {
            let key = self.api_key_manager.commit_use(pending).await?;
            if let Some(slot) = user_slot {
                slot.commit();
            }
            Ok(key)
        })
        .await
    }
}
