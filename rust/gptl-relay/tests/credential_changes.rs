//! Exercise changes to live account and service credentials through the public API.
use gptl_relay::{
    api_key::RateLimitQuota, auth::MfaConfig, ApiKeyManager, ApiKeyScope, AuditLogger,
    MfaAuthenticator, PasswordHasher, RelayConfig, RelayError, RelayServer, ServerConfig,
    SessionManager, TotpManager,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::advance;

const PASSWORD: &str = "local-test-password";
const USER: &str = "test-account";

fn account() -> MfaConfig {
    MfaConfig {
        password_hash: PasswordHasher.hash(PASSWORD).unwrap(),
        totp_enabled: false,
        totp_secret: String::new(),
        webauthn_enabled: false,
        webauthn_credentials: vec![],
        client_cert_required: false,
        allowed_client_certs: vec![],
    }
}

#[tokio::test]
async fn changing_credentials_invalidates_access_and_renewal_across_relays() {
    let auth = Arc::new(MfaAuthenticator::new(
        PasswordHasher,
        TotpManager::default(),
    ));
    let config = account();
    auth.configure_user(USER, config.clone()).await.unwrap();
    auth.configure_user("other", config.clone()).await.unwrap();
    let sessions = Arc::new(SessionManager::new(&[71; 32]));
    let first = RelayServer::new(RelayConfig::default())
        .with_auth(auth.clone())
        .with_session_manager(sessions.clone());
    let second = RelayServer::new(RelayConfig::default()).with_auth(auth.clone());
    let ip = "192.0.2.46".parse().unwrap();
    let a = first.authenticate(USER, PASSWORD, ip, None).await.unwrap();
    let b = second.authenticate(USER, PASSWORD, ip, None).await.unwrap();
    let other = first
        .authenticate("other", PASSWORD, ip, None)
        .await
        .unwrap();
    let mut changed = config.clone();
    changed.client_cert_required = true;
    auth.configure_user(USER, changed).await.unwrap();
    assert!(matches!(
        first.validate_access_token(&a.access_token, ip, None).await,
        Err(RelayError::InvalidSession)
    ));
    assert!(matches!(
        second
            .refresh_access_token(&b.refresh_token, ip, None)
            .await,
        Err(RelayError::InvalidSession)
    ));
    assert!(sessions.list_user_sessions(USER).await.is_empty());
    assert!(sessions.get_session(&a.session_id).await.unwrap().revoked);
    assert!(sessions.get_session_metadata(&a.session_id).await.is_none());
    first
        .validate_access_token(&other.access_token, ip, None)
        .await
        .unwrap();

    // Restoring the earlier settings must not revive an old authorization.
    auth.configure_user(USER, config).await.unwrap();
    assert!(matches!(
        sessions
            .refresh_access_token(&a.refresh_token, ip, None)
            .await,
        Err(RelayError::InvalidSession)
    ));
    let fresh = first.authenticate(USER, PASSWORD, ip, None).await.unwrap();
    assert_ne!(fresh.session_id, a.session_id);
    assert_eq!(sessions.list_user_sessions(USER).await.len(), 1);
}

#[tokio::test]
async fn an_unwritable_audit_file_does_not_consume_the_only_key_use() {
    let dir = tempfile::tempdir().unwrap();
    let blocked = dir.path().join("not-a-directory");
    std::fs::write(&blocked, "preserve").unwrap();
    let ip = "192.0.2.55".parse().unwrap();
    let keys = Arc::new(ApiKeyManager::new());
    let credential = keys
        .create_key(USER, "test", vec![ApiKeyScope::ReadOnly], None, None)
        .await
        .unwrap();
    let mut settings = ServerConfig::default();
    settings.audit.log_to_file = false;
    settings.rate_limit.requests_per_user_per_minute = 1;
    let server = RelayServer::from_config(&settings)
        .await
        .unwrap()
        .with_api_key_manager(keys.clone())
        .with_api_key_quota(RateLimitQuota {
            requests: 1,
            ..Default::default()
        })
        .with_audit_logger(AuditLogger::default().with_persistent_storage(blocked.join("audit")));
    assert!(matches!(
        server.authenticate_api_key(&credential.full_key, ip).await,
        Err(RelayError::AuditError(_))
    ));
    let info = keys.get_key(&credential.key_id).await.unwrap();
    assert_eq!(info.usage_count, 0);
    assert!(info.last_used.is_none());
    assert_eq!(std::fs::read(&blocked).unwrap(), b"preserve");
    let server = server.with_audit_logger(AuditLogger::default());
    server
        .authenticate_api_key(&credential.full_key, ip)
        .await
        .unwrap();
    assert!(matches!(
        server.authenticate_api_key(&credential.full_key, ip).await,
        Err(RelayError::RateLimitExceeded(_))
    ));
    assert_eq!(
        keys.get_key(&credential.key_id).await.unwrap().usage_count,
        1
    );
}

#[tokio::test(start_paused = true)]
async fn key_windows_follow_elapsed_time_across_rotation() {
    let keys = ApiKeyManager::new();
    let credential = keys
        .create_key(USER, "test", vec![], None, None)
        .await
        .unwrap();
    let quota = RateLimitQuota {
        requests: 1,
        window: time::SignedDuration::seconds(8),
    };
    keys.check_rate_limit(&credential.key_id, &quota)
        .await
        .unwrap();
    advance(Duration::from_millis(7_999)).await;
    let next = keys.rotate_key(&credential.key_id).await.unwrap();
    assert!(matches!(
        keys.check_rate_limit(&next.key_id, &quota).await,
        Err(RelayError::RateLimitExceeded(1))
    ));
    advance(Duration::from_millis(1)).await;
    keys.check_rate_limit(&next.key_id, &quota).await.unwrap();
}

#[tokio::test]
async fn a_bad_rotation_lifetime_preserves_the_only_working_key() {
    let manager = ApiKeyManager::new().with_max_keys_per_user(1);
    let original = manager
        .create_key(USER, "service", vec![], None, None)
        .await
        .unwrap();
    let manager = manager.with_default_ttl(0);
    assert!(matches!(
        manager.rotate_key(&original.key_id).await,
        Err(RelayError::ConfigError(_))
    ));
    manager.validate_key(&original.full_key).await.unwrap();
    let info = manager.get_key(&original.key_id).await.unwrap();
    assert!(!info.revoked);
    assert!(info.metadata.rotation_replaced_by.is_none());
    assert_eq!(manager.list_user_keys(USER).await.len(), 1);
}

#[tokio::test]
async fn nonpositive_key_lifetimes_never_publish_credentials() {
    let manager = ApiKeyManager::new().without_expiration();
    for ttl in [
        time::SignedDuration::ZERO,
        time::SignedDuration::seconds(-1),
    ] {
        assert!(matches!(
            manager
                .create_key(USER, "service", vec![], Some(ttl), None)
                .await,
            Err(RelayError::ConfigError(_))
        ));
    }
    assert_eq!(manager.get_stats().await.total_keys, 0);
    let unlimited = manager
        .create_key(USER, "service", vec![], None, None)
        .await
        .unwrap();
    assert_eq!(unlimited.expires_at, None);
    manager.validate_key(&unlimited.full_key).await.unwrap();
}

#[tokio::test]
async fn quota_checks_require_a_current_issued_key() {
    let keys = ApiKeyManager::new();
    let quota = RateLimitQuota::default();
    assert!(matches!(
        keys.check_rate_limit("unknown", &quota).await,
        Err(RelayError::InvalidApiKey)
    ));
    let credential = keys
        .create_key(USER, "key", vec![], None, None)
        .await
        .unwrap();
    keys.revoke_key(&credential.key_id).await.unwrap();
    assert!(matches!(
        keys.check_rate_limit(&credential.key_id, &quota).await,
        Err(RelayError::InvalidApiKey)
    ));
    keys.cleanup_expired().await;
    assert!(matches!(
        keys.check_rate_limit(&credential.key_id, &quota).await,
        Err(RelayError::InvalidApiKey)
    ));
}

#[tokio::test(start_paused = true)]
async fn configured_request_budget_is_shared_by_access_tokens_and_keys_per_owner() {
    let mut settings = ServerConfig::default();
    settings.audit.log_to_file = false;
    settings.rate_limit.requests_per_user_per_minute = 1;
    let sessions = Arc::new(SessionManager::new(&[77; 32]));
    let ip = "192.0.2.60".parse().unwrap();
    let token = sessions
        .create_session(USER, ip, None, Default::default())
        .await
        .unwrap();
    let keys = Arc::new(ApiKeyManager::new());
    let key = keys
        .create_key(USER, "service", vec![], None, None)
        .await
        .unwrap();
    let other = keys
        .create_key("other", "service", vec![], None, None)
        .await
        .unwrap();
    let server = RelayServer::from_config(&settings)
        .await
        .unwrap()
        .with_session_manager(sessions)
        .with_api_key_manager(keys.clone());
    let alt = "192.0.2.61".parse().unwrap();
    let validate = || server.validate_access_token(&token.access_token, ip, None);
    let authorize = || server.authenticate_api_key(&key.full_key, alt);
    assert!(server
        .validate_access_token(&token.access_token, alt, None)
        .await
        .is_err());
    validate().await.unwrap();
    assert!(matches!(
        authorize().await,
        Err(RelayError::RateLimitExceeded(60))
    ));
    assert_eq!(keys.get_key(&key.key_id).await.unwrap().usage_count, 0);
    server
        .authenticate_api_key(&other.full_key, alt)
        .await
        .unwrap();
    advance(Duration::from_secs(60)).await;
    authorize().await.unwrap();
    assert!(matches!(
        validate().await,
        Err(RelayError::RateLimitExceeded(60))
    ));
    advance(Duration::from_secs(60)).await;
    validate().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_rate_limited_access_does_not_reset_idle_expiry() {
    let mut config = ServerConfig::default();
    config.audit.log_to_file = false;
    config.session.idle_timeout_minutes = 1;
    config.rate_limit.requests_per_user_per_minute = 1;
    let sessions = Arc::new(SessionManager::from_settings(&[11; 32], &config.session).unwrap());
    let server = RelayServer::from_config(&config)
        .await
        .unwrap()
        .with_session_manager(sessions.clone());
    let ip = "192.0.2.90".parse().unwrap();
    let token = sessions
        .create_session(USER, ip, None, Default::default())
        .await
        .unwrap();
    let check = || server.validate_access_token(&token.access_token, ip, None);
    check().await.unwrap();
    advance(Duration::from_millis(59_999)).await;
    assert!(matches!(
        check().await,
        Err(RelayError::RateLimitExceeded(1))
    ));
    advance(Duration::from_millis(1)).await;
    assert!(matches!(check().await, Err(RelayError::InvalidSession)));
}
