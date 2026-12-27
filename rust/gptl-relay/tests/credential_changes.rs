//! Exercise changes to live account and service credentials through the public API.
use gptl_relay::{
    auth::MfaConfig, MfaAuthenticator, PasswordHasher, RelayConfig, RelayError, RelayServer,
    SessionManager, TotpManager,
};
use std::sync::Arc;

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
