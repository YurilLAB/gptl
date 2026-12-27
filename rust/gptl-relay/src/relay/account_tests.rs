use super::*;
use crate::api_key::{ApiKeyScope, KeyMetadata};
use crate::audit::{AuditLevel, LogFilter, SecurityEvent};
use crate::auth::{AuthStep, MfaConfig, PasswordHasher, TotpManager};
use crate::RelayError;
use totp_rs::{Algorithm, Secret, TOTP};

const USER: &str = "fixture-user";
const PASSWORD: &str = "a-test-only-password";
const DEVICE: &str = "private-test-device";

fn user() -> MfaConfig {
    MfaConfig {
        password_hash: PasswordHasher.hash(PASSWORD).unwrap(),
        totp_enabled: false,
        totp_secret: String::new(),
        webauthn_enabled: false,
        webauthn_credentials: Vec::new(),
        client_cert_required: false,
        allowed_client_certs: Vec::new(),
    }
}

async fn configure(server: &RelayServer, config: MfaConfig) {
    server.auth.configure_user(USER, config).await.unwrap();
}

async fn active(server: &RelayServer) -> usize {
    server.session_manager.list_user_sessions(USER).await.len()
}

#[tokio::test]
async fn totp_session_requires_both_factors_and_audits_without_credentials() {
    let ip = "192.0.2.5".parse().unwrap();
    let server = RelayServer::new(RelayConfig::default());
    let setup = TotpManager::default().setup_for_user(USER).await.unwrap();
    let mut config = user();
    config.totp_enabled = true;
    config.totp_secret = setup.secret.clone();
    assert!(!format!("{setup:?} {config:?}").contains(&setup.secret));
    configure(&server, config).await;
    assert!(server.authenticate(USER, PASSWORD, ip, None).await.is_err());
    assert_eq!(active(&server).await, 0);

    let issuer = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        Secret::Encoded(setup.secret.clone()).to_bytes().unwrap(),
        Some("GPTL".into()),
        USER.into(),
    )
    .unwrap();
    let code = issuer.generate_current().unwrap();
    let tokens = server
        .authenticate_with_totp(USER, PASSWORD, &code, ip, Some(DEVICE.into()))
        .await
        .unwrap();
    assert_eq!(active(&server).await, 1);
    server
        .validate_access_token(&tokens.access_token, ip, Some(DEVICE))
        .await
        .unwrap();
    assert!(server
        .validate_access_token(&tokens.access_token, ip, None)
        .await
        .is_err());
    assert!(server
        .authenticate_with_totp(USER, PASSWORD, &code, ip, None)
        .await
        .is_err());
    assert_eq!(active(&server).await, 1);

    let audit = &server.audit_logger;
    let entries = audit.query(LogFilter::default()).await;
    assert_eq!(entries.len(), 3);
    assert!(
        matches!(&entries[1].data.event, SecurityEvent::AuthAttempt(event)
        if event.success && event.mfa_used && event.auth_method == "password+totp")
    );
    assert!(audit.verify_integrity().await.is_valid());
    let output = format!(
        "{tokens:?} {server:?} {}",
        serde_json::to_string(&entries).unwrap()
    );
    for secret in [
        PASSWORD,
        DEVICE,
        &tokens.access_token,
        &tokens.refresh_token,
        &setup.secret,
    ] {
        assert!(!output.contains(secret));
    }
}

#[tokio::test]
async fn missing_factors_and_policy_changes_cannot_complete_a_login() {
    let server = RelayServer::new(RelayConfig::default());
    let ip = "192.0.2.8".parse().unwrap();
    let mut config = user();
    config.webauthn_enabled = true;
    configure(&server, config.clone()).await;
    assert!(server.authenticate(USER, PASSWORD, ip, None).await.is_err());
    config.webauthn_enabled = false;
    config.client_cert_required = true;
    configure(&server, config.clone()).await;
    assert!(server.authenticate(USER, PASSWORD, ip, None).await.is_err());
    config.client_cert_required = false;
    config.totp_enabled = true;
    config.totp_secret = TotpManager::default()
        .setup_for_user(USER)
        .await
        .unwrap()
        .secret;
    configure(&server, config.clone()).await;
    let auth = &server.auth;
    let AuthStep::TotpRequired { auth_id } =
        auth.start_authentication(USER, PASSWORD).await.unwrap()
    else {
        panic!("expected a pending TOTP login");
    };
    config.totp_enabled = false;
    auth.configure_user(USER, config).await.unwrap();
    assert!(auth.verify_totp(&auth_id, "unused").await.is_err());
    assert_eq!(active(&server).await, 0);
}

#[tokio::test]
async fn filtered_success_is_distinct_from_a_failed_audit_write() {
    let ip = "192.0.2.9".parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let blocked = dir.path().join("blocked");
    std::fs::write(&blocked, "preserve").unwrap();
    let server = RelayServer::new(RelayConfig::default())
        .with_audit_logger(AuditLogger::default().with_persistent_storage(blocked.join("events")));
    configure(&server, user()).await;
    let result = server.authenticate(USER, PASSWORD, ip, None).await;
    assert!(matches!(result, Err(RelayError::AuditError(_))));
    assert_eq!(active(&server).await, 0);
    assert!(server
        .audit_logger
        .query(LogFilter::default())
        .await
        .is_empty());

    let server =
        server.with_audit_logger(AuditLogger::default().with_min_level(AuditLevel::Warning));
    server.authenticate(USER, PASSWORD, ip, None).await.unwrap();
    assert_eq!(active(&server).await, 1);
    assert!(server
        .audit_logger
        .query(LogFilter::default())
        .await
        .is_empty());
    assert_eq!(std::fs::read(&blocked).unwrap(), b"preserve");
}

#[tokio::test]
async fn a_running_listener_and_live_accounts_share_policy_and_revocation() {
    use gptl_transport::RelayStaticKey;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;
    use tokio::time::timeout;

    let auth = Arc::new(MfaAuthenticator::new(
        PasswordHasher,
        TotpManager::default(),
    ));
    let policy = Arc::new(IpAllowlist::new());
    let sessions = Arc::new(SessionManager::new(&[7; 32]));
    let keys = Arc::new(ApiKeyManager::new());
    let server = Arc::new(
        RelayServer::new(RelayConfig {
            bind_address: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .with_auth(auth.clone())
        .with_ip_allowlist(policy.clone())
        .with_session_manager(sessions.clone())
        .with_api_key_manager(keys.clone())
        .with_relay_node(Arc::new(RelayNode::new(
            RelayStaticKey::generate(),
            Default::default(),
        ))),
    );
    let (addr, running) = super::tests::launch(&server).await;
    let ip = addr.ip();
    auth.configure_user(USER, user()).await.unwrap();
    let login = || server.authenticate(USER, PASSWORD, ip, Some(DEVICE.into()));
    let tokens = login().await.unwrap();
    let refreshed = server
        .refresh_access_token(&tokens.refresh_token, ip, Some(DEVICE.into()))
        .await
        .unwrap();
    let claims = server
        .validate_access_token(&refreshed.access_token, ip, Some(DEVICE))
        .await
        .unwrap();
    assert_eq!(claims.sub, USER);
    sessions.revoke_session(&claims.sid).await.unwrap();
    assert!(matches!(
        server
            .validate_access_token(&tokens.access_token, ip, Some(DEVICE))
            .await,
        Err(RelayError::InvalidSession)
    ));
    assert!(matches!(
        server
            .refresh_access_token(&refreshed.refresh_token, ip, Some(DEVICE.into()))
            .await,
        Err(RelayError::InvalidSession)
    ));

    let scopes = [ApiKeyScope::ReadOnly];
    let first = keys
        .create_key(USER, "reader", scopes.to_vec(), None, None)
        .await
        .unwrap();
    let second = keys.rotate_key(&first.key_id).await.unwrap();
    assert!(matches!(
        server.authenticate_api_key(&first.full_key, ip).await,
        Err(RelayError::InvalidApiKey)
    ));
    server
        .authorize_api_key(&second.full_key, ip, &scopes)
        .await
        .unwrap();

    let active = login().await.unwrap();
    policy.block_ip(ip, "maintenance", None).await.unwrap();
    assert!(matches!(
        server
            .validate_access_token(&active.access_token, ip, Some(DEVICE))
            .await,
        Err(RelayError::IpBlocked(_))
    ));
    assert!(matches!(
        server
            .refresh_access_token(&active.refresh_token, ip, Some(DEVICE.into()))
            .await,
        Err(RelayError::IpBlocked(_))
    ));
    assert!(matches!(
        server.authenticate_api_key(&second.full_key, ip).await,
        Err(RelayError::IpBlocked(_))
    ));
    assert!(matches!(login().await, Err(RelayError::IpBlocked(_))));
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let mut byte = [0];
    let read = socket.read(&mut byte);
    let eof = timeout(Duration::from_secs(5), read)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(eof, 0);
    server.shutdown().await.unwrap();
    running.await.unwrap();
}

#[tokio::test]
async fn a_full_account_never_publishes_a_success_event_for_an_extra_login() {
    let settings = crate::config::SessionSettings {
        max_sessions_per_user: 1,
        ..Default::default()
    };
    let sessions = Arc::new(SessionManager::from_settings(&[2; 32], &settings).unwrap());
    let server = RelayServer::new(RelayConfig::default()).with_session_manager(sessions.clone());
    configure(&server, user()).await;
    let ip = "192.0.2.59".parse().unwrap();
    let login = || server.authenticate(USER, PASSWORD, ip, None);
    let first = login().await.unwrap();
    assert!(matches!(
        login().await,
        Err(RelayError::SessionLimitReached)
    ));
    let events = server.audit_logger.query(LogFilter::default()).await;
    assert_eq!(events.len(), 2);
    assert!(matches!(&events[1].data.event, SecurityEvent::AuthAttempt(event) if !event.success));
    sessions.revoke_session(&first.session_id).await.unwrap();
    let second = login().await.unwrap();
    assert_ne!(first.session_id, second.session_id);
    assert_eq!(active(&server).await, 1);
}

#[tokio::test]
async fn service_keys_share_peer_checks_and_separate_usage_and_audit() {
    let keys = ApiKeyManager::new();
    let credentials = keys
        .create_key(
            USER,
            "reader",
            vec![ApiKeyScope::ReadOnly],
            None,
            Some(KeyMetadata {
                ip_restrictions: vec!["192.0.2.0/24".into()],
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    let allowed = "192.0.2.10".parse().unwrap();
    let blocked = "192.0.2.11".parse().unwrap();
    let policy = IpAllowlist::new();
    policy.block_ip(blocked, "test", None).await.unwrap();
    let server = RelayServer::new(RelayConfig::default())
        .with_ip_allowlist(policy)
        .with_api_key_manager(keys)
        .with_api_key_quota(RateLimitQuota {
            requests: 1,
            ..Default::default()
        });
    let key = &credentials.full_key;
    assert!(matches!(
        server.authenticate_api_key(key, blocked).await,
        Err(RelayError::IpBlocked(_))
    ));
    assert!(matches!(
        server
            .authorize_api_key(key, allowed, &[ApiKeyScope::Config])
            .await,
        Err(RelayError::AuthorizationFailed(_))
    ));
    server
        .authorize_api_key(key, allowed, &[ApiKeyScope::ReadOnly])
        .await
        .unwrap();
    assert!(matches!(
        server.authenticate_api_key(key, allowed).await,
        Err(RelayError::RateLimitExceeded(_))
    ));
    let entries = server.audit_logger.query(LogFilter::default()).await;
    assert_eq!(entries.len(), 4);
    assert_eq!(
        entries[2].data.context.api_key_id.as_ref(),
        Some(&credentials.key_id)
    );
    assert!(entries[0].data.context.api_key_id.is_none());
    assert!(!serde_json::to_string(&entries)
        .unwrap()
        .contains(&credentials.key_secret));
}
