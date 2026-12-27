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
    server
        .auth
        .read()
        .await
        .configure_user(USER, config)
        .await
        .unwrap();
}

async fn active(server: &RelayServer) -> usize {
    server
        .session_manager
        .read()
        .await
        .list_user_sessions(USER)
        .await
        .len()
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
    let sessions = server.session_manager.read().await;
    sessions
        .validate_access_token(&tokens.access_token, ip, Some(DEVICE))
        .await
        .unwrap();
    assert!(sessions
        .validate_access_token(&tokens.access_token, ip, None)
        .await
        .is_err());
    drop(sessions);
    assert!(server
        .authenticate_with_totp(USER, PASSWORD, &code, ip, None)
        .await
        .is_err());
    assert_eq!(active(&server).await, 1);

    let audit = server.audit_logger.read().await;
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
    let auth = server.auth.read().await;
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
        .read()
        .await
        .query(LogFilter::default())
        .await
        .is_empty());

    let server =
        server.with_audit_logger(AuditLogger::default().with_min_level(AuditLevel::Warning));
    server.authenticate(USER, PASSWORD, ip, None).await.unwrap();
    assert_eq!(active(&server).await, 1);
    assert!(server
        .audit_logger
        .read()
        .await
        .query(LogFilter::default())
        .await
        .is_empty());
    assert_eq!(std::fs::read(&blocked).unwrap(), b"preserve");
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
    let entries = server
        .audit_logger
        .read()
        .await
        .query(LogFilter::default())
        .await;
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
