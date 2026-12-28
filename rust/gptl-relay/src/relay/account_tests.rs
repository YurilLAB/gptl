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
    let mut settings = crate::ServerConfig::default();
    settings.audit.log_to_file = false;
    let server = RelayServer::from_config(&settings).await.unwrap();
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

#[tokio::test]
async fn configured_factors_cannot_be_skipped_or_silently_disabled() {
    let ip = "192.0.2.23".parse().unwrap();
    let mut settings = crate::ServerConfig::default();
    settings.audit.log_to_file = false;
    let mut account = user();
    let server = RelayServer::from_config(&settings).await.unwrap();
    configure(&server, account.clone()).await;
    assert!(matches!(
        server.authenticate(USER, PASSWORD, ip, None).await,
        Err(RelayError::AuthorizationFailed(_))
    ));
    assert_eq!(active(&server).await, 0);

    settings.auth.mfa_required = false;
    settings.auth.totp_enabled = false;
    settings.auth.webauthn_enabled = false;
    let server = RelayServer::from_config(&settings).await.unwrap();
    for (totp, webauthn) in [(true, false), (false, true), (true, true)] {
        account.totp_enabled = totp;
        account.webauthn_enabled = webauthn;
        configure(&server, account.clone()).await;
        assert!(matches!(
            server.authenticate(USER, PASSWORD, ip, None).await,
            Err(RelayError::AuthorizationFailed(_))
        ));
    }
    assert_eq!(active(&server).await, 0);
    assert_eq!(server.rate_limiter.get_ip_stats(ip).await.failure_count, 0);
    let events = server.audit_logger.query(LogFilter::default()).await;
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|entry| matches!(
        &entry.data.event, SecurityEvent::AuthAttempt(event) if !event.success
    )));
}

#[tokio::test(start_paused = true)]
async fn configured_account_limits_and_session_expiry_apply_together() {
    let config = crate::ServerConfig::from_toml(
        r#"
        [server]
        bind_address = "127.0.0.1:0"
        [security]
        allowed_cidrs = ["127.0.0.1/32"]
        [auth]
        mfa_required = false
        max_failed_attempts = 1
        lockout_duration_minutes = 2
        [rate_limit]
        enabled = false
        login_attempts_per_ip = 3
        login_attempts_per_user = 2
        [session]
        max_sessions_per_user = 1
        access_token_ttl_minutes = 6
        idle_timeout_minutes = 1
        [audit]
        log_to_file = false
        "#,
    )
    .unwrap();
    let server = RelayServer::from_config(&config).await.unwrap();
    configure(&server, user()).await;
    let ip = "127.0.0.1".parse().unwrap();
    let other = "192.0.2.7".parse().unwrap();
    let login = || server.authenticate(USER, PASSWORD, ip, None);
    assert!(matches!(
        server.authenticate(USER, PASSWORD, other, None).await,
        Err(RelayError::IpBlocked(_))
    ));
    assert!(matches!(
        server.authenticate(USER, "test-wrong", ip, None).await,
        Err(RelayError::AuthenticationFailed(_))
    ));
    tokio::time::advance(Duration::from_secs(119)).await;
    assert!(matches!(login().await, Err(RelayError::AccountLocked(_))));
    tokio::time::advance(Duration::from_secs(1)).await;
    let first = login().await.unwrap();
    assert_eq!(first.expires_in, 360);
    assert!(matches!(
        login().await,
        Err(RelayError::SessionLimitReached)
    ));
    assert!(matches!(
        login().await,
        Err(RelayError::RateLimitExceeded(_))
    ));
    assert_eq!(active(&server).await, 1);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(matches!(
        server
            .validate_access_token(&first.access_token, ip, None)
            .await,
        Err(RelayError::InvalidSession)
    ));
    assert_ne!(first.session_id, login().await.unwrap().session_id);
}

#[tokio::test]
async fn live_anonymous_admissions_do_not_consume_a_configured_login_budget() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;

    let mut settings = crate::ServerConfig::default();
    settings.server.bind_address = "127.0.0.1:0".into();
    settings.audit.log_to_file = false;
    settings.auth.mfa_required = false;
    settings.rate_limit.requests_per_ip_per_minute = 1;
    settings.rate_limit.login_attempts_per_ip = 1;
    let server = Arc::new(RelayServer::from_config(&settings).await.unwrap());
    configure(&server, user()).await;
    let (addr, running) = super::tests::launch(&server).await;
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.shutdown().await.unwrap();
    let mut byte = [0];
    assert_eq!(
        timeout(Duration::from_secs(5), socket.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(matches!(
        server.check_peer(addr.ip()).await,
        Err(RelayError::RateLimitExceeded(_))
    ));
    let login = || server.authenticate(USER, PASSWORD, addr.ip(), None);
    login().await.unwrap();
    assert!(matches!(
        login().await,
        Err(RelayError::RateLimitExceeded(_))
    ));
    server.shutdown().await.unwrap();
    running.await.unwrap();
}

#[tokio::test]
async fn renewal_commits_its_audit_grant_before_consuming_the_refresh_token() {
    use crate::audit::SessionEventType;
    let ip = "192.0.2.67".parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let blocked = dir.path().join("blocked");
    std::fs::write(&blocked, "preserve").unwrap();
    let manager = Arc::new(SessionManager::new(&[3; 32]));
    let first = manager
        .create_session(USER, ip, Some(DEVICE.into()), Default::default())
        .await
        .unwrap();
    let server = RelayServer::new(RelayConfig::default())
        .with_session_manager(manager)
        .with_audit_logger(AuditLogger::default().with_persistent_storage(blocked.join("audit")));
    assert!(matches!(
        server
            .refresh_access_token(&first.refresh_token, ip, Some(DEVICE.into()))
            .await,
        Err(RelayError::AuditError(_))
    ));
    assert!(server
        .audit_logger
        .query(LogFilter::default())
        .await
        .is_empty());
    assert_eq!(std::fs::read(&blocked).unwrap(), b"preserve");

    let audit = dir.path().join("audit.json");
    let server =
        server.with_audit_logger(AuditLogger::open_persistent(&audit, None).await.unwrap());
    let renew = || server.refresh_access_token(&first.refresh_token, ip, Some(DEVICE.into()));
    let (a, b) = tokio::join!(renew(), renew());
    let rotated = match (a, b) {
        (Ok(rotated), Err(RelayError::InvalidSession))
        | (Err(RelayError::InvalidSession), Ok(rotated)) => rotated,
        _ => panic!("exactly one renewal may commit"),
    };
    assert!(matches!(renew().await, Err(RelayError::InvalidSession)));
    server
        .validate_access_token(&rotated.access_token, ip, Some(DEVICE))
        .await
        .unwrap();
    drop(server);
    let reopened = AuditLogger::open_persistent(&audit, None).await.unwrap();
    assert!(reopened.verify_integrity().await.is_valid());
    let entries = reopened.query(LogFilter::default()).await;
    assert_eq!(entries.len(), 3);
    let mut grants = 0;
    for entry in entries {
        match entry.data.event {
            SecurityEvent::SessionEvent(event) => {
                grants += 1;
                assert!(matches!(event.event_type, SessionEventType::Refreshed));
                assert_eq!(event.session_id, first.session_id);
                assert_eq!(event.user_id, USER);
                assert_eq!(entry.data.context.user_id.as_deref(), Some(USER));
            }
            SecurityEvent::SecurityEvent(event) => {
                assert_eq!(event.event_type, "session_refresh_rejected");
                assert!(entry.data.context.user_id.is_none());
            }
            _ => panic!("unexpected event"),
        }
    }
    assert_eq!(grants, 1);
    let saved = std::fs::read_to_string(&audit).unwrap();
    for secret in [
        DEVICE,
        &first.access_token,
        &first.refresh_token,
        &rotated.access_token,
        &rotated.refresh_token,
    ] {
        assert!(!saved.contains(secret));
    }
}

#[tokio::test]
async fn removed_accounts_cannot_publish_in_flight_grants_or_revive_old_sessions() {
    let server = RelayServer::new(RelayConfig::default());
    let user = user();
    configure(&server, user.clone()).await;
    let ip = "192.0.2.47".parse().unwrap();
    let first = server.authenticate(USER, PASSWORD, ip, None).await.unwrap();
    let manager = &server.session_manager;
    let refresh = manager
        .prepare_refresh(&first.refresh_token, ip, None)
        .await
        .unwrap();
    let (step, binding) = server
        .auth
        .start_with_policy(USER, PASSWORD, None)
        .await
        .unwrap();
    assert!(matches!(step, AuthStep::Complete { .. }));
    let login = manager
        .prepare_session(USER, ip, None, Default::default(), Some(binding))
        .await
        .unwrap();
    let standalone = manager
        .create_session(USER, ip, None, Default::default())
        .await
        .unwrap();

    assert!(server.auth.remove_user(USER).await);
    assert!(!server.auth.remove_user(USER).await);
    assert!(matches!(
        server.authenticate(USER, PASSWORD, ip, None).await,
        Err(RelayError::AuthenticationFailed(_))
    ));
    // Re-adding an identical account cannot reactivate either outstanding grant.
    configure(&server, user).await;
    assert!(matches!(
        manager.activate(login).await,
        Err(RelayError::InvalidSession)
    ));
    assert!(matches!(
        manager.commit_refresh(refresh).await,
        Err(RelayError::InvalidSession)
    ));
    assert!(manager
        .validate_access_token(&first.access_token, ip, None)
        .await
        .is_err());
    manager
        .validate_access_token(&standalone.access_token, ip, None)
        .await
        .unwrap();
    assert_eq!(active(&server).await, 1);
}

async fn assert_withdrawn(logger: &AuditLogger, operation: &str) {
    let entries = logger.query(LogFilter::default()).await;
    let last = &entries[entries.len() - 1].data;
    let grant = &entries[entries.len() - 2].data;
    assert_eq!(last.context.request_id, grant.context.request_id);
    assert!(matches!(&last.event, SecurityEvent::SecurityEvent(event)
        if event.event_type == "grant_withdrawn"
            && event.details.as_ref().unwrap()["operation"] == operation));
}

#[tokio::test]
async fn a_peer_block_during_audit_prevents_login_and_renewal_without_consuming_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let logger = AuditLogger::default().with_persistent_storage(dir.path().join("audit"));
    let server = RelayServer::new(RelayConfig::default()).with_audit_logger(logger);
    configure(&server, user()).await;
    let ip = "192.0.2.3".parse().unwrap();
    let block = || async {
        server
            .ip_allowlist
            .block_ip(ip, "maintenance", None)
            .await
            .unwrap()
    };
    let login = || server.authenticate(USER, PASSWORD, ip, None);
    let audit = &server.audit_logger;
    let denied = audit.during_write(login(), block()).await;
    assert!(matches!(denied, Err(RelayError::IpBlocked(_))));
    assert_withdrawn(audit, "login").await;
    assert_eq!(active(&server).await, 0);
    assert!(server.ip_allowlist.unblock_ip(ip).await);
    let session = login().await.unwrap();
    let renew = || server.refresh_access_token(&session.refresh_token, ip, None);
    let denied = audit.during_write(renew(), block()).await;
    assert!(matches!(denied, Err(RelayError::IpBlocked(_))));
    assert_withdrawn(audit, "session_refresh").await;
    assert!(server.ip_allowlist.unblock_ip(ip).await);
    let fresh = renew().await.unwrap();
    assert_eq!(session.session_id, fresh.session_id);
    assert!(matches!(renew().await, Err(RelayError::InvalidSession)));
    assert!(audit.verify_integrity().await.is_valid());
}

#[tokio::test]
async fn a_peer_block_during_audit_releases_both_key_and_user_quotas() {
    let dir = tempfile::tempdir().unwrap();
    let mut settings = crate::ServerConfig::default();
    settings.audit.log_to_file = false;
    settings.rate_limit.requests_per_user_per_minute = 1;
    let server = RelayServer::from_config(&settings)
        .await
        .unwrap()
        .with_audit_logger(AuditLogger::default().with_persistent_storage(dir.path().join("audit")))
        .with_api_key_quota(RateLimitQuota {
            requests: 1,
            ..Default::default()
        });
    let manager = &server.api_key_manager;
    let key = manager
        .create_key(USER, "reader", vec![], None, None)
        .await
        .unwrap();
    let ip = "192.0.2.3".parse().unwrap();
    let authorize = || server.authenticate_api_key(&key.full_key, ip);
    let denied = server
        .audit_logger
        .during_write(authorize(), async {
            server
                .ip_allowlist
                .block_cidr("192.0.2.0/24", "maintenance", None)
                .await
                .unwrap();
        })
        .await;
    assert!(matches!(denied, Err(RelayError::IpBlocked(_))));
    assert_eq!(manager.get_key(&key.key_id).await.unwrap().usage_count, 0);
    assert_withdrawn(&server.audit_logger, "api_key").await;
    assert!(server
        .ip_allowlist
        .unblock_cidr("192.0.2.0/24")
        .await
        .unwrap());
    authorize().await.unwrap();
    assert_eq!(manager.get_key(&key.key_id).await.unwrap().usage_count, 1);
    assert!(server.audit_logger.verify_integrity().await.is_valid());
}

#[tokio::test]
async fn revoking_an_owners_keys_during_audit_stops_pending_use_and_keeps_other_owners_active() {
    let dir = tempfile::tempdir().unwrap();
    let logger = AuditLogger::default().with_persistent_storage(dir.path().join("audit"));
    let server = RelayServer::new(RelayConfig::default()).with_audit_logger(logger);
    let keys = &server.api_key_manager;
    let service = keys
        .create_key(USER, "service", vec![], None, None)
        .await
        .unwrap();
    let retired = keys
        .create_key(USER, "worker", vec![], None, None)
        .await
        .unwrap();
    let worker = keys.rotate_key(&retired.key_id).await.unwrap();
    let other = keys
        .create_key("other", "service", vec![], None, None)
        .await
        .unwrap();
    let ip = "192.0.2.16".parse().unwrap();
    let logger = &server.audit_logger;
    let denied = logger
        .during_write(server.authenticate_api_key(&service.full_key, ip), async {
            assert_eq!(keys.revoke_all_user_keys(USER).await, 2);
        })
        .await;
    assert!(matches!(denied, Err(RelayError::InvalidApiKey)));
    assert_withdrawn(logger, "api_key").await;
    assert_eq!(keys.revoke_all_user_keys(USER).await, 0);
    assert!(keys
        .list_user_keys(USER)
        .await
        .iter()
        .all(|k| k.revoked && k.usage_count == 0));
    assert!(matches!(
        keys.rotate_key(&worker.key_id).await,
        Err(RelayError::InvalidApiKey)
    ));
    keys.cleanup_expired().await;
    assert!(keys.list_user_keys(USER).await.is_empty());
    server
        .authenticate_api_key(&other.full_key, ip)
        .await
        .unwrap();
    assert!(logger.verify_integrity().await.is_valid());
    let events = serde_json::to_string(&logger.query(LogFilter::default()).await).unwrap();
    for credential in [service, retired, worker, other] {
        assert!(!events.contains(&credential.key_secret));
    }
}

#[tokio::test]
async fn a_lockout_during_audit_wins_over_an_earlier_password_check() {
    let dir = tempfile::tempdir().unwrap();
    let mut settings = crate::ServerConfig::default();
    settings.audit.log_to_file = false;
    settings.auth.mfa_required = false;
    settings.auth.max_failed_attempts = 1;
    let server = RelayServer::from_config(&settings)
        .await
        .unwrap()
        .with_audit_logger(
            AuditLogger::default().with_persistent_storage(dir.path().join("audit")),
        );
    configure(&server, user()).await;
    let ip = "192.0.2.3".parse().unwrap();
    let login = || server.authenticate(USER, PASSWORD, ip, None);
    let denied = server
        .audit_logger
        .during_write(login(), async {
            server
                .rate_limiter
                .record_failure("192.0.2.4".parse().unwrap(), USER)
                .await;
        })
        .await;
    assert!(matches!(denied, Err(RelayError::AccountLocked(_))));
    assert_eq!(active(&server).await, 0);
    assert!(server.rate_limiter.is_account_locked(USER).await.is_some());
    server.rate_limiter.unlock_account(USER).await.unwrap();
    // A successful password check must also leave newly imposed peer
    // backoff intact, even if the failure was for another account.
    let denied = server
        .audit_logger
        .during_write(login(), async {
            // Backoff outlasts the fixture's timeout even on a busy runner.
            for _ in 0..8 {
                server.rate_limiter.record_failure(ip, "other").await;
            }
        })
        .await;
    assert!(matches!(denied, Err(RelayError::RateLimitExceeded(_))));
    assert!(server.rate_limiter.get_ip_stats(ip).await.in_backoff);
    assert_eq!(active(&server).await, 0);
    server.rate_limiter.record_success(ip, "other").await;
    login().await.unwrap();
}

#[tokio::test]
async fn disabled_auditing_does_not_keep_hidden_account_events() {
    let mut settings = crate::ServerConfig::default();
    settings.audit.enabled = false;
    settings.auth.mfa_required = false;
    let server = RelayServer::from_config(&settings).await.unwrap();
    configure(&server, user()).await;
    let ip = "192.0.2.6".parse().unwrap();
    let login = server.authenticate(USER, PASSWORD, ip, None).await.unwrap();
    server
        .refresh_access_token(&login.refresh_token, ip, None)
        .await
        .unwrap();
    assert!(server.authenticate_api_key("wrong", ip).await.is_err());
    assert!(server
        .audit_logger
        .query(LogFilter::default())
        .await
        .is_empty());
}
