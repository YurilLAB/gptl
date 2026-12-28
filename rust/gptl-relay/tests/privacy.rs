//! Privacy contracts across public relay interfaces. Only synthetic identities are used.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use gptl_relay::{
    session::{SessionBinding, SessionMetadata},
    RelayError, SecurityContext, SessionManager,
};
use serde_json::Value;
use std::net::IpAddr;

const ACCOUNT: &str = "person-7@example.invalid";
const DEVICE: &str = "device-sentinel-9";
const PEER: &str = "192.0.2.183";

fn assert_private(text: &str) {
    for value in [ACCOUNT, DEVICE, PEER, "test-browser-sentinel"] {
        assert!(!text.contains(value), "personal field included in output");
    }
}

#[tokio::test]
async fn account_and_administrative_debug_omit_identifiers_and_labels() {
    use gptl_relay::{
        api_key::KeyMetadata, ApiKeyValidation, AuthStep, ClientCertVerifier, GeoBlocker,
    };
    let certs = ClientCertVerifier::new();
    certs.allow_certificate(ACCOUNT, DEVICE).await.unwrap();
    let geo = GeoBlocker::new()
        .lookup(PEER.parse().unwrap())
        .await
        .unwrap();
    let result = ApiKeyValidation {
        key_id: DEVICE.into(),
        user_id: ACCOUNT.into(),
        scopes: Vec::new(),
        name: ACCOUNT.into(),
    };
    let metadata = KeyMetadata {
        description: Some(ACCOUNT.into()),
        ip_restrictions: vec![PEER.into()],
        ..Default::default()
    };
    let step = AuthStep::TotpRequired {
        auth_id: DEVICE.into(),
    };
    let complete = AuthStep::Complete {
        user_id: ACCOUNT.into(),
    };
    let mut event = audit_event();
    event.description = ACCOUNT.into();
    event.details = Some(serde_json::json!({"reason": DEVICE}));
    let logger = gptl_relay::AuditLogger::new(vec![7; 32]);
    let ctx = SecurityContext::new(PEER.parse().unwrap()).with_user(ACCOUNT);
    let record = logger
        .log_security_event(event.clone(), &ctx)
        .await
        .unwrap();
    let output = format!(
        "{certs:?} {geo:?} {result:?} {metadata:?} {step:?} {complete:?} {event:?} {record:#?}"
    );
    assert_private(&output);
}

#[tokio::test(flavor = "current_thread")]
async fn rate_limit_warning_keeps_the_event_without_the_client_identifier() {
    use gptl_core::relay_registry::RegistryRateLimiter;
    use std::sync::{Arc, Mutex};
    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let sink = Sink::default();
    let output = sink.0.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .finish();
    let _active = tracing::subscriber::set_default(subscriber);
    let limiter = RegistryRateLimiter::new(1, std::time::Duration::from_secs(60));
    limiter.check(ACCOUNT).await.unwrap();
    assert!(limiter.check(ACCOUNT).await.is_err());
    let text = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    assert!(text.contains("Rate limit exceeded"));
    assert_private(&text);
}

fn payload(token: &str) -> Value {
    let body = URL_SAFE_NO_PAD
        .decode(token.split('.').nth(1).unwrap())
        .unwrap();
    assert_private(std::str::from_utf8(&body).unwrap());
    let claims: Value = serde_json::from_slice(&body).unwrap();
    assert!(claims.get("ip").is_none());
    assert!(claims.get("fp").is_none());
    assert!(uuid::Uuid::parse_str(claims["sub"].as_str().unwrap()).is_ok());
    let mut fields = vec!["sub", "sid", "iss", "aud", "iat", "exp", "jti", "typ"];
    if claims["typ"] == "access" {
        fields.push("nbf");
    } else {
        assert_eq!(claims["typ"], "refresh");
    }
    assert_eq!(claims.as_object().unwrap().len(), fields.len());
    for field in fields {
        assert!(claims.get(field).is_some());
    }
    claims
}

#[tokio::test]
async fn long_account_names_stay_server_side_and_oversized_bearers_leave_tokens_usable() {
    let ip = PEER.parse().unwrap();
    let account = ACCOUNT.repeat(1024);
    let manager = SessionManager::new(&[13; 32]);
    let pair = manager
        .create_session(&account, ip, None, Default::default())
        .await
        .unwrap();
    let oversized = format!("{}.{account}.{}", pair.access_token, pair.refresh_token);
    assert!(matches!(
        manager.validate_access_token(&oversized, ip, None).await,
        Err(RelayError::InvalidSession)
    ));
    assert!(matches!(
        manager.refresh_access_token(&oversized, ip, None).await,
        Err(RelayError::InvalidSession)
    ));
    assert!(pair.access_token.len() < 1024 && pair.refresh_token.len() < 1024);
    let claims = manager
        .validate_access_token(&pair.access_token, ip, None)
        .await
        .unwrap();
    assert_eq!(claims.sub, account);
    assert!(manager
        .refresh_access_token(&pair.refresh_token, ip, None)
        .await
        .is_ok());
}

#[tokio::test]
async fn fuzz_privacy_session_payloads_preserve_only_opaque_handles() {
    use rand::{rngs::StdRng, Rng, SeedableRng};
    let seed = std::env::var("GPTL_PRIVACY_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(7_331_005);
    let iters = std::env::var("GPTL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(128)
        .clamp(1, 8192);
    eprintln!("Session privacy seed {seed}, {iters} iterations");
    let mut rng = StdRng::seed_from_u64(seed);
    for i in 0..iters {
        let manager = SessionManager::new(&[17; 32]);
        let len = rng.gen_range(0..=128);
        let tag: String = (0..len).map(|_| rng.gen::<char>()).collect();
        let account = format!("{ACCOUNT}-{i}-{tag}");
        let device = rng.gen_bool(0.5).then(|| format!("{DEVICE}-{tag}"));
        let ip = if rng.gen_bool(0.5) {
            IpAddr::V4([192, 0, 2, rng.gen()].into())
        } else {
            IpAddr::V6(std::net::Ipv6Addr::new(
                0x2001,
                0xdb8,
                rng.gen(),
                1,
                2,
                3,
                4,
                rng.gen(),
            ))
        };
        let metadata = SessionMetadata {
            user_agent: Some(account.clone()),
            ..Default::default()
        };
        let first = manager
            .create_session(&account, ip, device.clone(), metadata)
            .await
            .unwrap();
        let next = manager
            .refresh_access_token(&first.refresh_token, ip, device.clone())
            .await
            .unwrap();
        let subject = payload(&first.access_token)["sub"].clone();
        let mut ids = std::collections::HashSet::new();
        for pair in [&first, &next] {
            for token in [&pair.access_token, &pair.refresh_token] {
                let body = payload(token);
                assert_eq!(body["sid"], first.session_id);
                assert_eq!(body["sub"], subject);
                assert_ne!(body["sub"], body["sid"]);
                assert!(ids.insert(body["jti"].as_str().unwrap().to_owned()));
                assert!(!body.to_string().contains(&ip.to_string()));
            }
            let resolved = manager
                .validate_access_token(&pair.access_token, ip, device.as_deref())
                .await
                .unwrap();
            assert_eq!(resolved.sub, account);
            assert_eq!(resolved.fp, device);
            assert_eq!(resolved.ip, ip.to_string());
        }
    }
}

#[tokio::test]
async fn tokens_leave_account_and_device_data_in_the_session_store() {
    let manager = SessionManager::new(&[7; 32]);
    let ip: IpAddr = PEER.parse().unwrap();
    let meta = SessionMetadata {
        browser: Some("test-browser-sentinel".into()),
        ..Default::default()
    };
    let issue = || manager.create_session(ACCOUNT, ip, Some(DEVICE.into()), meta.clone());
    let first = issue().await.unwrap();
    let subject = payload(&first.access_token)["sub"].clone();
    assert_eq!(payload(&first.refresh_token)["sub"], subject);
    assert_ne!(
        payload(&issue().await.unwrap().access_token)["sub"],
        subject
    );
    let wrong = "192.0.2.184".parse().unwrap();
    for (peer, device) in [(wrong, Some(DEVICE)), (ip, None), (ip, Some("wrong"))] {
        assert!(matches!(
            manager
                .validate_access_token(&first.access_token, peer, device)
                .await,
            Err(RelayError::SessionBindingMismatch(_))
        ));
        assert!(matches!(
            manager
                .refresh_access_token(&first.refresh_token, peer, device.map(str::to_owned))
                .await,
            Err(RelayError::SessionBindingMismatch(_))
        ));
    }
    let next = manager
        .refresh_access_token(&first.refresh_token, ip, Some(DEVICE.into()))
        .await
        .unwrap();
    for token in [&next.access_token, &next.refresh_token] {
        assert_eq!(payload(token)["sub"], subject);
    }
    let claims = manager
        .validate_access_token(&next.access_token, ip, Some(DEVICE))
        .await
        .unwrap();
    assert_eq!(claims.sub, ACCOUNT);
    assert_eq!(claims.ip, PEER);
    assert_eq!(claims.fp.as_deref(), Some(DEVICE));
    let exported = serde_json::to_value(&claims).unwrap();
    assert_private(&exported.to_string());
    assert!(exported.get("ip").is_none() && exported.get("fp").is_none());
}

#[tokio::test]
async fn debug_output_excludes_identity_binding_and_session_handles() {
    let manager = SessionManager::new(&[5; 32]);
    let ip: IpAddr = PEER.parse().unwrap();
    let meta = SessionMetadata {
        browser: Some("test-browser-sentinel".into()),
        ..Default::default()
    };
    let pair = manager
        .create_session(ACCOUNT, ip, Some(DEVICE.into()), meta.clone())
        .await
        .unwrap();
    let claims = manager
        .validate_access_token(&pair.access_token, ip, Some(DEVICE))
        .await
        .unwrap();
    let info = manager.get_session(&pair.session_id).await.unwrap();
    let binding = SessionBinding::new(ip, Some(DEVICE.into()));
    let context = SecurityContext::new(ip)
        .with_user(ACCOUNT)
        .with_fingerprint(DEVICE);
    let output = format!("{pair:?} {claims:?} {info:?} {binding:?} {context:?} {meta:?}");
    assert_private(&output);
    assert!(!output.contains(&pair.session_id));
    assert!(!output.contains(&claims.jti));
}

fn audit_event() -> gptl_relay::SecurityEventType {
    gptl_relay::SecurityEventType {
        event_type: "connection_accepted".into(),
        severity: gptl_relay::SecuritySeverity::Low,
        description: "Relay admission granted".into(),
        details: None,
    }
}

#[tokio::test]
async fn production_captcha_client_rejects_plain_http_without_sending_anything() {
    use gptl_relay::rate_limit::CaptchaChallenge;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/{DEVICE}", listener.local_addr().unwrap());
    let captcha = CaptchaChallenge::new(ACCOUNT, "test-site").with_verify_url(url);
    let id = captcha.create_challenge().await;
    let err = captcha.verify(&id, DEVICE).await.unwrap_err();
    assert_private(&format!("{err} {err:?}"));
    assert!(!captcha.is_verified(&id).await);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn new_audit_records_omit_peer_and_device_data_before_storage_and_export() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("events.json");
    let logger = gptl_relay::AuditLogger::open_persistent(&file, None)
        .await
        .unwrap();
    let ctx = SecurityContext::new(PEER.parse().unwrap()).with_fingerprint(DEVICE);
    let entry = logger
        .log_security_event(audit_event(), &ctx)
        .await
        .unwrap();
    assert_private(&serde_json::to_string(&entry).unwrap());
    assert_private(&std::fs::read_to_string(&file).unwrap());
    assert_eq!(entry.data.context.request_id, ctx.request_id);
    assert!(entry.data.context.client_fingerprint.is_none());
    drop(logger);
    let logger = gptl_relay::AuditLogger::open_persistent(&file, None)
        .await
        .unwrap();
    assert_eq!(logger.verify_integrity().await.valid_entries, 1);
    assert_private(&serde_json::to_string(&logger.export_tamper_evident_log().await).unwrap());
}

#[tokio::test]
async fn peer_opt_in_never_captures_a_fingerprint_and_bad_log_errors_omit_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events");
    let logger = gptl_relay::AuditLogger::open_persistent(&path, None)
        .await
        .unwrap()
        .with_peer_ip_logging(true);
    let ctx = SecurityContext::new("::ffff:192.0.2.183".parse().unwrap()).with_fingerprint(DEVICE);
    let event = logger
        .log_security_event(audit_event(), &ctx)
        .await
        .unwrap();
    assert_eq!(event.data.context.client_ip, PEER);
    assert!(event.data.context.client_fingerprint.is_none());
    assert!(!std::fs::read_to_string(&path).unwrap().contains(DEVICE));
    let mut snapshot: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    snapshot["entries"][0]["data"]["event"]["type"] = Value::String(DEVICE.to_string());
    std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let err = logger.load_from_storage().await.unwrap_err();
    assert_private(&err.to_string());
    assert!(err.to_string().contains("line"));
    assert_eq!(logger.verify_integrity().await.valid_entries, 1);
}
