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

fn payload(token: &str) -> Value {
    let body = URL_SAFE_NO_PAD
        .decode(token.split('.').nth(1).unwrap())
        .unwrap();
    assert_private(std::str::from_utf8(&body).unwrap());
    let claims: Value = serde_json::from_slice(&body).unwrap();
    assert!(claims.get("ip").is_none());
    assert!(claims.get("fp").is_none());
    assert!(uuid::Uuid::parse_str(claims["sub"].as_str().unwrap()).is_ok());
    claims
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
