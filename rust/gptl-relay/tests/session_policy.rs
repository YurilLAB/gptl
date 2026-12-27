//! Session lifecycle checks using only the public relay API and synthetic state.

use gptl_relay::{config::SessionSettings, RelayError, SessionManager};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio::time::advance;

fn peer() -> IpAddr {
    "192.0.2.1".parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_one_refresh_can_commit_and_the_successor_remains_usable() {
    let manager = Arc::new(SessionManager::new(&[2; 32]));
    let tokens = manager
        .create_session(
            "alice",
            peer(),
            Some("test-device".into()),
            Default::default(),
        )
        .await
        .unwrap();
    let fingerprint = Some("test-device".to_string());
    assert!(matches!(
        manager
            .refresh_access_token(&tokens.refresh_token, peer(), None)
            .await,
        Err(RelayError::SessionBindingMismatch(_))
    ));

    let barrier = Arc::new(Barrier::new(8));
    let mut tasks = JoinSet::new();
    for _ in 0..8 {
        let manager = manager.clone();
        let refresh = tokens.refresh_token.clone();
        let fingerprint = fingerprint.clone();
        let barrier = barrier.clone();
        tasks.spawn(async move {
            barrier.wait().await;
            manager
                .refresh_access_token(&refresh, peer(), fingerprint)
                .await
        });
    }
    let mut winners = Vec::new();
    while let Some(result) = tasks.join_next().await {
        match result.unwrap() {
            Ok(tokens) => winners.push(tokens),
            Err(RelayError::InvalidSession) => {}
            Err(other) => panic!("unexpected error {other}"),
        }
    }
    assert_eq!(winners.len(), 1);
    let rotated = winners.pop().unwrap();
    assert!(tokens.refresh_token != rotated.refresh_token);
    assert_eq!(tokens.session_id, rotated.session_id);
    manager
        .validate_access_token(&tokens.access_token, peer(), fingerprint.as_deref())
        .await
        .unwrap();
    let replacement = manager
        .refresh_access_token(&rotated.refresh_token, peer(), fingerprint.clone())
        .await
        .unwrap();
    assert!(matches!(
        manager
            .refresh_access_token(&rotated.refresh_token, peer(), fingerprint)
            .await,
        Err(RelayError::InvalidSession)
    ));
    assert_eq!(replacement.session_id, tokens.session_id);
}

#[tokio::test(start_paused = true)]
async fn only_successful_use_resets_the_idle_timer() {
    let manager = SessionManager::new(&[3; 32]).with_access_ttl(120);
    let tokens = manager
        .create_session("alice", peer(), Some("phone".into()), Default::default())
        .await
        .unwrap();
    let idle = Duration::from_secs(60 * SessionSettings::default().idle_timeout_minutes as u64);
    advance(idle - Duration::from_secs(1)).await;
    manager
        .validate_access_token(&tokens.access_token, peer(), Some("phone"))
        .await
        .unwrap();
    advance(idle - Duration::from_secs(1)).await;
    assert_eq!(manager.list_user_sessions("alice").await.len(), 1);
    assert!(manager
        .validate_access_token(&tokens.access_token, peer(), None)
        .await
        .is_err());
    advance(Duration::from_secs(1)).await;
    assert!(manager.list_user_sessions("alice").await.is_empty());
    assert!(manager
        .get_session_metadata(&tokens.session_id)
        .await
        .is_none());
    assert!(matches!(
        manager
            .validate_access_token(&tokens.access_token, peer(), Some("phone"))
            .await,
        Err(RelayError::InvalidSession)
    ));
    assert!(matches!(
        manager
            .refresh_access_token(&tokens.refresh_token, peer(), Some("phone".into()))
            .await,
        Err(RelayError::InvalidSession)
    ));
    manager.cleanup_expired().await;
    assert!(manager.get_session(&tokens.session_id).await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_capacity_is_per_user_and_reclaimed_on_revocation() {
    let manager = Arc::new(SessionManager::new(&[4; 32]));
    let limit = SessionSettings::default().max_sessions_per_user;
    let mut tasks = JoinSet::new();
    for _ in 0..3 * limit {
        let manager = manager.clone();
        tasks.spawn(async move {
            manager
                .create_session("alice", peer(), None, Default::default())
                .await
        });
    }
    let mut ids = Vec::new();
    while let Some(result) = tasks.join_next().await {
        match result.unwrap() {
            Ok(tokens) => ids.push(tokens.session_id),
            Err(RelayError::SessionLimitReached) => {}
            Err(other) => panic!("unexpected error {other}"),
        }
    }
    assert_eq!(ids.len(), limit);
    assert_eq!(manager.list_user_sessions("alice").await.len(), limit);
    manager
        .create_session("bob", peer(), None, Default::default())
        .await
        .unwrap();
    manager.revoke_session(&ids[0]).await.unwrap();
    manager
        .create_session("alice", peer(), None, Default::default())
        .await
        .unwrap();
    assert_eq!(manager.list_user_sessions("alice").await.len(), limit);
}

#[tokio::test(start_paused = true)]
async fn configured_session_limits_apply_to_both_token_types() {
    let cfg = gptl_relay::ServerConfig::from_toml(
        r#"[session]
access_token_ttl_minutes = 10
refresh_token_ttl_days = 2
max_sessions_per_user = 1
idle_timeout_minutes = 2
session_binding_enabled = false"#,
    )
    .unwrap();
    let manager = SessionManager::from_settings(&[8; 32], &cfg.session).unwrap();
    let create = || manager.create_session("alice", peer(), None, Default::default());
    let original = create().await.unwrap();
    assert_eq!(original.expires_in, 600);
    let info = manager.get_session(&original.session_id).await.unwrap();
    assert_eq!((info.expires_at - info.created_at).whole_days(), 2);
    let other = "192.0.2.5".parse().unwrap();
    manager
        .validate_access_token(&original.access_token, other, None)
        .await
        .unwrap();
    advance(Duration::from_secs(119)).await;
    let rotated = manager
        .refresh_access_token(&original.refresh_token, other, None)
        .await
        .unwrap();
    advance(Duration::from_secs(119)).await;
    assert!(matches!(
        create().await,
        Err(RelayError::SessionLimitReached)
    ));
    advance(Duration::from_secs(1)).await;
    let next = create().await.unwrap();
    assert_ne!(next.session_id, original.session_id);
    assert!(manager
        .refresh_access_token(&rotated.refresh_token, other, None)
        .await
        .is_err());
    for invalid in [
        SessionSettings {
            max_sessions_per_user: 0,
            ..cfg.session.clone()
        },
        SessionSettings {
            refresh_token_ttl_days: i64::MAX,
            ..cfg.session.clone()
        },
        SessionSettings {
            idle_timeout_minutes: -1,
            ..cfg.session.clone()
        },
    ] {
        assert!(matches!(
            SessionManager::from_settings(&[8; 32], &invalid),
            Err(RelayError::ConfigError(_))
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn fuzz_session_lifecycle_matches_idle_and_revocation_rules() {
    use gptl_relay::session::SessionTokens;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    // An independent model of application calls. All inputs use disposable
    // credentials issued by the normal manager. No real clock sleeps or network.
    struct Model {
        tokens: SessionTokens,
        deadline: u64,
    }
    let cases = std::env::var("GPTL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(512)
        .clamp(128, 32_768);
    let mut rng = StdRng::seed_from_u64(0x71_6f_6b_65_6e);
    let settings = SessionSettings {
        max_sessions_per_user: 3,
        idle_timeout_minutes: 2,
        access_token_ttl_minutes: 360,
        ..Default::default()
    };
    let manager = SessionManager::from_settings(&[9; 32], &settings).unwrap();
    let mut sessions: Vec<Model> = Vec::new();
    let mut minute = 0;
    for step in 0..cases {
        let op = rng.gen_range(0..10);
        let count = sessions.iter().filter(|s| minute < s.deadline).count();
        if sessions.is_empty() || op <= 2 {
            let result = manager
                .create_session("fixture", peer(), None, Default::default())
                .await;
            if count == settings.max_sessions_per_user {
                assert!(matches!(result, Err(RelayError::SessionLimitReached)));
            } else {
                sessions.push(Model {
                    tokens: result.unwrap(),
                    deadline: minute + 2,
                });
            }
        } else {
            let index = rng.gen_range(0..sessions.len());
            let entry = &mut sessions[index];
            let active = minute < entry.deadline;
            match op {
                3 => {
                    minute += 1;
                    advance(Duration::from_secs(60)).await;
                }
                4 => manager.cleanup_expired().await,
                5 => {
                    manager.revoke_all_user_sessions("fixture").await.unwrap();
                    for session in &mut sessions {
                        session.deadline = minute;
                    }
                }
                6 | 7 => {
                    let address = if op == 6 {
                        peer()
                    } else {
                        "192.0.2.2".parse().unwrap()
                    };
                    let valid = manager
                        .validate_access_token(&entry.tokens.access_token, address, None)
                        .await
                        .is_ok();
                    assert_eq!(valid, active && op == 6, "access at step {step}");
                    if valid {
                        entry.deadline = minute + 2;
                    }
                }
                _ => {
                    let old = &entry.tokens.refresh_token;
                    let result = manager.refresh_access_token(old, peer(), None).await;
                    assert_eq!(result.is_ok(), active, "renewal at step {step}");
                    if let Ok(rotated) = result {
                        assert!(matches!(
                            manager.refresh_access_token(old, peer(), None).await,
                            Err(RelayError::InvalidSession)
                        ));
                        entry.tokens = rotated;
                        entry.deadline = minute + 2;
                    }
                }
            }
        }
        let expected = sessions.iter().filter(|s| minute < s.deadline).count();
        assert_eq!(
            manager.list_user_sessions("fixture").await.len(),
            expected,
            "count at step {step}"
        );
        // Keep a small sample of ended sessions to exercise stale requests.
        if sessions.len() > 12 {
            let expired = sessions.iter().position(|s| s.deadline <= minute).unwrap();
            sessions.swap_remove(expired);
        }
    }
}
