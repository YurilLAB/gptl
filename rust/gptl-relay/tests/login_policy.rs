//! Compare public rate-limit decisions with a small history of accepted requests.
//! A paused clock exercises expiration boundaries without sleeps or network I/O.

use gptl_relay::rate_limit::{AuthRateLimiter, FailureAction, RateLimitConfig};
use gptl_relay::RelayError;
use rand::{rngs::StdRng, Rng, SeedableRng};
use std::time::Duration;

#[derive(Default)]
struct Window(Vec<u64>);

impl Window {
    fn check(&mut self, now: u64, width: u64, limit: usize, penalty: u64) -> Option<u64> {
        if self.0.first().is_some_and(|start| now >= start + width) {
            self.0.clear();
        }
        let retry = if self.0.len() == limit {
            penalty.max(self.0[0] + width)
        } else {
            penalty
        };
        if retry > now {
            Some((retry - now).div_ceil(1000))
        } else {
            self.0.push(now);
            None
        }
    }
}

#[tokio::test(start_paused = true)]
async fn fuzz_login_policy_matches_request_history() {
    let cases = std::env::var("GPTL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1024)
        .clamp(128, 65_536);
    let mut rng = StdRng::seed_from_u64(0x7261_7465);
    let ip = "192.0.2.12".parse().unwrap();
    let mapped = "::ffff:192.0.2.12".parse().unwrap();
    let user = "fixture";
    let limiter = AuthRateLimiter::with_config(RateLimitConfig {
        max_requests_per_ip: 2,
        ip_rate_limit_window_secs: 5,
        max_requests_per_account: 3,
        account_rate_limit_window_secs: 7,
        backoff_threshold: 2,
        max_backoff_secs: 8,
        captcha_threshold: 4,
        account_lockout_threshold: 3,
    });
    let (mut peer, mut account) = (Window::default(), Window::default());
    let mut now = 0;
    let mut last_failure = 0;
    let (mut peer_failures, mut account_failures) = (0, 0);
    let (mut backoff, mut lock) = (0, 0);
    for step in 0..cases {
        let addr = if rng.gen() { ip } else { mapped };
        match rng.gen_range(0..16) {
            0..=3 => {
                let ms = [1, 999, 1000, 4999, 5000, 7000, 900_000, 86_400_000][rng.gen_range(0..8)];
                tokio::time::advance(Duration::from_millis(ms)).await;
                now += ms;
                if now - last_failure >= 86_400_000 {
                    peer_failures = 0;
                    account_failures = 0;
                }
            }
            4..=6 => {
                last_failure = now;
                peer_failures += 1;
                account_failures += 1;
                let action = limiter.record_failure(addr, user).await;
                let seconds = match peer_failures {
                    1 => 0,
                    2 => 2,
                    3 => 4,
                    _ => 8,
                };
                backoff = now + seconds * 1000;
                if account_failures >= 3 {
                    let minutes =
                        [15, 30, 60, 120, 240, 480, 960, 1440][(account_failures - 3).min(7)];
                    lock = now + minutes * 60_000;
                    assert!(
                        matches!(action, FailureAction::AccountLocked { duration_secs } if duration_secs == minutes * 60)
                    );
                } else if peer_failures >= 4 {
                    assert!(matches!(action, FailureAction::CaptchaRequired));
                } else if seconds != 0 {
                    assert!(
                        matches!(action, FailureAction::ExponentialBackoff { wait_secs } if wait_secs == seconds)
                    );
                } else {
                    assert!(matches!(action, FailureAction::None));
                }
            }
            7 => {
                limiter.record_success(addr, user).await;
                peer_failures = 0;
                account_failures = 0;
                backoff = 0;
            }
            8 => {
                limiter.unlock_account(user).await.unwrap();
                lock = 0;
                account_failures = 0;
            }
            9..=12 => {
                let expected = peer.check(now, 5000, 2, backoff);
                let got = match limiter.check_ip(addr).await {
                    Ok(()) => None,
                    Err(RelayError::RateLimitExceeded(wait)) => Some(wait),
                    Err(e) => panic!("unexpected peer error at step {step}: {e}"),
                };
                assert_eq!(got, expected, "peer at step {step}, {now} ms");
            }
            _ => {
                let result = limiter.check_account(user).await;
                if lock > now {
                    assert!(matches!(result, Err(RelayError::AccountLocked(_))));
                } else {
                    let expected = account.check(now, 7000, 3, 0);
                    let got = match result {
                        Ok(()) => None,
                        Err(RelayError::RateLimitExceeded(wait)) => Some(wait),
                        Err(e) => panic!("unexpected account error at step {step}: {e}"),
                    };
                    assert_eq!(got, expected, "account at step {step}, {now} ms");
                }
            }
        }
        let stats = limiter.get_ip_stats(ip).await;
        assert_eq!(
            stats.failure_count, peer_failures,
            "failures at step {step}"
        );
        assert_eq!(stats.in_backoff, backoff > now, "backoff at step {step}");
        assert_eq!(stats.captcha_required, peer_failures >= 4);
        let locked = limiter
            .is_account_locked(user)
            .await
            .map(|l| l.remaining_secs);
        assert_eq!(
            locked,
            (lock > now).then(|| (lock - now).div_ceil(1000)),
            "lock at step {step}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_denied_retry_does_not_start_the_next_window() {
    let limiter = AuthRateLimiter::with_config(RateLimitConfig {
        max_requests_per_ip: 1,
        ip_rate_limit_window_secs: 5,
        backoff_threshold: 1,
        ..Default::default()
    });
    let ip = "192.0.2.44".parse().unwrap();
    limiter.check_ip(ip).await.unwrap();
    tokio::time::advance(Duration::from_secs(4)).await;
    limiter.record_failure(ip, "fixture").await;
    // The previous window ends before the two-second backoff does.
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(matches!(
        limiter.check_ip(ip).await,
        Err(RelayError::RateLimitExceeded(1))
    ));
    tokio::time::advance(Duration::from_secs(1)).await;
    limiter.check_ip(ip).await.unwrap();
    assert!(matches!(
        limiter.check_ip(ip).await,
        Err(RelayError::RateLimitExceeded(5))
    ));
}
