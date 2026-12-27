//! Fixed-window request limits and authentication penalties.
//!
//! Elapsed time uses the monotonic runtime clock. UTC is used only for the
//! human-readable unlock time. The separate governor module offers token buckets.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration as Wait;
use time::{OffsetDateTime, SignedDuration as Duration};
use tokio::sync::{Mutex, MutexGuard};
use tokio::time::Instant;

pub mod captcha;
pub mod governor;
pub(crate) mod requests;

pub use captcha::{CaptchaChallenge, CaptchaGenerator, CaptchaVerification};
pub use governor::{GovernorRateLimiter, Quota};

const FAILURE_RETENTION: Wait = Wait::from_secs(86_400);
const CLEANUP_INTERVAL: Wait = Wait::from_secs(60);

/// Request budgets and progressive penalties for peers and accounts.
pub struct AuthRateLimiter {
    // A success or failure updates both records atomically. The guard is
    // never held over I/O, a password check, or another await.
    attempts: Mutex<Attempts>,
    config: RateLimitConfig,
    base_lockout_secs: u64,
}

impl std::fmt::Debug for AuthRateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthRateLimiter")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

pub(crate) struct Attempts {
    peers: HashMap<IpAddr, Budget>,
    accounts: HashMap<String, Budget>,
    last_cleanup: Instant,
}

impl Attempts {
    fn check_penalties(&self, ip: IpAddr, username: &str, now: Instant) -> crate::Result<()> {
        if let Some(peer) = self.peers.get(&ip.to_canonical()) {
            let remaining = peer.penalty(now);
            if !remaining.is_zero() {
                return Err(crate::RelayError::RateLimitExceeded(ceil_seconds(
                    remaining,
                )));
            }
        }
        if let Some(account) = self.accounts.get(username) {
            account.check_lockout(now)?;
        }
        Ok(())
    }

    fn clear_failures(&mut self, ip: IpAddr, username: &str) {
        if let Some(peer) = self.peers.get_mut(&ip.to_canonical()) {
            peer.failures = 0;
            peer.blocked_until = None;
        }
        if let Some(account) = self.accounts.get_mut(username) {
            account.failures = 0;
        }
    }

    pub(crate) fn accept_login(&mut self, ip: IpAddr, username: &str) -> crate::Result<()> {
        self.check_penalties(ip, username, Instant::now())?;
        self.clear_failures(ip, username);
        Ok(())
    }
}

struct Budget {
    requests: u32,
    window_start: Instant,
    failures: u32,
    last_failure: Instant,
    blocked_until: Option<Instant>,
}

impl Budget {
    fn new(now: Instant) -> Self {
        Self {
            requests: 0,
            window_start: now,
            failures: 0,
            last_failure: now,
            blocked_until: None,
        }
    }

    fn failures(&self, now: Instant) -> u32 {
        if now.duration_since(self.last_failure) >= FAILURE_RETENTION {
            0
        } else {
            self.failures
        }
    }

    fn record_failure(&mut self, now: Instant) -> u32 {
        self.failures = self.failures(now).saturating_add(1);
        self.last_failure = now;
        self.failures
    }

    fn penalty(&self, now: Instant) -> Wait {
        self.blocked_until
            .map_or(Wait::ZERO, |end| end.saturating_duration_since(now))
    }

    fn check_lockout(&self, now: Instant) -> crate::Result<()> {
        let remaining = self.penalty(now);
        if remaining.is_zero() {
            return Ok(());
        }
        Err(crate::RelayError::AccountLocked(format!(
            "Account locked for {} more seconds",
            ceil_seconds(remaining)
        )))
    }

    fn retained(&self, now: Instant, window: Wait) -> bool {
        (self.requests > 0 && now.duration_since(self.window_start) < window)
            || self.failures(now) != 0
            || !self.penalty(now).is_zero()
    }

    fn charge(&mut self, now: Instant, window: Wait, limit: u32) -> crate::Result<()> {
        let elapsed = now.duration_since(self.window_start);
        let fresh = self.requests == 0 || elapsed >= window;
        let mut wait = self.penalty(now);
        if limit == 0 {
            wait = wait.max(window);
        } else if !fresh && self.requests >= limit {
            wait = wait.max(window - elapsed);
        }
        if !wait.is_zero() {
            return Err(crate::RelayError::RateLimitExceeded(ceil_seconds(wait)));
        }
        // A failed retry during backoff must not start the next window.
        if fresh {
            self.window_start = now;
            self.requests = 0;
        }
        self.requests += 1;
        Ok(())
    }
}

fn ceil_seconds(wait: Wait) -> u64 {
    wait.as_secs()
        .saturating_add(u64::from(wait.subsec_nanos() != 0))
}

impl AuthRateLimiter {
    /// Create a new rate limiter with default configuration.
    pub fn new() -> Self {
        Self::with_config(RateLimitConfig::default())
    }

    /// Create a limiter with custom per-IP and account windows.
    pub fn with_config(mut config: RateLimitConfig) -> Self {
        config.account_lockout_threshold = config.account_lockout_threshold.max(1);
        Self {
            attempts: Mutex::new(Attempts {
                peers: HashMap::new(),
                accounts: HashMap::new(),
                last_cleanup: Instant::now(),
            }),
            config,
            base_lockout_secs: LockoutConfig::default().base_duration_secs,
        }
    }

    /// Configure sign-in budgets independently of the anonymous connection limit.
    pub fn from_login_settings(
        auth: &crate::config::AuthConfig,
        limits: &crate::config::RateLimitSettings,
    ) -> crate::Result<Self> {
        let mut limiter = Self::with_config(RateLimitConfig::from_login_settings(auth, limits)?);
        limiter.base_lockout_secs = auth.lockout_duration_minutes as u64 * 60;
        Ok(limiter)
    }

    fn ip_window(&self) -> Wait {
        Wait::from_secs(self.config.ip_rate_limit_window_secs.max(1) as u64)
    }

    fn account_window(&self) -> Wait {
        Wait::from_secs(self.config.account_rate_limit_window_secs.max(1))
    }

    // Sweep idle records periodically, never once per connection. Each
    // lookup checks its own expiry, independent of the sweep schedule.
    async fn state(&self) -> (MutexGuard<'_, Attempts>, Instant) {
        let mut state = self.attempts.lock().await;
        let now = Instant::now();
        if now.duration_since(state.last_cleanup) >= CLEANUP_INTERVAL {
            state.peers.retain(|_, b| b.retained(now, self.ip_window()));
            state
                .accounts
                .retain(|_, b| b.retained(now, self.account_window()));
            state.last_cleanup = now;
        }
        (state, now)
    }

    /// Charge one peer request unless the peer is already limited.
    pub async fn check_ip(&self, ip: IpAddr) -> crate::Result<()> {
        let (mut state, now) = self.state().await;
        state
            .peers
            .entry(ip.to_canonical())
            .or_insert_with(|| Budget::new(now))
            .charge(now, self.ip_window(), self.config.max_requests_per_ip)
    }

    /// Check lockout and charge one account request in the same operation.
    pub async fn check_account(&self, username: &str) -> crate::Result<()> {
        let (mut state, now) = self.state().await;
        let account = state
            .accounts
            .entry(username.to_owned())
            .or_insert_with(|| Budget::new(now));
        account.check_lockout(now)?;
        account.charge(
            now,
            self.account_window(),
            self.config.max_requests_per_account,
        )
    }

    /// A bound WebAuthn challenge already used one login attempt. Still
    /// enforce any penalties imposed while the authenticator was in use.
    #[cfg(feature = "webauthn")]
    pub(crate) async fn check_continuation(&self, ip: IpAddr, username: &str) -> crate::Result<()> {
        let (state, now) = self.state().await;
        state.check_penalties(ip, username, now)
    }

    // Acquire last, after the session store, only for synchronous publication.
    pub(crate) async fn login_guard(&self) -> MutexGuard<'_, Attempts> {
        self.attempts.lock().await
    }

    /// Clear failure history on success without replenishing either request budget.
    pub async fn record_success(&self, ip: IpAddr, username: &str) {
        let (mut state, _) = self.state().await;
        state.clear_failures(ip, username);
    }

    /// Apply every applicable penalty before reporting the highest-priority action.
    pub async fn record_failure(&self, ip: IpAddr, username: &str) -> FailureAction {
        let (mut state, now) = self.state().await;
        let peer = state
            .peers
            .entry(ip.to_canonical())
            .or_insert_with(|| Budget::new(now));
        let ip_failures = peer.record_failure(now);
        let mut action = FailureAction::None;
        if ip_failures >= self.config.backoff_threshold && self.config.max_backoff_secs > 0 {
            let wait_secs = self.calculate_backoff(ip_failures).whole_seconds() as u64;
            peer.blocked_until = Some(now + Wait::from_secs(wait_secs));
            action = FailureAction::ExponentialBackoff { wait_secs };
        }
        if ip_failures >= self.config.captcha_threshold {
            action = FailureAction::CaptchaRequired;
        }

        let account = state
            .accounts
            .entry(username.to_owned())
            .or_insert_with(|| Budget::new(now));
        let failures = account.record_failure(now);
        if failures >= self.config.account_lockout_threshold {
            let duration_secs = self.calculate_lockout_duration(failures).whole_seconds() as u64;
            account.blocked_until = Some(now + Wait::from_secs(duration_secs));
            action = FailureAction::AccountLocked { duration_secs };
        }
        action
    }

    /// Report the remaining lockout without charging the account.
    pub async fn is_account_locked(&self, username: &str) -> Option<AccountLockoutInfo> {
        let (state, now) = self.state().await;
        let remaining = state.accounts.get(username)?.penalty(now);
        if remaining.is_zero() {
            return None;
        }
        Some(AccountLockoutInfo {
            locked: true,
            remaining_secs: ceil_seconds(remaining),
            // Account penalties are capped at one day.
            unlocks_at: OffsetDateTime::now_utc()
                + Duration::nanoseconds(remaining.as_nanos() as i64),
        })
    }

    /// Clear an account lock and its failure count, preserving the request budget.
    pub async fn unlock_account(&self, username: &str) -> crate::Result<()> {
        let (mut state, _) = self.state().await;
        if let Some(account) = state.accounts.get_mut(username) {
            account.blocked_until = None;
            account.failures = 0;
        }
        Ok(())
    }

    /// Return the same statistics for IPv4 and its mapped IPv6 representation.
    pub async fn get_ip_stats(&self, ip: IpAddr) -> IpFailureStats {
        let (state, now) = self.state().await;
        let peer = state.peers.get(&ip.to_canonical());
        let failure_count = peer.map_or(0, |b| b.failures(now));
        IpFailureStats {
            failure_count,
            consecutive_failures: failure_count,
            in_backoff: peer.is_some_and(|b| !b.penalty(now).is_zero()),
            captcha_required: failure_count >= self.config.captcha_threshold,
        }
    }

    fn calculate_backoff(&self, failures: u32) -> Duration {
        let exponent = failures
            .saturating_sub(self.config.backoff_threshold)
            .saturating_add(1);
        let seconds = 2_u32.saturating_pow(exponent);
        Duration::seconds(i64::from(seconds.min(self.config.max_backoff_secs)))
    }

    fn calculate_lockout_duration(&self, failures: u32) -> Duration {
        let exponent = failures.saturating_sub(self.config.account_lockout_threshold);
        let multiplier = 2_u64.saturating_pow(exponent);
        let seconds = self
            .base_lockout_secs
            .saturating_mul(multiplier)
            .min(86_400);
        Duration::seconds(seconds as i64)
    }
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

/// Rate limit configuration
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Maximum requests per IP per window
    pub max_requests_per_ip: u32,
    /// IP rate limit window in seconds
    pub ip_rate_limit_window_secs: i64,
    /// Maximum requests per account per window
    pub max_requests_per_account: u32,
    /// Account rate limit window in seconds
    pub account_rate_limit_window_secs: u64,
    /// Number of failures before exponential backoff
    pub backoff_threshold: u32,
    /// Maximum backoff duration in seconds
    pub max_backoff_secs: u32,
    /// Number of failures before CAPTCHA
    pub captcha_threshold: u32,
    /// Number of failures before account lockout
    pub account_lockout_threshold: u32,
}

impl RateLimitConfig {
    pub(crate) fn from_login_settings(
        auth: &crate::config::AuthConfig,
        limits: &crate::config::RateLimitSettings,
    ) -> crate::Result<Self> {
        for (field, count) in [
            ("auth.max_failed_attempts", auth.max_failed_attempts),
            (
                "rate_limit.login_attempts_per_ip",
                limits.login_attempts_per_ip,
            ),
            (
                "rate_limit.login_attempts_per_user",
                limits.login_attempts_per_user,
            ),
        ] {
            if count == 0 {
                return Err(crate::RelayError::ConfigError(format!(
                    "{field} must be positive"
                )));
            }
        }
        if !(1..=1440).contains(&auth.lockout_duration_minutes) {
            return Err(crate::RelayError::ConfigError(
                "auth.lockout_duration_minutes must be in 1..=1440".into(),
            ));
        }
        let max_backoff_secs = if limits.exponential_backoff {
            u32::try_from(limits.max_backoff_minutes)
                .ok()
                .and_then(|m| m.checked_mul(60))
                .filter(|s| *s > 0)
                .ok_or_else(|| {
                    crate::RelayError::ConfigError("Invalid rate_limit.max_backoff_minutes".into())
                })?
        } else {
            0
        };
        Ok(Self {
            max_requests_per_ip: limits.login_attempts_per_ip,
            max_requests_per_account: limits.login_attempts_per_user,
            account_lockout_threshold: auth.max_failed_attempts,
            captcha_threshold: auth.captcha_after_failures,
            max_backoff_secs,
            ..Default::default()
        })
    }
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_requests_per_ip: 10,
            ip_rate_limit_window_secs: 60,
            max_requests_per_account: 5,
            account_rate_limit_window_secs: 60,
            backoff_threshold: 3,
            max_backoff_secs: 3600,
            captcha_threshold: 5,
            account_lockout_threshold: 10,
        }
    }
}

/// Action to take after a failure
#[derive(Debug, Clone)]
pub enum FailureAction {
    /// No special action
    None,
    /// Require CAPTCHA
    CaptchaRequired,
    /// Apply exponential backoff
    ExponentialBackoff {
        /// Number of seconds to wait before retrying.
        wait_secs: u64,
    },
    /// Lock the account
    AccountLocked {
        /// Duration of the new account lock, in seconds.
        duration_secs: u64,
    },
}

/// Account lockout information
#[derive(Debug, Clone)]
pub struct AccountLockoutInfo {
    /// Whether access is currently blocked.
    pub locked: bool,
    /// Seconds until unlock, rounded up to the next whole second.
    pub remaining_secs: u64,
    /// UTC time when the account becomes available.
    pub unlocks_at: OffsetDateTime,
}

/// IP failure statistics
#[derive(Debug, Clone)]
pub struct IpFailureStats {
    /// Failed authentication attempts in the retained IP record.
    pub failure_count: u32,
    /// Failures since the last recorded success for this IP.
    pub consecutive_failures: u32,
    /// Whether a retry delay is active for this IP.
    pub in_backoff: bool,
    /// Whether the failure count meets the CAPTCHA threshold.
    pub captcha_required: bool,
}

/// Lockout configuration
#[derive(Debug, Clone)]
pub struct LockoutConfig {
    /// Failure threshold for lockout
    pub failure_threshold: u32,
    /// Base lockout duration in seconds
    pub base_duration_secs: u64,
    /// Maximum lockout duration in seconds
    pub max_duration_secs: u64,
}

impl Default for LockoutConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            base_duration_secs: 900,  // 15 minutes
            max_duration_secs: 86400, // 24 hours
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn captcha_and_lockout_do_not_cancel_peer_backoff() {
        let limiter = AuthRateLimiter::with_config(RateLimitConfig {
            backoff_threshold: 1,
            captcha_threshold: 1,
            account_lockout_threshold: 2,
            ..Default::default()
        });
        let ip = "192.0.2.4".parse().unwrap();
        assert!(matches!(
            limiter.record_failure(ip, "alice").await,
            FailureAction::CaptchaRequired
        ));
        assert!(limiter.get_ip_stats(ip).await.in_backoff);
        assert!(matches!(
            limiter.check_ip(ip).await,
            Err(crate::RelayError::RateLimitExceeded(_))
        ));
        assert!(matches!(
            limiter.record_failure(ip, "alice").await,
            FailureAction::AccountLocked { duration_secs: 900 }
        ));
        assert!(limiter.get_ip_stats(ip).await.in_backoff);
        assert!(limiter.check_account("alice").await.is_err());
        limiter.unlock_account("alice").await.unwrap();
        assert!(limiter.check_account("alice").await.is_ok());
        assert!(limiter.check_ip(ip).await.is_err());
    }

    #[tokio::test]
    async fn mapped_peers_share_quota_failures_and_recovery() {
        let limiter = AuthRateLimiter::with_config(RateLimitConfig {
            max_requests_per_ip: 1,
            backoff_threshold: 1,
            ..Default::default()
        });
        let ip = "192.0.2.5".parse().unwrap();
        let mapped = "::ffff:192.0.2.5".parse().unwrap();
        limiter.check_ip(ip).await.unwrap();
        assert!(limiter.check_ip(mapped).await.is_err());
        limiter.record_failure(mapped, "alice").await;
        assert!(limiter.get_ip_stats(ip).await.in_backoff);
        limiter.record_success(ip, "alice").await;
        assert_eq!(limiter.get_ip_stats(mapped).await.failure_count, 0);
        assert!(!limiter.get_ip_stats(mapped).await.in_backoff);
        assert!(limiter.check_ip(ip).await.is_err());
    }

    #[test]
    fn first_lockout_uses_the_base_interval_and_later_ones_are_bounded() {
        let limiter = AuthRateLimiter::new();
        let threshold = limiter.config.account_lockout_threshold;
        assert_eq!(
            limiter.calculate_lockout_duration(threshold),
            Duration::minutes(15)
        );
        assert_eq!(
            limiter.calculate_lockout_duration(threshold + 1),
            Duration::minutes(30)
        );
        assert_eq!(
            limiter.calculate_lockout_duration(u32::MAX),
            Duration::hours(24)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn configured_penalties_expire_on_exact_boundaries() {
        use crate::config::{AuthConfig, RateLimitSettings};
        let mut auth = AuthConfig {
            max_failed_attempts: 3,
            lockout_duration_minutes: 2,
            ..Default::default()
        };
        let mut limits = RateLimitSettings {
            enabled: false,
            login_attempts_per_ip: 1,
            login_attempts_per_user: 1,
            ..Default::default()
        };
        let limiter = AuthRateLimiter::from_login_settings(&auth, &limits).unwrap();
        let ip = "192.0.2.15".parse().unwrap();
        limiter.check_ip(ip).await.unwrap();
        assert!(limiter.check_ip(ip).await.is_err());
        limiter.check_account("a").await.unwrap();
        assert!(limiter.check_account("a").await.is_err());
        for _ in 0..3 {
            limiter.record_failure(ip, "a").await;
        }
        assert_eq!(
            limiter.is_account_locked("a").await.unwrap().remaining_secs,
            120
        );
        assert!(limiter.get_ip_stats(ip).await.in_backoff);
        tokio::time::advance(Wait::from_secs(2)).await;
        assert!(!limiter.get_ip_stats(ip).await.in_backoff);
        assert!(matches!(
            limiter.check_ip(ip).await,
            Err(crate::RelayError::RateLimitExceeded(58))
        ));
        tokio::time::advance(Wait::from_millis(117_999)).await;
        assert_eq!(
            limiter.is_account_locked("a").await.unwrap().remaining_secs,
            1
        );
        tokio::time::advance(Wait::from_millis(1)).await;
        limiter.check_account("a").await.unwrap();
        tokio::time::advance(FAILURE_RETENTION).await;
        assert_eq!(limiter.get_ip_stats(ip).await.failure_count, 0);
        assert!(matches!(
            limiter.record_failure(ip, "a").await,
            FailureAction::None
        ));
        limits.exponential_backoff = false;
        let limiter = AuthRateLimiter::from_login_settings(&auth, &limits).unwrap();
        for _ in 0..3 {
            limiter.record_failure(ip, "a").await;
        }
        assert!(!limiter.get_ip_stats(ip).await.in_backoff);
        assert!(limiter.is_account_locked("a").await.is_some());
        auth.lockout_duration_minutes = i64::MAX;
        assert!(AuthRateLimiter::from_login_settings(&auth, &limits).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_mapped_peers_consume_one_request_budget() {
        let limiter = std::sync::Arc::new(AuthRateLimiter::new());
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..64 {
            let limiter = limiter.clone();
            tasks.spawn(async move {
                let ip = if i % 2 == 0 {
                    "192.0.2.5"
                } else {
                    "::ffff:192.0.2.5"
                };
                limiter.check_ip(ip.parse().unwrap()).await
            });
        }
        let mut successes = 0;
        while let Some(result) = tasks.join_next().await {
            match result.unwrap() {
                Ok(()) => successes += 1,
                Err(crate::RelayError::RateLimitExceeded(_)) => {}
                Err(err) => panic!("unexpected error {err}"),
            }
        }
        assert_eq!(successes, 10);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_locks_are_inactive_even_before_cleanup() {
        let limiter = AuthRateLimiter::with_config(RateLimitConfig {
            account_lockout_threshold: 0,
            ..Default::default()
        });
        let ip = "192.0.2.1".parse().unwrap();
        assert!(matches!(
            limiter.record_failure(ip, "user").await,
            FailureAction::AccountLocked { .. }
        ));
        assert!(matches!(
            limiter.check_account("user").await,
            Err(crate::RelayError::AccountLocked(_))
        ));
        let lock = limiter.is_account_locked("user").await.unwrap();
        tokio::time::advance(Wait::from_secs(lock.remaining_secs)).await;
        assert!(limiter.is_account_locked("user").await.is_none());
        assert!(limiter.check_account("user").await.is_ok());
        assert_eq!(ceil_seconds(Wait::ZERO), 0);
        assert_eq!(ceil_seconds(Wait::from_millis(1)), 1);
        assert_eq!(ceil_seconds(Wait::from_secs(1)), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn account_cleanup_respects_active_windows_and_large_limits() {
        let limiter = AuthRateLimiter::with_config(RateLimitConfig {
            account_rate_limit_window_secs: u64::MAX,
            max_requests_per_account: 1,
            ..Default::default()
        });
        limiter.check_account("user").await.unwrap();
        assert!(limiter.check_account("user").await.is_err());
        let normal = AuthRateLimiter::new();
        normal.check_account("old").await.unwrap();
        normal.check_ip("192.0.2.5".parse().unwrap()).await.unwrap();
        tokio::time::advance(Wait::from_secs(2 * 86_400)).await;
        normal.check_account("another").await.unwrap();
        let (state, _) = normal.state().await;
        assert!(!state.accounts.contains_key("old"));
        assert!(state.peers.is_empty());
        assert!(limiter.check_account("user").await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn retries_respect_the_remaining_window_and_do_not_extend_it() {
        let limiter = AuthRateLimiter::with_config(RateLimitConfig {
            max_requests_per_ip: 1,
            max_requests_per_account: 1,
            ..Default::default()
        });
        let ip = "192.0.2.31".parse().unwrap();
        limiter.check_ip(ip).await.unwrap();
        limiter.check_account("user").await.unwrap();
        tokio::time::advance(Wait::from_secs(20)).await;
        for result in [
            limiter.check_ip(ip).await,
            limiter.check_account("user").await,
        ] {
            assert!(matches!(
                result,
                Err(crate::RelayError::RateLimitExceeded(40))
            ));
        }
        tokio::time::advance(Wait::from_millis(39_999)).await;
        assert!(matches!(
            limiter.check_ip(ip).await,
            Err(crate::RelayError::RateLimitExceeded(1))
        ));
        tokio::time::advance(Wait::from_millis(1)).await;
        limiter.check_ip(ip).await.unwrap();
        limiter.check_account("user").await.unwrap();
    }

    #[tokio::test]
    async fn test_rate_limit_config() {
        let config = RateLimitConfig::default();
        assert_eq!(config.max_requests_per_ip, 10);
        assert_eq!(config.backoff_threshold, 3);
        assert_eq!(config.captcha_threshold, 5);
    }

    #[tokio::test]
    async fn test_failure_action_progression() {
        let limiter = AuthRateLimiter::new();
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        let username = "testuser";

        // First 2 failures: No action
        for _ in 0..2 {
            let action = limiter.record_failure(ip, username).await;
            assert!(matches!(action, FailureAction::None));
        }

        // 3rd failure: Backoff
        let action = limiter.record_failure(ip, username).await;
        assert!(matches!(action, FailureAction::ExponentialBackoff { .. }));

        // Reset limiter state
        limiter.record_success(ip, username).await;

        // Test CAPTCHA threshold
        for _ in 0..5 {
            limiter.record_failure(ip, username).await;
        }
        let action = limiter.record_failure(ip, username).await;
        assert!(matches!(action, FailureAction::CaptchaRequired));
    }

    #[tokio::test(start_paused = true)]
    async fn test_account_rate_limit_window_resets() {
        // An account must NOT be permanently blocked after max requests; the
        // counter must reset once the window elapses. Previously it never did,
        // so a few requests against any username locked it out indefinitely.
        let config = RateLimitConfig {
            max_requests_per_account: 2,
            account_rate_limit_window_secs: 60,
            ..RateLimitConfig::default()
        };
        let limiter = AuthRateLimiter::with_config(config);
        let user = "victim";

        assert!(limiter.check_account(user).await.is_ok());
        assert!(limiter.check_account(user).await.is_ok());
        // Third within the window is blocked.
        assert!(limiter.check_account(user).await.is_err());

        tokio::time::advance(Wait::from_secs(60)).await;

        // After the window, requests are allowed again.
        assert!(
            limiter.check_account(user).await.is_ok(),
            "counter must reset after the rate-limit window elapses"
        );
    }

    #[test]
    fn test_backoff_calculation() {
        let limiter = AuthRateLimiter::new();

        // Test exponential growth
        let b1 = limiter.calculate_backoff(3);
        assert_eq!(b1.whole_seconds(), 2); // 2^1

        let b2 = limiter.calculate_backoff(4);
        assert_eq!(b2.whole_seconds(), 4); // 2^2

        let b3 = limiter.calculate_backoff(5);
        assert_eq!(b3.whole_seconds(), 8); // 2^3
    }
}
