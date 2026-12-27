//! Fixed windows for authorized requests. Reserve capacity before audit, then
//! commit only on delivery. No lock is held during I/O or across an await.

use super::ceil_seconds;
use crate::{RelayError, Result};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::time::Instant;

#[derive(Debug, Default)]
struct Window {
    start: Option<Instant>,
    used: u32,
    reserved: u32,
}

impl Window {
    fn expire(&mut self, now: Instant, width: Duration) {
        if self
            .start
            .is_some_and(|start| now.duration_since(start) >= width)
        {
            self.start = None;
            self.used = 0;
        }
        // Reservations may still be waiting on audit. They remain counted
        // until their owner commits in the current window or drops them.
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RequestBudget(Arc<Mutex<Window>>);

impl RequestBudget {
    fn state(&self) -> MutexGuard<'_, Window> {
        self.0.lock().unwrap_or_else(|err| err.into_inner())
    }

    pub(crate) fn reserve(&self, limit: u32, width: Duration) -> Result<Reservation> {
        if limit == 0 || width.is_zero() {
            return Err(RelayError::ConfigError(
                "Request quota and window must be positive".into(),
            ));
        }
        let mut state = self.state();
        let now = Instant::now();
        state.expire(now, width);
        if state.used.saturating_add(state.reserved) >= limit {
            // A pending grant can be cancelled before any window begins.
            let wait = state.start.map_or(1, |start| {
                ceil_seconds(width.saturating_sub(now.duration_since(start)))
            });
            return Err(RelayError::RateLimitExceeded(wait));
        }
        state.reserved += 1;
        Ok(Reservation {
            budget: self.clone(),
            width,
            committed: false,
        })
    }

    // A retired key cannot publish its pending grants. Transfer only the
    // actual charges and original window start to its replacement.
    pub(crate) fn after_rotation(&self) -> Self {
        let state = self.state();
        Self(Arc::new(Mutex::new(Window {
            start: state.start,
            used: state.used,
            reserved: 0,
        })))
    }

    fn is_idle(&self, now: Instant, width: Duration) -> bool {
        let state = self.state();
        state.reserved == 0
            && state
                .start
                .is_none_or(|start| now.duration_since(start) >= width)
    }
}

#[must_use = "dropping a request reservation releases its capacity"]
pub(crate) struct Reservation {
    budget: RequestBudget,
    width: Duration,
    committed: bool,
}

impl Reservation {
    pub(crate) fn commit(mut self) {
        let mut state = self.budget.state();
        let now = Instant::now();
        state.expire(now, self.width);
        state.start.get_or_insert(now);
        state.used += 1;
        state.reserved -= 1;
        self.committed = true;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.committed {
            self.budget.state().reserved -= 1;
        }
    }
}

const MINUTE: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Users {
    budgets: HashMap<String, RequestBudget>,
    last_cleanup: Instant,
}

#[derive(Debug)]
pub(crate) struct UserRequests {
    limit: u32,
    users: Mutex<Users>,
}

impl UserRequests {
    pub(crate) fn new(limit: u32) -> Self {
        Self {
            limit,
            users: Mutex::new(Users {
                budgets: HashMap::new(),
                last_cleanup: Instant::now(),
            }),
        }
    }

    pub(crate) fn reserve(&self, user_id: &str) -> Result<Reservation> {
        let mut users = self.users.lock().unwrap_or_else(|err| err.into_inner());
        let now = Instant::now();
        if now.duration_since(users.last_cleanup) >= MINUTE {
            users
                .budgets
                .retain(|_, budget| !budget.is_idle(now, MINUTE));
            users.last_cleanup = now;
        }
        // Reserve under the map lock so cleanup cannot detach a live budget.
        users
            .budgets
            .entry(user_id.to_owned())
            .or_default()
            .reserve(self.limit, MINUTE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::advance;

    #[tokio::test(start_paused = true)]
    async fn cleanup_never_detaches_a_live_reservation() {
        let users = UserRequests::new(1);
        let waiting = users.reserve("waiting").unwrap();
        users.reserve("done").unwrap().commit();
        drop(users.reserve("cancelled").unwrap());
        advance(MINUTE).await;
        assert!(matches!(
            users.reserve("waiting"),
            Err(RelayError::RateLimitExceeded(_))
        ));
        assert_eq!(users.users.lock().unwrap().budgets.len(), 1);
        waiting.commit();
        advance(MINUTE - Duration::from_millis(1)).await;
        assert!(matches!(
            users.reserve("waiting"),
            Err(RelayError::RateLimitExceeded(1))
        ));
        advance(Duration::from_millis(1)).await;
        users.reserve("waiting").unwrap().commit();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_grants_cannot_exceed_the_user_limit() {
        let users = Arc::new(UserRequests::new(7));
        let mut queue = tokio::task::JoinSet::new();
        for _ in 0..64 {
            let users = users.clone();
            queue.spawn(async move { users.reserve("same user") });
        }
        let mut grants = Vec::new();
        while let Some(outcome) = queue.join_next().await {
            match outcome.unwrap() {
                Ok(slot) => grants.push(slot),
                Err(RelayError::RateLimitExceeded(_)) => (),
                Err(e) => panic!("unexpected request error {e}"),
            }
        }
        assert_eq!(grants.len(), 7);
        users.reserve("another user").unwrap().commit();
        drop(grants.pop().unwrap());
        users.reserve("same user").unwrap().commit();
        for pending in grants {
            pending.commit();
        }
        assert!(users.reserve("same user").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn fuzz_request_reservations_match_committed_history() {
        use rand::{rngs::StdRng, Rng, SeedableRng};
        let cases = std::env::var("GPTL_FUZZ_ITERS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(1024)
            .clamp(128, 100_000);
        let mut rng = StdRng::seed_from_u64(0x0075_7361_6765);
        let mut budget = RequestBudget::default();
        let mut waiting = Vec::<Reservation>::new();
        let mut charges = Vec::<u64>::new();
        let mut now = 0;
        let limit = 5;
        for step in 0..cases {
            if charges.first().is_some_and(|t| now >= *t + 60_000) {
                charges.clear();
            }
            match rng.gen_range(0..12) {
                0..=2 => {
                    let elapsed = [1, 999, 1000, 59_999, 60_000, 90_000][rng.gen_range(0..6)];
                    now += elapsed;
                    advance(Duration::from_millis(elapsed)).await;
                }
                3 if !waiting.is_empty() => {
                    // Cancel a pending call, including across window boundaries.
                    drop(waiting.swap_remove(rng.gen_range(0..waiting.len())));
                }
                4..=5 if !waiting.is_empty() => {
                    waiting
                        .swap_remove(rng.gen_range(0..waiting.len()))
                        .commit();
                    charges.push(now);
                }
                6 => {
                    budget = budget.after_rotation();
                    waiting.clear();
                }
                _ => {
                    let result = budget.reserve(limit, MINUTE);
                    if charges.len() + waiting.len() == limit as usize {
                        let expected = charges
                            .first()
                            .map_or(1, |t| (*t + 60_000 - now).div_ceil(1000));
                        assert!(
                            matches!(result, Err(RelayError::RateLimitExceeded(s)) if s == expected),
                            "retry at step {step}"
                        );
                    } else {
                        waiting.push(result.unwrap());
                    }
                }
            }
            assert!(
                charges.len() + waiting.len() <= limit as usize,
                "step {step}"
            );
        }
    }
}
