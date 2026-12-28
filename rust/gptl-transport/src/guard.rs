//! Persistent entry guard selection.
//!
//! Guards are long-lived entry relays.  The client picks a small set (typically
//! 2-3) and uses them exclusively as first hops.  This prevents an adversary
//! from mapping a client's circuits by observing which relays are contacted.
//!
//! Guard state is serialised to JSON so that the same guards survive restarts.

use crate::{bootstrap::RelayDescriptor, TransportError};
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;
use tracing::{debug, info, warn};

// ── Configuration ─────────────────────────────────────────────────────────────

/// Tuning parameters for guard selection and rotation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardConfig {
    /// How many guards to maintain simultaneously.
    pub num_guards: usize,
    /// Rotate a guard after it has been selected for this many days.
    pub rotation_days: u64,
    /// Minimum number of usable guards before we fall back to the full relay list.
    pub min_guards: usize,
    /// Maximum consecutive connection failures before a guard is considered unusable.
    pub max_failures: u32,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            num_guards: 3,
            rotation_days: 30,
            min_guards: 1,
            max_failures: 5,
        }
    }
}

// ── GuardEntry ────────────────────────────────────────────────────────────────

/// One entry in the persistent guard set.
#[derive(Clone, Serialize, Deserialize)]
pub struct GuardEntry {
    /// The relay this guard represents.
    pub descriptor: RelayDescriptor,
    /// When this guard was first selected.
    #[serde(with = "time::serde::rfc3339")]
    pub selected_at: OffsetDateTime,
    /// The last time a circuit through this guard succeeded.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_used: Option<OffsetDateTime>,
    /// Number of consecutive failures since the last success.
    pub consecutive_failures: u32,
}

// A guard's timestamps and failure history describe local client activity.
impl std::fmt::Debug for GuardEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardEntry").finish_non_exhaustive()
    }
}

impl GuardEntry {
    /// Create a new entry selected right now.
    fn new(descriptor: RelayDescriptor) -> Self {
        Self {
            descriptor,
            selected_at: OffsetDateTime::now_utc(),
            last_used: None,
            consecutive_failures: 0,
        }
    }

    /// `true` if the guard can be used (not over the failure threshold).
    pub fn is_usable(&self, config: &GuardConfig) -> bool {
        self.consecutive_failures < config.max_failures
    }

    /// Record a successful connection through this guard.
    pub fn mark_success(&mut self) {
        self.last_used = Some(OffsetDateTime::now_utc());
        self.consecutive_failures = 0;
    }

    /// Record a failed connection attempt through this guard.
    pub fn mark_failure(&mut self) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
    }

    /// `true` if the guard has been held longer than `rotation_days`.
    fn is_expired(&self, rotation_days: u64) -> bool {
        let age = OffsetDateTime::now_utc() - self.selected_at;
        u64::try_from(age.whole_days()).is_ok_and(|days| days >= rotation_days)
    }
}

// ── GuardSet ──────────────────────────────────────────────────────────────────

/// The persistent set of selected guards.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GuardSet {
    pub guards: Vec<GuardEntry>,
}

impl GuardSet {
    // ── Persistence ──────────────────────────────────────────────────────────

    /// Load a previously saved guard set from `path`.
    ///
    /// Returns an empty `GuardSet` (not an error) when the file does not yet
    /// exist so the first-run case is handled transparently.
    pub fn load(path: &Path) -> Result<Self, TransportError> {
        match std::fs::read_to_string(path) {
            Ok(contents) => serde_json::from_str(&contents).map_err(|e| {
                TransportError::Bootstrap(format!(
                    "invalid guard state at line {}, column {}",
                    e.line(),
                    e.column()
                ))
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                debug!("guard state file absent, starting fresh");
                Ok(GuardSet::default())
            }
            Err(e) => Err(TransportError::Bootstrap(format!(
                "read guard state: {}",
                e.kind()
            ))),
        }
    }

    /// Persist the guard set to `path` (creates parent directories as needed).
    pub fn save(&self, path: &Path) -> Result<(), TransportError> {
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| TransportError::Bootstrap(format!("serialize guard state: {}", e)))?;
        crate::storage::replace_snapshot(path, &json)
            .map_err(|e| TransportError::Bootstrap(format!("write guard state: {}", e.kind())))
    }

    // ── Selection ─────────────────────────────────────────────────────────────

    /// Select a new `GuardSet` from `available` relays according to `config`.
    ///
    /// Relays that fail basic validity checks (empty nickname, address, or
    /// pubkey) are excluded from consideration.
    pub fn select_guards(available: &[RelayDescriptor], config: &GuardConfig) -> Self {
        let mut candidates: Vec<RelayDescriptor> = available
            .iter()
            .filter(|r| !r.nickname.is_empty() && !r.address.is_empty() && !r.pubkey_hex.is_empty())
            .cloned()
            .collect();

        candidates.shuffle(&mut rand::thread_rng());
        let take = config.num_guards.min(candidates.len());
        let guards = candidates
            .into_iter()
            .take(take)
            .map(GuardEntry::new)
            .collect();

        GuardSet { guards }
    }

    // ── Access ────────────────────────────────────────────────────────────────

    /// Return how many guards are stored (usable or not).
    pub fn guard_count(&self) -> usize {
        self.guards.len()
    }

    /// Pick a random usable guard that still appears in `available`.
    ///
    /// Returns `None` if no usable guard exists in the current relay list.
    pub fn get_usable_guard<'a>(
        &'a self,
        available: &'a [RelayDescriptor],
        config: &GuardConfig,
    ) -> Option<&'a RelayDescriptor> {
        // The persisted key identifies the guard. Only the current
        // directory can supply its address and nickname.
        let usable: Vec<&RelayDescriptor> = self
            .guards
            .iter()
            .filter(|g| g.is_usable(config))
            .filter_map(|g| {
                available
                    .iter()
                    .find(|r| r.pubkey_hex.eq_ignore_ascii_case(&g.descriptor.pubkey_hex))
            })
            .collect();

        usable.choose(&mut rand::thread_rng()).copied()
    }

    /// Replace guards that are either expired or no longer present in `available`.
    pub fn rotate_if_expired(&mut self, available: &[RelayDescriptor], config: &GuardConfig) {
        let mut seen = std::collections::HashSet::new();
        self.guards.retain_mut(|guard| {
            if guard.is_expired(config.rotation_days) {
                info!("rotating expired guard");
                return false;
            }
            let Some(current) = available.iter().find(|r| {
                r.pubkey_hex
                    .eq_ignore_ascii_case(&guard.descriptor.pubkey_hex)
            }) else {
                warn!("dropping guard absent from the current directory");
                return false;
            };
            guard.descriptor.clone_from(current);
            seen.insert(current.pubkey_hex.as_str())
        });

        // Top-up to the desired count.
        if self.guards.len() < config.num_guards {
            let mut candidates: Vec<RelayDescriptor> = available
                .iter()
                .filter(|r| {
                    !r.nickname.is_empty()
                        && !r.address.is_empty()
                        && !r.pubkey_hex.is_empty()
                        && !seen.contains(r.pubkey_hex.as_str())
                })
                .cloned()
                .collect();

            candidates.shuffle(&mut rand::thread_rng());
            let needed = config.num_guards - self.guards.len();
            for relay in candidates.into_iter().take(needed) {
                info!("adding new guard");
                self.guards.push(GuardEntry::new(relay));
            }
        }
    }

    // ── Mutation helpers ──────────────────────────────────────────────────────

    fn mark_success(&mut self, nickname: &str) {
        if let Some(g) = self
            .guards
            .iter_mut()
            .find(|g| g.descriptor.nickname == nickname)
        {
            g.mark_success();
        }
    }

    fn mark_failure(&mut self, nickname: &str) {
        if let Some(g) = self
            .guards
            .iter_mut()
            .find(|g| g.descriptor.nickname == nickname)
        {
            g.mark_failure();
        }
    }
}

// ── Default path ──────────────────────────────────────────────────────────────

/// Default filesystem path for persisting guard state.
///
/// Returns `None` on platforms where `dirs::data_dir()` is unavailable.
pub fn default_guard_path() -> Option<PathBuf> {
    dirs::data_dir().map(|d| d.join("gptl").join("guards.json"))
}

// ── GuardManager ─────────────────────────────────────────────────────────────

/// High-level guard management: initialise, persist, and surface an entry relay.
pub struct GuardManager {
    guard_set: GuardSet,
    config: GuardConfig,
    persist_path: Option<PathBuf>,
}

impl GuardManager {
    /// Create a new manager.  Call [`Self::initialize`] before using.
    pub fn new(config: GuardConfig, persist_path: Option<PathBuf>) -> Self {
        Self {
            guard_set: GuardSet::default(),
            config,
            persist_path,
        }
    }

    /// Load persisted state (if any) and ensure at least `min_guards` guards
    /// are selected from `available`.
    pub async fn initialize(
        &mut self,
        available: &[RelayDescriptor],
    ) -> Result<(), TransportError> {
        // Load from disk if we have a persist path.
        if let Some(ref path) = self.persist_path {
            self.guard_set = GuardSet::load(path)?;
        }

        // Remove stale/expired entries and top-up.
        self.guard_set.rotate_if_expired(available, &self.config);

        // If still empty, do a fresh selection.
        if self.guard_set.guards.is_empty() {
            self.guard_set = GuardSet::select_guards(available, &self.config);
            info!(
                "selected {} guards from {} available relays",
                self.guard_set.guard_count(),
                available.len()
            );
        }

        Ok(())
    }

    /// Return a reference to a usable entry relay.
    ///
    /// Falls back to the full `available` list when fewer than `min_guards`
    /// usable guards remain.
    pub fn select_entry_relay<'a>(
        &'a self,
        available: &'a [RelayDescriptor],
    ) -> Option<&'a RelayDescriptor> {
        let usable_count = self
            .guard_set
            .guards
            .iter()
            .filter(|g| g.is_usable(&self.config))
            .count();

        if usable_count < self.config.min_guards {
            warn!(
                "only {} usable guard(s) — falling back to full relay list",
                usable_count
            );
            return available.choose(&mut rand::thread_rng());
        }

        self.guard_set.get_usable_guard(available, &self.config)
    }

    /// Record a successful connection through the named guard.
    pub fn report_success(&mut self, nickname: &str) {
        self.guard_set.mark_success(nickname);
    }

    /// Record a failed connection attempt through the named guard.
    pub fn report_failure(&mut self, nickname: &str) {
        self.guard_set.mark_failure(nickname);
    }

    /// Persist guard state to disk (no-op if no persist path is set).
    pub async fn save(&self) -> Result<(), TransportError> {
        if let Some(ref path) = self.persist_path {
            self.guard_set.save(path)?;
            debug!("guard state saved");
        }
        Ok(())
    }

    /// Expose the current guard set (read-only).
    pub fn guard_set(&self) -> &GuardSet {
        &self.guard_set
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use time::SignedDuration as Duration;

    #[test]
    fn legacy_guard_timestamps_and_optional_last_use_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("guards.json");
        let entry = serde_json::json!({
            "descriptor": {"nickname":"entry", "address":"127.0.0.1:9001", "pubkey_hex":"aa".repeat(32)},
            "selected_at":"2024-02-29T12:34:56.123456789Z",
            "consecutive_failures": 2
        });
        for last in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!("2024-03-01T00:00:00Z")),
        ] {
            let mut data = entry.clone();
            if let Some(value) = last {
                data["last_used"] = value;
            }
            let fixture = serde_json::json!({"guards":[data]});
            std::fs::write(&path, fixture.to_string()).unwrap();
            let saved = GuardSet::load(&path).unwrap();
            saved.save(&path).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let current = &json["guards"][0];
            assert_eq!(current["selected_at"], entry["selected_at"]);
            assert_eq!(current["last_used"], fixture["guards"][0]["last_used"]);
            assert_eq!(current["consecutive_failures"], 2);
            GuardSet::load(&path).unwrap();
        }
    }

    /// Build `n` fake relay descriptors with distinct keys and addresses.
    fn make_relays(n: usize) -> Vec<RelayDescriptor> {
        (0..n)
            .map(|i| RelayDescriptor {
                nickname: format!("relay-{}", i),
                address: format!("10.0.{}.{}:9001", i / 256, i % 256),
                // 64 hex chars = 32 bytes; each relay gets a distinct key.
                pubkey_hex: format!("{:0>64}", format!("{:x}", i + 1)),
            })
            .collect()
    }

    // ── select_guards ─────────────────────────────────────────────────────────

    #[test]
    fn test_guard_selection_picks_correct_count() {
        let relays = make_relays(10);
        let config = GuardConfig {
            num_guards: 3,
            ..Default::default()
        };
        let gs = GuardSet::select_guards(&relays, &config);
        assert_eq!(gs.guard_count(), 3);
    }

    #[test]
    fn test_guard_selection_with_fewer_relays_than_num_guards() {
        let relays = make_relays(2);
        let config = GuardConfig {
            num_guards: 5,
            ..Default::default()
        };
        let gs = GuardSet::select_guards(&relays, &config);
        assert_eq!(gs.guard_count(), 2);
    }

    #[test]
    fn test_guard_selection_excludes_invalid_relays() {
        let mut relays = make_relays(5);
        // Inject an invalid relay with an empty nickname.
        relays.push(RelayDescriptor {
            nickname: "".into(),
            address: "10.0.5.1:9001".into(),
            pubkey_hex: "a".repeat(64),
        });
        let config = GuardConfig {
            num_guards: 6,
            ..Default::default()
        };
        let gs = GuardSet::select_guards(&relays, &config);
        // At most 5 valid relays can be picked.
        assert!(gs.guard_count() <= 5);
        assert!(gs.guards.iter().all(|g| !g.descriptor.nickname.is_empty()));
    }

    // ── Serialization roundtrip ───────────────────────────────────────────────

    #[test]
    fn test_guard_set_serialization_roundtrip() {
        let relays = make_relays(3);
        let config = GuardConfig::default();
        let original = GuardSet::select_guards(&relays, &config);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("guards.json");

        original.save(&path).unwrap();
        let loaded = GuardSet::load(&path).unwrap();

        assert_eq!(original.guard_count(), loaded.guard_count());
        for (a, b) in original.guards.iter().zip(loaded.guards.iter()) {
            assert_eq!(a.descriptor.pubkey_hex, b.descriptor.pubkey_hex);
        }
    }

    #[test]
    fn test_load_nonexistent_returns_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nonexistent.json");
        let gs = GuardSet::load(&path).unwrap();
        assert_eq!(gs.guard_count(), 0);
    }

    // ── Rotation ──────────────────────────────────────────────────────────────

    #[test]
    fn guard_identity_uses_the_current_directory_and_keeps_history() {
        let config = GuardConfig::default();
        let mut relays = make_relays(1);
        relays[0].pubkey_hex = "ab".repeat(32);
        let mut set = GuardSet::select_guards(&relays, &config);
        set.guards[0].mark_failure();
        let since = set.guards[0].selected_at;

        relays[0].address = "127.0.0.1:9002".into();
        relays[0].nickname = "renamed".into();
        assert_eq!(set.get_usable_guard(&relays, &config), Some(&relays[0]));
        relays[0].pubkey_hex = relays[0].pubkey_hex.to_uppercase();
        set.rotate_if_expired(&relays, &config);
        assert_eq!(set.guards.len(), 1);
        assert_eq!(set.guards[0].descriptor, relays[0]);
        assert_eq!(set.guards[0].selected_at, since);
        assert_eq!(set.guards[0].consecutive_failures, 1);
    }

    #[test]
    fn guard_rotation_handles_large_intervals_without_overflow() {
        let guard = GuardEntry::new(make_relays(1).remove(0));
        assert!(!guard.is_expired(u64::MAX));
        assert!(guard.is_expired(0));
    }

    #[test]
    fn test_rotation_replaces_expired_guards() {
        let relays = make_relays(10);
        let config = GuardConfig {
            num_guards: 3,
            rotation_days: 30,
            ..Default::default()
        };
        let mut gs = GuardSet::select_guards(&relays, &config);

        // Artificially age all guards beyond the rotation window.
        let old_time = OffsetDateTime::now_utc() - Duration::days(31);
        for g in &mut gs.guards {
            g.selected_at = old_time;
        }

        gs.rotate_if_expired(&relays, &config);

        // After rotation: still 3 guards, all with a fresh selection timestamp
        // (within a few seconds of now rather than 31 days ago).
        assert_eq!(gs.guard_count(), 3);
        let threshold = OffsetDateTime::now_utc() - Duration::seconds(5);
        for g in &gs.guards {
            assert!(
                g.selected_at > threshold,
                "rotated guard '{}' should have a fresh selected_at, got {}",
                g.descriptor.nickname,
                g.selected_at
            );
        }
    }

    #[test]
    fn test_rotation_drops_guards_not_in_available() {
        let relays = make_relays(5);
        let config = GuardConfig {
            num_guards: 3,
            ..Default::default()
        };
        let mut gs = GuardSet::select_guards(&relays, &config);

        // Pass an empty available list — all guards should be dropped.
        gs.rotate_if_expired(&[], &config);
        assert_eq!(gs.guard_count(), 0);
    }

    // ── Failure tracking ──────────────────────────────────────────────────────

    #[test]
    fn test_failure_tracking_marks_guard_unusable() {
        let mut entry = GuardEntry::new(make_relays(1).remove(0));
        let config = GuardConfig {
            max_failures: 5,
            ..Default::default()
        };

        for _ in 0..5 {
            assert!(entry.is_usable(&config), "should still be usable");
            entry.mark_failure();
        }
        assert!(
            !entry.is_usable(&config),
            "should be unusable after max_failures"
        );
    }

    #[test]
    fn test_mark_success_resets_failures() {
        let mut entry = GuardEntry::new(make_relays(1).remove(0));
        let config = GuardConfig {
            max_failures: 3,
            ..Default::default()
        };

        entry.mark_failure();
        entry.mark_failure();
        entry.mark_success();

        assert_eq!(entry.consecutive_failures, 0);
        assert!(entry.is_usable(&config));
    }

    // ── get_usable_guard ──────────────────────────────────────────────────────

    #[test]
    fn test_get_usable_guard_returns_valid_entry() {
        let relays = make_relays(5);
        let config = GuardConfig {
            num_guards: 3,
            ..Default::default()
        };
        let gs = GuardSet::select_guards(&relays, &config);

        let guard = gs.get_usable_guard(&relays, &config);
        assert!(guard.is_some(), "should find a usable guard");

        // The returned guard must exist in the available list.
        let available_keys: std::collections::HashSet<&str> =
            relays.iter().map(|r| r.pubkey_hex.as_str()).collect();
        assert!(available_keys.contains(guard.unwrap().pubkey_hex.as_str()));
    }

    #[test]
    fn test_get_usable_guard_none_when_not_in_available() {
        let relays = make_relays(3);
        let config = GuardConfig {
            num_guards: 3,
            ..Default::default()
        };
        let gs = GuardSet::select_guards(&relays, &config);

        // Pass an empty available list.
        let guard = gs.get_usable_guard(&[], &config);
        assert!(guard.is_none());
    }

    // ── GuardManager ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_manager_initialize_and_persist() {
        let relays = make_relays(5);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("guards.json");

        let config = GuardConfig {
            num_guards: 2,
            ..Default::default()
        };
        let mut manager = GuardManager::new(config.clone(), Some(path.clone()));
        manager.initialize(&relays).await.unwrap();
        assert_eq!(manager.guard_set().guard_count(), 2);

        manager.save().await.unwrap();

        // A second manager should load the same guards.
        let mut manager2 = GuardManager::new(config, Some(path));
        manager2.initialize(&relays).await.unwrap();
        assert_eq!(manager2.guard_set().guard_count(), 2);
    }

    #[tokio::test]
    async fn test_manager_report_failure_propagates() {
        let relays = make_relays(5);
        let config = GuardConfig {
            num_guards: 1,
            max_failures: 2,
            ..Default::default()
        };
        let mut manager = GuardManager::new(config, None);
        manager.initialize(&relays).await.unwrap();

        let nickname = manager.guard_set().guards[0].descriptor.nickname.clone();
        manager.report_failure(&nickname);
        manager.report_failure(&nickname);

        let entry = manager
            .guard_set()
            .guards
            .iter()
            .find(|g| g.descriptor.nickname == nickname)
            .unwrap();
        assert_eq!(entry.consecutive_failures, 2);
    }

    // ── select_entry_relay fallback ───────────────────────────────────────────

    /// When all guards have reached `max_failures` the manager must fall back to
    /// picking from the full available relay list rather than returning `None`.
    #[tokio::test]
    async fn test_all_guards_unusable_triggers_fallback() {
        let relays = make_relays(5);
        // Single guard, low failure threshold so we can exhaust it easily.
        let config = GuardConfig {
            num_guards: 1,
            min_guards: 1,
            max_failures: 2,
            ..Default::default()
        };
        let mut manager = GuardManager::new(config, None);
        manager.initialize(&relays).await.unwrap();

        // Drive the sole guard past its failure threshold.
        let nickname = manager.guard_set().guards[0].descriptor.nickname.clone();
        manager.report_failure(&nickname);
        manager.report_failure(&nickname);

        // Now no guards are usable; select_entry_relay should fall back to the
        // full available list and return *some* relay.
        let chosen = manager.select_entry_relay(&relays);
        assert!(
            chosen.is_some(),
            "select_entry_relay must return a relay from the fallback list when all guards are unusable"
        );
    }

    /// `mark_success` (via `report_success`) must reset `consecutive_failures`
    /// to exactly 0, not merely decrement it.
    #[tokio::test]
    async fn test_guard_success_resets_failure_count_correctly() {
        let relays = make_relays(3);
        let config = GuardConfig {
            num_guards: 1,
            max_failures: 10,
            ..Default::default()
        };
        let mut manager = GuardManager::new(config, None);
        manager.initialize(&relays).await.unwrap();

        let nickname = manager.guard_set().guards[0].descriptor.nickname.clone();

        // Accumulate several failures.
        manager.report_failure(&nickname);
        manager.report_failure(&nickname);
        manager.report_failure(&nickname);

        {
            let entry = manager
                .guard_set()
                .guards
                .iter()
                .find(|g| g.descriptor.nickname == nickname)
                .unwrap();
            assert_eq!(
                entry.consecutive_failures, 3,
                "should have 3 failures before success"
            );
        }

        // A single success must drive consecutive_failures to 0.
        manager.report_success(&nickname);

        let entry = manager
            .guard_set()
            .guards
            .iter()
            .find(|g| g.descriptor.nickname == nickname)
            .unwrap();
        assert_eq!(
            entry.consecutive_failures, 0,
            "consecutive_failures must be 0 after mark_success, not just decremented"
        );
    }

    #[test]
    fn test_corrupt_guard_state_file_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad-guards.json");
        std::fs::write(&path, "this is not valid json{{{").unwrap();
        let result = GuardSet::load(&path);
        assert!(result.is_err());
    }

    #[test]
    fn test_guard_entry_mark_failure_saturates() {
        let mut entry = GuardEntry::new(make_relays(1).remove(0));
        entry.consecutive_failures = u32::MAX - 1;
        entry.mark_failure();
        assert_eq!(entry.consecutive_failures, u32::MAX);
        entry.mark_failure();
        assert_eq!(entry.consecutive_failures, u32::MAX);
    }

    #[test]
    fn test_guard_entry_last_used_set_on_success() {
        let mut entry = GuardEntry::new(make_relays(1).remove(0));
        assert!(entry.last_used.is_none());
        entry.mark_success();
        assert!(entry.last_used.is_some());
        let diagnostic = format!("{entry:?}");
        for field in ["selected_at", "last_used", "consecutive_failures"] {
            assert!(!diagnostic.contains(field));
        }
    }

    #[tokio::test]
    async fn test_failure_counts_persist_across_restart() {
        // Regression: gptl-client used to only call save() ONCE at startup,
        // so every report_failure/report_success was forgotten on restart.
        // The fix is a periodic flusher in main(); this test verifies the
        // primitive that the flusher relies on — that save() → load()
        // preserves consecutive_failures.
        let relays = make_relays(3);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("guards.json");
        let config = GuardConfig {
            num_guards: 1,
            max_failures: 5,
            ..Default::default()
        };

        let nickname = {
            let mut mgr = GuardManager::new(config.clone(), Some(path.clone()));
            mgr.initialize(&relays).await.unwrap();
            let nick = mgr.guard_set().guards[0].descriptor.nickname.clone();
            mgr.report_failure(&nick);
            mgr.report_failure(&nick);
            mgr.report_failure(&nick);
            mgr.save().await.unwrap();
            nick
        };

        // Fresh manager loads the persisted state.
        let mut mgr2 = GuardManager::new(config, Some(path));
        mgr2.initialize(&relays).await.unwrap();
        let entry = mgr2
            .guard_set()
            .guards
            .iter()
            .find(|g| g.descriptor.nickname == nickname)
            .expect("the same guard should be loaded");
        assert_eq!(
            entry.consecutive_failures, 3,
            "consecutive_failures must survive save+load; got {}",
            entry.consecutive_failures
        );
    }

    #[tokio::test]
    async fn test_manager_without_persist_path_works() {
        let relays = make_relays(3);
        let config = GuardConfig::default();
        let mut manager = GuardManager::new(config, None);
        manager.initialize(&relays).await.unwrap();
        manager.save().await.unwrap();
        assert!(manager.guard_set().guard_count() > 0);
    }
}
