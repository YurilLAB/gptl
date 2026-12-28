//! Audit Logging with Tamper-Evident Records
//!
//! Implements secure audit logging inspired by financial and compliance systems:
//! - All authentication attempts logged
//! - Administrative actions audit trail
//! - Tamper-evident Merkle tree log structure
//! - Cryptographic chain of custody
//! - Structured JSON logging with signatures

mod persistent;

private_debug!(
    AuthEvent,
    AdminEvent,
    SecurityEventType,
    SessionEvent,
    LogEntry,
    LogEntryData,
    LogFilter,
    TamperEvidentLog
);

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::sync::{Mutex, RwLock};

/// Audit logger with tamper-evident logging
pub struct AuditLogger {
    /// Log storage
    storage: Arc<RwLock<LogStorage>>,
    /// Signing key for log entries
    signing_key: zeroize::Zeroizing<Vec<u8>>,
    /// Maximum entries in memory
    max_memory_entries: usize,
    max_age: Option<time::SignedDuration>,
    /// Minimum log level
    min_level: AuditLevel,
    enabled: bool,
    record_peer_ip: bool,
    /// Persistent storage path
    storage_path: Option<PathBuf>,
    /// Take each snapshot inside this lock so concurrent writes finish in order.
    persistence: Arc<Mutex<()>>,
    /// Held for the lifetime of a logger opened with `open_persistent`.
    writer_lock: Option<Arc<std::fs::File>>,
}

impl std::fmt::Debug for AuditLogger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLogger")
            .field("max_memory_entries", &self.max_memory_entries)
            .field("max_age", &self.max_age)
            .field("min_level", &self.min_level)
            .field("enabled", &self.enabled)
            .field("persistent", &self.storage_path.is_some())
            .field("record_peer_ip", &self.record_peer_ip)
            .finish_non_exhaustive()
    }
}

impl AuditLogger {
    // Hold the in-memory log until the pending file writer has acquired
    // persistence. Exercise real I/O with a deterministic policy-change point.
    #[cfg(test)]
    pub(crate) async fn during_write<T>(
        &self,
        operation: impl std::future::Future<Output = T>,
        change: impl std::future::Future<Output = ()>,
    ) -> T {
        assert!(self.storage_path.is_some());
        let stalled = self.storage.write().await;
        let update = async {
            while self.persistence.try_lock().is_ok() {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            change.await;
            drop(stalled);
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(operation, update).0
        })
        .await
        .expect("operation did not reach and finish the audit write")
    }

    /// Create a new audit logger
    pub fn new(signing_key: Vec<u8>) -> Self {
        Self {
            storage: Arc::new(RwLock::new(LogStorage::new())),
            signing_key: zeroize::Zeroizing::new(signing_key),
            max_memory_entries: 10000,
            max_age: None,
            min_level: AuditLevel::Info,
            enabled: true,
            record_peer_ip: false,
            storage_path: None,
            persistence: Arc::new(Mutex::new(())),
            writer_lock: None,
        }
    }

    pub(crate) fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// Opt into storing the canonical peer IP for new events. Device
    /// fingerprints are never copied from the context into new records.
    /// Existing signed entries remain unchanged.
    pub fn with_peer_ip_logging(mut self, enabled: bool) -> Self {
        self.record_peer_ip = enabled;
        self
    }

    /// Set maximum in-memory entries
    pub fn with_max_memory_entries(mut self, max: usize) -> Self {
        self.max_memory_entries = max;
        self
    }

    /// Trim the expired prefix on each append, in addition to the count
    /// limit. Opening or verifying a snapshot alone never removes records.
    pub fn with_retention_days(mut self, days: std::num::NonZeroU32) -> Self {
        self.max_age = Some(time::SignedDuration::days(days.get().into()));
        self
    }

    /// Set minimum log level
    pub fn with_min_level(mut self, level: AuditLevel) -> Self {
        self.min_level = level;
        self
    }

    /// Select a snapshot path for manual loading and saving. For automatic
    /// verification and exclusive writer ownership use [`Self::open_persistent`].
    pub fn with_persistent_storage(mut self, path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        if self.storage_path.as_ref() != Some(&path) {
            self.writer_lock = None;
        }
        self.storage_path = Some(path);
        self
    }

    /// Whether the event meets the configured minimum severity.
    pub fn records(&self, level: AuditLevel) -> bool {
        self.enabled && level >= self.min_level
    }

    /// Enable tamper-evident logging (alias for backward compatibility)
    pub fn with_tamper_evident(self, _enabled: bool) -> Self {
        // Tamper-evident logging is always enabled
        self
    }

    /// Load and verify a saved log with the same signing key before replacing memory.
    pub async fn load_from_storage(&self) -> crate::Result<()> {
        let Some(path) = &self.storage_path else {
            return Ok(());
        };
        self.load_snapshot(path, false).await
    }

    async fn load_snapshot(&self, path: &std::path::Path, required: bool) -> crate::Result<()> {
        let _persist = self.persistence.lock().await;
        let mut storage = self.storage.write().await;
        let contents = match tokio::fs::read(path).await {
            Ok(bytes) => bytes,
            Err(e) if !required && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(crate::RelayError::AuditError(format!(
                    "Failed to read log file: {e}"
                )))
            }
        };
        let log: TamperEvidentLog = serde_json::from_slice(&contents).map_err(|e| {
            // A deserializer error may echo the malformed data itself.
            crate::RelayError::AuditError(format!(
                "Failed to parse log file at line {}, column {}",
                e.line(),
                e.column()
            ))
        })?;
        let report = self.verify_entries(&log.entries);
        if log.entry_count != log.entries.len() as u64 || !report.is_valid() {
            return Err(crate::RelayError::AuditError(
                "Invalid saved audit log".into(),
            ));
        }
        // Archived logs start above zero. Resume from the last retained sequence.
        let next = match log.entries.back() {
            Some(entry) => entry
                .sequence
                .checked_add(1)
                .ok_or_else(sequence_exhausted)?,
            None => 0,
        };
        storage.entries = log.entries;
        storage.next_sequence = next;
        // Older releases calculated the root before trimming. Rebuild it
        // from the retained, individually verified entries.
        storage.update_merkle_tree();
        Ok(())
    }

    /// Atomically replace the saved log, keeping the previous snapshot on a failed write.
    pub async fn save_to_storage(&self) -> crate::Result<()> {
        let Some(path) = self.storage_path.clone() else {
            return Ok(());
        };
        let persist = self.persistence.clone().lock_owned().await;
        self.write_snapshot(path, persist, None).await
    }

    async fn write_snapshot(
        &self,
        path: PathBuf,
        persist: tokio::sync::OwnedMutexGuard<()>,
        grant: Option<(LogEntry, u64)>,
    ) -> crate::Result<()> {
        let mut log = self.export_tamper_evident_log().await;
        let storage = self.storage.clone();
        let max_entries = self.max_memory_entries;
        let max_age = self.max_age;
        let writer = self.writer_lock.clone();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            // Keep the lock until the rename finishes even if the caller cancels.
            let _persist = persist;
            let _writer = writer;
            // Stage mandatory grants in the snapshot copy. A failed write must
            // never queue a success for a later retry. Keep persistence locked
            // through both the rename and the in-memory commit on cancellation.
            let staged = grant.map(|(entry, next)| {
                let mut updated = LogStorage::new();
                updated.entries = std::mem::take(&mut log.entries);
                updated.append(entry, next, max_entries, max_age);
                log.entries = std::mem::take(&mut updated.entries);
                log.entry_count = log.entries.len() as u64;
                log.merkle_root = updated.merkle_root.clone();
                updated
            });
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            std::fs::create_dir_all(parent)?;
            let mut temp = tempfile::NamedTempFile::new_in(parent)?;
            {
                use std::io::{BufWriter, Write};
                let mut output = BufWriter::new(&mut temp);
                serde_json::to_writer_pretty(&mut output, &log)?;
                output.flush()?;
            }
            temp.as_file().sync_all()?;
            temp.persist(path).map_err(|e| e.error)?;
            if let Some(mut updated) = staged {
                updated.entries = log.entries;
                *storage.blocking_write() = updated;
            }
            Ok(())
        })
        .await
        .map_err(|e| crate::RelayError::AuditError(format!("Audit writer stopped: {e}")))?
        .map_err(|e| crate::RelayError::AuditError(format!("Failed to save audit log: {e}")))
    }

    /// Log an authentication attempt
    pub async fn log_auth_attempt(
        &self,
        event: AuthEvent,
        context: &crate::SecurityContext,
    ) -> crate::Result<LogEntry> {
        let entry = SecurityEvent::AuthAttempt(event);
        self.log(entry, context).await
    }

    /// Log an administrative action
    pub async fn log_admin_action(
        &self,
        event: AdminEvent,
        context: &crate::SecurityContext,
    ) -> crate::Result<LogEntry> {
        let entry = SecurityEvent::AdminAction(event);
        self.log(entry, context).await
    }

    /// Log a security event
    pub async fn log_security_event(
        &self,
        event: SecurityEventType,
        context: &crate::SecurityContext,
    ) -> crate::Result<LogEntry> {
        let entry = SecurityEvent::SecurityEvent(event);
        self.log(entry, context).await
    }

    /// Log a session event
    pub async fn log_session_event(
        &self,
        event: SessionEvent,
        context: &crate::SecurityContext,
    ) -> crate::Result<LogEntry> {
        let entry = SecurityEvent::SessionEvent(event);
        self.log(entry, context).await
    }

    /// Record an event that already happened. Retain it for retry after an I/O error.
    async fn log(
        &self,
        event: SecurityEvent,
        context: &crate::SecurityContext,
    ) -> crate::Result<LogEntry> {
        self.record(event, context, false, OffsetDateTime::now_utc)
            .await
    }

    /// Commit a required success event before granting access to the caller.
    pub(crate) async fn log_grant(
        &self,
        event: SecurityEvent,
        context: &crate::SecurityContext,
    ) -> crate::Result<LogEntry> {
        if self.max_memory_entries == 0 {
            return Err(crate::RelayError::AuditError(
                "Required audit records cannot be retained".into(),
            ));
        }
        self.record(event, context, true, OffsetDateTime::now_utc)
            .await
    }

    async fn record(
        &self,
        event: SecurityEvent,
        context: &crate::SecurityContext,
        require_commit: bool,
        now: fn() -> OffsetDateTime,
    ) -> crate::Result<LogEntry> {
        // Check log level
        if !self.records(event.level()) {
            return Err(crate::RelayError::AuditError(
                "Event below minimum log level".to_string(),
            ));
        }

        // Use the same lock order as load_from_storage. Otherwise a reload
        // between an append and its save could discard an acknowledged event.
        let pending = match self.storage_path.clone() {
            Some(path) => Some((path, self.persistence.clone().lock_owned().await)),
            None => None,
        };
        let mut storage = self.storage.write().await;

        // Create entry
        let sequence = storage.next_sequence;
        let timestamp = now();

        // Get previous hash for chain
        let previous_hash = storage.last_hash().unwrap_or_else(|| vec![0u8; 32]);

        // Minimize before hashing, retaining, or exposing the record.
        let mut context_data = LogContext::from(context);
        if self.record_peer_ip {
            context_data.client_ip = context.client_ip.to_canonical().to_string();
        }
        let entry_data = LogEntryData {
            sequence,
            timestamp,
            event,
            context: context_data,
            previous_hash: previous_hash.clone(),
        };

        // Calculate hash
        let hash = Self::calculate_hash(&entry_data)?;

        // Sign entry
        let signature = Self::sign_entry(&hash, &self.signing_key);

        // Create final entry
        let entry = LogEntry {
            sequence,
            timestamp,
            hash: hex_encode(&hash),
            previous_hash: hex_encode(&previous_hash),
            signature: hex_encode(&signature),
            data: entry_data,
        };

        let next = sequence.checked_add(1).ok_or_else(sequence_exhausted)?;
        let grant = if require_commit && pending.is_some() {
            Some((entry.clone(), next))
        } else {
            storage.append(entry.clone(), next, self.max_memory_entries, self.max_age);
            None
        };
        drop(storage);

        if let Some((path, persist)) = pending {
            self.write_snapshot(path, persist, grant).await?;
        }
        Ok(entry)
    }

    /// Verify log integrity
    pub async fn verify_integrity(&self) -> IntegrityReport {
        let storage = self.storage.read().await;
        self.verify_entries(&storage.entries)
    }

    fn verify_entries(&self, entries: &VecDeque<LogEntry>) -> IntegrityReport {
        let mut report = IntegrityReport {
            total_entries: entries.len(),
            valid_entries: 0,
            invalid_entries: 0,
            broken_chain_at: None,
            last_verified_sequence: 0,
        };

        // An archived log may start above zero.
        let first = entries.front().map_or(0, |entry| entry.sequence);
        let mut last_hash: Option<Vec<u8>> = None;
        for (index, entry) in entries.iter().enumerate() {
            let Some(expected) = first.checked_add(index as u64) else {
                report.broken_chain_at = Some(entry.sequence);
                break;
            };
            if entry.sequence != expected
                || last_hash
                    .as_ref()
                    .is_some_and(|prev| prev != &entry.data.previous_hash)
            {
                report.broken_chain_at = Some(expected);
                break;
            }

            // Check both copies of the metadata. The outer values drive filtering.
            let stored = hex_decode(&entry.hash);
            let valid = entry.sequence == entry.data.sequence
                && entry.timestamp == entry.data.timestamp
                && hex_decode(&entry.previous_hash).as_ref() == Some(&entry.data.previous_hash)
                && Self::calculate_hash(&entry.data).is_ok_and(|calculated| {
                    stored.as_ref() == Some(&calculated)
                        && hex_decode(&entry.signature).is_some_and(|signature| {
                            Self::verify_signature(&calculated, &signature, &self.signing_key)
                        })
                });
            if valid {
                report.valid_entries += 1;
                report.last_verified_sequence = entry.sequence;
            } else {
                report.invalid_entries += 1;
            }
            last_hash = stored;
        }
        report
    }

    /// Get log entries with filtering
    pub async fn query(&self, filter: LogFilter) -> Vec<LogEntry> {
        let storage = self.storage.read().await;

        storage
            .entries
            .iter()
            .filter(|e| filter.matches(e))
            .cloned()
            .collect()
    }

    /// Get a specific entry by sequence
    pub async fn get_entry(&self, sequence: u64) -> Option<LogEntry> {
        let storage = self.storage.read().await;
        storage
            .entries
            .iter()
            .find(|e| e.sequence == sequence)
            .cloned()
    }

    /// Get entries in a range
    pub async fn get_range(&self, start: u64, end: u64) -> Vec<LogEntry> {
        let storage = self.storage.read().await;

        storage
            .entries
            .iter()
            .filter(|e| e.sequence >= start && e.sequence <= end)
            .cloned()
            .collect()
    }

    /// Export tamper-evident log
    pub async fn export_tamper_evident_log(&self) -> TamperEvidentLog {
        let storage = self.storage.read().await;

        TamperEvidentLog {
            entries: storage.entries.clone(),
            merkle_root: storage.merkle_root.clone(),
            exported_at: OffsetDateTime::now_utc(),
            entry_count: storage.entries.len() as u64,
        }
    }

    /// Get current Merkle root
    pub async fn get_merkle_root(&self) -> Option<String> {
        let storage = self.storage.read().await;
        storage.merkle_root.clone()
    }

    /// Calculate hash of entry data
    fn calculate_hash(data: &LogEntryData) -> crate::Result<Vec<u8>> {
        let json = serde_json::to_vec(data).map_err(|e| {
            crate::RelayError::AuditError(format!("Cannot serialize audit entry: {e}"))
        })?;
        Ok(Sha256::digest(json).to_vec())
    }

    /// Sign an entry
    fn sign_entry(hash: &[u8], key: &[u8]) -> Vec<u8> {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;

        type HmacSha256 = Hmac<Sha256>;

        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC can take key of any size");
        mac.update(hash);
        mac.finalize().into_bytes().to_vec()
    }

    /// Verify signature
    fn verify_signature(hash: &[u8], signature: &[u8], key: &[u8]) -> bool {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;

        type HmacSha256 = Hmac<Sha256>;

        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC can take key of any size");
        mac.update(hash);

        mac.verify_slice(signature).is_ok()
    }
}

impl Default for AuditLogger {
    /// Build an audit logger with a freshly generated random 32-byte HMAC key.
    ///
    /// The previous implementation used `vec![0u8; 32]` — meaning any
    /// code path that constructed `AuditLogger::default()` silently produced
    /// HMAC signatures with an all-zero key, and any attacker aware of the
    /// default could forge log entries whose `verify_integrity()` would
    /// return true.  We now refuse to start with a predictable key.
    fn default() -> Self {
        use rand::RngCore;
        let mut key = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        Self::new(key)
    }
}

/// Log storage with Merkle tree
#[derive(Debug)]
struct LogStorage {
    entries: VecDeque<LogEntry>,
    merkle_tree: Vec<Vec<u8>>,
    merkle_root: Option<String>,
    next_sequence: u64,
}

impl LogStorage {
    fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            merkle_tree: Vec::new(),
            merkle_root: None,
            next_sequence: 0,
        }
    }

    fn append(
        &mut self,
        entry: LogEntry,
        next: u64,
        max_entries: usize,
        max_age: Option<time::SignedDuration>,
    ) {
        self.next_sequence = next;
        let now = entry.timestamp;
        self.entries.push_back(entry);
        // Only remove a prefix, even after a system clock change. Retained
        // records must stay contiguous with their original signed links.
        while self.entries.len() > max_entries
            || self
                .entries
                .front()
                .is_some_and(|first| max_age.is_some_and(|age| now - first.timestamp >= age))
        {
            self.entries.pop_front();
        }
        self.update_merkle_tree();
    }

    fn last_hash(&self) -> Option<Vec<u8>> {
        self.entries
            .back()
            .map(|e| hex_decode(&e.hash).unwrap_or_default())
    }

    fn update_merkle_tree(&mut self) {
        if self.entries.is_empty() {
            self.merkle_tree.clear();
            self.merkle_root = None;
            return;
        }

        // RFC 6962 Certificate-Transparency-style domain separation:
        //   leaf hash     = SHA256(0x00 || entry.hash)
        //   internal node = SHA256(0x01 || left || right)
        //
        // Without these prefixes, the raw 32-byte concatenation of two leaf
        // hashes is indistinguishable from a single internal-node input,
        // letting an attacker forge a membership proof for a non-existent
        // log entry by constructing an internal node whose preimage looks
        // like a leaf.
        let mut hashes: Vec<Vec<u8>> = self
            .entries
            .iter()
            .map(|e| {
                let raw = hex_decode(&e.hash).unwrap_or_default();
                let mut hasher = Sha256::new();
                hasher.update([0x00u8]);
                hasher.update(&raw);
                hasher.finalize().to_vec()
            })
            .collect();

        // Build tree bottom-up
        self.merkle_tree = hashes.clone();

        while hashes.len() > 1 {
            let mut next_level = Vec::new();

            for chunk in hashes.chunks(2) {
                let (left, right) = if chunk.len() == 2 {
                    (chunk[0].as_slice(), chunk[1].as_slice())
                } else {
                    // Last odd node is duplicated.
                    (chunk[0].as_slice(), chunk[0].as_slice())
                };

                let mut hasher = Sha256::new();
                hasher.update([0x01u8]);
                hasher.update(left);
                hasher.update(right);
                next_level.push(hasher.finalize().to_vec());
            }

            self.merkle_tree.extend(next_level.clone());
            hashes = next_level;
        }

        if let Some(root) = hashes.first() {
            self.merkle_root = Some(hex_encode(root));
        }
    }
}

/// Security event types
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum SecurityEvent {
    /// Result of an authentication attempt.
    AuthAttempt(AuthEvent),
    /// Administrative change to a managed resource.
    AdminAction(AdminEvent),
    /// Security incident or observation with an assigned severity.
    SecurityEvent(SecurityEventType),
    /// Transition in the lifecycle of a session.
    SessionEvent(SessionEvent),
}

impl SecurityEvent {
    /// Get log level for this event
    pub fn level(&self) -> AuditLevel {
        match self {
            SecurityEvent::AuthAttempt(e) => e.level(),
            SecurityEvent::AdminAction(_) => AuditLevel::Info,
            SecurityEvent::SecurityEvent(e) => e.level(),
            SecurityEvent::SessionEvent(SessionEvent {
                event_type: SessionEventType::Refreshed,
                ..
            }) => AuditLevel::Info,
            SecurityEvent::SessionEvent(_) => AuditLevel::Debug,
        }
    }
}

/// Authentication event
#[derive(Clone, Serialize, Deserialize)]
pub struct AuthEvent {
    /// Internal account identifier, when the account is known.
    pub user_id: Option<String>,
    /// Login name presented by the client, when available.
    pub username: Option<String>,
    /// Method used, such as `password` or `password+totp`.
    pub auth_method: String,
    /// Whether authentication completed successfully.
    pub success: bool,
    /// Explanation of the failure without secrets or tokens.
    pub failure_reason: Option<String>,
    /// Whether multiple factors were checked.
    pub mfa_used: bool,
    /// Whether a client certificate was used.
    pub client_cert: bool,
}

impl AuthEvent {
    /// Return the informational level for success or the warning level for failure.
    pub fn level(&self) -> AuditLevel {
        if self.success {
            AuditLevel::Info
        } else {
            AuditLevel::Warning
        }
    }
}

/// Administrative action event
#[derive(Clone, Serialize, Deserialize)]
pub struct AdminEvent {
    /// Operation performed by the administrator.
    pub action: String,
    /// Resource affected by the operation.
    pub target: String,
    /// Previous value, with secrets omitted.
    pub old_value: Option<String>,
    /// Resulting value, with secrets omitted.
    pub new_value: Option<String>,
    /// Account responsible for the change.
    pub admin_user_id: String,
}

/// Security event type
#[derive(Clone, Serialize, Deserialize)]
pub struct SecurityEventType {
    /// Machine-readable event name, such as `connection_accepted`.
    pub event_type: String,
    /// Impact used to select the audit level.
    pub severity: SecuritySeverity,
    /// Summary suitable for the audit log.
    pub description: String,
    /// Optional structured context stored alongside the description.
    pub details: Option<serde_json::Value>,
}

impl SecurityEventType {
    /// Map the severity to the corresponding audit level.
    pub fn level(&self) -> AuditLevel {
        match self.severity {
            SecuritySeverity::Critical => AuditLevel::Critical,
            SecuritySeverity::High => AuditLevel::Error,
            SecuritySeverity::Medium => AuditLevel::Warning,
            SecuritySeverity::Low => AuditLevel::Info,
        }
    }
}

/// Security severity levels
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum SecuritySeverity {
    /// Incident requiring immediate attention.
    Critical,
    /// Serious event recorded at the error level.
    High,
    /// Event requiring review, recorded as a warning.
    Medium,
    /// Informational security observation.
    Low,
}

/// Session event
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionEvent {
    /// Identifier of the affected session.
    pub session_id: String,
    /// Transition that occurred.
    pub event_type: SessionEventType,
    /// Account associated with this session.
    pub user_id: String,
}

/// Session event types
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SessionEventType {
    /// A session was issued.
    Created,
    /// The client renewed its access token.
    Refreshed,
    /// The session was explicitly invalidated.
    Revoked,
    /// The session reached its deadline.
    Expired,
    /// The client's address or fingerprint differed from its binding.
    BindingViolation,
}

/// Audit log level
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuditLevel {
    /// Detailed diagnostics, including session transitions.
    Debug,
    /// Routine activity such as successful sign-ins.
    Info,
    /// Events requiring review, including unsuccessful sign-ins.
    Warning,
    /// High-severity incidents and operational failures.
    Error,
    /// Incidents that require immediate attention.
    Critical,
}

/// Log entry
#[derive(Clone, Serialize, Deserialize)]
pub struct LogEntry {
    /// Position in the original log, retained across archival.
    pub sequence: u64,
    /// UTC event time used when filtering entries.
    #[serde(with = "gptl_core::timestamp")]
    pub timestamp: OffsetDateTime,
    /// Hex-encoded SHA-256 digest of the serialized entry data.
    pub hash: String,
    /// Hex-encoded digest of the preceding entry.
    pub previous_hash: String,
    /// Hex-encoded authentication tag over this entry's digest.
    pub signature: String,
    /// Event and metadata covered by the digest.
    pub data: LogEntryData,
}

/// Log entry data
#[derive(Clone, Serialize, Deserialize)]
pub struct LogEntryData {
    /// Position of this entry in the signed sequence.
    pub sequence: u64,
    /// Event time in the canonical UTC representation.
    #[serde(with = "gptl_core::timestamp")]
    pub timestamp: OffsetDateTime,
    /// Activity described by this record.
    pub event: SecurityEvent,
    /// Request metadata captured when the event occurred.
    pub context: LogContext,
    /// Raw digest of the preceding entry, or 32 zero bytes at the start.
    pub previous_hash: Vec<u8>,
}

/// Log context
#[derive(Clone, Serialize, Deserialize)]
pub struct LogContext {
    /// Authenticated account identifier, when available.
    pub user_id: Option<String>,
    /// Associated session identifier, when available.
    pub session_id: Option<String>,
    /// Identifier of the API key used for this request.
    pub api_key_id: Option<String>,
    /// "redacted" unless the logger explicitly records peer IP addresses.
    pub client_ip: String,
    /// Retained for verification of historical logs. New records use `None`.
    pub client_fingerprint: Option<String>,
    /// Identifier shared by events from this request.
    pub request_id: String,
}

private_debug!(LogContext);

impl From<&crate::SecurityContext> for LogContext {
    fn from(ctx: &crate::SecurityContext) -> Self {
        Self {
            user_id: ctx.user_id.clone(),
            session_id: ctx.session_id.clone(),
            api_key_id: ctx.api_key_id.clone(),
            client_ip: "redacted".into(),
            client_fingerprint: None,
            request_id: ctx.request_id.clone(),
        }
    }
}

/// Log filter for querying
#[derive(Clone, Default)]
pub struct LogFilter {
    /// Earliest included event time.
    pub start_time: Option<OffsetDateTime>,
    /// Latest included event time.
    pub end_time: Option<OffsetDateTime>,
    /// Match the account in the request context or authentication event.
    pub user_id: Option<String>,
    /// Included event tags. An empty list accepts all event types.
    pub event_types: Vec<String>,
    /// Lowest severity to include.
    pub min_level: Option<AuditLevel>,
}

impl LogFilter {
    /// Check whether the entry satisfies every configured filter.
    pub fn matches(&self, entry: &LogEntry) -> bool {
        if let Some(start) = self.start_time {
            if entry.timestamp < start {
                return false;
            }
        }

        if let Some(end) = self.end_time {
            if entry.timestamp > end {
                return false;
            }
        }

        if let Some(ref user_id) = self.user_id {
            // Check context user_id first; fall back to event-level user_id
            // (e.g. when SecurityContext was constructed without a user_id but
            // the AuthEvent itself carries one).
            let in_context = entry.data.context.user_id.as_ref() == Some(user_id);
            let in_event = match &entry.data.event {
                SecurityEvent::AuthAttempt(e) => e.user_id.as_ref() == Some(user_id),
                _ => false,
            };
            if !in_context && !in_event {
                return false;
            }
        }

        if !self.event_types.is_empty() {
            let tag = match &entry.data.event {
                SecurityEvent::AuthAttempt(_) => "AuthAttempt",
                SecurityEvent::AdminAction(_) => "AdminAction",
                SecurityEvent::SecurityEvent(_) => "SecurityEvent",
                SecurityEvent::SessionEvent(_) => "SessionEvent",
            };
            if !self.event_types.iter().any(|kind| kind == tag) {
                return false;
            }
        }

        if let Some(min_level) = self.min_level {
            if entry.data.event.level() < min_level {
                return false;
            }
        }

        true
    }
}

/// Integrity verification report
#[derive(Debug, Clone)]
pub struct IntegrityReport {
    /// Number of entries in the retained log.
    pub total_entries: usize,
    /// Entries whose metadata, digest and authentication tag all match.
    pub valid_entries: usize,
    /// Checked entries that failed at least one validation.
    pub invalid_entries: usize,
    /// First sequence at which ordering or linkage failed, if any.
    pub broken_chain_at: Option<u64>,
    /// Last sequence verified successfully, or zero if none were verified.
    pub last_verified_sequence: u64,
}

impl IntegrityReport {
    /// Whether every retained entry passed the sequence, hash and signature checks.
    pub fn is_valid(&self) -> bool {
        self.broken_chain_at.is_none()
            && self.invalid_entries == 0
            && self.valid_entries == self.total_entries
    }
}

/// Tamper-evident log export
#[derive(Clone, Serialize, Deserialize)]
pub struct TamperEvidentLog {
    /// Retained records in sequence order.
    pub entries: VecDeque<LogEntry>,
    /// Hex-encoded Merkle root of the retained entries, if any.
    pub merkle_root: Option<String>,
    /// UTC time when the snapshot was produced.
    #[serde(with = "gptl_core::timestamp")]
    pub exported_at: OffsetDateTime,
    /// Number of entries in this snapshot, excluding archived records.
    pub entry_count: u64,
}

fn sequence_exhausted() -> crate::RelayError {
    crate::RelayError::AuditError("Audit sequence exhausted".into())
}

fn hex_encode(data: &[u8]) -> String {
    hex::encode(data)
}

fn hex_decode(value: &str) -> Option<Vec<u8>> {
    hex::decode(value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LogEntryData is hashed as compact JSON. Even dropping an insignificant
    /// trailing zero from the timestamp would invalidate a stored entry.
    #[test]
    fn persisted_audit_data_keeps_its_original_timestamp_bytes() {
        for fraction in ["", ".100", ".120", ".000010", ".000000010", ".123456789"] {
            let timestamp = format!("2024-02-29T23:59:59{fraction}Z");
            let json = r#"{"sequence":0,"timestamp":"TIME","event":{"type":"SessionEvent","data":{"session_id":"s","event_type":"Created","user_id":"u"}},"context":{"user_id":"u","session_id":"s","api_key_id":null,"client_ip":"127.0.0.1","client_fingerprint":null,"request_id":"r"},"previous_hash":[]}"#
                .replace("TIME", &timestamp);
            let data: LogEntryData = serde_json::from_str(&json).unwrap();
            assert_eq!(serde_json::to_string(&data).unwrap(), json);
        }
    }

    fn fixture_event() -> AuthEvent {
        AuthEvent {
            user_id: Some("fixture".into()),
            username: None,
            auth_method: "test".into(),
            success: true,
            failure_reason: None,
            mfa_used: false,
            client_cert: false,
        }
    }

    #[tokio::test]
    async fn failed_load_preserves_current_log_and_counts_each_entry_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let logger = AuditLogger::new(vec![1; 32]).with_persistent_storage(&path);
        let ctx = crate::SecurityContext::new("192.0.2.1".parse().unwrap());
        logger
            .log_auth_attempt(fixture_event(), &ctx)
            .await
            .unwrap();
        let original = logger.export_tamper_evident_log().await;
        for field in [
            "sequence",
            "timestamp",
            "hash",
            "signature",
            "previous_hash",
        ] {
            let mut log = original.clone();
            let entry = &mut log.entries[0];
            match field {
                "sequence" => entry.sequence = u64::MAX,
                "timestamp" => entry.timestamp = OffsetDateTime::UNIX_EPOCH,
                "hash" => entry.hash = "aéb".into(),
                "signature" => entry.signature.clear(),
                "previous_hash" => entry.previous_hash.clear(),
                _ => unreachable!(),
            }
            let report = logger.verify_entries(&log.entries);
            assert_eq!((report.valid_entries, report.invalid_entries), (0, 1));
            tokio::fs::write(&path, serde_json::to_vec(&log).unwrap())
                .await
                .unwrap();
            assert!(logger.load_from_storage().await.is_err());
            assert!(logger.verify_integrity().await.is_valid());
            assert_eq!(
                logger.get_entry(0).await.unwrap().hash,
                original.entries[0].hash
            );
        }
    }

    #[tokio::test]
    async fn persistence_errors_reach_the_caller_and_retries_keep_the_entry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        tokio::fs::create_dir(&path).await.unwrap();
        let logger = AuditLogger::new(vec![1; 32]).with_persistent_storage(&path);
        let ctx = crate::SecurityContext::new("192.0.2.1".parse().unwrap());
        assert!(matches!(
            logger.log_auth_attempt(fixture_event(), &ctx).await,
            Err(crate::RelayError::AuditError(_))
        ));
        tokio::fs::remove_dir(&path).await.unwrap();
        logger.save_to_storage().await.unwrap();
        let reloaded = AuditLogger::new(vec![1; 32]).with_persistent_storage(&path);
        reloaded.load_from_storage().await.unwrap();
        assert_eq!(reloaded.verify_integrity().await.valid_entries, 1);
    }

    #[tokio::test]
    async fn retention_only_trims_a_signed_prefix_after_a_successful_grant_write() {
        use time::SignedDuration as Duration;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let saved = dir.path().join("saved");
        let ctx = crate::SecurityContext::new("192.0.2.9".parse().unwrap());
        let event = SecurityEvent::AuthAttempt(fixture_event());
        let logger = AuditLogger::open_persistent(&path, None)
            .await
            .unwrap()
            .with_peer_ip_logging(true);
        logger
            .record(event.clone(), &ctx, false, || OffsetDateTime::UNIX_EPOCH)
            .await
            .unwrap();
        drop(logger);
        let logger = AuditLogger::open_persistent(&path, None)
            .await
            .unwrap()
            .with_retention_days(std::num::NonZeroU32::new(1).unwrap());
        let retained = logger
            .record(event.clone(), &ctx, false, || {
                OffsetDateTime::UNIX_EPOCH + Duration::days(1) - Duration::nanoseconds(1)
            })
            .await
            .unwrap();
        assert_eq!(logger.verify_integrity().await.valid_entries, 2);
        let before = std::fs::read(&path).unwrap();
        let grant = || {
            logger.record(event.clone(), &ctx, true, || {
                OffsetDateTime::UNIX_EPOCH + Duration::days(1)
            })
        };
        std::fs::rename(&path, &saved).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(grant().await.is_err());
        assert_eq!(logger.verify_integrity().await.valid_entries, 2);
        assert_eq!(std::fs::read(&saved).unwrap(), before);
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&saved, &path).unwrap();
        assert_eq!(grant().await.unwrap().sequence, 2);
        assert!(logger.get_entry(0).await.is_none());
        assert!(!std::fs::read_to_string(&path)
            .unwrap()
            .contains("192.0.2.9"));
        let root = logger.get_merkle_root().await;
        drop(logger);

        let restored = AuditLogger::open_persistent(&path, None)
            .await
            .unwrap()
            .with_retention_days(std::num::NonZeroU32::new(1).unwrap());
        assert_eq!(restored.verify_integrity().await.valid_entries, 2);
        assert_eq!(restored.get_merkle_root().await, root);
        assert_eq!(
            restored.get_entry(1).await.unwrap().signature,
            retained.signature
        );
        // Regular events apply the same cutoff as staged grants.
        let next = restored
            .record(event, &ctx, false, || {
                OffsetDateTime::UNIX_EPOCH + Duration::days(2)
            })
            .await
            .unwrap();
        assert_eq!(next.sequence, 3);
        assert_eq!(restored.verify_integrity().await.valid_entries, 1);
    }

    #[tokio::test]
    async fn failed_required_write_preserves_retained_history_and_next_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let saved = dir.path().join("saved");
        let logger = AuditLogger::open_persistent(&path, None)
            .await
            .unwrap()
            .with_max_memory_entries(1);
        let ctx = crate::SecurityContext::new("192.0.2.1".parse().unwrap());
        let event = SecurityEvent::AuthAttempt(fixture_event());
        let grant = || logger.log_grant(event.clone(), &ctx);
        assert_eq!(grant().await.unwrap().sequence, 0);
        let root = logger.get_merkle_root().await;
        std::fs::rename(&path, &saved).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(grant().await.is_err());
        assert_eq!(logger.get_merkle_root().await, root);
        assert!(logger.get_entry(0).await.is_some());
        assert!(logger.get_entry(1).await.is_none());
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(saved, &path).unwrap();
        assert_eq!(grant().await.unwrap().sequence, 1);
        assert!(logger.get_entry(0).await.is_none());
        let root = logger.get_merkle_root().await;
        drop(logger);
        let restored = AuditLogger::open_persistent(&path, None).await.unwrap();
        assert_eq!(restored.get_merkle_root().await, root);
        let report = restored.verify_integrity().await;
        assert!(report.is_valid());
        assert_eq!(report.last_verified_sequence, 1);
    }

    #[tokio::test]
    async fn concurrent_audit_writers_persist_the_latest_retained_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let logger = Arc::new(
            AuditLogger::new(vec![1; 32])
                .with_persistent_storage(&path)
                .with_max_memory_entries(8),
        );
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..24 {
            let logger = logger.clone();
            tasks.spawn(async move {
                let ctx = crate::SecurityContext::new("192.0.2.1".parse().unwrap());
                logger
                    .log_auth_attempt(fixture_event(), &ctx)
                    .await
                    .unwrap();
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        let reloaded = AuditLogger::new(vec![1; 32]).with_persistent_storage(&path);
        reloaded.load_from_storage().await.unwrap();
        assert_eq!(
            reloaded.get_merkle_root().await,
            logger.get_merkle_root().await
        );
        let report = reloaded.verify_integrity().await;
        assert!(report.is_valid());
        assert_eq!(
            (report.valid_entries, report.last_verified_sequence),
            (8, 23)
        );
    }

    #[tokio::test]
    async fn test_audit_logging() {
        let logger = AuditLogger::new(vec![1u8; 32]);
        let ctx = crate::SecurityContext::new("192.168.1.1".parse().unwrap());

        let event = AuthEvent {
            user_id: Some("user123".to_string()),
            username: Some("testuser".to_string()),
            auth_method: "password+totp".to_string(),
            success: true,
            failure_reason: None,
            mfa_used: true,
            client_cert: false,
        };

        let entry = logger.log_auth_attempt(event, &ctx).await.unwrap();

        assert_eq!(entry.sequence, 0);
        assert!(!entry.hash.is_empty());
        assert!(!entry.signature.is_empty());
        assert_eq!(entry.previous_hash, "00".repeat(32));
    }

    #[tokio::test]
    async fn test_integrity_verification() {
        let logger = AuditLogger::new(vec![1u8; 32]);
        let ctx = crate::SecurityContext::new("192.168.1.1".parse().unwrap());

        // Log some events
        for i in 0..5 {
            let event = AuthEvent {
                user_id: Some(format!("user{}", i)),
                username: Some(format!("user{}", i)),
                auth_method: "password".to_string(),
                success: i % 2 == 0,
                failure_reason: None,
                mfa_used: false,
                client_cert: false,
            };
            logger.log_auth_attempt(event, &ctx).await.unwrap();
        }

        // Verify integrity
        let report = logger.verify_integrity().await;
        assert_eq!(report.total_entries, 5);
        assert_eq!(report.valid_entries, 5);
        assert!(report.broken_chain_at.is_none());
    }

    #[tokio::test]
    async fn test_integrity_verification_survives_archival() {
        // Regression: before fix, `verify_integrity()` anchored
        // `expected_sequence` to 0, so once `archive_old_entries()` dropped
        // the first entries, EVERY subsequent call reported
        // `broken_chain_at: Some(0)`.  Now it anchors to the first remaining
        // entry's sequence.
        //
        // Use a low max_memory_entries cap so archival fires quickly.
        let logger = AuditLogger::new(vec![1u8; 32]).with_max_memory_entries(50);
        let ctx = crate::SecurityContext::new("192.168.1.1".parse().unwrap());

        for i in 0..1200usize {
            let event = AuthEvent {
                user_id: Some(format!("user{}", i)),
                username: Some(format!("user{}", i)),
                auth_method: "password".to_string(),
                success: true,
                failure_reason: None,
                mfa_used: false,
                client_cert: false,
            };
            logger.log_auth_attempt(event, &ctx).await.unwrap();
        }

        let report = logger.verify_integrity().await;
        // The configured cap (50) must be honored — previously archive_old_entries
        // hardcoded 1000, so a cap < 1000 never actually trimmed.
        assert!(
            report.total_entries > 0 && report.total_entries <= 50,
            "archive must trim to the configured cap (50); got total={}",
            report.total_entries
        );
        assert!(
            report.broken_chain_at.is_none(),
            "integrity must NOT flag a broken chain on a well-formed archived log; \
             got broken_chain_at={:?} valid={} invalid={}",
            report.broken_chain_at,
            report.valid_entries,
            report.invalid_entries
        );
    }

    #[tokio::test]
    async fn test_sequence_resumes_after_reload_following_archival() {
        // Regression: next_sequence was restored from entry_count (the trimmed
        // count) instead of highest_sequence + 1, so after a restart following
        // archival, new entries were assigned colliding/regressing sequences and
        // verify_integrity reported a broken chain. Also exercises hex_decode of
        // persisted hashes.
        let path = std::env::temp_dir().join(format!(
            "gptl_audit_reload_{}_{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let mk_event = |i: usize| AuthEvent {
            user_id: Some(format!("u{}", i)),
            username: Some(format!("u{}", i)),
            auth_method: "password".to_string(),
            success: true,
            failure_reason: None,
            mfa_used: false,
            client_cert: false,
        };

        // Log past the cap so archival produces a sliding window of high
        // sequences (last 50 of 120 -> sequences 70..=119), then persist.
        {
            let logger = AuditLogger::new(vec![1u8; 32])
                .with_max_memory_entries(50)
                .with_persistent_storage(&path);
            let ctx = crate::SecurityContext::new("192.168.1.1".parse().unwrap());
            for i in 0..120usize {
                logger.log_auth_attempt(mk_event(i), &ctx).await.unwrap();
            }
            logger.save_to_storage().await.unwrap();
        }

        // Reload into a fresh logger.
        let logger2 = AuditLogger::new(vec![1u8; 32])
            .with_max_memory_entries(50)
            .with_persistent_storage(&path);
        logger2.load_from_storage().await.unwrap();
        assert!(
            logger2.verify_integrity().await.broken_chain_at.is_none(),
            "reloaded archived log must verify cleanly"
        );

        // A newly appended entry must extend the chain (sequence 120, not 50).
        let ctx = crate::SecurityContext::new("10.0.0.1".parse().unwrap());
        let entry = logger2.log_auth_attempt(mk_event(999), &ctx).await.unwrap();
        assert_eq!(
            entry.sequence, 120,
            "next sequence must resume at highest+1 (119+1), not entry_count (50)"
        );
        let report = logger2.verify_integrity().await;
        assert!(
            report.broken_chain_at.is_none(),
            "appending after reload must not break the chain: {:?}",
            report
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_hex_decode_rejects_odd_length() {
        // Must not panic on attacker-supplied odd-length hex from a tampered log.
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("a"), None);
        assert_eq!(hex_decode("aéb"), None);
        assert_eq!(hex_decode("zz"), None); // non-hex
        assert_eq!(hex_decode("00ff"), Some(vec![0x00, 0xff]));
        assert_eq!(hex_decode(""), Some(vec![]));
    }

    #[tokio::test]
    async fn test_merkle_tree_generation() {
        let logger = AuditLogger::new(vec![1u8; 32]);
        let ctx = crate::SecurityContext::new("192.168.1.1".parse().unwrap());

        // Log multiple events
        for i in 0..10 {
            let event = AuthEvent {
                user_id: Some(format!("user{}", i)),
                username: Some(format!("user{}", i)),
                auth_method: "password".to_string(),
                success: true,
                failure_reason: None,
                mfa_used: false,
                client_cert: false,
            };
            logger.log_auth_attempt(event, &ctx).await.unwrap();
        }

        // Get Merkle root
        let root = logger.get_merkle_root().await;
        assert!(root.is_some());
        assert!(!root.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_log_filtering() {
        let logger = AuditLogger::new(vec![1u8; 32]);
        let ctx = crate::SecurityContext::new("192.168.1.1".parse().unwrap());

        // Log events for different users
        for i in 0..5 {
            let event = AuthEvent {
                user_id: Some(format!("user{}", i % 2)),
                username: Some(format!("user{}", i % 2)),
                auth_method: "password".to_string(),
                success: true,
                failure_reason: None,
                mfa_used: false,
                client_cert: false,
            };
            logger.log_auth_attempt(event, &ctx).await.unwrap();
        }

        // Filter by user
        let filter = LogFilter {
            user_id: Some("user0".to_string()),
            ..Default::default()
        };

        let filtered = logger.query(filter).await;
        assert_eq!(filtered.len(), 3); // user0, user0, user0
        let mut filter = LogFilter {
            user_id: Some("user0".into()),
            event_types: vec!["SessionEvent".into()],
            ..Default::default()
        };
        assert!(logger.query(filter.clone()).await.is_empty());
        filter.event_types.push("AuthAttempt".into());
        assert_eq!(logger.query(filter).await.len(), 3);
    }

    #[tokio::test]
    async fn test_persistent_storage() {
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let log_path = dir.path().join("audit.log");

        let logger = AuditLogger::new(vec![1u8; 32]).with_persistent_storage(&log_path);

        let ctx = crate::SecurityContext::new("192.168.1.1".parse().unwrap());

        // Log some events
        for i in 0..3 {
            let event = AuthEvent {
                user_id: Some(format!("user{}", i)),
                username: Some(format!("user{}", i)),
                auth_method: "password".to_string(),
                success: true,
                failure_reason: None,
                mfa_used: false,
                client_cert: false,
            };
            logger.log_auth_attempt(event, &ctx).await.unwrap();
        }

        // Verify file was created
        assert!(log_path.exists());

        // Create new logger and load
        let logger2 = AuditLogger::new(vec![1u8; 32]).with_persistent_storage(&log_path);

        logger2.load_from_storage().await.unwrap();

        // Verify entries were loaded
        let entries = logger2.query(LogFilter::default()).await;
        assert_eq!(entries.len(), 3);
    }

    #[tokio::test]
    async fn test_security_event_logging() {
        let logger = AuditLogger::new(vec![1u8; 32]);
        let ctx = crate::SecurityContext::new("192.168.1.1".parse().unwrap());

        let event = SecurityEventType {
            event_type: "suspicious_activity".to_string(),
            severity: SecuritySeverity::High,
            description: "Multiple failed login attempts".to_string(),
            details: None,
        };

        let entry = logger.log_security_event(event, &ctx).await.unwrap();
        assert_eq!(entry.sequence, 0);
    }

    #[tokio::test]
    async fn test_admin_action_logging() {
        let logger = AuditLogger::new(vec![1u8; 32]);
        let ctx = crate::SecurityContext::new("192.168.1.1".parse().unwrap());

        let event = AdminEvent {
            action: "user_delete".to_string(),
            target: "user123".to_string(),
            old_value: Some("active".to_string()),
            new_value: Some("deleted".to_string()),
            admin_user_id: "admin1".to_string(),
        };

        let entry = logger.log_admin_action(event, &ctx).await.unwrap();
        assert_eq!(entry.sequence, 0);
    }

    #[test]
    fn test_log_filter() {
        let filter = LogFilter {
            user_id: Some("user123".to_string()),
            min_level: Some(AuditLevel::Warning),
            ..Default::default()
        };

        // This would test the filter against actual entries
        // For now just verify filter construction
        assert_eq!(filter.user_id, Some("user123".to_string()));
    }

    #[test]
    fn test_hex_encoding() {
        let data = vec![0x01, 0x02, 0x03, 0xff];
        let encoded = hex_encode(&data);
        assert_eq!(encoded, "010203ff");

        let decoded = hex_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_audit_level_ordering() {
        assert!(AuditLevel::Debug < AuditLevel::Info);
        assert!(AuditLevel::Info < AuditLevel::Warning);
        assert!(AuditLevel::Warning < AuditLevel::Error);
        assert!(AuditLevel::Error < AuditLevel::Critical);
    }
}
