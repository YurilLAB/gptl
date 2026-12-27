//! Startup for a single persistent audit writer.

use super::AuditLogger;
use crate::RelayError;
use gptl_transport::storage;
use rand::RngCore;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn error(message: impl Into<String>) -> RelayError {
    RelayError::AuditError(message.into())
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

// Do not follow a dangling symlink and mistake an old snapshot for a new log.
fn present(path: &Path) -> crate::Result<bool> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(error(format!("Expected regular file: {}", path.display()))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(error(format!("Cannot inspect {}: {e}", path.display()))),
    }
}

fn lock_writer(path: &Path) -> crate::Result<File> {
    let lock_path = sidecar(path, ".lock");
    present(&lock_path)?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock_path)
        .map_err(|e| error(format!("Cannot open audit lock: {e}")))?;
    file.try_lock()
        .map_err(|e| error(format!("Cannot acquire exclusive audit lock: {e}")))?;
    Ok(file)
}

impl AuditLogger {
    /// Open and verify a single-writer audit snapshot before serving clients.
    ///
    /// Use a pre-provisioned 32-byte hex key when `key_path` is supplied.
    /// Otherwise create a private `.key` file alongside a **new** log. An
    /// existing log always requires its original key. The `.lock` sidecar
    /// stays in place across restarts. The OS releases the lock on exit.
    pub async fn open_persistent(path: &Path, key_path: Option<&Path>) -> crate::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|e| error(format!("Cannot create audit directory: {e}")))?;
        }
        let key = key_path.map_or_else(|| sidecar(path, ".key"), Path::to_path_buf);
        if key == path || key == sidecar(path, ".lock") {
            return Err(error("Audit key requires a separate file"));
        }
        let writer = lock_writer(path)?;
        let exists = present(path)?;
        if !present(&key)? {
            if exists || key_path.is_some() {
                return Err(error(
                    "Missing audit signing key. Restore the original key or archive the log and choose a new path",
                ));
            }
            let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
            rand::rngs::OsRng
                .try_fill_bytes(bytes.as_mut())
                .map_err(|_| error("Cannot generate audit signing key"))?;
            storage::create_key(&key, &bytes)
                .map_err(|e| error(format!("Cannot save audit signing key: {e}")))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = key.metadata().map_err(|e| error(format!("Audit key: {e}")))?;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(error("Audit signing key must be private to its owner"));
            }
        }
        let secret = storage::read_key(&key)
            .map_err(|e| error(format!("Cannot read audit signing key: {e}")))?;
        let mut logger = Self::new(secret.to_vec()).with_persistent_storage(path);
        logger.writer_lock = Some(Arc::new(writer));
        if exists {
            logger.load_snapshot(path, true).await?;
        } else {
            logger.save_to_storage().await?;
        }
        Ok(logger)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{SecurityEventType, SecuritySeverity};
    use crate::SecurityContext;

    #[tokio::test]
    async fn exclusive_writer_verifies_history_and_resumes_with_its_original_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/events.json");
        let key = sidecar(&path, ".key");
        let ctx = SecurityContext::new("127.0.0.1".parse().unwrap());
        let event = SecurityEventType {
            event_type: "test".into(),
            severity: SecuritySeverity::Low,
            description: "test".into(),
            details: None,
        };
        for sequence in 0..3 {
            let logger = AuditLogger::open_persistent(&path, None).await.unwrap();
            assert!(AuditLogger::open_persistent(&path, None).await.is_err());
            let entry = logger.log_security_event(event.clone(), &ctx).await.unwrap();
            assert_eq!(entry.sequence, sequence);
            assert!(logger.verify_integrity().await.is_valid());
        }
        let original = fs::read(&path).unwrap();
        let secret = fs::read(&key).unwrap();
        fs::remove_file(&key).unwrap();
        assert!(AuditLogger::open_persistent(&path, None).await.is_err());
        assert!(!key.exists());
        assert_eq!(fs::read(&path).unwrap(), original);
        storage::create_key(&key, &[7; 32]).unwrap();
        assert!(AuditLogger::open_persistent(&path, None).await.is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::write(&key, secret).unwrap();
        fs::write(&path, "invalid history").unwrap();
        assert!(AuditLogger::open_persistent(&path, None).await.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"invalid history");
    }

    #[tokio::test]
    async fn a_configured_signing_key_is_never_silently_generated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events");
        let key = dir.path().join("configured.key");
        let open = || AuditLogger::open_persistent(&path, Some(&key));
        assert!(open().await.is_err());
        assert!(!key.exists() && !path.exists());
        storage::create_key(&key, &[57; 32]).unwrap();
        let logger = open().await.unwrap();
        assert!(!format!("{logger:?}").contains("57, 57, 57"));
        assert!(!sidecar(&path, ".key").exists());
    }
}
