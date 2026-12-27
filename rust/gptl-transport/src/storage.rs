//! File handling shared by the transport commands and persistent guard state.
//!
//! Only publish a complete file. New key files never replace an existing
//! identity, even if another process wins a concurrent first-start race.
use std::io::{self, Read, Write};
use std::path::Path;
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

/// Load a 32-byte hex key. Limit the read and keep key material out of errors.
pub fn read_key(path: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
    decode_key(std::fs::File::open(path)?)
}

fn decode_key(file: std::fs::File) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut encoded = Zeroizing::new(String::new());
    file.take(129).read_to_string(&mut encoded)?;
    if encoded.len() > 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized key file",
        ));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(encoded.trim(), key.as_mut())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "expected a 32-byte key in hex"))?;
    Ok(key)
}

/// Read an operator-managed private key from a regular file. Refuse
/// symlinks and keys accessible by other Unix users.
pub fn read_private_key(path: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular private key file",
        ));
    }
    let file = std::fs::File::open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let opened = file.metadata()?;
        if (metadata.dev(), metadata.ino()) != (opened.dev(), opened.ino()) {
            return Err(io::Error::other("private key changed while opening"));
        }
        if opened.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private key must be accessible only to its owner",
            ));
        }
    }
    decode_key(file)
}

/// Create a private key file exclusively. Returns `AlreadyExists` on a race.
pub fn create_key(path: &Path, key: &[u8; 32]) -> io::Result<()> {
    let encoded = Zeroizing::new(hex::encode(key));
    stage(path, encoded.as_bytes())?
        .persist_noclobber(path)
        .map_err(|e| e.error)?;
    Ok(())
}

/// Replace an existing snapshot only after the new bytes are on disk.
pub fn replace_snapshot(path: &Path, bytes: &[u8]) -> io::Result<()> {
    stage(path, bytes)?.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn stage(path: &Path, bytes: &[u8]) -> io::Result<NamedTempFile> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    // Same filesystem as the destination. NamedTempFile uses 0600 on Unix.
    let mut file = NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creating_a_key_never_replaces_an_existing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let key = tmp.path().join("relay.key");
        create_key(&key, &[1; 32]).unwrap();
        let error = create_key(&key, &[2; 32]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(*read_key(&key).unwrap() == [1; 32]);
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn private_keys_require_a_regular_owner_only_file() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("identity");
        let alias = dir.path().join("alias");
        create_key(&key, &[42; 32]).unwrap();
        assert!(*read_private_key(&key).unwrap() == [42; 32]);
        symlink(&key, &alias).unwrap();
        assert!(read_private_key(&alias).is_err());
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            read_private_key(&key).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn rejects_truncated_and_oversized_key_files() {
        let tmp = tempfile::tempdir().unwrap();
        let key = tmp.path().join("relay.key");
        for input in [
            "ab".repeat(31),
            "z".repeat(64),
            "ab".repeat(32) + &" ".repeat(1024),
        ] {
            std::fs::write(&key, input).unwrap();
            assert!(matches!(read_key(&key), Err(e) if e.kind() == io::ErrorKind::InvalidData));
        }
    }

    #[test]
    fn snapshots_are_replaced_without_truncating_the_previous_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("guards.json");
        replace_snapshot(&path, b"first").unwrap();
        let mut old = std::fs::File::open(&path).unwrap();
        replace_snapshot(&path, b"second").unwrap();
        let mut content = String::new();
        old.read_to_string(&mut content).unwrap();
        assert_eq!(content, "first");
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
    }
}
