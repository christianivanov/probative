//! Signing keys: generation, storage with strict permissions, and the
//! public identifiers verdicts carry.

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{SigningKey, VerifyingKey};
use probative_core::Sha256;

/// Hex characters of the key id: the start of the public key's SHA-256.
const KEY_ID_HEX: usize = 16;
/// Largest key file read.
const MAX_KEY_FILE_BYTES: u64 = 1024;

/// Why a key could not be created or read.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The key file exists and `--force` was not given.
    #[error(
        "{0} already exists; use --force to replace it (verdicts signed with the old key stay valid, but no longer show your current key id)"
    )]
    Exists(PathBuf),
    /// There is no key yet.
    #[error("no signing key at {0}; create one with `probative keys init`")]
    Missing(PathBuf),
    /// The key file can be read by other users.
    #[error("{0} must be readable only by you (mode 0600); fix it with `chmod 600`")]
    Permissions(PathBuf),
    /// The key file is not a key.
    #[error("{0} is not a Probative signing key")]
    Invalid(PathBuf),
    /// Reading or writing failed.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        #[source]
        source: std::io::Error,
    },
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> KeyError + '_ {
    move |source| KeyError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The key id: the first 16 hex characters of the SHA-256 of the public key.
pub fn key_id(key: &VerifyingKey) -> String {
    Sha256::of(key.as_bytes()).as_str()[..KEY_ID_HEX].to_owned()
}

/// The public key in standard base64.
pub fn public_key_base64(key: &VerifyingKey) -> String {
    STANDARD.encode(key.as_bytes())
}

/// The `[trust] keys` entry for a public key: `<key_id>=<base64>`.
pub fn trust_line(key: &VerifyingKey) -> String {
    format!("{}={}", key_id(key), public_key_base64(key))
}

/// Generates a key from the operating system's secure random generator and
/// writes it to `path` (mode 0600, in a directory of mode 0700). Refuses to
/// replace an existing key unless `force`.
pub fn write_signing_key(path: &Path, force: bool) -> Result<SigningKey, KeyError> {
    if path.exists() && !force {
        return Err(KeyError::Exists(path.to_path_buf()));
    }
    let seed = probative_core::random::os_random::<32>().map_err(io(path))?;
    let key = SigningKey::from_bytes(&seed);
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(io(dir))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(io(dir))?;
    }
    // Write a new file next to it and rename, so a crash never leaves a
    // half-written key in place.
    let tmp = path.with_extension("key.new");
    let _ = std::fs::remove_file(&tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(io(&tmp))?;
    file.write_all(format!("{}\n", STANDARD.encode(key.to_bytes())).as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(io(&tmp))?;
    std::fs::rename(&tmp, path).map_err(io(path))?;
    Ok(key)
}

/// Reads the signing key at `path`. It must be readable only by its owner.
pub fn read_signing_key(path: &Path) -> Result<SigningKey, KeyError> {
    let metadata = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(KeyError::Missing(path.to_path_buf()));
        }
        Err(e) => return Err(io(path)(e)),
    };
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(KeyError::Permissions(path.to_path_buf()));
    }
    if metadata.len() > MAX_KEY_FILE_BYTES {
        return Err(KeyError::Invalid(path.to_path_buf()));
    }
    let text = std::fs::read_to_string(path).map_err(io(path))?;
    let bytes = STANDARD
        .decode(text.trim())
        .map_err(|_| KeyError::Invalid(path.to_path_buf()))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| KeyError::Invalid(path.to_path_buf()))?;
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_written_privately_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys/ed25519.key");
        let key = write_signing_key(&path, false).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        assert_eq!(read_signing_key(&path).unwrap().to_bytes(), key.to_bytes());

        assert!(matches!(
            write_signing_key(&path, false),
            Err(KeyError::Exists(_))
        ));
        let replaced = write_signing_key(&path, true).unwrap();
        assert_ne!(replaced.to_bytes(), key.to_bytes());
        assert_eq!(
            read_signing_key(&path).unwrap().to_bytes(),
            replaced.to_bytes()
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            read_signing_key(&path),
            Err(KeyError::Permissions(_))
        ));
        assert!(matches!(
            read_signing_key(&dir.path().join("none")),
            Err(KeyError::Missing(_))
        ));
        let bad = dir.path().join("bad.key");
        std::fs::write(&bad, "not base64!\n").unwrap();
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(read_signing_key(&bad), Err(KeyError::Invalid(_))));
    }

    #[test]
    fn key_ids_are_the_start_of_the_public_key_hash() {
        let key = SigningKey::from_bytes(&[7; 32]).verifying_key();
        let id = key_id(&key);
        assert_eq!(id.len(), 16);
        assert_eq!(id, &Sha256::of(key.as_bytes()).as_str()[..16]);
        assert_eq!(
            trust_line(&key),
            format!("{id}={}", public_key_base64(&key))
        );
    }
}
