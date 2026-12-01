//! The local verdict store: `<data>/verdicts/<id>.json` and an index for
//! deduplication, `<data>/index.jsonl` (section 11). Directories are mode
//! 0700 and files 0600: verdicts may describe embargoed reports.

use std::io::{BufRead as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::SignedVerdict;

/// One line of the index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    /// The verdict id.
    pub id: String,
    /// The repository.
    pub repo_url: String,
    /// The affected commit.
    pub commit: String,
    /// The dedup signature, if any.
    pub signature: Option<String>,
    /// The outcome.
    pub outcome: String,
    /// When the verdict was created.
    pub created_at: String,
}

/// The verdict store in a data directory.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

fn private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

impl Store {
    /// Opens (and creates) the store under `root`.
    pub fn open(root: &Path) -> std::io::Result<Self> {
        private_dir(root)?;
        private_dir(&root.join("verdicts"))?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    /// The store's directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn index_path(&self) -> PathBuf {
        self.root.join("index.jsonl")
    }

    /// Every index entry; lines that cannot be read are skipped.
    pub fn entries(&self) -> std::io::Result<Vec<IndexEntry>> {
        let file = match std::fs::File::open(self.index_path()) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut entries = Vec::new();
        for line in std::io::BufReader::new(file).lines() {
            match serde_json::from_str::<IndexEntry>(&line?) {
                Ok(entry) => entries.push(entry),
                Err(e) => {
                    tracing::warn!(error = %e, "skipping an unreadable line of the verdict index")
                }
            }
        }
        Ok(entries)
    }

    /// Ids of stored verdicts for `repo_url` with `signature`, in any commit
    /// (section 10.8).
    pub fn duplicates(&self, repo_url: &str, signature: &str) -> std::io::Result<Vec<String>> {
        Ok(self
            .entries()?
            .into_iter()
            .filter(|e| e.repo_url == repo_url && e.signature.as_deref() == Some(signature))
            .map(|e| e.id)
            .collect())
    }

    /// Writes a verdict and adds it to the index. Returns its path.
    pub fn save(&self, verdict: &SignedVerdict) -> std::io::Result<PathBuf> {
        let invalid = |what: &str| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("verdict without {what}"),
            )
        };
        let id = verdict.field("id").ok_or_else(|| invalid("id"))?;
        if !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return Err(invalid("a valid id"));
        }
        let path = self.root.join("verdicts").join(format!("{id}.json"));
        let json = verdict
            .to_pretty_json()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;

        let value = verdict.value();
        let text = |pointer: &str| {
            value
                .pointer(pointer)
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        };
        let entry = IndexEntry {
            id: id.to_owned(),
            repo_url: text("/target/repo_url").unwrap_or_default(),
            commit: text("/target/commit").unwrap_or_default(),
            signature: text("/dedup_signature"),
            outcome: text("/outcome").unwrap_or_default(),
            created_at: text("/created_at").unwrap_or_default(),
        };
        let mut index = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(self.index_path())?;
        let line = serde_json::to_string(&entry)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        index.write_all(format!("{line}\n").as_bytes())?;
        Ok(path)
    }
}
