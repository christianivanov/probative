//! Core domain types shared by every Probative crate.
//!
//! - [`values`]: validated value types (commit hashes, SHA-256 digests,
//!   repository URLs, relative paths, images pinned by digest).
//! - [`config`]: the operator's `config.toml`, with defaults and validation.
//! - [`domain`]: sanitizers, bug kinds, access types and PoC languages.
//! - [`manifest`]: the `probative.toml` model and its validation rules.
//! - [`template`]: commented manifest templates for `probative init`.
//! - [`random`]: randomness from the operating system.
//! - [`load_manifest`]: loading a manifest from disk against the allowlist and
//!   size limits, reading the PoC exactly once.

pub mod config;
pub mod domain;
pub mod error;
mod load;
pub mod manifest;
pub mod random;
mod run;
pub mod template;
pub mod values;

pub use config::{
    Config, ConfigError, IntakeConfig, IntakeRepo, LoadedConfig, config_path, data_dir,
    load_config, signing_key_path,
};
pub use domain::{Access, BugKind, FoundWith, Lang, NetRole, PeerLang, Sanitizer};
pub use error::{ManifestError, ValueError};
pub use load::{
    DEFAULT_MAX_POC_BYTES, LoadPolicy, LoadedManifest, MAX_MANIFEST_BYTES, PocBundle, load_manifest,
};
pub use manifest::{
    BuildSpec, ClaimedBug, Manifest, PocSpec, Provenance, Recipe, SCHEMA_VERSION, Target,
};
pub use run::RunRecord;
pub use values::{GitSha, PinnedImage, RelPath, RepoUrl, Sha256};
