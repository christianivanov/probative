//! Build recipes for Probative.
//!
//! A recipe turns a manifest's `[build]` section into a [`BuildPlan`] that a
//! sandbox backend makes available as a build image, plus the execution that
//! runs the PoC against it. Recipes are trusted configuration: they come from
//! Probative itself or from the operator, never from a manifest or a report.
//!
//! - [`arvo`]: prebuilt ARVO images from a reviewed table of digests.
//! - [`oss_fuzz`]: OSS-Fuzz projects built from source without
//!   `infra/helper.py`, on base images from a reviewed table of digests.
//! - [`dockerfile`]: the strict reader of OSS-Fuzz Dockerfiles.
//! - [`manual`]: reviewed recipes from `recipes/` and the operator's local
//!   directory.
//! - [`fuzz`]: how a `fuzz_input` PoC runs against a libFuzzer target.
//! - [`cli`]: how a `cli` PoC runs against a binary a manual recipe declares.
//!
//! [`BuildPlan`]: probative_sandbox::BuildPlan

pub mod arvo;
pub mod cli;
mod common;
pub mod dockerfile;
pub mod fuzz;
pub mod manual;
pub mod oss_fuzz;

use probative_sandbox::SandboxError;

/// Why a recipe could not be resolved.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// The ARVO case is not in the reviewed table. A policy refusal: the
    /// table only changes through a reviewed commit.
    #[error(
        "ARVO case {0:?} is not in Probative's reviewed table of ARVO images (crates/probative-build/arvo-images.toml)"
    )]
    UnknownArvoId(String),
    /// The manifest's target is not what the ARVO case's images were built
    /// from. A policy refusal.
    #[error(
        "ARVO case {id} was built from {field} = {table:?}, but the manifest says {manifest:?}; Probative's reviewed table of ARVO images records what each image was built from"
    )]
    ArvoTarget {
        /// The ARVO id.
        id: String,
        /// The manifest field, such as `target.commit`.
        field: &'static str,
        /// The value in the table.
        table: String,
        /// The value in the manifest.
        manifest: String,
    },
    /// The compiled-in table of ARVO images is invalid. Tests prevent this.
    #[error("the table of ARVO images is invalid: {0}")]
    ArvoTable(String),
    /// A Dockerfile that Probative does not accept.
    #[error("unsupported Dockerfile: {0}")]
    Dockerfile(String),
    /// A base image that is not in the reviewed table.
    #[error(
        "base image {0:?} is not in Probative's reviewed table of OSS-Fuzz base images (crates/probative-build/oss-fuzz-base-images.toml)"
    )]
    UnknownBaseImage(String),
    /// The compiled-in table of base images is invalid. Tests prevent this.
    #[error("the table of OSS-Fuzz base images is invalid: {0}")]
    BaseImageTable(String),
    /// An OSS-Fuzz project that Probative cannot build.
    #[error("OSS-Fuzz project: {0}")]
    OssFuzzProject(String),
    /// An `oss_fuzz_commit` from the manifest refused in strict mode: it is
    /// neither the configuration's OSS-Fuzz commit nor in `[allowlist]
    /// commits`. A policy refusal.
    #[error(
        "OSS-Fuzz commit {0} comes from the manifest; in strict mode only the configured OSS-Fuzz commit or a commit in [allowlist] commits is used"
    )]
    OssFuzzCommitRefused(String),
    /// The OSS-Fuzz project does not build the manifest's repository: its
    /// `main_repo` (or the operator's entry in `[oss_fuzz.main_repos]`) is
    /// another repository, or missing. A policy refusal.
    #[error(
        "OSS-Fuzz project {project} builds {}, not {repo_url}",
        main_repo.as_deref().unwrap_or("an unknown repository (its project.yaml has no main_repo)")
    )]
    OssFuzzMainRepo {
        /// The OSS-Fuzz project.
        project: String,
        /// Its `main_repo`, or the operator's entry, if any.
        main_repo: Option<String>,
        /// The manifest's repository.
        repo_url: String,
    },
    /// A manual recipe that is not valid.
    #[error("invalid recipe {0}")]
    RecipeInvalid(String),
    /// A manual recipe refused by policy: a name defined twice, or a local
    /// recipe someone else could have written.
    #[error("recipe refused: {0}")]
    RecipePolicy(String),
    /// No recipe with this name.
    #[error("no recipe named {0:?} in Probative's recipes or the local recipe directory")]
    RecipeNotFound(String),
    /// A local recipe could not be read.
    #[error("cannot read {}: {source}", path.display())]
    RecipeIo {
        /// The file or directory.
        path: std::path::PathBuf,
        /// The error.
        #[source]
        source: std::io::Error,
    },
    /// Preparing a network run failed.
    #[error("network PoC: {0}")]
    Network(String),
    /// A `cli` PoC names a binary the recipe does not declare.
    #[error("recipe {recipe} declares no binary named {binary:?}")]
    CliBinary {
        /// The binary the manifest names.
        binary: String,
        /// The recipe.
        recipe: String,
    },
    /// A fuzz target that is not a plain file name.
    #[error("invalid fuzz target {0:?}: it must be a plain file name")]
    FuzzTarget(String),
    /// The sandbox refused the execution.
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
}
