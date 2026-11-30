//! Build recipes for Probative.
//!
//! A recipe turns a manifest's `[build]` section into a [`BuildPlan`] that a
//! sandbox backend makes available as a build image, plus the execution that
//! runs the PoC against it. Recipes are trusted configuration: they come from
//! Probative itself or from the operator, never from a manifest or a report.
//!
//! - [`arvo`]: prebuilt ARVO images from a reviewed table of digests.
//! - [`fuzz`]: how a `fuzz_input` PoC runs against a libFuzzer target.
//!
//! The `oss_fuzz` and `manual` recipes and the build-image cache come next.
//!
//! [`BuildPlan`]: probative_sandbox::BuildPlan

pub mod arvo;
pub mod fuzz;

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
    /// The compiled-in table of ARVO images is invalid. Tests prevent this.
    #[error("the table of ARVO images is invalid: {0}")]
    ArvoTable(String),
    /// A fuzz target that is not a plain file name.
    #[error("invalid fuzz target {0:?}: it must be a plain file name")]
    FuzzTarget(String),
    /// The sandbox refused the execution.
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
}
