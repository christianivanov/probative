//! Sandbox backends for Probative.
//!
//! Proofs of concept only ever run inside a container with no
//! network, no secrets, a read-only root filesystem and strict resource limits.
//!
//! - [`backend`]: the backend-neutral [`SandboxBackend`] trait and its types.
//! - [`docker`]: the connection to the local Docker daemon and the facts that
//!   `probative doctor` checks.
//! - [`docker_backend`]: [`SandboxBackend`] on Docker, with the hardened run
//!   container settings.
//! - [`plan`]: the backend-neutral description of a build from source.

pub mod backend;
pub mod docker;
pub mod docker_backend;
mod docker_build;
pub mod plan;
mod sockets;

pub use backend::{
    BuildPlan, BuiltImage, ExecSpec, HARNESS_BINARY, HARNESS_SOURCE_DIR, HarnessPlan, ImageDigest,
    PEER_READY, POC_DIR, PORT_VARIABLE, PeerSpec, RunImage, SANITIZER_EXIT_CODES, SandboxBackend,
    SandboxError, sanitizer_exit_code,
};
pub use docker_backend::DockerBackend;

/// What happened in one run of the PoC. Defined in `probative-core`, so the
/// oracle can read it without depending on a backend.
pub use probative_core::RunRecord;
