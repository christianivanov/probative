//! Verdicts for Probative: the signed, canonical JSON record of a
//! verification (section 11 of the design).
//!
//! - [`UnsignedVerdict`] is built only from the oracle's
//!   [`Decision`](probative_oracle::Decision), and is the only thing that can
//!   be signed: a verdict read back from a file can be checked, never signed
//!   again.
//! - The signed bytes are the JCS (RFC 8785) serialization of the verdict
//!   without its `signature` field; the signature is Ed25519 ([`keys`]).
//! - [`check()`] verifies a verdict file against the schema and its signature,
//!   and says whether the key is trusted.
//! - [`markdown::summary`] renders a verdict for an issue or an advisory.
//! - [`Store`] keeps verdicts on disk and finds duplicates by signature.

pub mod check;
pub mod keys;
pub mod markdown;
mod store;
mod verdict;

pub use check::{CheckError, Checked, TrustList, check};
pub use keys::{
    KeyError, key_id, public_key_base64, read_signing_key, trust_line, write_signing_key,
};
pub use store::{IndexEntry, Store};
pub use verdict::{
    BuildFacts, PocFacts, SCHEMA_VERSION, SCHEMA_VERSIONS, SignedVerdict, UnsignedVerdict,
    VerdictContext, VerdictError,
};

/// The verdict JSON Schema, compiled in. `verdict.schema.json` in this crate
/// is a copy of `docs/verdict.schema.json`, so the crate can be packaged on
/// its own; a test keeps them identical.
pub const VERDICT_SCHEMA: &str = include_str!("../verdict.schema.json");
