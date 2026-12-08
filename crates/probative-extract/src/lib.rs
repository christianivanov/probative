//! Drafts manifests from vulnerability reports, with deterministic rules.
//!
//! `probative init --from-report` and `probative verify --from-report` use
//! this crate to turn a report (a disclosed HackerOne report or a local file
//! with its attachments) into a `probative.toml` and its PoC. The rules are
//! in `docs/INTAKE.md`. No model is involved, nothing is executed, and the
//! report never chooses how the target is built: the recipe comes from the
//! operator's configuration. When a rule cannot decide, the extractor stops
//! and says what is missing instead of guessing.
//!
//! Report text is untrusted. It is never logged above `debug`.

pub mod claim;
pub mod code;
pub mod command;
pub mod draft;
pub mod render;
pub mod report;

pub use draft::{
    Choices, CommitHint, Confidence, Draft, DraftPoc, FieldNote, IntakeRules, RecipeChoice,
    RecipeFacts, RepoRule, Stop, draft,
};
pub use report::{Attachment, AttachmentRef, IntakeReport, ReportSource, parse_hackerone};

/// Why a report could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ExtractError {
    /// The report is malformed or too large.
    #[error("{0}")]
    Report(String),
}
