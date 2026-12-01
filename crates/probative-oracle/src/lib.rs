//! The deterministic oracle of Probative.
//!
//! This crate will parse AddressSanitizer, UndefinedBehaviorSanitizer and
//! libFuzzer output, classify stack frames, compute deduplication signatures and
//! turn the results of three runs into a decision. It is the only code that can
//! create a decision.
//!
//! The flow for one verification:
//!
//! 1. [`Oracle::analyze`] reads each run ([`SanitizerOracle`] for C and C++
//!    sanitizers): the first report, its frames, its signature, or a
//!    libFuzzer event. A report only counts if the process exited with the
//!    run's secret sanitizer exit code and printed exactly one report.
//! 2. [`decide`] applies the decision table to the runs and returns a
//!    [`Decision`], which nothing else can create: its fields are private and
//!    it does not implement `Deserialize`.
//! 3. [`fix_control`] compares the decisions for the affected commit and the
//!    fix.
//!
//! - [`frames`](mod@frames): frame normalization, classification and dedup signatures.
//! - [`parse`]: the parser of AddressSanitizer and UndefinedBehaviorSanitizer
//!   reports and libFuzzer events.

mod analyze;
mod assess;
mod decide;
pub mod frames;
pub mod parse;

pub use analyze::{BuildInfo, Oracle, RunAnalysis, SanitizerOracle, UntrustedReport};
pub use assess::{FixControl, claim_match, fix_control, severity};
pub use decide::{DecideOptions, Decision, RunSummary, Runs, SeverityHint, decide};

pub use frames::{ClassifyContext, classify, frames, normalize_function, signature};
pub use parse::{RawFrame, Report, count_reports, libfuzzer_event, parse_report};

use probative_core::{Access, BugKind, Sanitizer};
use serde::{Deserialize, Serialize};

/// Where a stack frame's code comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameClass {
    /// The project's own code, inside its source directory.
    Project,
    /// The fuzzing harness entry points (`LLVMFuzzerTestOneInput`, `LLVMFuzzerInitialize`).
    Harness,
    /// Code outside the project, or in a vendored dependency directory.
    Dependency,
    /// Sanitizer, fuzzer and C/C++ runtime code.
    Runtime,
    /// A frame without symbols.
    Unknown,
}

/// One stack frame from a sanitizer report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    /// Position in the stack, `#0` being the innermost.
    pub index: u32,
    /// The function name, demangled and normalized.
    pub function: String,
    /// The source file, if symbolized.
    pub file: Option<String>,
    /// The source line, if symbolized.
    pub line: Option<u32>,
    /// Where the frame's code comes from.
    pub class: FrameClass,
}

/// A memory or undefined-behavior error reported by a sanitizer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizerFinding {
    /// The sanitizer that reported it.
    pub sanitizer: Sanitizer,
    /// The kind of bug.
    pub kind: BugKind,
    /// Whether the invalid access read or wrote, when the sanitizer says.
    pub access: Option<Access>,
    /// The frames of the first stack after the error line.
    pub frames: Vec<Frame>,
    /// The sanitizer's `SUMMARY:` line.
    pub summary_line: String,
}

/// A libFuzzer event, used only when there is no sanitizer report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LibFuzzerEvent {
    /// `ERROR: libFuzzer: timeout`
    Timeout,
    /// `ERROR: libFuzzer: out-of-memory`
    OutOfMemory,
    /// `ERROR: libFuzzer: deadly signal`
    DeadlySignal,
}

/// The outcome of a verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The sanitizer reported the same bug in project code in at least two of three runs.
    Reproduced,
    /// Three clean runs.
    NotReproduced,
    /// Anything in between; see [`InconclusiveReason`].
    Inconclusive,
}

/// Why a verification is inconclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InconclusiveReason {
    /// The target could not be built.
    BuildFailed,
    /// Findings differed between runs, or appeared in only one.
    Flaky,
    /// The crash has no frames in project code.
    CrashInDependency,
    /// The process died without a sanitizer report.
    NoSanitizerReport,
    /// The stack has no symbols.
    Unsymbolized,
    /// A run timed out without a finding.
    Timeout,
    /// A run hit a memory or process limit without a finding.
    ResourceLimit,
}

impl InconclusiveReason {
    /// The name used in verdicts, such as `build_failed`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BuildFailed => "build_failed",
            Self::Flaky => "flaky",
            Self::CrashInDependency => "crash_in_dependency",
            Self::NoSanitizerReport => "no_sanitizer_report",
            Self::Unsymbolized => "unsymbolized",
            Self::Timeout => "timeout",
            Self::ResourceLimit => "resource_limit",
        }
    }
}

/// How the finding compares to what the report claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimMatch {
    /// Every claimed field matches.
    Matches,
    /// Reproduced, but some claimed field differs.
    Different,
    /// Nothing claimed, or not reproduced.
    Unknown,
}

/// A severity hint from a fixed heuristic, never from a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Null dereference, stack overflow, arithmetic undefined behavior and others.
    Low,
    /// Out-of-bounds reads and stack-use-after-return.
    Medium,
    /// Out-of-bounds writes, use-after-free, double-free and invalid-free.
    High,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::to_string as json;

    #[test]
    fn enums_serialize_in_snake_case_as_in_the_verdict_schema() {
        assert_eq!(json(&Outcome::NotReproduced).unwrap(), "\"not_reproduced\"");
        assert_eq!(
            json(&InconclusiveReason::CrashInDependency).unwrap(),
            "\"crash_in_dependency\""
        );
        assert_eq!(
            json(&InconclusiveReason::BuildFailed).unwrap(),
            "\"build_failed\""
        );
        assert_eq!(
            json(&LibFuzzerEvent::OutOfMemory).unwrap(),
            "\"out_of_memory\""
        );
        assert_eq!(json(&ClaimMatch::Different).unwrap(), "\"different\"");
        assert_eq!(json(&Severity::High).unwrap(), "\"high\"");
        assert_eq!(json(&FrameClass::Dependency).unwrap(), "\"dependency\"");
    }

    #[test]
    fn findings_use_the_kebab_case_bug_kind() {
        let finding = SanitizerFinding {
            sanitizer: Sanitizer::Address,
            kind: BugKind::HeapBufferOverflow,
            access: Some(Access::Write),
            frames: vec![],
            summary_line: String::new(),
        };
        let value = serde_json::to_value(&finding).unwrap();
        assert_eq!(value["kind"], "heap-buffer-overflow");
        assert_eq!(value["sanitizer"], "address");
        assert_eq!(value["access"], "write");
    }
}
