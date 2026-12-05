//! The per-run analysis: what the oracle reads in one run's output.

use probative_core::{RunRecord, Sha256};
use serde::Serialize;

use crate::frames::{ClassifyContext, frames, signature};
use crate::parse::{count_reports, libfuzzer_event, parse_report};
use crate::{LibFuzzerEvent, SanitizerFinding};

/// Longest `summary_line` kept, as in the verdict schema.
const MAX_SUMMARY_CHARS: usize = 1024;

/// What the oracle needs to know about the build.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildInfo {
    /// The project's source directory in the build image (`repo_dir`).
    pub repo_dir: Option<String>,
    /// Directories inside the project that hold vendored code
    /// (`[oracle] dependency_dirs`).
    pub dependency_dirs: Vec<String>,
}

/// Interprets the output of one run. Each ecosystem brings its own oracle
/// (ADR-008); Probative has the one for C and C++ sanitizers.
pub trait Oracle {
    /// Analyzes one run.
    fn analyze(&self, run: &RunRecord, build: &BuildInfo) -> RunAnalysis;
}

/// The oracle of AddressSanitizer, UndefinedBehaviorSanitizer and libFuzzer.
#[derive(Debug, Clone, Copy, Default)]
pub struct SanitizerOracle;

/// Why a run showed a sanitizer report that the oracle did not count (threat
/// model C22). Such a run is never clean.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UntrustedReport {
    /// A report, but the process did not exit with the run's secret code, or
    /// the run timed out or ran out of memory.
    ExitCodeMismatch,
    /// More than one report: the sanitizer runtime exits after its first, so
    /// the others came from the program's own output.
    SeveralReports,
    /// The process exited with the secret code but printed no report, for
    /// example because the report was cut from the output.
    SanitizerExitWithoutReport,
}

/// What the oracle found in one run. Only the oracle creates it, so a
/// [`crate::Decision`] can only come from analyzed runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunAnalysis {
    pub(crate) finding: Option<SanitizerFinding>,
    pub(crate) signature: Option<Sha256>,
    pub(crate) event: Option<LibFuzzerEvent>,
    pub(crate) untrusted: Option<UntrustedReport>,
    pub(crate) exit_code: Option<i64>,
    pub(crate) sanitizer_exit_code: u8,
    pub(crate) wall_ms: u64,
    pub(crate) oom_killed: bool,
    pub(crate) timed_out: bool,
    pub(crate) sanitizer_out_of_memory: bool,
}

impl RunAnalysis {
    /// The sanitizer finding, if the run has a report that counts.
    pub fn finding(&self) -> Option<&SanitizerFinding> {
        self.finding.as_ref()
    }

    /// The dedup signature, if the finding has project frames.
    pub fn signature(&self) -> Option<&Sha256> {
        self.signature.as_ref()
    }

    /// A libFuzzer event, if there was no sanitizer report.
    pub fn event(&self) -> Option<LibFuzzerEvent> {
        self.event
    }

    /// Why a report in the output did not count, if one did not.
    pub fn untrusted(&self) -> Option<UntrustedReport> {
        self.untrusted
    }

    /// Whether AddressSanitizer reported that the program ran out of memory
    /// (a report that counts, but about resources, not a memory error).
    pub fn sanitizer_out_of_memory(&self) -> bool {
        self.sanitizer_out_of_memory
    }

    /// The process exit code.
    pub fn exit_code(&self) -> Option<i64> {
        self.exit_code
    }

    /// Whether the run was killed by a signal (exit code 128 + n) or has no
    /// exit code at all.
    pub fn killed_by_signal(&self) -> bool {
        self.exit_code.is_none_or(|code| code >= 128)
    }

    /// Whether the run is clean: no finding, no report that failed the
    /// checks, no libFuzzer event, no timeout, no OOM (of the sandbox or
    /// reported by the sanitizer) and no death by signal.
    /// A non-zero exit code alone does not count: a program may reject its
    /// input.
    pub fn is_clean(&self) -> bool {
        self.finding.is_none()
            && self.untrusted.is_none()
            && self.event.is_none()
            && !self.timed_out
            && !self.oom_killed
            && !self.sanitizer_out_of_memory
            && !self.killed_by_signal()
    }
}

impl Oracle for SanitizerOracle {
    fn analyze(&self, run: &RunRecord, build: &BuildInfo) -> RunAnalysis {
        let mut analysis = RunAnalysis {
            finding: None,
            signature: None,
            event: None,
            untrusted: None,
            exit_code: run.exit_code,
            sanitizer_exit_code: run.sanitizer_exit_code,
            wall_ms: run.wall_ms,
            oom_killed: run.oom_killed,
            timed_out: run.timed_out,
            sanitizer_out_of_memory: false,
        };
        let sanitizer_exit = run.exit_code == Some(i64::from(run.sanitizer_exit_code))
            && !run.timed_out
            && !run.oom_killed;
        let reports = count_reports(&run.stderr_tail);
        let report = match reports {
            0 => {
                analysis.event = libfuzzer_event(&run.stderr_tail);
                if sanitizer_exit {
                    analysis.untrusted = Some(UntrustedReport::SanitizerExitWithoutReport);
                }
                return analysis;
            }
            1 => parse_report(&run.stderr_tail),
            _ => {
                analysis.untrusted = Some(UntrustedReport::SeveralReports);
                return analysis;
            }
        };
        let Some(report) = report else {
            return analysis;
        };
        if !sanitizer_exit {
            analysis.untrusted = Some(UntrustedReport::ExitCodeMismatch);
            return analysis;
        }
        // Running out of memory is a resource limit, not a finding: an input
        // that only asks for a huge buffer must never reproduce a claim.
        if report.is_out_of_memory() {
            analysis.sanitizer_out_of_memory = true;
            return analysis;
        }
        let ctx = ClassifyContext {
            repo_dir: build.repo_dir.as_deref(),
            dependency_dirs: &build.dependency_dirs,
        };
        let classified = frames(&report.frames, &ctx);
        analysis.signature = signature(&report.kind, report.access, &classified);
        let summary_line = report
            .summary_line
            .unwrap_or_else(|| report.description.clone())
            .chars()
            .take(MAX_SUMMARY_CHARS)
            .collect();
        analysis.finding = Some(SanitizerFinding {
            sanitizer: report.sanitizer,
            kind: report.kind,
            access: report.access,
            frames: classified,
            summary_line,
        });
        analysis
    }
}
