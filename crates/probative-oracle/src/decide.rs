//! The decision table (section 10.4 of the design) and the [`Decision`] it
//! produces.

use probative_core::{BugKind, ClaimedBug, Sha256};
use serde::Serialize;

use crate::analyze::{RunAnalysis, UntrustedReport};
use crate::assess::{claim_match, severity};
use crate::frames::is_interceptor;
use crate::{
    ClaimMatch, FrameClass, InconclusiveReason, LibFuzzerEvent, Outcome, SanitizerFinding, Severity,
};

/// Longest `inconclusive_detail`, as in the verdict schema.
const MAX_DETAIL_CHARS: usize = 256;
/// Runs that must agree for a result.
const AGREEING_RUNS: usize = 2;

/// What happened to the build and its runs.
#[derive(Debug, Clone, Copy)]
pub enum Runs<'a> {
    /// The build failed, so nothing ran.
    BuildFailed {
        /// A short detail, such as `build_timeout`; cut to 256 characters.
        detail: Option<&'a str>,
    },
    /// The runs of the PoC, three of them in a verification.
    Completed(&'a [RunAnalysis]),
}

/// How much the oracle may trust what runs inside the target process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecideOptions {
    /// The PoC's own code runs inside the target process (a `harness` PoC),
    /// so it can read the secret exit code and print a convincing report. A
    /// finding then also needs its innermost frame outside the sanitizer
    /// runtime and its interceptors to be project code (threat model C22).
    pub in_process_poc: bool,
    /// Where an in-process PoC's source is compiled from, such as
    /// `/probative-harness`. A crash whose innermost frame is in a file
    /// there is in the PoC's own code, and its detail says so.
    pub poc_source_dir: Option<&'static str>,
}

/// One run as the verdict records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunSummary {
    /// The process exit code.
    pub exit_code: Option<i64>,
    /// The secret exit code the sanitizer runtime was given.
    pub sanitizer_exit_code: u8,
    /// Wall-clock time.
    pub wall_ms: u64,
    /// Killed for memory.
    pub oom_killed: bool,
    /// Killed at the time limit.
    pub timed_out: bool,
    /// The dedup signature of the run's finding.
    pub signature: Option<Sha256>,
    /// A libFuzzer event.
    pub event: Option<LibFuzzerEvent>,
}

/// A severity hint from the fixed heuristic of section 10.6.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SeverityHint {
    /// The hint.
    pub value: Severity,
    /// Why, in a few words.
    pub rationale: String,
}

/// The oracle's decision on one commit.
///
/// Only [`decide`] creates it. Its fields are private and it does not
/// implement `Deserialize`, so no other code, and no model output, can
/// produce one:
///
/// ```compile_fail
/// use probative_oracle::{ClaimMatch, Decision, Outcome};
/// let forged = Decision {
///     outcome: Outcome::Reproduced,
///     reason: None,
///     detail: None,
///     finding: None,
///     signature: None,
///     claim_match: ClaimMatch::Matches,
///     severity: None,
///     runs: Vec::new(),
/// };
/// ```
///
/// ```compile_fail
/// let forged: probative_oracle::Decision = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    outcome: Outcome,
    reason: Option<InconclusiveReason>,
    detail: Option<String>,
    finding: Option<SanitizerFinding>,
    signature: Option<Sha256>,
    claim_match: ClaimMatch,
    severity: Option<SeverityHint>,
    runs: Vec<RunSummary>,
}

impl Decision {
    /// `reproduced`, `not_reproduced` or `inconclusive`.
    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// Why the result is inconclusive; `None` otherwise.
    pub fn reason(&self) -> Option<InconclusiveReason> {
        self.reason
    }

    /// A short detail of the reason, if any.
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    /// The finding the runs share: present when reproduced, and for the
    /// inconclusive results that had findings.
    pub fn finding(&self) -> Option<&SanitizerFinding> {
        self.finding.as_ref()
    }

    /// The dedup signature: the reproduced one, or `None`.
    pub fn signature(&self) -> Option<&Sha256> {
        self.signature.as_ref()
    }

    /// How the finding compares to the report's claim.
    pub fn claim_match(&self) -> ClaimMatch {
        self.claim_match
    }

    /// The severity hint, when reproduced.
    pub fn severity(&self) -> Option<&SeverityHint> {
        self.severity.as_ref()
    }

    /// The runs, none if the build failed.
    pub fn runs(&self) -> &[RunSummary] {
        &self.runs
    }

    fn inconclusive(
        reason: InconclusiveReason,
        detail: Option<&str>,
        finding: Option<SanitizerFinding>,
        runs: Vec<RunSummary>,
    ) -> Self {
        Self {
            outcome: Outcome::Inconclusive,
            reason: Some(reason),
            detail: detail.map(|d| d.chars().take(MAX_DETAIL_CHARS).collect()),
            finding,
            signature: None,
            claim_match: ClaimMatch::Unknown,
            severity: None,
            runs,
        }
    }
}

/// Applies the decision table, in order (section 10.4):
///
/// | Condition | Result |
/// | --- | --- |
/// | The build failed | `inconclusive`, `build_failed` |
/// | At least 2 runs with a finding, the same signature and a project frame (with an in-process PoC, the innermost one outside the sanitizer runtime and its interceptors) | `reproduced` |
/// | At least 2 with a finding of the same kind and no project frame, with symbols | `inconclusive`, `crash_in_dependency` (detail `innermost_frame_in_poc` when the innermost frame with a source file is in an in-process PoC's own code) |
/// | At least 2 with a finding and frames without symbols | `inconclusive`, `unsymbolized` |
/// | Findings with different signatures, or in a single run | `inconclusive`, `flaky` |
/// | No findings and a timeout (of the sandbox or libFuzzer) | `inconclusive`, `timeout` |
/// | No findings and an OOM (of the sandbox, libFuzzer or an ASan out-of-memory report) | `inconclusive`, `resource_limit` |
/// | No findings and a death by signal, a libFuzzer `deadly signal`, or a report that did not count | `inconclusive`, `no_sanitizer_report` |
/// | Every run clean | `not_reproduced` |
pub fn decide(runs: Runs<'_>, claim: &ClaimedBug, options: DecideOptions) -> Decision {
    let analyses = match runs {
        Runs::BuildFailed { detail } => {
            return Decision::inconclusive(
                InconclusiveReason::BuildFailed,
                detail,
                None,
                Vec::new(),
            );
        }
        Runs::Completed(analyses) => analyses,
    };
    let summaries: Vec<RunSummary> = analyses.iter().map(summary).collect();
    let findings: Vec<(&RunAnalysis, &SanitizerFinding)> = analyses
        .iter()
        .filter_map(|a| a.finding.as_ref().map(|f| (a, f)))
        .collect();

    // Reproduced: the same signature, from project code, in two runs.
    let attributable: Vec<(&Sha256, &SanitizerFinding)> = findings
        .iter()
        .filter(|(_, f)| !options.in_process_poc || innermost_is_project(f))
        .filter_map(|(a, f)| a.signature.as_ref().map(|s| (s, *f)))
        .collect();
    if let Some((signature, finding)) = attributable
        .iter()
        .find(|(s, _)| attributable.iter().filter(|(t, _)| t == s).count() >= AGREEING_RUNS)
    {
        let finding = (*finding).clone();
        return Decision {
            outcome: Outcome::Reproduced,
            reason: None,
            detail: None,
            claim_match: claim_match(Outcome::Reproduced, Some(&finding), claim),
            severity: Some(severity(&finding)),
            signature: Some((*signature).clone()),
            finding: Some(finding),
            runs: summaries,
        };
    }

    // No project frame, but symbolized: the same kind in two runs. With an
    // in-process PoC, a crash whose innermost frame is not project code
    // counts here too.
    let outside_project: Vec<&SanitizerFinding> = findings
        .iter()
        .map(|(_, f)| *f)
        .filter(|f| {
            is_symbolized(f)
                && (!has_project_frame(f) || (options.in_process_poc && !innermost_is_project(f)))
        })
        .collect();
    if let Some(finding) = first_repeated_kind(&outside_project) {
        let detail = if innermost_in_poc(finding, options) {
            Some("innermost_frame_in_poc")
        } else {
            (options.in_process_poc && has_project_frame(finding))
                .then_some("innermost_frame_outside_project")
        };
        return Decision::inconclusive(
            InconclusiveReason::CrashInDependency,
            detail,
            Some(finding.clone()),
            summaries,
        );
    }

    let unsymbolized: Vec<&SanitizerFinding> = findings
        .iter()
        .map(|(_, f)| *f)
        .filter(|f| !is_symbolized(f))
        .collect();
    if unsymbolized.len() >= AGREEING_RUNS {
        return Decision::inconclusive(
            InconclusiveReason::Unsymbolized,
            None,
            unsymbolized.first().map(|f| (*f).clone()),
            summaries,
        );
    }

    if let Some((_, finding)) = findings.first() {
        return Decision::inconclusive(
            InconclusiveReason::Flaky,
            None,
            Some((*finding).clone()),
            summaries,
        );
    }

    if analyses
        .iter()
        .any(|a| a.timed_out || a.event == Some(LibFuzzerEvent::Timeout))
    {
        return Decision::inconclusive(InconclusiveReason::Timeout, None, None, summaries);
    }
    if analyses.iter().any(|a| {
        a.oom_killed || a.sanitizer_out_of_memory || a.event == Some(LibFuzzerEvent::OutOfMemory)
    }) {
        let detail = analyses
            .iter()
            .any(|a| a.sanitizer_out_of_memory)
            .then_some("sanitizer_out_of_memory");
        return Decision::inconclusive(InconclusiveReason::ResourceLimit, detail, None, summaries);
    }
    if let Some(analysis) = analyses.iter().find(|a| !a.is_clean()) {
        let detail = match (analysis.untrusted, analysis.event) {
            (Some(UntrustedReport::ExitCodeMismatch), _) => "report_exit_code_mismatch",
            (Some(UntrustedReport::SeveralReports), _) => "several_reports",
            (Some(UntrustedReport::SanitizerExitWithoutReport), _) => {
                "sanitizer_exit_without_report"
            }
            (None, Some(LibFuzzerEvent::DeadlySignal)) => "deadly_signal",
            _ => "killed_by_signal",
        };
        return Decision::inconclusive(
            InconclusiveReason::NoSanitizerReport,
            Some(detail),
            None,
            summaries,
        );
    }
    Decision {
        outcome: Outcome::NotReproduced,
        reason: None,
        detail: None,
        finding: None,
        signature: None,
        claim_match: ClaimMatch::Unknown,
        severity: None,
        runs: summaries,
    }
}

fn summary(analysis: &RunAnalysis) -> RunSummary {
    RunSummary {
        exit_code: analysis.exit_code,
        sanitizer_exit_code: analysis.sanitizer_exit_code,
        wall_ms: analysis.wall_ms,
        oom_killed: analysis.oom_killed,
        timed_out: analysis.timed_out,
        signature: analysis.signature.clone(),
        event: analysis.event,
    }
}

fn has_project_frame(finding: &SanitizerFinding) -> bool {
    finding
        .frames
        .iter()
        .any(|f| f.class == FrameClass::Project)
}

/// Whether some frame outside the runtime has symbols.
fn is_symbolized(finding: &SanitizerFinding) -> bool {
    finding.frames.iter().any(|f| {
        matches!(
            f.class,
            FrameClass::Project | FrameClass::Harness | FrameClass::Dependency
        )
    })
}

/// Whether the innermost frame outside the sanitizer and C runtime is
/// project code.
///
/// An interceptor without a source file, such as `strlen`, belongs to the
/// runtime too, so whoever called it decides (ADR-009). Any other frame that
/// cannot be placed still stops the search: it could be the PoC's code.
fn innermost_is_project(finding: &SanitizerFinding) -> bool {
    finding
        .frames
        .iter()
        .find(|f| f.class != FrameClass::Runtime && !is_interceptor(f))
        .is_some_and(|f| f.class == FrameClass::Project)
}

/// Whether the innermost frame with a source file, outside the sanitizer
/// and C runtime, is in the source of an in-process PoC.
///
/// Frames without a source file are skipped: a sanitizer interceptor such as
/// `strlen`, linked into the PoC's binary without debug information, is the
/// innermost frame when the PoC passes it a bad pointer.
fn innermost_in_poc(finding: &SanitizerFinding, options: DecideOptions) -> bool {
    let (true, Some(dir)) = (options.in_process_poc, options.poc_source_dir) else {
        return false;
    };
    finding
        .frames
        .iter()
        .find(|f| f.class != FrameClass::Runtime && f.file.is_some())
        .and_then(|f| f.file.as_deref())
        .and_then(|file| file.strip_prefix(dir))
        .is_some_and(|rest| rest.starts_with('/'))
}

/// The first finding whose kind appears in at least two findings.
fn first_repeated_kind<'a>(findings: &[&'a SanitizerFinding]) -> Option<&'a SanitizerFinding> {
    let same = |a: &BugKind, b: &BugKind| a == b;
    findings
        .iter()
        .find(|f| findings.iter().filter(|g| same(&g.kind, &f.kind)).count() >= AGREEING_RUNS)
        .copied()
}

#[cfg(test)]
pub(crate) mod tests {
    use probative_core::{Access, Sanitizer};

    use super::*;
    use crate::Frame;

    pub(crate) fn frame(function: &str, class: FrameClass) -> Frame {
        Frame {
            index: 0,
            function: function.to_owned(),
            file: Some(format!("/src/p/{function}.c")),
            line: Some(1),
            class,
        }
    }

    pub(crate) fn finding(kind: BugKind, frames: Vec<Frame>) -> SanitizerFinding {
        SanitizerFinding {
            sanitizer: Sanitizer::Address,
            kind,
            access: Some(Access::Write),
            frames,
            summary_line: "SUMMARY: AddressSanitizer: test".to_owned(),
        }
    }

    pub(crate) fn clean() -> RunAnalysis {
        RunAnalysis {
            finding: None,
            signature: None,
            event: None,
            untrusted: None,
            exit_code: Some(0),
            sanitizer_exit_code: 99,
            wall_ms: 10,
            oom_killed: false,
            timed_out: false,
            sanitizer_out_of_memory: false,
        }
    }

    pub(crate) fn found(f: SanitizerFinding) -> RunAnalysis {
        let signature = crate::frames::signature(&f.kind, f.access, &f.frames);
        RunAnalysis {
            finding: Some(f),
            signature,
            exit_code: Some(99),
            ..clean()
        }
    }

    pub(crate) fn project_bug(name: &str) -> SanitizerFinding {
        finding(
            BugKind::HeapBufferOverflow,
            vec![
                frame("__asan_memcpy", FrameClass::Runtime),
                frame(name, FrameClass::Project),
                frame("main", FrameClass::Project),
            ],
        )
    }

    fn run(analyses: &[RunAnalysis]) -> Decision {
        decide(
            Runs::Completed(analyses),
            &ClaimedBug::default(),
            DecideOptions::default(),
        )
    }

    fn reason(d: &Decision) -> (Outcome, Option<InconclusiveReason>, Option<&str>) {
        (d.outcome(), d.reason(), d.detail())
    }

    #[test]
    fn a_failed_build_is_inconclusive_without_runs() {
        let d = decide(
            Runs::BuildFailed {
                detail: Some("build_timeout"),
            },
            &ClaimedBug::default(),
            DecideOptions::default(),
        );
        assert_eq!(
            reason(&d),
            (
                Outcome::Inconclusive,
                Some(InconclusiveReason::BuildFailed),
                Some("build_timeout")
            )
        );
        assert!(d.runs().is_empty() && d.finding().is_none());
        let long = "x".repeat(1000);
        let d = decide(
            Runs::BuildFailed {
                detail: Some(&long),
            },
            &ClaimedBug::default(),
            DecideOptions::default(),
        );
        assert_eq!(d.detail().map(str::len), Some(MAX_DETAIL_CHARS));
    }

    #[test]
    fn two_runs_with_the_same_project_signature_reproduce() {
        let d = run(&[
            found(project_bug("parse")),
            clean(),
            found(project_bug("parse")),
        ]);
        assert_eq!(reason(&d), (Outcome::Reproduced, None, None));
        assert!(d.signature().is_some() && d.finding().is_some() && d.severity().is_some());
        assert_eq!(d.runs().len(), 3);
        assert_eq!(d.runs()[0].signature.as_ref(), d.signature());
        assert_eq!(d.runs()[1].signature, None);
        // Two of three agree; the third finds something else.
        let d = run(&[
            found(project_bug("a")),
            found(project_bug("b")),
            found(project_bug("a")),
        ]);
        assert_eq!(d.outcome(), Outcome::Reproduced);
        assert_eq!(d.finding().unwrap().frames[1].function, "a");
    }

    #[test]
    fn the_same_kind_without_project_frames_is_a_crash_in_a_dependency() {
        let dep = finding(
            BugKind::HeapUseAfterFree,
            vec![
                frame("inflate", FrameClass::Dependency),
                frame("LLVMFuzzerTestOneInput", FrameClass::Harness),
            ],
        );
        let d = run(&[found(dep.clone()), found(dep.clone()), clean()]);
        assert_eq!(
            reason(&d),
            (
                Outcome::Inconclusive,
                Some(InconclusiveReason::CrashInDependency),
                None
            )
        );
        assert_eq!(d.finding(), Some(&dep));
        assert_eq!(d.signature(), None);
        assert_eq!(d.claim_match(), ClaimMatch::Unknown);
    }

    #[test]
    fn findings_without_symbols_are_unsymbolized() {
        let raw = finding(
            BugKind::HeapBufferOverflow,
            vec![
                frame("", FrameClass::Unknown),
                frame("__libc_start_main", FrameClass::Runtime),
            ],
        );
        let d = run(&[found(raw.clone()), found(raw), clean()]);
        assert_eq!(
            reason(&d),
            (
                Outcome::Inconclusive,
                Some(InconclusiveReason::Unsymbolized),
                None
            )
        );
        let empty = finding(BugKind::StackOverflow, Vec::new());
        let d = run(&[found(empty.clone()), found(empty), clean()]);
        assert_eq!(d.reason(), Some(InconclusiveReason::Unsymbolized));
    }

    #[test]
    fn different_or_single_findings_are_flaky() {
        let d = run(&[found(project_bug("a")), found(project_bug("b")), clean()]);
        assert_eq!(
            reason(&d),
            (Outcome::Inconclusive, Some(InconclusiveReason::Flaky), None)
        );
        let d = run(&[found(project_bug("a")), clean(), clean()]);
        assert_eq!(d.reason(), Some(InconclusiveReason::Flaky));
        // A finding in one run wins over a timeout in another.
        let timeout = RunAnalysis {
            timed_out: true,
            exit_code: Some(137),
            ..clean()
        };
        let d = run(&[found(project_bug("a")), timeout, clean()]);
        assert_eq!(d.reason(), Some(InconclusiveReason::Flaky));
    }

    #[test]
    fn a_timeout_without_findings_is_a_timeout() {
        let killed = RunAnalysis {
            timed_out: true,
            exit_code: Some(137),
            ..clean()
        };
        let libfuzzer = RunAnalysis {
            event: Some(LibFuzzerEvent::Timeout),
            exit_code: Some(70),
            ..clean()
        };
        for runs in [[killed, clean(), clean()], [clean(), libfuzzer, clean()]] {
            assert_eq!(
                reason(&run(&runs)),
                (
                    Outcome::Inconclusive,
                    Some(InconclusiveReason::Timeout),
                    None
                )
            );
        }
    }

    #[test]
    fn an_oom_without_findings_is_a_resource_limit() {
        let killed = RunAnalysis {
            oom_killed: true,
            exit_code: Some(137),
            ..clean()
        };
        let libfuzzer = RunAnalysis {
            event: Some(LibFuzzerEvent::OutOfMemory),
            exit_code: Some(71),
            ..clean()
        };
        for runs in [[killed, clean(), clean()], [clean(), clean(), libfuzzer]] {
            assert_eq!(
                reason(&run(&runs)),
                (
                    Outcome::Inconclusive,
                    Some(InconclusiveReason::ResourceLimit),
                    None
                )
            );
        }
    }

    #[test]
    fn an_asan_out_of_memory_report_is_a_resource_limit_never_a_reproduction() {
        let oom = || RunAnalysis {
            sanitizer_out_of_memory: true,
            exit_code: Some(99),
            ..clean()
        };
        for runs in [[oom(), oom(), oom()], [clean(), oom(), clean()]] {
            assert_eq!(
                reason(&run(&runs)),
                (
                    Outcome::Inconclusive,
                    Some(InconclusiveReason::ResourceLimit),
                    Some("sanitizer_out_of_memory")
                )
            );
        }
        // Two runs that agree on a memory error still decide the case.
        let bug = project_bug("parse");
        let d = run(&[found(bug.clone()), oom(), found(bug)]);
        assert_eq!(d.outcome(), Outcome::Reproduced);
    }

    #[test]
    fn a_death_without_a_report_that_counts_is_no_sanitizer_report() {
        let cases = [
            (
                RunAnalysis {
                    exit_code: Some(139),
                    ..clean()
                },
                "killed_by_signal",
            ),
            (
                RunAnalysis {
                    exit_code: None,
                    ..clean()
                },
                "killed_by_signal",
            ),
            (
                RunAnalysis {
                    event: Some(LibFuzzerEvent::DeadlySignal),
                    exit_code: Some(77),
                    ..clean()
                },
                "deadly_signal",
            ),
            (
                RunAnalysis {
                    untrusted: Some(UntrustedReport::ExitCodeMismatch),
                    exit_code: Some(1),
                    ..clean()
                },
                "report_exit_code_mismatch",
            ),
            (
                RunAnalysis {
                    untrusted: Some(UntrustedReport::SeveralReports),
                    exit_code: Some(99),
                    ..clean()
                },
                "several_reports",
            ),
            (
                RunAnalysis {
                    untrusted: Some(UntrustedReport::SanitizerExitWithoutReport),
                    exit_code: Some(99),
                    ..clean()
                },
                "sanitizer_exit_without_report",
            ),
        ];
        for (analysis, detail) in cases {
            assert_eq!(
                reason(&run(&[clean(), analysis, clean()])),
                (
                    Outcome::Inconclusive,
                    Some(InconclusiveReason::NoSanitizerReport),
                    Some(detail)
                )
            );
        }
    }

    #[test]
    fn three_clean_runs_are_not_reproduced() {
        let rejects = RunAnalysis {
            exit_code: Some(1),
            ..clean()
        };
        let d = run(&[clean(), rejects, clean()]);
        assert_eq!(reason(&d), (Outcome::NotReproduced, None, None));
        assert!(d.finding().is_none() && d.signature().is_none() && d.severity().is_none());
        assert_eq!(d.claim_match(), ClaimMatch::Unknown);
    }

    #[test]
    fn untrusted_reports_never_reproduce() {
        // Three runs whose output holds a perfect report, none of which
        // exited with the run's secret code.
        let fake = RunAnalysis {
            untrusted: Some(UntrustedReport::ExitCodeMismatch),
            exit_code: Some(1),
            ..clean()
        };
        let d = run(&[fake.clone(), fake.clone(), fake]);
        assert_eq!(d.outcome(), Outcome::Inconclusive);
        assert_eq!(d.reason(), Some(InconclusiveReason::NoSanitizerReport));
    }

    #[test]
    fn in_process_pocs_need_the_crash_in_project_code() {
        let harness_overflow = finding(
            BugKind::HeapBufferOverflow,
            vec![
                frame("__asan_memcpy", FrameClass::Runtime),
                frame("poc_helper", FrameClass::Dependency),
                frame("xmlParse", FrameClass::Project),
            ],
        );
        let runs = [
            found(harness_overflow.clone()),
            found(harness_overflow),
            clean(),
        ];
        let strict = DecideOptions {
            in_process_poc: true,
            poc_source_dir: Some("/probative-harness"),
        };
        let d = decide(Runs::Completed(&runs), &ClaimedBug::default(), strict);
        assert_eq!(
            reason(&d),
            (
                Outcome::Inconclusive,
                Some(InconclusiveReason::CrashInDependency),
                Some("innermost_frame_outside_project")
            )
        );
        // The same runs from a fuzz input or a CLI reproduce.
        assert_eq!(run(&runs).outcome(), Outcome::Reproduced);
        // A crash in project code reproduces with an in-process PoC too.
        let runs = [
            found(project_bug("xmlParse")),
            found(project_bug("xmlParse")),
            clean(),
        ];
        let d = decide(Runs::Completed(&runs), &ClaimedBug::default(), strict);
        assert_eq!(d.outcome(), Outcome::Reproduced);
    }

    #[test]
    fn a_crash_in_the_poc_own_code_says_so() {
        let mut in_poc = frame("simulate_overflow", FrameClass::Dependency);
        in_poc.file = Some("/probative-harness/poc.c".to_owned());
        let poc_bug = finding(
            BugKind::StackBufferOverflow,
            vec![frame("__asan_memcpy", FrameClass::Runtime), in_poc.clone()],
        );
        let runs = [found(poc_bug.clone()), found(poc_bug), clean()];
        let options = DecideOptions {
            in_process_poc: true,
            poc_source_dir: Some("/probative-harness"),
        };
        let d = decide(Runs::Completed(&runs), &ClaimedBug::default(), options);
        assert_eq!(
            reason(&d),
            (
                Outcome::Inconclusive,
                Some(InconclusiveReason::CrashInDependency),
                Some("innermost_frame_in_poc")
            )
        );
        // With a project frame further out, the PoC's frame still decides.
        let calls_project = finding(
            BugKind::StackBufferOverflow,
            vec![
                in_poc.clone(),
                frame("curl_easy_perform", FrameClass::Project),
            ],
        );
        let runs = [found(calls_project.clone()), found(calls_project), clean()];
        let d = decide(Runs::Completed(&runs), &ClaimedBug::default(), options);
        assert_eq!(d.detail(), Some("innermost_frame_in_poc"));
        // An interceptor without a source file, called by the PoC: still the PoC.
        let mut interceptor = frame("strlen", FrameClass::Unknown);
        interceptor.file = None;
        let via_interceptor = finding(
            BugKind::StackBufferOverflow,
            vec![interceptor.clone(), in_poc.clone()],
        );
        let runs = [
            found(via_interceptor.clone()),
            found(via_interceptor),
            clean(),
        ];
        let d = decide(Runs::Completed(&runs), &ClaimedBug::default(), options);
        assert_eq!(d.detail(), Some("innermost_frame_in_poc"));
        // Called by the project instead, it is the project's crash.
        let mut in_project = frame("Curl_cookie_add", FrameClass::Project);
        in_project.file = Some("/src/curl/lib/cookie.c".to_owned());
        let from_project = finding(
            BugKind::StackBufferOverflow,
            vec![interceptor, in_project.clone(), in_poc.clone()],
        );
        let runs = [found(from_project.clone()), found(from_project), clean()];
        let d = decide(Runs::Completed(&runs), &ClaimedBug::default(), options);
        assert_eq!(reason(&d), (Outcome::Reproduced, None, None));
        // Another function without a source file could be the PoC's own.
        let mut unplaced = frame("copy_string", FrameClass::Unknown);
        unplaced.file = None;
        let from_unplaced = finding(
            BugKind::StackBufferOverflow,
            vec![unplaced, in_project, in_poc.clone()],
        );
        let runs = [found(from_unplaced.clone()), found(from_unplaced), clean()];
        let d = decide(Runs::Completed(&runs), &ClaimedBug::default(), options);
        assert_eq!(
            reason(&d),
            (
                Outcome::Inconclusive,
                Some(InconclusiveReason::CrashInDependency),
                Some("innermost_frame_outside_project")
            )
        );
        // A similar path elsewhere is not the PoC's source.
        let mut elsewhere = in_poc;
        elsewhere.file = Some("/probative-harness-other/poc.c".to_owned());
        let other = finding(BugKind::StackBufferOverflow, vec![elsewhere]);
        let runs = [found(other.clone()), found(other), clean()];
        let d = decide(Runs::Completed(&runs), &ClaimedBug::default(), options);
        assert_eq!(d.detail(), None);
    }

    /// Every kind of run the oracle distinguishes, with real signatures.
    fn run_shapes() -> Vec<RunAnalysis> {
        use FrameClass::{Dependency, Harness, Project, Runtime, Unknown};
        let mut shapes = vec![
            clean(),
            RunAnalysis {
                timed_out: true,
                exit_code: None,
                ..clean()
            },
            RunAnalysis {
                event: Some(LibFuzzerEvent::Timeout),
                exit_code: Some(70),
                ..clean()
            },
            RunAnalysis {
                oom_killed: true,
                exit_code: Some(137),
                ..clean()
            },
            RunAnalysis {
                sanitizer_out_of_memory: true,
                exit_code: Some(99),
                ..clean()
            },
            RunAnalysis {
                event: Some(LibFuzzerEvent::OutOfMemory),
                exit_code: Some(71),
                ..clean()
            },
            RunAnalysis {
                event: Some(LibFuzzerEvent::DeadlySignal),
                exit_code: Some(77),
                ..clean()
            },
            RunAnalysis {
                exit_code: Some(139),
                ..clean()
            },
            RunAnalysis {
                untrusted: Some(UntrustedReport::ExitCodeMismatch),
                ..clean()
            },
            RunAnalysis {
                untrusted: Some(UntrustedReport::SeveralReports),
                ..clean()
            },
            RunAnalysis {
                untrusted: Some(UntrustedReport::SanitizerExitWithoutReport),
                ..clean()
            },
        ];
        let stacks: [&[(&str, FrameClass)]; 9] = [
            &[("a", Project)],
            &[("b", Project)],
            &[("c", Project)],
            &[("__asan_memcpy", Runtime), ("a", Project)],
            &[("dep", Dependency), ("a", Project)],
            &[("dep", Dependency)],
            &[("LLVMFuzzerTestOneInput", Harness)],
            &[("??", Unknown), ("a", Project)],
            &[("??", Unknown)],
        ];
        for kind in [BugKind::HeapBufferOverflow, BugKind::StackBufferOverflow] {
            for stack in stacks {
                let frames = stack.iter().map(|(f, c)| frame(f, *c)).collect();
                shapes.push(found(finding(kind.clone(), frames)));
            }
            // Frames without a source file: an interceptor called by the
            // project or by other code, and a function nobody knows.
            for (name, caller) in [("strlen", Project), ("strlen", Dependency), ("f", Project)] {
                let mut sourceless = frame(name, Unknown);
                sourceless.file = None;
                let frames = vec![sourceless, frame("d", caller), frame("a", Project)];
                shapes.push(found(finding(kind.clone(), frames)));
            }
        }
        shapes
    }

    /// Whether a run may support `reproduced`, written without the helpers
    /// that `decide` uses.
    fn supports(run: &RunAnalysis, in_process: bool) -> bool {
        let Some(finding) = &run.finding else {
            return false;
        };
        let mut own = finding
            .frames
            .iter()
            .filter(|f| f.class != FrameClass::Runtime)
            .filter(|f| !(f.function == "strlen" && f.file.is_none()));
        let project = if in_process {
            own.next().is_some_and(|f| f.class == FrameClass::Project)
        } else {
            own.any(|f| f.class == FrameClass::Project)
        };
        project && run.signature.is_some()
    }

    /// Checks every ordered combination of three runs over [`run_shapes`],
    /// for in-process PoCs and for the others, against the rule written in
    /// [`supports`]: `reproduced` exactly when two runs support the same
    /// signature, `not_reproduced` exactly when all three are clean, and an
    /// outcome, reason and signature that do not depend on the order of the
    /// runs. The detail and the finding may: they come from the first run
    /// that has them.
    ///
    /// The shapes are representative, not all possible reports, and this says
    /// nothing about parsing, frame classification or the sandbox.
    #[test]
    fn the_rule_holds_for_every_combination_of_three_runs() {
        let shapes = run_shapes();
        let mut checked = 0_usize;
        let mut reproduced = 0_usize;
        for in_process_poc in [false, true] {
            let options = DecideOptions {
                in_process_poc,
                poc_source_dir: in_process_poc.then_some("/probative-harness"),
            };
            let go = |runs: &[RunAnalysis]| {
                decide(Runs::Completed(runs), &ClaimedBug::default(), options)
            };
            for a in &shapes {
                for b in &shapes {
                    for c in &shapes {
                        let runs = [a.clone(), b.clone(), c.clone()];
                        let d = go(&runs);
                        let agreed = runs.iter().enumerate().find_map(|(i, x)| {
                            runs[i + 1..]
                                .iter()
                                .any(|y| {
                                    supports(x, in_process_poc)
                                        && supports(y, in_process_poc)
                                        && x.signature == y.signature
                                })
                                .then(|| x.signature.clone())
                                .flatten()
                        });
                        assert_eq!(
                            d.outcome() == Outcome::Reproduced,
                            agreed.is_some(),
                            "{runs:#?}"
                        );
                        assert_eq!(d.signature(), agreed.as_ref(), "{runs:#?}");
                        assert_eq!(
                            d.outcome() == Outcome::NotReproduced,
                            runs.iter().all(RunAnalysis::is_clean),
                            "{runs:#?}"
                        );
                        assert_eq!(d.outcome() == Outcome::Inconclusive, d.reason().is_some());
                        for other in [
                            go(&[a.clone(), c.clone(), b.clone()]),
                            go(&[b.clone(), a.clone(), c.clone()]),
                        ] {
                            assert_eq!(
                                (d.outcome(), d.reason(), d.signature()),
                                (other.outcome(), other.reason(), other.signature()),
                                "the order of the runs changed the result: {runs:#?}"
                            );
                        }
                        checked += 1;
                        reproduced += usize::from(agreed.is_some());
                    }
                }
            }
        }
        assert_eq!(checked, 2 * shapes.len().pow(3));
        assert!(reproduced > 0);
    }
}
