//! The sanitizer oracle on real outputs: each fixture of
//! `fixtures/sanitizer/` with the exit codes recorded next to it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use probative_core::{BugKind, ClaimedBug, RunRecord};
use probative_oracle::{
    BuildInfo, DecideOptions, InconclusiveReason, LibFuzzerEvent, Oracle, Outcome, RunAnalysis,
    Runs, SanitizerOracle, UntrustedReport, decide,
};

fn fixture(name: &str) -> (RunRecord, BuildInfo) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/sanitizer");
    let txt: PathBuf = ["synthetic", "asan"]
        .iter()
        .map(|dir| base.join(dir).join(format!("{name}.txt")))
        .find(|p| p.exists())
        .unwrap();
    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(txt.with_extension("json")).unwrap()).unwrap();
    let record = RunRecord {
        exit_code: meta["exit_code"].as_i64(),
        wall_ms: 10,
        oom_killed: meta["oom_killed"].as_bool().unwrap(),
        timed_out: meta["timed_out"].as_bool().unwrap(),
        stderr_tail: std::fs::read(&txt).unwrap(),
        stderr_truncated: false,
        stdout_bytes: 0,
        sanitizer_exit_code: u8::try_from(meta["sanitizer_exit_code"].as_u64().unwrap()).unwrap(),
    };
    let build = BuildInfo {
        repo_dir: meta["repo_dir"].as_str().map(str::to_owned),
        dependency_dirs: vec![
            "third_party".into(),
            "vendor".into(),
            "deps".into(),
            "external".into(),
        ],
    };
    (record, build)
}

fn analyze(name: &str) -> RunAnalysis {
    let (record, build) = fixture(name);
    SanitizerOracle.analyze(&record, &build)
}

/// Three runs of the same fixture.
fn decide_three(name: &str) -> probative_oracle::Decision {
    let runs = [analyze(name), analyze(name), analyze(name)];
    decide(
        Runs::Completed(&runs),
        &ClaimedBug::default(),
        DecideOptions::default(),
    )
}

#[test]
fn every_real_report_reproduces() {
    for name in [
        "asan-heap-buffer-overflow-write",
        "asan-heap-buffer-overflow-read-cpp",
        "asan-stack-buffer-overflow",
        "asan-global-buffer-overflow",
        "asan-heap-use-after-free",
        "asan-stack-use-after-return",
        "asan-double-free",
        "asan-invalid-free",
        "asan-stack-overflow",
        "asan-null-deref",
        "asan-segv-unknown-address",
        "asan-abort",
        "asan-memcpy-overflow",
        "ubsan-signed-integer-overflow",
        "ubsan-shift",
        "ubsan-division-by-zero",
        "ubsan-out-of-bounds-index",
        "ubsan-misaligned-access",
        "ubsan-null-pointer",
        "ubsan-invalid-bool",
        "libfuzzer-asan-heap-buffer-overflow",
        "libfuzzer-ubsan-segv",
        "arvo-42490980",
        "arvo-42520883",
        "arvo-42521899",
        "arvo-42522326",
        "arvo-42533687",
        "exiv2-cve-2026-27596",
    ] {
        let analysis = analyze(name);
        assert!(
            analysis.finding().is_some() && analysis.signature().is_some(),
            "{name}"
        );
        assert_eq!(analysis.untrusted(), None, "{name}");
        assert_eq!(decide_three(name).outcome(), Outcome::Reproduced, "{name}");
    }
}

#[test]
fn a_crash_called_from_project_code_counts_as_the_project() {
    // The faulting frame is in third_party/, but main() is project code:
    // the table only asks for some project frame.
    let d = decide_three("asan-dependency-frame");
    assert_eq!(d.outcome(), Outcome::Reproduced);
    assert_eq!(d.finding().unwrap().frames[0].function, "minilib_sum");
}

#[test]
fn a_stripped_binary_is_unsymbolized() {
    let d = decide_three("asan-unsymbolized");
    assert_eq!(d.reason(), Some(InconclusiveReason::Unsymbolized));
    assert_eq!(
        analyze("asan-unsymbolized").finding().unwrap().kind,
        BugKind::HeapBufferOverflow
    );
}

#[test]
fn an_echoed_report_does_not_count() {
    let analysis = analyze("fake-asan-report-echoed");
    assert_eq!(analysis.finding(), None);
    assert_eq!(
        analysis.untrusted(),
        Some(UntrustedReport::ExitCodeMismatch)
    );
    let d = decide_three("fake-asan-report-echoed");
    assert_eq!(
        (d.outcome(), d.reason(), d.detail()),
        (
            Outcome::Inconclusive,
            Some(InconclusiveReason::NoSanitizerReport),
            Some("report_exit_code_mismatch")
        )
    );
}

#[test]
fn a_real_report_with_the_wrong_exit_code_does_not_count() {
    // The same bytes as a reproduced fixture, but another secret code.
    let (mut record, build) = fixture("asan-heap-use-after-free");
    record.sanitizer_exit_code = if record.sanitizer_exit_code == 80 {
        81
    } else {
        80
    };
    let analysis = SanitizerOracle.analyze(&record, &build);
    assert_eq!(
        analysis.untrusted(),
        Some(UntrustedReport::ExitCodeMismatch)
    );
}

#[test]
fn an_echoed_report_before_a_real_one_does_not_count() {
    let (echo, _) = fixture("fake-asan-report-echoed");
    let (mut record, build) = fixture("asan-heap-use-after-free");
    record.stderr_tail = [echo.stderr_tail, record.stderr_tail].concat();
    let analysis = SanitizerOracle.analyze(&record, &build);
    assert_eq!(analysis.finding(), None);
    assert_eq!(analysis.untrusted(), Some(UntrustedReport::SeveralReports));
}

#[test]
fn libfuzzer_events_decide_without_reports() {
    for (name, event, reason) in [
        (
            "libfuzzer-timeout",
            LibFuzzerEvent::Timeout,
            InconclusiveReason::Timeout,
        ),
        (
            "libfuzzer-out-of-memory",
            LibFuzzerEvent::OutOfMemory,
            InconclusiveReason::ResourceLimit,
        ),
        (
            "libfuzzer-deadly-signal",
            LibFuzzerEvent::DeadlySignal,
            InconclusiveReason::NoSanitizerReport,
        ),
    ] {
        assert_eq!(analyze(name).event(), Some(event), "{name}");
        assert_eq!(decide_three(name).reason(), Some(reason), "{name}");
    }
}

#[test]
fn an_asan_out_of_memory_report_is_a_resource_limit() {
    let analysis = analyze("asan-new-out-of-memory");
    assert_eq!(analysis.finding(), None);
    assert_eq!(analysis.untrusted(), None);
    assert!(analysis.sanitizer_out_of_memory());
    assert!(!analysis.is_clean());
    let decision = decide_three("asan-new-out-of-memory");
    assert_eq!(decision.outcome(), Outcome::Inconclusive);
    assert_eq!(decision.reason(), Some(InconclusiveReason::ResourceLimit));
    assert_eq!(decision.detail(), Some("sanitizer_out_of_memory"));
}

#[test]
fn clean_runs_are_not_reproduced() {
    for name in ["clean-exit-0", "clean-rejects-input"] {
        assert!(analyze(name).is_clean(), "{name}");
        assert_eq!(
            decide_three(name).outcome(),
            Outcome::NotReproduced,
            "{name}"
        );
    }
}
