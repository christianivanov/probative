//! The Markdown summary for every outcome (snapshots), and what it must
//! never contain.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use ed25519_dalek::SigningKey;
use probative_core::{Access, BugKind, ClaimedBug, GitSha, RepoUrl, RunRecord, Sanitizer, Sha256};
use probative_oracle::{
    BuildInfo, DecideOptions, Decision, Oracle, Runs, SanitizerOracle, decide, fix_control,
};
use probative_verdict::{BuildFacts, PocFacts, UnsignedVerdict, VerdictContext, markdown};
use serde_json::Value;

fn record(name: &str) -> RunRecord {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/sanitizer/synthetic");
    let meta: Value =
        serde_json::from_slice(&std::fs::read(base.join(format!("{name}.json"))).unwrap()).unwrap();
    RunRecord {
        exit_code: meta["exit_code"].as_i64(),
        wall_ms: 12,
        oom_killed: false,
        timed_out: meta["timed_out"].as_bool().unwrap(),
        stderr_tail: std::fs::read(base.join(format!("{name}.txt"))).unwrap(),
        stderr_truncated: false,
        stdout_bytes: 0,
        sanitizer_exit_code: u8::try_from(meta["sanitizer_exit_code"].as_u64().unwrap()).unwrap(),
    }
}

fn decision(names: [&str; 3], claim: &ClaimedBug) -> Decision {
    let build = BuildInfo {
        repo_dir: Some("/src/fixtures".into()),
        dependency_dirs: vec!["third_party".into()],
    };
    let runs: Vec<_> = names
        .iter()
        .map(|n| SanitizerOracle.analyze(&record(n), &build))
        .collect();
    decide(Runs::Completed(&runs), claim, DecideOptions::default())
}

fn context() -> VerdictContext {
    let digest = |c: char| format!("sha256:{}", c.to_string().repeat(64));
    VerdictContext {
        manifest_sha256: Sha256::of(b"manifest"),
        manifest_file: "probative.toml".into(),
        repo_url: RepoUrl::new("https://github.com/example/project").unwrap(),
        commit: GitSha::new("0123456789abcdef0123456789abcdef01234567").unwrap(),
        fix_commit: Some(GitSha::new("89abcdef0123456789abcdef0123456789abcdef").unwrap()),
        build: BuildFacts {
            recipe: "oss_fuzz".into(),
            sanitizer: Sanitizer::Address,
            build_image_digest: Some(digest('a')),
            base_image_digest: Some(digest('b')),
            oss_fuzz_commit: Some("13df93cc67be7b3e0208a65cd82e1d9a875aee44".into()),
            arvo_id: None,
            manual: None,
            recipe_source: None,
            recipe_sha256: None,
        },
        poc: PocFacts {
            kind: "fuzz_input".into(),
            sha256: Sha256::of(b"poc"),
            fuzz_target: Some("example_fuzzer".into()),
            binary: None,
            argv: None,
            lang: None,
            role: None,
            port: None,
            peer_argv: None,
        },
        run_image_digest: Some(digest('c')),
    }
}

/// The summary, with the random id replaced.
fn render(decision: &Decision, fix: Option<&Decision>) -> String {
    let fix_commit = context().fix_commit.unwrap();
    let control = fix.map(|f| fix_control(decision, f));
    let verdict = UnsignedVerdict::new(
        context(),
        decision,
        control.as_ref().map(|c| (&fix_commit, c)),
        vec![],
    )
    .unwrap()
    .sign(&SigningKey::from_bytes(&[9; 32]))
    .unwrap();
    let id = verdict.field("id").unwrap().to_owned();
    markdown::summary(verdict.value()).replace(&id, "<id>")
}

#[test]
fn every_outcome_has_a_summary() {
    let claim = ClaimedBug {
        kind: Some(BugKind::HeapBufferOverflow),
        access: Some(Access::Write),
        function: Some("store_byte".into()),
        file: None,
    };
    let bug = "asan-heap-buffer-overflow-write";
    let reproduced = decision([bug, bug, bug], &claim);
    let clean = decision(["clean-exit-0"; 3], &ClaimedBug::default());
    let cases = [
        ("reproduced_fixed", render(&reproduced, Some(&clean))),
        (
            "reproduced_not_fixed",
            render(&reproduced, Some(&reproduced)),
        ),
        (
            "reproduced_different_claim",
            render(
                &decision(
                    [bug, bug, "clean-exit-0"],
                    &ClaimedBug {
                        function: Some("other".into()),
                        ..ClaimedBug::default()
                    },
                ),
                None,
            ),
        ),
        ("not_reproduced", render(&clean, None)),
        (
            "inconclusive_timeout",
            render(
                &decision(["libfuzzer-timeout"; 3], &ClaimedBug::default()),
                None,
            ),
        ),
        (
            "inconclusive_fake_report",
            render(
                &decision(["fake-asan-report-echoed"; 3], &ClaimedBug::default()),
                None,
            ),
        ),
        (
            "inconclusive_build_failed",
            render(
                &decide(
                    Runs::BuildFailed {
                        detail: Some("build_timeout"),
                    },
                    &ClaimedBug::default(),
                    DecideOptions::default(),
                ),
                None,
            ),
        ),
    ];
    for (name, text) in cases {
        insta::assert_snapshot!(name, text);
        assert!(text.contains("Confidential until disclosure"), "{name}");
    }
}

#[test]
fn the_summary_never_holds_poc_bytes_or_sanitizer_output() {
    let bug = "asan-heap-buffer-overflow-write";
    let text = render(&decision([bug, bug, bug], &ClaimedBug::default()), None);
    let stderr = String::from_utf8_lossy(&record(bug).stderr_tail).into_owned();
    for line in stderr.lines().filter(|l| l.len() > 20) {
        assert!(
            !text.contains(line.trim()),
            "the summary quotes the output: {line}"
        );
    }
    assert!(!text.contains("0x"), "no addresses: {text}");
    // Hostile strings in the verdict cannot break out of the table.
    let mut value: Value = serde_json::json!({
        "outcome": "reproduced",
        "target": {"repo_url": "https://x|`y", "commit": "c"},
        "finding": {"kind": "heap-buffer-overflow", "top_project_frames": ["a|b`c\n| injected |"]},
        "runs": [],
        "id": "i", "signature": {"key_id": "k"}, "repro": {"command": "c"}
    });
    let text = markdown::summary(&value);
    assert!(!text.contains("\n| injected"), "{text}");
    value["outcome"] = "x".into();
    assert!(markdown::summary(&value).starts_with("**Probative verdict: x**"));
}
