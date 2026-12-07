//! `probative keys` and `probative check` without Docker: a verdict signed
//! on one machine (one configuration and key) is checked on another.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::process::Command;

use probative_core::{ClaimedBug, GitSha, RepoUrl, RunRecord, Sanitizer, Sha256};
use probative_oracle::{BuildInfo, DecideOptions, Oracle, Runs, SanitizerOracle, decide};
use probative_verdict::{BuildFacts, PocFacts, UnsignedVerdict, VerdictContext};

fn probative(machine: &Path, args: &[&str]) -> (Option<i32>, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_probative"))
        .args(args)
        .env("PROBATIVE_CONFIG", machine.join("config.toml"))
        .env("PROBATIVE_DATA", machine.join("data"))
        .output()
        .unwrap();
    (
        output.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

/// A reproduced verdict from a real fixture, signed with `key_path`.
fn verdict(key_path: &Path) -> serde_json::Value {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/sanitizer/synthetic");
    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(base.join("asan-heap-use-after-free.json")).unwrap())
            .unwrap();
    let record = RunRecord {
        exit_code: meta["exit_code"].as_i64(),
        wall_ms: 5,
        oom_killed: false,
        timed_out: false,
        stderr_tail: std::fs::read(base.join("asan-heap-use-after-free.txt")).unwrap(),
        stderr_truncated: false,
        stdout_bytes: 0,
        sanitizer_exit_code: u8::try_from(meta["sanitizer_exit_code"].as_u64().unwrap()).unwrap(),
    };
    let build = BuildInfo {
        repo_dir: Some("/src/fixtures".into()),
        dependency_dirs: vec![],
    };
    let runs: Vec<_> = (0..3)
        .map(|_| SanitizerOracle.analyze(&record, &build))
        .collect();
    let decision = decide(
        Runs::Completed(&runs),
        &ClaimedBug::default(),
        DecideOptions::default(),
    );
    let digest = |c: char| format!("sha256:{}", c.to_string().repeat(64));
    let context = VerdictContext {
        manifest_sha256: Sha256::of(b"m"),
        manifest_file: "probative.toml".into(),
        repo_url: RepoUrl::new("https://github.com/example/project").unwrap(),
        commit: GitSha::new("0123456789abcdef0123456789abcdef01234567").unwrap(),
        fix_commit: None,
        build: BuildFacts {
            recipe: "manual".into(),
            sanitizer: Sanitizer::Address,
            build_image_digest: Some(digest('a')),
            base_image_digest: Some(digest('b')),
            oss_fuzz_commit: None,
            arvo_id: None,
            manual: Some("example-cli".into()),
            recipe_source: Some("builtin".into()),
            recipe_sha256: Some(Sha256::of(b"recipe").as_str().to_owned()),
        },
        poc: PocFacts {
            kind: "cli".into(),
            sha256: Sha256::of(b"poc"),
            fuzz_target: None,
            binary: Some("example".into()),
            argv: Some(vec!["{poc}".into()]),
            lang: None,
            role: None,
            port: None,
            peer_argv: None,
        },
        run_image_digest: Some(digest('c')),
    };
    let key = probative_verdict::read_signing_key(key_path).unwrap();
    UnsignedVerdict::new(context, &decision, None, vec![])
        .unwrap()
        .sign(&key)
        .unwrap()
        .value()
        .clone()
}

#[test]
fn keys_are_created_once_and_shown() {
    let machine = tempfile::tempdir().unwrap();
    let (code, out) = probative(machine.path(), &["keys", "show"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("probative keys init"), "{out}");
    let (code, out) = probative(machine.path(), &["keys", "init"]);
    assert_eq!(code, Some(0), "{out}");
    let key_id = out
        .lines()
        .find_map(|l| l.strip_prefix("key id:"))
        .unwrap()
        .trim()
        .to_owned();
    let (code, out) = probative(machine.path(), &["keys", "init"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("--force"), "{out}");
    let (code, out) = probative(machine.path(), &["keys", "show"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains(&key_id) && out.contains(&format!("\"{key_id}=")),
        "{out}"
    );
    let (code, out) = probative(machine.path(), &["keys", "init", "--force"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(!out.contains(&key_id), "a new key has a new id: {out}");
}

#[test]
fn a_verdict_from_one_machine_checks_on_another() {
    let signer = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let (code, out) = probative(signer.path(), &["keys", "init"]);
    assert_eq!(code, Some(0), "{out}");
    let trust_line = out
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with('"') && l.contains('='))
        .unwrap()
        .trim_matches('"')
        .to_owned();
    let verdict = verdict(&probative_core::signing_key_path(
        &signer.path().join("config.toml"),
    ));
    let file = other.path().join("verdict.json");
    std::fs::write(&file, serde_json::to_string_pretty(&verdict).unwrap()).unwrap();
    let file = file.to_str().unwrap();

    // The signer trusts its own key.
    let (code, out) = probative(signer.path(), &["check", file]);
    assert_eq!(code, Some(0), "{out}");
    // Another machine: valid, but the key is not trusted yet.
    let (code, out) = probative(other.path(), &["check", file]);
    assert_eq!(code, Some(4), "{out}");
    assert!(out.contains("NOT in your trusted keys"), "{out}");
    assert!(out.contains("outcome: reproduced"), "{out}");
    // Once its operator trusts the key.
    std::fs::write(
        other.path().join("config.toml"),
        format!("[trust]\nkeys = [\"{trust_line}\"]\n"),
    )
    .unwrap();
    let (code, out) = probative(other.path(), &["check", file]);
    assert_eq!(code, Some(0), "{out}");
    // Any edit invalidates it.
    let mut edited = verdict.clone();
    edited["claim_match"] = "matches".into();
    std::fs::write(file, serde_json::to_string(&edited).unwrap()).unwrap();
    let (code, out) = probative(other.path(), &["check", file]);
    assert_eq!(code, Some(5), "{out}");
    let mut edited = verdict;
    edited["runs"][0]["wall_ms"] = 1.into();
    std::fs::write(file, serde_json::to_string(&edited).unwrap()).unwrap();
    let (code, out) = probative(other.path(), &["check", file]);
    assert_eq!(code, Some(5), "{out}");
    assert!(out.contains("INVALID"), "{out}");
}

#[test]
fn init_prints_or_writes_a_template_and_never_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    let (code, out) = probative(dir.path(), &["init", "--recipe", "manual", "--type", "cli"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("recipe = \"manual\"") && out.contains("binary = \"<binary>\""),
        "{out}"
    );
    let file = dir.path().join("probative.toml");
    let path = file.to_str().unwrap();
    let (code, out) = probative(dir.path(), &["init", "--type", "network", "--out", path]);
    assert_eq!(code, Some(0), "{out}");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(
        text.contains("type = \"network\"") && text.contains("{port}"),
        "{text}"
    );
    let (code, out) = probative(dir.path(), &["init", "--out", path]);
    assert_eq!(code, Some(1), "{out}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    let (code, out) = probative(dir.path(), &["init", "--recipe", "docker"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("unknown recipe"), "{out}");
}
