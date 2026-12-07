//! docs/VERIFYING.md in practice: the signed example verdicts check with
//! `probative check` and with the independent Python verifier in
//! `docs/tools/verify_verdict.py`, which uses only the standard library, and
//! any edit breaks both. The Python half is skipped if `python3` is missing.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn docs() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs")
}

fn signed_examples() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(docs().join("examples/verdicts/signed"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    assert!(files.len() >= 2, "{files:?}");
    files
}

/// The `[trust] keys` entry of the documentation key.
fn examples_key() -> String {
    std::fs::read_to_string(docs().join("examples/verdicts/signed/KEY"))
        .unwrap()
        .trim()
        .to_owned()
}

fn python() -> Option<&'static str> {
    Command::new("python3")
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|_| "python3")
}

fn python_check(file: &Path, trust: Option<&str>) -> Option<i32> {
    let python = python()?;
    let mut command = Command::new(python);
    command
        .arg("-I")
        .arg(docs().join("tools/verify_verdict.py"))
        .arg(file);
    if let Some(trust) = trust {
        command.args(["--trust", trust]);
    }
    command.output().unwrap().status.code()
}

fn probative_check(file: &Path, config: &Path) -> Option<i32> {
    Command::new(env!("CARGO_BIN_EXE_probative"))
        .arg("check")
        .arg(file)
        .env("PROBATIVE_CONFIG", config)
        .env("PROBATIVE_DATA", config.with_file_name("data"))
        .output()
        .unwrap()
        .status
        .code()
}

#[test]
fn the_signed_examples_verify_with_both_tools() {
    let dir = tempfile::tempdir().unwrap();
    let untrusting = dir.path().join("untrusting.toml");
    std::fs::write(&untrusting, "").unwrap();
    let trusting = dir.path().join("trusting.toml");
    std::fs::write(
        &trusting,
        format!("[trust]\nkeys = [\"{}\"]\n", examples_key()),
    )
    .unwrap();

    for file in signed_examples() {
        assert_eq!(
            probative_check(&file, &untrusting),
            Some(4),
            "{}",
            file.display()
        );
        assert_eq!(
            probative_check(&file, &trusting),
            Some(0),
            "{}",
            file.display()
        );
        if python().is_some() {
            assert_eq!(python_check(&file, None), Some(4), "{}", file.display());
            assert_eq!(
                python_check(&file, Some(&examples_key())),
                Some(0),
                "{}",
                file.display()
            );
        }

        let mut verdict: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        verdict["created_at"] = "2026-01-01T00:00:00Z".into();
        let edited = dir.path().join("edited.json");
        std::fs::write(&edited, serde_json::to_string_pretty(&verdict).unwrap()).unwrap();
        assert_eq!(
            probative_check(&edited, &trusting),
            Some(5),
            "{}",
            file.display()
        );
        if python().is_some() {
            assert_eq!(python_check(&edited, Some(&examples_key())), Some(5));
        }
    }
}
