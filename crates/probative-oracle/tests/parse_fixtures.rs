//! Snapshot tests of the parser over every fixture in `fixtures/sanitizer/`
//! (see its README). Addresses change each time the fixtures are generated,
//! so long hexadecimal numbers are replaced by `0x…` before comparing.
//!
//! After regenerating fixtures, review the changes with
//! `INSTA_UPDATE=always cargo test -p probative-oracle --test parse_fixtures`
//! and `git diff`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use probative_oracle::{
    ClassifyContext, count_reports, frames, libfuzzer_event, parse_report, signature,
};

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/sanitizer")
}

/// Every `*.txt` fixture, as `(snapshot name, path)`, sorted.
fn fixtures() -> Vec<(String, PathBuf)> {
    let mut found = Vec::new();
    for group in std::fs::read_dir(fixture_dir()).unwrap() {
        let group = group.unwrap().path();
        if !group.is_dir() {
            continue;
        }
        for file in std::fs::read_dir(&group).unwrap() {
            let path = file.unwrap().path();
            if path.extension().is_some_and(|e| e == "txt") {
                let name = format!(
                    "{}__{}",
                    group.file_name().unwrap().to_string_lossy(),
                    path.file_stem().unwrap().to_string_lossy()
                );
                found.push((name, path));
            }
        }
    }
    found.sort();
    found
}

/// Replaces hexadecimal numbers of nine digits or more (addresses) by `0x…`.
fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("0x") {
        out.push_str(&rest[..start]);
        let digits = rest[start + 2..]
            .bytes()
            .take_while(u8::is_ascii_hexdigit)
            .count();
        if digits >= 9 {
            out.push_str("0x…");
        } else {
            out.push_str(&rest[start..start + 2 + digits]);
        }
        rest = &rest[start + 2 + digits..];
    }
    out.push_str(rest);
    out
}

/// The source directory recorded next to a fixture.
fn repo_dir(txt: &Path) -> String {
    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(txt.with_extension("json")).unwrap()).unwrap();
    meta["repo_dir"].as_str().unwrap().to_owned()
}

fn render(stderr: &[u8], repo_dir: &str) -> String {
    let mut out = String::new();
    writeln!(out, "reports: {}", count_reports(stderr)).unwrap();
    writeln!(out, "libfuzzer_event: {:?}", libfuzzer_event(stderr)).unwrap();
    let Some(report) = parse_report(stderr) else {
        out.push_str("report: none\n");
        return out;
    };
    writeln!(out, "sanitizer: {:?}", report.sanitizer).unwrap();
    writeln!(out, "kind: {:?}", report.kind).unwrap();
    writeln!(out, "access: {:?}", report.access).unwrap();
    writeln!(out, "description: {}", redact(&report.description)).unwrap();
    writeln!(
        out,
        "summary: {}",
        report.summary_line.as_deref().map_or("-".into(), redact)
    )
    .unwrap();
    let dependency_dirs = ["third_party", "vendor", "deps", "external"].map(str::to_owned);
    let ctx = ClassifyContext {
        repo_dir: Some(repo_dir),
        dependency_dirs: &dependency_dirs,
    };
    let classified = frames(&report.frames, &ctx);
    writeln!(
        out,
        "signature: {}",
        signature(&report.kind, report.access, &classified)
            .map_or("-".to_owned(), |s| s.as_str().to_owned())
    )
    .unwrap();
    writeln!(out, "frames: {}", report.frames.len()).unwrap();
    // Deep stacks (stack-overflow) are cut to keep snapshots readable.
    for (frame, class) in report.frames.iter().zip(&classified).take(12) {
        let location = match (&frame.file, frame.line, frame.column) {
            (Some(file), Some(line), Some(column)) => format!("{file}:{line}:{column}"),
            (Some(file), Some(line), None) => format!("{file}:{line}"),
            (Some(file), None, _) => file.clone(),
            (None, ..) => "-".to_owned(),
        };
        writeln!(
            out,
            "  #{} {:?} {} | {} | {} | {}",
            frame.index,
            class.class,
            frame.function.as_deref().unwrap_or("-"),
            location,
            frame.module.as_deref().unwrap_or("-"),
            if class.function.is_empty() {
                "-"
            } else {
                &class.function
            },
        )
        .unwrap();
    }
    out
}

#[test]
fn every_fixture_parses_as_recorded() {
    let fixtures = fixtures();
    assert!(fixtures.len() >= 30, "found {}", fixtures.len());
    let mut settings = insta::Settings::clone_current();
    settings.set_prepend_module_to_snapshot(false);
    settings.set_omit_expression(true);
    settings.bind(|| {
        for (name, path) in fixtures {
            let stderr = std::fs::read(&path).unwrap();
            insta::assert_snapshot!(name, render(&stderr, &repo_dir(&path)));
        }
    });
}

#[test]
fn addresses_are_redacted() {
    assert_eq!(
        redact("on address 0x602000000011 at pc 0x55d1c0a1b2c3 (/out/x+0x1234)"),
        "on address 0x… at pc 0x… (/out/x+0x1234)"
    );
}
