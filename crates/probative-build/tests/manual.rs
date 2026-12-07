//! The `manual` recipe and `cli` PoCs end to end, on a real advisory:
//! Exiv2 GHSA-3wgv-fg4w-75x7 (CVE-2026-27596), an out-of-bounds read in
//! `LoaderNative::getData` reached with `exiv2 -pp`, fixed in 0.28.8. The
//! vulnerable tag v0.28.7 is built twice, with the reviewed `exiv2-cli`
//! recipe and with a local copy of it, and `exiv2 -pp <poc>` must produce an
//! AddressSanitizer report each time.
//!
//! Several Exiv2 advisories are not suitable: their authors could only
//! reproduce them with the fuzz target, not with the command-line tool.
//!
//! Exiv2 allocates about 4 GB just before the faulty read, so under the
//! default 2 GiB run limit the kernel kills it first: the honest outcome is
//! `inconclusive` (`resource_limit`), which the test checks too. With
//! `limits.run.memory_mb = 5120`, as an operator would set for this report,
//! AddressSanitizer reports the read.
//!
//! The PoC is the file Exiv2 publishes for its own regression test,
//! downloaded at a pinned commit and checked against its SHA-256; it is never
//! committed here. Builds take several minutes and need network access, so
//! the test needs an explicit opt-in:
//!
//! ```sh
//! PROBATIVE_MANUAL=1 cargo test -p probative-build --test manual -- --ignored --nocapture
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::time::Instant;

use probative_build::cli::cli_exec;
use probative_build::manual::{self, ManualBuild, RecipeSource, RecipeStore};
use probative_core::config::{BuildLimits, RunLimits};
use probative_core::{GitSha, PocBundle, RepoUrl, Sanitizer, Sha256};
use probative_oracle::parse_report;
use probative_sandbox::docker::DockerHost;
use probative_sandbox::{DockerBackend, SandboxBackend};

const REPO: &str = "https://github.com/Exiv2/exiv2";
/// Tag v0.28.7.
const VULNERABLE: &str = "afcb7a8ba84a7de36d2f1ee7689394e078697956";
const POC_NAME: &str = "issue_3511_poc.eps";
const POC_URL: &str = "https://raw.githubusercontent.com/Exiv2/exiv2/95e9f03b7ffb95083900a0e19c9bfbb64d4ca29e/test/data/issue_3511_poc.eps";
const POC_SHA256: &str = "22cbe45b73aaed737934ed39cc5fcdb3d1910d246782d7ca3a1c71719d06b69d";
/// A function of the crash stack.
const FRAME: &str = "LoaderNative::getData";

fn enabled() -> bool {
    std::env::var("PROBATIVE_MANUAL").is_ok_and(|v| v == "1")
}

/// Downloads the PoC with curl; its bytes are only hashed and handed to the
/// sandbox, never run on the host.
fn poc() -> PocBundle {
    let output = std::process::Command::new("curl")
        .args(["--silent", "--show-error", "--fail", "--location", POC_URL])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let bytes = output.stdout;
    let sha256 = Sha256::of(&bytes);
    assert_eq!(sha256.as_str(), POC_SHA256, "the PoC changed");
    PocBundle {
        file_name: POC_NAME.into(),
        bytes,
        sha256,
    }
}

#[tokio::test]
#[ignore = "needs Docker, network, several minutes and PROBATIVE_MANUAL=1"]
async fn a_builtin_and_a_local_recipe_reproduce_an_exiv2_advisory() {
    // An opt-in test fails without its variable rather than pass without
    // running; `cargo test-docker` skips it by name.
    assert!(enabled(), "set PROBATIVE_MANUAL=1 to build Exiv2 twice");
    // A local recipe directory with a copy of the reviewed recipe.
    let local = tempfile::tempdir().unwrap();
    std::fs::set_permissions(local.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let builtin_text = include_str!("../../../recipes/exiv2-cli.toml");
    let path = local.path().join("exiv2-cli-local.toml");
    std::fs::write(
        &path,
        builtin_text.replace("\"exiv2-cli\"", "\"exiv2-cli-local\""),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let store = RecipeStore::load(local.path()).unwrap();

    let backend = DockerBackend::new(&DockerHost::connect().unwrap());
    let limits = BuildLimits {
        memory_mb: 5120,
        ..BuildLimits::default()
    };
    // What an operator would set in config.toml for this report.
    let run_limits = RunLimits {
        memory_mb: 5120,
        ..RunLimits::default()
    };
    let repo = RepoUrl::new(REPO).unwrap();
    let commit = GitSha::new(VULNERABLE).unwrap();
    let poc = poc();

    println!(
        "{:<16} {:<8} {:>7}  {:<22} {:<6} {:>4}  frame",
        "recipe", "source", "build_s", "kind", "access", "exit"
    );
    let mut failures = Vec::new();
    for (name, source) in [
        ("exiv2-cli", RecipeSource::Builtin),
        ("exiv2-cli-local", RecipeSource::Local),
    ] {
        let recipe = store.get(name).unwrap();
        assert_eq!(recipe.source, source);
        let plan = manual::plan(&ManualBuild {
            recipe,
            repo_url: &repo,
            commit: &commit,
            sanitizer: Sanitizer::Address,
            operator_allowed: false,
        })
        .unwrap();
        let started = Instant::now();
        let image = match backend.ensure_build_image(&plan, &limits).await {
            Ok(image) => image,
            Err(e) => {
                println!("{name:<16} FAILED: {e}");
                if let probative_sandbox::SandboxError::BuildFailed { log_tail, .. } = &e {
                    eprintln!("{}", String::from_utf8_lossy(log_tail));
                }
                failures.push(name);
                continue;
            }
        };
        let build_seconds = started.elapsed().as_secs();
        let run_image = backend.make_run_image(&image, &poc).await.unwrap();
        let exec = cli_exec(
            recipe,
            "exiv2",
            &["-pp".to_owned(), "{poc}".to_owned()],
            false,
            &run_image.poc_path,
            &poc.bytes,
        )
        .unwrap();
        // Under the default limits, the kernel kills Exiv2 before the read.
        let default = backend
            .run(&run_image, &exec, &RunLimits::default())
            .await
            .unwrap();
        assert!(default.oom_killed, "{default:?}");
        assert!(parse_report(&default.stderr_tail).is_none());

        let record = backend.run(&run_image, &exec, &run_limits).await.unwrap();
        let out_dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("manual");
        std::fs::create_dir_all(&out_dir).unwrap();
        std::fs::write(out_dir.join(format!("{name}.stderr")), &record.stderr_tail).unwrap();
        let report = parse_report(&record.stderr_tail);
        let frame = report.as_ref().and_then(|r| {
            r.frames
                .iter()
                .find(|f| f.function.as_deref().is_some_and(|n| n.contains(FRAME)))
        });
        println!(
            "{name:<16} {:<8} {build_seconds:>7}  {:<22} {:<6} {:>4}  {}",
            source.as_str(),
            report
                .as_ref()
                .map_or("none".into(), |r| r.kind.to_string()),
            report
                .as_ref()
                .and_then(|r| r.access)
                .map_or("-", |a| match a {
                    probative_core::Access::Read => "read",
                    probative_core::Access::Write => "write",
                }),
            record.exit_code.map_or("-".into(), |c| format!(
                "{c}/{}",
                record.sanitizer_exit_code
            )),
            frame.map_or("NOT FOUND".to_owned(), |f| format!(
                "#{} {}:{}",
                f.index,
                f.file.as_deref().unwrap_or_default(),
                f.line.unwrap_or_default()
            )),
        );
        // Question Q1: the report counts only with the run's secret exit code.
        if report.is_none()
            || frame.is_none()
            || record.exit_code != Some(i64::from(record.sanitizer_exit_code))
        {
            eprintln!("{}", String::from_utf8_lossy(&record.stderr_tail));
            failures.push(name);
        }
    }
    assert!(failures.is_empty(), "recipes that failed: {failures:?}");
}
