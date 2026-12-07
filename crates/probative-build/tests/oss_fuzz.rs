//! The `oss_fuzz` recipe end to end: three OSS-Fuzz projects built from
//! source at a recent commit, at the pinned OSS-Fuzz commit, then each fuzz
//! target run once in the run sandbox with a harmless input.
//!
//! Builds take tens of minutes and download several GB, so the test needs an
//! explicit opt-in and the CI job for Docker tests skips it:
//!
//! ```sh
//! PROBATIVE_OSS_FUZZ=1 cargo test -p probative-build --test oss_fuzz -- --ignored --nocapture
//! ```
//!
//! The build containers have network access to fetch code and packages, so
//! run it on a network you are comfortable exposing to OSS-Fuzz build
//! scripts (threat model, Q3).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Instant;

use probative_build::BuildError;
use probative_build::fuzz::fuzz_input_exec;
use probative_build::oss_fuzz::{self, OssFuzzBuild};
use probative_core::config::{BuildLimits, RunLimits};
use probative_core::{GitSha, PocBundle, RepoUrl, Sanitizer, Sha256};
use probative_oracle::parse_report;
use probative_sandbox::docker::DockerHost;
use probative_sandbox::{DockerBackend, SandboxBackend, SandboxError};

/// The OSS-Fuzz commit of Probative's default configuration.
const OSS_FUZZ_COMMIT: &str = "13df93cc67be7b3e0208a65cd82e1d9a875aee44";

/// Project, repository, a recent commit on its default branch, and a fuzz
/// target it builds.
const PROJECTS: [(&str, &str, &str, &str); 3] = [
    (
        "libdwarf",
        "https://github.com/davea42/libdwarf-code",
        "1a94c3f9ca7298eefc73374949f0dc43cbf17721",
        "fuzz_globals",
    ),
    (
        "libxml2",
        "https://gitlab.gnome.org/GNOME/libxml2",
        "21c8223ac091b81d5914c52eb20b1b063e29cb92",
        "xml",
    ),
    (
        "curl",
        "https://github.com/curl/curl",
        "bd9871abec9b46a5bdcb9f8199c0475c1d184a0a",
        "curl_fuzzer_proto_http",
    ),
];

fn enabled() -> bool {
    std::env::var("PROBATIVE_OSS_FUZZ").is_ok_and(|v| v == "1")
}

#[tokio::test]
#[ignore = "needs Docker, network, tens of minutes and PROBATIVE_OSS_FUZZ=1"]
async fn three_oss_fuzz_projects_build_at_a_recent_commit() {
    // An opt-in test fails without its variable rather than pass without
    // running; `cargo test-docker` skips it by name.
    assert!(
        enabled(),
        "set PROBATIVE_OSS_FUZZ=1 to build three OSS-Fuzz projects"
    );
    let backend = DockerBackend::new(&DockerHost::connect().unwrap());
    // The default limits, with memory below a 6 GiB Docker VM.
    let limits = BuildLimits {
        memory_mb: 5120,
        ..BuildLimits::default()
    };
    let run_limits = RunLimits::default();
    let oss_fuzz_repo = RepoUrl::new("https://github.com/google/oss-fuzz").unwrap();
    let oss_fuzz_commit = GitSha::new(OSS_FUZZ_COMMIT).unwrap();

    println!(
        "{:<9} {:<12} {:>8}  {:<18} {:>4} {:>7}",
        "project", "commit", "build_s", "fuzz target", "exit", "wall_ms"
    );
    let mut failures = Vec::new();
    for (project, repo, commit, target) in PROJECTS {
        let repo_url = RepoUrl::new(repo).unwrap();
        let commit_sha = GitSha::new(commit).unwrap();
        let build = OssFuzzBuild {
            project,
            oss_fuzz_repo: &oss_fuzz_repo,
            oss_fuzz_commit: &oss_fuzz_commit,
            oss_fuzz_commit_reachable_only: false,
            operator_main_repo: None,
            repo_url: &repo_url,
            commit: &commit_sha,
            sanitizer: Sanitizer::Address,
            operator_allowed: false,
            fuzz_target: Some(target),
        };
        let started = Instant::now();
        let built = match oss_fuzz::plan(&backend, &build, &limits).await {
            Ok(plan) => backend
                .ensure_build_image(&plan, &limits)
                .await
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        let build_seconds = started.elapsed().as_secs();
        let image = match built {
            Ok(image) => image,
            Err(e) => {
                println!(
                    "{project:<9} {:<12} {build_seconds:>8}  FAILED: {e}",
                    &commit[..12]
                );
                failures.push(project);
                continue;
            }
        };

        let input = b"probative".to_vec();
        let poc = PocBundle {
            file_name: "input".into(),
            sha256: Sha256::of(&input),
            bytes: input,
        };
        let run_image = backend.make_run_image(&image, &poc).await.unwrap();
        let exec = fuzz_input_exec(target, &run_image.poc_path, &run_limits).unwrap();
        let record = backend.run(&run_image, &exec, &run_limits).await.unwrap();
        println!(
            "{project:<9} {:<12} {build_seconds:>8}  {target:<18} {:>4} {:>7}",
            &commit[..12],
            record.exit_code.map_or("-".into(), |c| c.to_string()),
            record.wall_ms
        );
        let clean = record.exit_code == Some(0)
            && !record.timed_out
            && !record.oom_killed
            && parse_report(&record.stderr_tail).is_none();
        if !clean {
            eprintln!("{}", String::from_utf8_lossy(&record.stderr_tail));
            failures.push(project);
        }
    }
    assert!(failures.is_empty(), "projects that failed: {failures:?}");
}

/// A manifest's OSS-Fuzz commit must be on a branch or tag of OSS-Fuzz
/// (threat model C21): the pinned commit passes the check, and a commit on
/// no branch or tag is refused before anything is checked out. Only the
/// commits of OSS-Fuzz are downloaded, no trees, so this takes a minute.
#[tokio::test]
#[ignore = "needs Docker, network and PROBATIVE_OSS_FUZZ=1"]
async fn a_manifests_oss_fuzz_commit_must_be_on_a_branch_or_tag() {
    // An opt-in test fails without its variable rather than pass without
    // running; `cargo test-docker` skips it by name.
    assert!(
        enabled(),
        "set PROBATIVE_OSS_FUZZ=1 to check OSS-Fuzz commits"
    );
    let backend = DockerBackend::new(&DockerHost::connect().unwrap());
    let limits = BuildLimits::default();
    let oss_fuzz_repo = RepoUrl::new("https://github.com/google/oss-fuzz").unwrap();
    let pinned = GitSha::new(OSS_FUZZ_COMMIT).unwrap();
    let nowhere = GitSha::new("0123456789abcdef0123456789abcdef01234567").unwrap();
    let repo_url = RepoUrl::new(PROJECTS[0].1).unwrap();
    let commit = GitSha::new(PROJECTS[0].2).unwrap();
    let build = |oss_fuzz_commit| OssFuzzBuild {
        project: PROJECTS[0].0,
        oss_fuzz_repo: &oss_fuzz_repo,
        oss_fuzz_commit,
        oss_fuzz_commit_reachable_only: true,
        operator_main_repo: None,
        repo_url: &repo_url,
        commit: &commit,
        sanitizer: Sanitizer::Address,
        operator_allowed: false,
        fuzz_target: Some(PROJECTS[0].3),
    };

    let started = Instant::now();
    oss_fuzz::plan(&backend, &build(&pinned), &limits)
        .await
        .unwrap();
    println!("pinned commit checked in {} s", started.elapsed().as_secs());
    match oss_fuzz::plan(&backend, &build(&nowhere), &limits).await {
        Err(BuildError::Sandbox(SandboxError::CommitNotReachable { repo_url, commit })) => {
            assert_eq!(repo_url, oss_fuzz_repo.as_str());
            assert_eq!(commit, nowhere.as_str());
        }
        other => panic!("expected CommitNotReachable, got {other:?}"),
    }
}
