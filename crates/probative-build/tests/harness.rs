//! Harness PoCs end to end (T2.7): a synthetic C and C++ library
//! (`fixtures/synthetic/harness/`) is served as a git repository over
//! `file://`, built with a manual recipe that has a `[harness]` section, and a
//! C harness and a C++ harness are compiled against it without network, run
//! three times each in the sandbox and decided by the oracle with the rules
//! for in-process PoCs. Both must reproduce. A harness that does not compile
//! is a build failure. The same build also runs the network PoCs of T2.11: a
//! server in C (compiled without network) and one in Python (on the pinned
//! CPython image) send a record to the library's `synth-fetch` client over
//! loopback, and both reproduce its bug.
//!
//! It needs Docker, the pinned OSS-Fuzz base-builder image, network for apt,
//! and an explicit opt-in:
//!
//! ```sh
//! PROBATIVE_HARNESS=1 cargo test -p probative-build --test harness -- --ignored --nocapture
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use probative_build::manual::{self, ManualBuild, RecipeStore};
use probative_core::config::{BuildLimits, RunLimits};
use probative_core::{
    Access, BugKind, ClaimedBug, GitSha, Lang, PocBundle, RepoUrl, Sanitizer, Sha256,
};
use probative_oracle::{BuildInfo, DecideOptions, Oracle, Outcome, Runs, SanitizerOracle, decide};
use probative_sandbox::docker::DockerHost;
use probative_sandbox::plan::{FileEntry, ImageStep};
use probative_sandbox::{BuildPlan, DockerBackend, SandboxBackend, SandboxError};

const REPO: &str = "https://example.invalid/synthetic";

/// The library's single commit, with fixed dates so its hash never changes.
const SETUP: &str = r#"set -eu
export GIT_AUTHOR_NAME=probative GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=probative GIT_COMMITTER_EMAIL=test@example.invalid
export GIT_AUTHOR_DATE=2026-01-01T00:00:00Z GIT_COMMITTER_DATE=2026-01-01T00:00:00Z
git init -q -b main /srv/work
cp -R /srv/synthetic-src/. /srv/work/
cd /srv/work
git add -A
git commit -q -m synthetic
git clone -q --bare /srv/work /srv/synthetic.git
git config --global url.file:///srv/synthetic.git.insteadOf https://example.invalid/synthetic
git -C /srv/work rev-parse HEAD > /srv/commit
"#;

const RECIPE: &str = r#"name = "synthetic-lib"
base_image = "gcr.io/oss-fuzz-base/base-builder@sha256:1c238f3cfca1de29105feb73a2e6ebf367063445456c779ad377ae85a44c0813"
repo_dir = "/src/synthetic"
env = { CC = "clang", CXX = "clang++" }
steps = [
    'clang $CFLAGS -Iinclude -c synth.c -o synth.o && ar rcs libsynth.a synth.o',
    'clang++ $CXXFLAGS -Iinclude -c synthpp.cpp -o synthpp.o && ar rcs libsynthpp.a synthpp.o',
    'clang $CFLAGS -Iinclude cli.c libsynth.a -o synth-cli',
    'clang $CFLAGS -Iinclude fetch.c libsynth.a -o synth-fetch',
]

[binaries]
synth-cli = "/src/synthetic/synth-cli"
synth-fetch = "/src/synthetic/synth-fetch"

[harness]
cflags = ["-I/src/synthetic/include"]
libs = ["/src/synthetic/libsynth.a", "/src/synthetic/libsynthpp.a"]
"#;

fn enabled() -> bool {
    std::env::var("PROBATIVE_HARNESS").is_ok_and(|v| v == "1")
}

fn fixtures() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/synthetic/harness")
}

fn file(name: &str, path: &Path) -> FileEntry {
    FileEntry {
        name: name.to_owned(),
        bytes: std::fs::read(path).unwrap(),
        mode: 0o644,
    }
}

/// The commit `SETUP` creates. Its author, dates and files are fixed, so the
/// hash only changes if a file in `fixtures/synthetic/harness/lib` does.
const COMMIT: &str = "4277869d3a859408e971a666273a1f302fd9fcdb";

fn commit() -> GitSha {
    GitSha::new(COMMIT).unwrap()
}

fn poc(name: &str) -> PocBundle {
    let bytes = std::fs::read(fixtures().join(name)).unwrap();
    PocBundle {
        file_name: name.to_owned(),
        sha256: Sha256::of(&bytes),
        bytes,
    }
}

#[tokio::test]
#[ignore = "needs Docker, the base-builder image, network for apt and PROBATIVE_HARNESS=1"]
async fn c_and_cpp_harnesses_reproduce_against_a_manual_recipe() {
    // An opt-in test fails without its variable rather than pass without
    // running; `cargo test-docker` skips it by name.
    assert!(
        enabled(),
        "set PROBATIVE_HARNESS=1 to build the synthetic library"
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let recipe_path = dir.path().join("synthetic-lib.toml");
    std::fs::write(&recipe_path, RECIPE).unwrap();
    std::fs::set_permissions(&recipe_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let store = RecipeStore::load(dir.path()).unwrap();
    let recipe = store.get("synthetic-lib").unwrap();

    let repo = RepoUrl::new(REPO).unwrap();
    let commit = commit();
    let BuildPlan::Steps(mut plan) = manual::plan(&ManualBuild {
        recipe,
        repo_url: &repo,
        commit: &commit,
        sanitizer: Sanitizer::Address,
        operator_allowed: false,
    })
    .unwrap() else {
        panic!("manual recipes build from source");
    };
    // Serve the library before the recipe clones it.
    let clone = plan
        .steps
        .iter()
        .position(|s| matches!(s, ImageStep::Run { argv, .. } if argv.get(1).map(String::as_str) == Some("clone")))
        .unwrap();
    let lib = fixtures().join("lib");
    plan.steps.insert(
        clone,
        ImageStep::Run {
            argv: vec!["/bin/sh".into(), "-c".into(), SETUP.into()],
            env: Vec::new(),
        },
    );
    plan.steps.insert(
        clone,
        ImageStep::Copy {
            dest: "/srv/synthetic-src/include/".into(),
            files: vec![file("synth.h", &lib.join("include/synth.h"))],
        },
    );
    plan.steps.insert(
        clone,
        ImageStep::Copy {
            dest: "/srv/synthetic-src/".into(),
            files: ["synth.c", "synthpp.cpp", "cli.c", "fetch.c"]
                .iter()
                .map(|n| file(n, &lib.join(n)))
                .collect(),
        },
    );
    plan.image_key = Sha256::of(format!("{}{SETUP}harness-test", plan.image_key).as_bytes())
        .as_str()[..32]
        .to_owned();
    plan.cache_key =
        Sha256::of(format!("{}{}harness-test", plan.cache_key, plan.image_key).as_bytes()).as_str()
            [..32]
            .to_owned();

    let backend = DockerBackend::new(&DockerHost::connect().unwrap());
    let limits = BuildLimits {
        memory_mb: 4096,
        ..BuildLimits::default()
    };
    let built = match backend
        .ensure_build_image(&BuildPlan::Steps(plan), &limits)
        .await
    {
        Ok(built) => built,
        Err(SandboxError::CommitNotReachable { .. }) => {
            panic!("the synthetic commit changed: update COMMIT after changing the library")
        }
        Err(e) => panic!("{e}"),
    };
    assert_eq!(built.repo_dir.as_deref(), Some("/src/synthetic"));

    let build_info = BuildInfo {
        repo_dir: built.repo_dir.clone(),
        dependency_dirs: vec!["third_party".into()],
    };
    for (name, lang, kind, access, function) in [
        (
            "poc.c",
            Lang::C,
            BugKind::HeapBufferOverflow,
            Access::Write,
            "synth_decode",
        ),
        (
            "poc.cpp",
            Lang::Cpp,
            BugKind::HeapBufferOverflow,
            Access::Read,
            "synth::Table::lookup",
        ),
    ] {
        let poc = poc(name);
        let plan = manual::harness_plan(recipe, lang, Sanitizer::Address, &poc).unwrap();
        let harness = backend
            .compile_harness(&built, &plan, &limits)
            .await
            .unwrap();
        let image = backend.make_run_image(&harness, &poc).await.unwrap();
        let exec = manual::harness_exec().unwrap();
        let mut runs = Vec::new();
        for _ in 0..3 {
            let record = backend
                .run(&image, &exec, &RunLimits::default())
                .await
                .unwrap();
            runs.push(SanitizerOracle.analyze(&record, &build_info));
        }
        let decision = decide(
            Runs::Completed(&runs),
            &ClaimedBug::default(),
            DecideOptions {
                in_process_poc: true,
                poc_source_dir: Some(probative_sandbox::HARNESS_SOURCE_DIR),
            },
        );
        let finding = decision.finding().unwrap();
        println!(
            "{name}: {:?} {:?} {:?} in {}",
            decision.outcome(),
            finding.kind,
            finding.access,
            finding
                .frames
                .iter()
                .find(|f| f.class == probative_oracle::FrameClass::Project)
                .map_or("-", |f| f.function.as_str())
        );
        assert_eq!(decision.outcome(), Outcome::Reproduced, "{name}");
        assert_eq!(
            (&finding.kind, finding.access),
            (&kind, Some(access)),
            "{name}"
        );
        let top = finding
            .frames
            .iter()
            .find(|f| f.class != probative_oracle::FrameClass::Runtime)
            .unwrap();
        assert_eq!(top.function, function, "{name}");
    }

    // Network PoCs: servers that the target's client connects to.
    let python = backend
        .ensure_build_image(
            &BuildPlan::Prebuilt {
                image: probative_core::PinnedImage::new(
                    probative_core::config::DEFAULT_PYTHON_IMAGE,
                )
                .unwrap(),
            },
            &limits,
        )
        .await
        .unwrap();
    let network = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/synthetic/network");
    for (name, lang) in [
        ("server.c", probative_core::PeerLang::C),
        ("server.py", probative_core::PeerLang::Python),
    ] {
        let bytes = std::fs::read(network.join(name)).unwrap();
        let poc = PocBundle {
            file_name: name.to_owned(),
            sha256: Sha256::of(&bytes),
            bytes,
        };
        let port = probative_build::cli::network_port().unwrap();
        let (peer_image, argv) =
            match probative_build::cli::network_peer_compile(lang, name, &poc.bytes) {
                Some(plan) => (
                    backend
                        .compile_harness(&built, &plan, &limits)
                        .await
                        .unwrap(),
                    vec![probative_sandbox::HARNESS_BINARY.to_owned()],
                ),
                None => (
                    python.clone(),
                    vec!["python3".into(), "-I".into(), format!("/poc/{name}")],
                ),
            };
        let peer = probative_sandbox::PeerSpec {
            image: backend.make_run_image(&peer_image, &poc).await.unwrap(),
            exec: probative_sandbox::ExecSpec::new(argv, None)
                .unwrap()
                .with_env(probative_sandbox::PORT_VARIABLE, &port.to_string())
                .unwrap(),
            server: true,
            port,
        };
        let target = backend.make_run_image(&built, &poc).await.unwrap();
        let exec = probative_build::cli::network_target_exec(
            recipe,
            "synth-fetch",
            &["{port}".to_owned()],
            port,
        )
        .unwrap();
        let mut runs = Vec::new();
        for _ in 0..3 {
            let record = backend
                .run_pair(&target, &exec, &peer, &RunLimits::default())
                .await
                .unwrap();
            runs.push(SanitizerOracle.analyze(&record, &build_info));
        }
        let decision = decide(
            Runs::Completed(&runs),
            &ClaimedBug::default(),
            DecideOptions::default(),
        );
        let finding = decision.finding().unwrap();
        println!(
            "{name}: {:?} {:?} {:?}",
            decision.outcome(),
            finding.kind,
            finding.access
        );
        assert_eq!(decision.outcome(), Outcome::Reproduced, "{name}");
        assert_eq!(
            (&finding.kind, finding.access),
            (&BugKind::HeapBufferOverflow, Some(Access::Write)),
            "{name}"
        );
    }

    // A harness that does not compile is a build failure, not a tool error.
    let broken = PocBundle {
        file_name: "broken.c".into(),
        bytes: b"int main(void) { return undefined_function(); }\n".to_vec(),
        sha256: Sha256::of(b"broken"),
    };
    let plan = manual::harness_plan(recipe, Lang::C, Sanitizer::Address, &broken).unwrap();
    let result = backend.compile_harness(&built, &plan, &limits).await;
    assert!(
        matches!(result, Err(SandboxError::BuildFailed { .. })),
        "{result:?}"
    );
}
