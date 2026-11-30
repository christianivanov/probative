//! The reachability check of builds from source (threat model C21), against a
//! test repository with a commit on the main branch, on a nested branch, only
//! on a tag, only under `refs/pull/*` and on no reference at all.
//!
//! The repository lives inside a pinned `alpine/git` image and is cloned
//! over `file://`, so the test needs no network beyond pulling that image:
//!
//! ```sh
//! cargo test -p probative-sandbox --test reachability -- --ignored
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use bollard::models::{ContainerCreateBody, HostConfig};
use bollard::query_parameters::{
    DownloadFromContainerOptionsBuilder, RemoveContainerOptionsBuilder, RemoveImageOptionsBuilder,
};
use common::{backend, docker};
use futures_util::StreamExt;
use probative_core::config::BuildLimits;
use probative_core::{GitSha, PinnedImage, RepoUrl, Sha256};
use probative_sandbox::plan::{CompileSpec, ImageStep, SourceSpec, StepsPlan};
use probative_sandbox::{BuildPlan, BuiltImage, SandboxBackend, SandboxError};

/// alpine/git (git 2.49), linux/amd64.
const ALPINE_GIT: &str =
    "alpine/git@sha256:27279f417b0d0f6267fe22468fb12ecc2dd84783e6b44a6642d1c31f61e174b7";
const REPO: &str = "https://example.invalid/upstream";

/// Builds a bare repository with fixed dates, so commit hashes never change,
/// and clones it the way an OSS-Fuzz Dockerfile clones a project.
const SETUP: &str = r#"set -eu
export GIT_AUTHOR_NAME=probative GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=probative GIT_COMMITTER_EMAIL=test@example.invalid
export GIT_AUTHOR_DATE=2026-01-01T00:00:00Z GIT_COMMITTER_DATE=2026-01-01T00:00:00Z
git init -q --bare -b main /srv/upstream.git
cd /srv/upstream.git
git config uploadpack.allowAnySHA1InWant true
tree=$(git mktree </dev/null)
a=$(git commit-tree -m a "$tree")
b=$(git commit-tree -m b -p "$a" "$tree")
f=$(git commit-tree -m f -p "$b" "$tree")
t=$(git commit-tree -m t -p "$a" "$tree")
p=$(git commit-tree -m p -p "$b" "$tree")
u=$(git commit-tree -m u -p "$b" "$tree")
git update-ref refs/heads/main "$b"
git update-ref refs/heads/feature/x "$f"
git tag -a -m v1 v1 "$t"
git update-ref refs/pull/1/head "$p"
git config --global url.file:///srv/upstream.git.insteadOf https://example.invalid/upstream
git clone -q --depth 1 https://example.invalid/upstream /src/project
mkdir -p /out
"#;

/// An ancestor of `main`.
const ON_MAIN: &str = "a4d9a43c2edba1141dd53be89826a292d57c83c3";
/// The tip of `feature/x`.
const ON_NESTED_BRANCH: &str = "d2d2e54cc45c4e5685087a64b1b21e06bcb07d33";
/// Only reachable from the annotated tag `v1`.
const ON_TAG: &str = "9c39518043ae5b5272feb89b96d6dec6442f3039";
/// Only reachable from `refs/pull/1/head`.
const ON_PULL_REF: &str = "3b4d2267bbe517855db15d984691b9ba4ddba580";
/// On no reference.
const UNREFERENCED: &str = "b6e8f3149af203f150fe4d52a74eb4c4f26d7bc5";

fn limits() -> BuildLimits {
    BuildLimits {
        wall_minutes: 5,
        memory_mb: 512,
        cpus: 1,
        pids: 256,
    }
}

fn plan(repo: &str, commit: &str, operator_allowed: bool, run: &str) -> BuildPlan {
    let image_key = Sha256::of(SETUP.as_bytes()).as_str()[..32].to_owned();
    let cache_key = Sha256::of(format!("{run}{repo}{commit}{operator_allowed}").as_bytes())
        .as_str()[..32]
        .to_owned();
    BuildPlan::Steps(Box::new(StepsPlan {
        base: PinnedImage::new(ALPINE_GIT).unwrap(),
        steps: vec![ImageStep::Run {
            argv: vec!["/bin/sh".into(), "-c".into(), SETUP.into()],
            env: Vec::new(),
        }],
        image_key,
        source: SourceSpec {
            repo_url: RepoUrl::new(repo).unwrap(),
            commit: GitSha::new(commit).unwrap(),
            operator_allowed,
        },
        compile: CompileSpec {
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "git -C /src/project rev-parse HEAD > /out/head".into(),
            ],
            env: Vec::new(),
        },
        required_outputs: vec!["head".into()],
        metadata: BTreeMap::from([("recipe".to_owned(), "test".to_owned())]),
        cache_key,
    }))
}

/// Reads a file of a built image from a container that is never started.
async fn read_file(image: &BuiltImage, path: &str) -> String {
    let docker = docker();
    let body = ContainerCreateBody {
        image: Some(image.digest.as_str().to_owned()),
        network_disabled: Some(true),
        host_config: Some(HostConfig {
            network_mode: Some("none".to_owned()),
            ..HostConfig::default()
        }),
        ..ContainerCreateBody::default()
    };
    let created = docker
        .create_container(
            None::<bollard::query_parameters::CreateContainerOptions>,
            body,
        )
        .await
        .unwrap();
    let options = DownloadFromContainerOptionsBuilder::new()
        .path(path)
        .build();
    let mut stream = docker.download_from_container(&created.id, Some(options));
    let mut archive = Vec::new();
    while let Some(chunk) = stream.next().await {
        archive.extend_from_slice(&chunk.unwrap());
    }
    let remove = RemoveContainerOptionsBuilder::new().force(true).build();
    docker
        .remove_container(&created.id, Some(remove))
        .await
        .unwrap();
    let mut reader = tar::Archive::new(archive.as_slice());
    let mut entry = reader.entries().unwrap().next().unwrap().unwrap();
    let mut text = String::new();
    std::io::Read::read_to_string(&mut entry, &mut text).unwrap();
    text
}

async fn remove_image(reference: &str) {
    let options = RemoveImageOptionsBuilder::new().force(true).build();
    let _ = docker().remove_image(reference, Some(options), None).await;
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn only_commits_on_branches_and_tags_are_built_unless_the_operator_allows_them() {
    let backend = backend();
    let run = format!("{:?}", std::time::SystemTime::now());
    let cases = [
        ("an ancestor of main", ON_MAIN, false, true),
        ("a commit on a nested branch", ON_NESTED_BRANCH, false, true),
        ("a commit only on a tag", ON_TAG, false, true),
        ("a commit only under refs/pull", ON_PULL_REF, false, false),
        ("the same, listed by the operator", ON_PULL_REF, true, true),
        ("an unreferenced commit", UNREFERENCED, false, false),
        ("the same, listed by the operator", UNREFERENCED, true, true),
    ];
    let mut built = Vec::new();
    for (name, commit, allowed, expect_built) in cases {
        let result = backend
            .ensure_build_image(&plan(REPO, commit, allowed, &run), &limits())
            .await;
        match (expect_built, result) {
            (true, Ok(image)) => {
                assert_eq!(
                    read_file(&image, "/out/head").await.trim(),
                    commit,
                    "{name}"
                );
                let info = read_file(&image, "/out/probative-build.json").await;
                let info: serde_json::Value = serde_json::from_str(&info).unwrap();
                assert_eq!(info["repo_dir"], "/src/project", "{name}");
                assert_eq!(info["recipe"], "test", "{name}");
                assert_eq!(info["outputs"], serde_json::json!(["head"]), "{name}");
                built.push(image);
            }
            (
                false,
                Err(SandboxError::CommitNotReachable {
                    commit: refused,
                    repo_url,
                }),
            ) => {
                assert_eq!(refused, commit, "{name}");
                assert_eq!(repo_url, REPO, "{name}");
            }
            (_, other) => panic!("{name}: unexpected {other:?}"),
        }
    }

    // A cached build image is reused as it is.
    let again = backend
        .ensure_build_image(&plan(REPO, ON_MAIN, false, &run), &limits())
        .await
        .unwrap();
    assert_eq!(again, built[0]);

    // A manifest whose repository the recipe does not clone.
    let other = backend
        .ensure_build_image(
            &plan("https://example.invalid/other", ON_MAIN, false, &run),
            &limits(),
        )
        .await;
    assert!(
        matches!(&other, Err(SandboxError::SourceNotFound(message)) if message.contains(REPO)),
        "{other:?}"
    );

    for image in &built {
        remove_image(image.digest.as_str()).await;
    }
    let setup_hash = Sha256::of(SETUP.as_bytes());
    let image_key = &setup_hash.as_str()[..32];
    remove_image(&format!("probative-project:{image_key}")).await;
}

/// Build containers left behind, by Probative's label.
async fn build_containers() -> usize {
    use bollard::query_parameters::ListContainersOptionsBuilder;
    let filters = std::collections::HashMap::from([(
        "label",
        vec!["dev.probative.kind=build-step", "dev.probative.kind=build"],
    )]);
    let options = ListContainersOptionsBuilder::new()
        .all(true)
        .filters(&filters)
        .build();
    docker().list_containers(Some(options)).await.unwrap().len()
}

#[tokio::test]
#[ignore = "needs Docker; takes the minimum build time limit of one minute"]
async fn a_build_that_runs_out_of_time_fails_and_leaves_nothing_behind() {
    let backend = backend();
    let run = format!("{:?}", std::time::SystemTime::now());
    let BuildPlan::Steps(mut slow) = plan(REPO, ON_MAIN, false, &run) else {
        unreachable!()
    };
    slow.steps = vec![ImageStep::Run {
        argv: vec!["sleep".into(), "600".into()],
        env: Vec::new(),
    }];
    slow.image_key = Sha256::of(run.as_bytes()).as_str()[..32].to_owned();
    let limits = BuildLimits {
        wall_minutes: 1,
        ..limits()
    };
    let started = std::time::Instant::now();
    let result = backend
        .ensure_build_image(&BuildPlan::Steps(slow), &limits)
        .await;
    assert!(
        matches!(
            result,
            Err(SandboxError::BuildFailed {
                timed_out: true,
                ..
            })
        ),
        "{result:?}"
    );
    assert!(started.elapsed().as_secs() < 90);
    assert_eq!(build_containers().await, 0);
}
