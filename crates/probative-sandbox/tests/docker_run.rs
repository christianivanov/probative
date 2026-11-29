//! Docker backend tests against a minimal image. They need a running Docker
//! daemon and network access to pull the image once:
//!
//! ```sh
//! cargo test -p probative-sandbox -- --ignored
//! ```
//!
//! These tests only run shell commands from the pinned image, never a PoC.
//! The containment tests of the threat model are separate.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;

use bollard::Docker;
use bollard::query_parameters::{
    CreateImageOptionsBuilder, ListContainersOptionsBuilder, RemoveImageOptionsBuilder,
};
use futures_util::StreamExt;
use probative_core::config::RunLimits;
use probative_core::{PocBundle, Sha256};
use probative_sandbox::docker::DockerHost;
use probative_sandbox::{
    BuiltImage, DockerBackend, ExecSpec, ImageDigest, RunImage, SandboxBackend,
};

/// busybox 1.37.0, linux/amd64.
const BUSYBOX: &str =
    "busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";

fn docker() -> Docker {
    let socket = std::env::var("DOCKER_HOST")
        .ok()
        .and_then(|h| h.strip_prefix("unix://").map(str::to_owned))
        .unwrap_or_else(|| "/var/run/docker.sock".to_owned());
    Docker::connect_with_unix(&socket, 120, bollard::API_DEFAULT_VERSION).unwrap()
}

async fn busybox() -> BuiltImage {
    let docker = docker();
    if docker.inspect_image(BUSYBOX).await.is_err() {
        let options = CreateImageOptionsBuilder::new()
            .from_image(BUSYBOX)
            .platform("linux/amd64")
            .build();
        let mut pull = docker.create_image(Some(options), None, None);
        while let Some(progress) = pull.next().await {
            progress.unwrap();
        }
    }
    let id = docker.inspect_image(BUSYBOX).await.unwrap().id.unwrap();
    BuiltImage {
        digest: ImageDigest::new(id).unwrap(),
    }
}

fn backend() -> DockerBackend {
    DockerBackend::new(&DockerHost::connect().unwrap())
}

fn poc(bytes: &[u8]) -> PocBundle {
    PocBundle {
        file_name: "crash".into(),
        bytes: bytes.to_vec(),
        sha256: Sha256::of(bytes),
    }
}

fn sh(script: &str) -> ExecSpec {
    ExecSpec::new(vec!["/bin/sh".into(), "-c".into(), script.into()], None).unwrap()
}

async fn remove_image(image: &RunImage) {
    let options = RemoveImageOptionsBuilder::new().force(true).build();
    let _ = docker()
        .remove_image(image.digest.as_str(), Some(options), None)
        .await;
}

async fn containers_of(image: &RunImage) -> usize {
    let filters = HashMap::from([("ancestor", vec![image.digest.as_str()])]);
    let options = ListContainersOptionsBuilder::new()
        .all(true)
        .filters(&filters)
        .build();
    docker().list_containers(Some(options)).await.unwrap().len()
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn the_poc_is_read_only_and_runs_as_nobody_without_network() {
    let backend = backend();
    let image = backend
        .make_run_image(&busybox().await, &poc(b"poc-bytes"))
        .await
        .unwrap();
    assert_eq!(image.poc_path, "/poc/crash");

    let script = "id -u >&2; id -g >&2; \
        stat -c '%a %u' /poc /poc/crash >&2; \
        cat /poc/crash >&2; echo >&2; \
        (echo x > /poc/crash) 2>/dev/null && echo POC_WRITABLE >&2; \
        touch /rootfs-file 2>/dev/null && echo ROOTFS_WRITABLE >&2; \
        echo tmp-ok > /tmp/t && cat /tmp/t >&2; \
        ls /sys/class/net >&2; \
        env | cut -d= -f1 | sort | tr '\\n' ' ' >&2";
    let record = backend
        .run(&image, &sh(script), &RunLimits::default())
        .await
        .unwrap();
    let stderr = String::from_utf8_lossy(&record.stderr_tail).into_owned();
    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(record.exit_code, Some(0), "{stderr}");
    assert_eq!(
        &lines[..6],
        ["65534", "65534", "555 0", "444 0", "poc-bytes", "tmp-ok"],
        "{stderr}"
    );
    assert!(!stderr.contains("WRITABLE"), "{stderr}");
    assert_eq!(lines[6], "lo", "only loopback: {stderr}");
    let env = lines[7];
    assert!(
        env.contains("ASAN_OPTIONS") && env.contains("UBSAN_OPTIONS"),
        "{env}"
    );
    for host_only in ["DOCKER_HOST", "USER", "CARGO", "RUST"] {
        assert!(!env.split(' ').any(|v| v.starts_with(host_only)), "{env}");
    }
    assert!(!record.timed_out && !record.oom_killed);

    // The same build and PoC map to the same run image.
    let again = backend
        .make_run_image(&busybox().await, &poc(b"poc-bytes"))
        .await
        .unwrap();
    assert_eq!(again.digest, image.digest);
    assert_eq!(containers_of(&image).await, 0);
    remove_image(&image).await;
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn output_exit_codes_and_time_limits_are_recorded() {
    let backend = backend();
    let image = backend
        .make_run_image(&busybox().await, &poc(b"output"))
        .await
        .unwrap();

    // stdout is only counted; stderr keeps its last bytes.
    let limits = RunLimits {
        output_bytes: 100,
        ..RunLimits::default()
    };
    let record = backend
        .run(
            &image,
            &sh("printf 12345; yes x | head -c 10000 >&2; printf END >&2; exit 3"),
            &limits,
        )
        .await
        .unwrap();
    assert_eq!(record.exit_code, Some(3));
    assert_eq!(record.stdout_bytes, 5);
    assert_eq!(record.stderr_tail.len(), 100);
    assert!(record.stderr_tail.ends_with(b"END"));
    assert!(record.stderr_truncated);

    // A run past its wall-clock limit is killed.
    let limits = RunLimits {
        wall_seconds: 2,
        ..RunLimits::default()
    };
    let record = backend.run(&image, &sh("sleep 60"), &limits).await.unwrap();
    assert!(record.timed_out);
    assert!(record.wall_ms < 15_000, "{}", record.wall_ms);
    assert_eq!(record.exit_code, Some(137));
    assert_eq!(containers_of(&image).await, 0);
    remove_image(&image).await;
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_missing_image_is_reported() {
    let backend = backend();
    let image = RunImage {
        digest: ImageDigest::new(format!("sha256:{}", "0".repeat(64))).unwrap(),
        build: ImageDigest::new(format!("sha256:{}", "0".repeat(64))).unwrap(),
        poc_sha256: Sha256::of(b""),
        poc_path: "/poc/crash".into(),
    };
    let err = backend
        .run(&image, &sh("true"), &RunLimits::default())
        .await
        .unwrap_err();
    assert!(
        matches!(err, probative_sandbox::SandboxError::ImageNotFound(_)),
        "{err}"
    );
}
