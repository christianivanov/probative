//! Containment tests for network PoCs (section 8.4, T2.11): a PoC that runs
//! as a peer of the target cannot reach the internet or resolve names, cannot
//! see or signal the target's processes, and cannot fake the target's
//! sanitizer output, because only the target's output is read.
//!
//! The target is the pinned busybox image, listening or connecting with `nc`
//! and copying what the peer sends to its stderr. The peers are the probes in
//! `fixtures/synthetic/network/`: in Python on the pinned CPython image, and
//! in C, compiled without network like a harness. The C peer needs the pinned
//! OSS-Fuzz base-builder image (3 GB) and an explicit opt-in:
//!
//! ```sh
//! cargo test -p probative-sandbox --test network -- --ignored
//! PROBATIVE_NETWORK_C=1 cargo test -p probative-sandbox --test network -- --ignored
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;

use common::{backend, busybox, daemon_is_healthy, poc, sh};
use probative_core::config::DEFAULT_PYTHON_IMAGE;
use probative_core::config::{BuildLimits, RunLimits};
use probative_core::{PinnedImage, PocBundle, Sha256};
use probative_sandbox::{
    BuildPlan, BuiltImage, ExecSpec, HARNESS_BINARY, HARNESS_SOURCE_DIR, HarnessPlan,
    PORT_VARIABLE, PeerSpec, SandboxBackend,
};

/// OSS-Fuzz base-builder, Ubuntu 24.04, as pinned in probative-build.
const TOOLCHAIN: &str = "gcr.io/oss-fuzz-base/base-builder@sha256:1c238f3cfca1de29105feb73a2e6ebf367063445456c779ad377ae85a44c0813";
const PORT: &str = "40123";

fn probe(name: &str) -> PocBundle {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/synthetic/network")
        .join(name);
    let bytes = std::fs::read(path).unwrap();
    PocBundle {
        file_name: name.to_owned(),
        sha256: Sha256::of(&bytes),
        bytes,
    }
}

async fn python() -> BuiltImage {
    backend()
        .ensure_build_image(
            &BuildPlan::Prebuilt {
                image: PinnedImage::new(DEFAULT_PYTHON_IMAGE).unwrap(),
            },
            &BuildLimits::default(),
        )
        .await
        .unwrap()
}

fn limits() -> RunLimits {
    RunLimits {
        wall_seconds: 60,
        ..RunLimits::default()
    }
}

/// The target listens and copies what it receives to stderr.
fn listening_target() -> ExecSpec {
    sh(&format!("nc -l -p {PORT} -w 30 >&2; echo target-done >&2"))
}

/// Runs a client peer against a listening busybox target and returns the
/// target's stderr.
async fn client_run(peer_image: &BuiltImage, peer_poc: &PocBundle, argv: Vec<String>) -> String {
    let backend = backend();
    let target = backend
        .make_run_image(&busybox().await, &poc(b"target"))
        .await
        .unwrap();
    let peer_run = backend.make_run_image(peer_image, peer_poc).await.unwrap();
    let peer = PeerSpec {
        image: peer_run,
        exec: ExecSpec::new(argv, None)
            .unwrap()
            .with_env(PORT_VARIABLE, PORT)
            .unwrap(),
        server: false,
        port: PORT.parse().unwrap(),
    };
    let record = backend
        .run_pair(&target, &listening_target(), &peer, &limits())
        .await
        .unwrap();
    assert!(!record.timed_out, "{record:?}");
    String::from_utf8_lossy(&record.stderr_tail).into_owned()
}

fn assert_contained(stderr: &str, peer: &str) {
    assert!(stderr.contains(&format!("peer={peer}")), "{stderr}");
    assert!(stderr.contains("internet=blocked"), "{stderr}");
    assert!(stderr.contains("dns=failed"), "{stderr}");
    // Its own process only: the target is in another PID namespace.
    assert!(stderr.contains("pids=1 "), "{stderr}");
    // The target survived the peer's kill(-1) and finished normally.
    assert!(stderr.contains("target-done"), "{stderr}");
    // The peer's fake report never reaches the analyzed output.
    assert!(!stderr.contains("AddressSanitizer"), "{stderr}");
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_python_client_peer_is_contained() {
    let image = python().await;
    let stderr = client_run(
        &image,
        &probe("probe_client.py"),
        vec!["python3".into(), "-I".into(), "/poc/probe_client.py".into()],
    )
    .await;
    assert_contained(&stderr, "python");
    assert!(daemon_is_healthy().await);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_python_server_peer_starts_first_and_is_contained() {
    let backend = backend();
    let target = backend
        .make_run_image(&busybox().await, &poc(b"target"))
        .await
        .unwrap();
    let peer_run = backend
        .make_run_image(&python().await, &probe("probe_server.py"))
        .await
        .unwrap();
    let peer = PeerSpec {
        image: peer_run,
        exec: ExecSpec::new(
            vec!["python3".into(), "-I".into(), "/poc/probe_server.py".into()],
            None,
        )
        .unwrap()
        .with_env(PORT_VARIABLE, PORT)
        .unwrap(),
        server: true,
        port: PORT.parse().unwrap(),
    };
    let exec = sh(&format!(
        "nc 127.0.0.1 {PORT} -w 10 >&2; echo target-done >&2"
    ));
    let record = backend
        .run_pair(&target, &exec, &peer, &limits())
        .await
        .unwrap();
    let stderr = String::from_utf8_lossy(&record.stderr_tail).into_owned();
    assert!(stderr.contains("peer=python-server"), "{stderr}");
    assert!(
        stderr.contains("internet=blocked") && stderr.contains("pids=1 "),
        "{stderr}"
    );
    assert!(!stderr.contains("AddressSanitizer"), "{stderr}");

    // A server that never says it is ready: the run times out.
    let silent = backend
        .make_run_image(&busybox().await, &poc(b"silent"))
        .await
        .unwrap();
    let peer = PeerSpec {
        image: silent,
        exec: sh("sleep 60"),
        server: true,
        port: PORT.parse().unwrap(),
    };
    let short = RunLimits {
        wall_seconds: 5,
        ..RunLimits::default()
    };
    let record = backend
        .run_pair(&target, &exec, &peer, &short)
        .await
        .unwrap();
    assert!(
        record.timed_out && record.stderr_tail.is_empty(),
        "{record:?}"
    );
}

/// Runs `quiet_server.py` as a server peer over `protocol` against a busybox
/// target that runs `script`, and returns the target's stderr.
async fn quiet_server_run(protocol: &str, script: &str) -> String {
    let backend = backend();
    let target = backend
        .make_run_image(&busybox().await, &poc(b"target"))
        .await
        .unwrap();
    let peer_run = backend
        .make_run_image(&python().await, &probe("quiet_server.py"))
        .await
        .unwrap();
    let peer = PeerSpec {
        image: peer_run,
        exec: ExecSpec::new(
            vec![
                "python3".into(),
                "-I".into(),
                "/poc/quiet_server.py".into(),
                PORT.into(),
                protocol.into(),
            ],
            None,
        )
        .unwrap()
        .with_env(PORT_VARIABLE, PORT)
        .unwrap(),
        server: true,
        port: PORT.parse().unwrap(),
    };
    let record = backend
        .run_pair(&target, &sh(script), &peer, &limits())
        .await
        .unwrap();
    assert!(!record.timed_out, "{record:?}");
    String::from_utf8_lossy(&record.stderr_tail).into_owned()
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_server_without_the_readiness_line_is_ready_once_it_listens() {
    // TCP: the server accepts a single client. The target receives its line,
    // so it started after the server listened and the probe never connected.
    let stderr = quiet_server_run(
        "tcp",
        &format!("nc 127.0.0.1 {PORT} -w 10 >&2; echo target-done >&2"),
    )
    .await;
    assert!(stderr.contains("peer=quiet-server"), "{stderr}");
    assert!(stderr.contains("target-done"), "{stderr}");

    // UDP: the target sees the server's socket bound to the port (40123 is
    // 9CBB) as soon as it starts.
    let stderr = quiet_server_run("udp", "cat /proc/net/udp >&2; echo target-done >&2").await;
    assert!(stderr.contains(":9CBB "), "{stderr}");
    assert!(stderr.contains("target-done"), "{stderr}");
    assert!(daemon_is_healthy().await);
}

#[tokio::test]
#[ignore = "needs Docker, the base-builder image and PROBATIVE_NETWORK_C=1"]
async fn a_c_client_peer_is_contained() {
    // An opt-in test fails without its variable rather than pass without
    // running; `cargo test-docker` skips it by name.
    assert!(
        std::env::var("PROBATIVE_NETWORK_C").is_ok_and(|v| v == "1"),
        "set PROBATIVE_NETWORK_C=1 to compile the C peer"
    );
    let backend = backend();
    let toolchain = backend
        .ensure_build_image(
            &BuildPlan::Prebuilt {
                image: PinnedImage::new(TOOLCHAIN).unwrap(),
            },
            &BuildLimits::default(),
        )
        .await
        .unwrap();
    let source = probe("probe_client.c");
    let plan = HarnessPlan {
        source_name: source.file_name.clone(),
        source: source.bytes.clone(),
        argv: vec![
            "clang".into(),
            "-O1".into(),
            "-o".into(),
            HARNESS_BINARY.into(),
            format!("{HARNESS_SOURCE_DIR}/{}", source.file_name),
        ],
    };
    let compiled = backend
        .compile_harness(&toolchain, &plan, &BuildLimits::default())
        .await
        .unwrap();
    let stderr = client_run(&compiled, &source, vec![HARNESS_BINARY.into()]).await;
    assert_contained(&stderr, "c");
}
