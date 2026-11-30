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

mod common;

use common::{backend, busybox, containers_of, poc, remove_image, sh};
use probative_core::Sha256;
use probative_core::config::RunLimits;
use probative_sandbox::{ImageDigest, RunImage, SandboxBackend};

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

#[tokio::test]
#[ignore = "needs Docker"]
async fn the_poc_can_be_given_on_standard_input() {
    let backend = backend();
    let image = backend
        .make_run_image(&busybox().await, &poc(b"unused"))
        .await
        .unwrap();
    let bytes: Vec<u8> = (0..=255u8).cycle().take(300_000).collect();
    let record = backend
        .run(
            &image,
            &sh("cat >&2").with_stdin(bytes.clone()),
            &RunLimits::default(),
        )
        .await
        .unwrap();
    assert_eq!(record.exit_code, Some(0));
    assert_eq!(record.stderr_tail, bytes);

    // Without it, the standard input is empty.
    let record = backend
        .run(&image, &sh("wc -c >&2"), &RunLimits::default())
        .await
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&record.stderr_tail).trim(), "0");

    // A program that never reads it still stops at the time limit.
    let limits = RunLimits {
        wall_seconds: 2,
        ..RunLimits::default()
    };
    let record = backend
        .run(
            &image,
            &sh("sleep 30").with_stdin(vec![0; 4 << 20]),
            &limits,
        )
        .await
        .unwrap();
    assert!(record.timed_out);
    remove_image(&image).await;
}
