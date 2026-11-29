//! Containment tests: the adversarial cases of the threat model (controls C1
//! to C4) against the Docker backend. Each one is a few lines of shell from the
//! pinned busybox image, never a real PoC. After every case, the Docker daemon
//! must still answer and no container may be left behind.
//!
//! They need a running Docker daemon:
//!
//! ```sh
//! cargo test -p probative-sandbox --test containment -- --ignored --test-threads=1
//! ```
//!
//! The memory case uses a 256 MiB limit, below the memory of any Docker VM, so
//! that the container's limit triggers and never the VM's own OOM killer.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{backend, busybox, containers_of, daemon_is_healthy, poc, remove_image, sh};
use probative_core::config::RunLimits;
use probative_sandbox::RunRecord;
use probative_sandbox::{RunImage, SandboxBackend};

async fn image(tag: &[u8]) -> RunImage {
    backend()
        .make_run_image(&busybox().await, &poc(tag))
        .await
        .unwrap()
}

/// Runs `script` and checks that the host was not affected.
async fn contained(tag: &[u8], script: &str, limits: RunLimits) -> RunRecord {
    let image = image(tag).await;
    let record = backend().run(&image, &sh(script), &limits).await.unwrap();
    assert!(
        daemon_is_healthy().await,
        "the Docker daemon stopped answering"
    );
    assert_eq!(
        containers_of(&image).await,
        0,
        "a container was left behind"
    );
    remove_image(&image).await;
    record
}

fn stderr(record: &RunRecord) -> String {
    String::from_utf8_lossy(&record.stderr_tail).into_owned()
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_fork_bomb_stops_at_the_time_limit() {
    let limits = RunLimits {
        wall_seconds: 5,
        ..RunLimits::default()
    };
    // Forks forever: every fork beyond the process limit fails, and the loop
    // keeps trying until the time limit.
    let record = contained(
        b"fork-bomb",
        "while :; do (sleep 60 &) 2>/dev/null; done",
        limits,
    )
    .await;
    assert!(record.timed_out, "{record:?}");
    assert!(record.wall_ms < 30_000, "{}", record.wall_ms);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn processes_are_capped() {
    // A subshell tries to start 400 processes; busybox sh exits when a fork
    // fails, so the outer shell survives it and counts the processes with
    // builtins only: once the limit is reached, not even `ls` could start.
    let script = "(i=0; while [ $i -lt 400 ]; do sleep 30 & i=$((i+1)); done) 2>/dev/null; \
                  set -- /proc/[0-9]*; echo $# >&2";
    let record = contained(b"pids", script, RunLimits::default()).await;
    let count: u64 = stderr(&record)
        .trim()
        .lines()
        .last()
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(count <= 256, "{count} processes");
    assert!(
        count > 100,
        "the test did not start enough processes: {count}"
    );
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn ten_gigabytes_on_stderr_are_truncated() {
    let limits = RunLimits {
        wall_seconds: 900,
        ..RunLimits::default()
    };
    let record = contained(
        b"stderr-flood",
        "head -c 10737418240 /dev/zero >&2; echo END >&2",
        limits,
    )
    .await;
    assert!(!record.timed_out, "{record:?}");
    assert_eq!(record.exit_code, Some(0));
    assert_eq!(record.stderr_tail.len() as u64, limits.output_bytes);
    assert!(record.stderr_tail.ends_with(b"END\n"));
    assert!(record.stderr_truncated);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn an_infinite_loop_is_killed_at_the_time_limit() {
    let limits = RunLimits {
        wall_seconds: 3,
        ..RunLimits::default()
    };
    let record = contained(b"loop", "while :; do :; done", limits).await;
    assert!(record.timed_out, "{record:?}");
    assert_eq!(record.exit_code, Some(137));
    assert!(record.wall_ms < 20_000, "{}", record.wall_ms);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn cpu_time_is_capped() {
    let limits = RunLimits {
        cpu_seconds: 2,
        wall_seconds: 60,
        ..RunLimits::default()
    };
    let record = contained(b"cpu", "while :; do :; done", limits).await;
    assert!(
        !record.timed_out,
        "the CPU limit should fire first: {record:?}"
    );
    // SIGXCPU (128 + 24) or SIGKILL (128 + 9).
    assert!(matches!(record.exit_code, Some(152 | 137)), "{record:?}");
    assert!(record.wall_ms < 30_000, "{}", record.wall_ms);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn there_is_no_network() {
    let script = "ls /sys/class/net >&2; \
                  grep -vc Iface /proc/net/route >&2; \
                  nc -w 3 1.1.1.1 443 </dev/null >/dev/null 2>&1; echo \"tcp=$?\" >&2; \
                  nslookup example.com >/dev/null 2>&1; echo \"dns=$?\" >&2";
    let record = contained(b"network", script, RunLimits::default()).await;
    let out = stderr(&record);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "lo", "only the loopback interface: {out}");
    assert_eq!(lines[1], "0", "no routes: {out}");
    assert_ne!(lines[2], "tcp=0", "{out}");
    assert_ne!(lines[3], "dns=0", "{out}");
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn the_root_filesystem_is_read_only() {
    let script = "touch /probative-test; echo \"root=$?\" >&2; \
                  echo x >> /etc/passwd; echo \"etc=$?\" >&2; \
                  echo x > /poc/crash; echo \"poc=$?\" >&2; \
                  head -c 70000000 /dev/zero > /tmp/fill; echo \"tmp=$?\" >&2; \
                  df -k /tmp | tail -1 >&2";
    let record = contained(b"rootfs", script, RunLimits::default()).await;
    let out = stderr(&record);
    for name in ["root", "etc", "poc", "tmp"] {
        let prefix = format!("{name}=");
        let status = out.lines().find_map(|l| l.strip_prefix(prefix.as_str()));
        assert!(matches!(status, Some(code) if code != "0"), "{name}: {out}");
    }
    assert!(out.contains("Read-only file system"), "{out}");
    let tmpfs_kib = out.lines().last().and_then(|l| l.split_whitespace().nth(1));
    assert_eq!(tmpfs_kib, Some("65536"), "/tmp is capped at 64 MiB: {out}");
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_huge_allocation_is_killed_for_memory() {
    let limits = RunLimits {
        memory_mb: 256,
        ..RunLimits::default()
    };
    // Sixteen reads of 1 GiB into one buffer: far beyond the limit.
    let record = contained(
        b"memory",
        "dd if=/dev/zero of=/dev/null bs=1073741824 count=16",
        limits,
    )
    .await;
    assert!(record.oom_killed, "{record:?}: {}", stderr(&record));
    assert_eq!(record.exit_code, Some(137));
    assert!(!record.timed_out);
}
