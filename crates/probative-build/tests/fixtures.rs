//! The fixture generator: builds the synthetic programs of
//! `fixtures/synthetic/` and records what each one prints when it runs in
//! Probative's sandbox. The oracle's tests read the results from
//! `fixtures/sanitizer/synthetic/`.
//!
//! Every program has one minimal, deliberate bug (or none). They are compiled
//! with the pinned OSS-Fuzz base-builder image in a container without network
//! or capabilities, and each one runs through `DockerBackend::run`, with the
//! same hardening, sanitizer options and secret exit code as a real PoC.
//! Nothing is compiled or run on the host.
//!
//! ```sh
//! PROBATIVE_FIXTURES=1 cargo test -p probative-build --test fixtures -- --ignored --nocapture
//! ```
//!
//! Outputs differ between runs only in addresses, timings and exit codes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use bollard::Docker;
use bollard::models::{ContainerCreateBody, HostConfig};
use bollard::query_parameters::{
    CommitContainerOptionsBuilder, CreateContainerOptionsBuilder, LogsOptionsBuilder,
    RemoveContainerOptionsBuilder, UploadToContainerOptionsBuilder, WaitContainerOptionsBuilder,
};
use futures_util::StreamExt;
use probative_build::fuzz::{SYMBOLIZER, fuzz_input_exec};
use probative_core::config::RunLimits;
use probative_core::{PocBundle, Sha256};
use probative_sandbox::docker::DockerHost;
use probative_sandbox::{BuiltImage, DockerBackend, ExecSpec, ImageDigest, SandboxBackend};

/// OSS-Fuzz base-builder, Ubuntu 24.04, as pinned in `oss-fuzz-base-images.toml`.
const TOOLCHAIN: &str = "gcr.io/oss-fuzz-base/base-builder@sha256:1c238f3cfca1de29105feb73a2e6ebf367063445456c779ad377ae85a44c0813";

/// How a fixture runs.
enum Run {
    /// `/out/bin/<program> /poc/<file>`.
    Cli(&'static str),
    /// A libFuzzer target, as a `fuzz_input` PoC runs.
    Fuzz(&'static str),
}

struct Fixture {
    /// File name under `fixtures/sanitizer/synthetic/`, without extension.
    name: &'static str,
    run: Run,
    /// The PoC: the input file the program receives.
    input: Input,
    /// Overrides of the default run limits.
    limits: fn(&mut RunLimits),
}

enum Input {
    Bytes(&'static [u8]),
    /// The stderr of an earlier fixture, given to a program that quotes it.
    StderrOf(&'static str),
}

fn defaults(_: &mut RunLimits) {}

fn fixtures() -> Vec<Fixture> {
    let cli = |name, program| Fixture {
        name,
        run: Run::Cli(program),
        input: Input::Bytes(b"input\n"),
        limits: defaults,
    };
    vec![
        cli(
            "asan-heap-buffer-overflow-write",
            "heap_buffer_overflow_write",
        ),
        cli(
            "asan-heap-buffer-overflow-read-cpp",
            "heap_buffer_overflow_read",
        ),
        cli("asan-stack-buffer-overflow", "stack_buffer_overflow"),
        cli("asan-global-buffer-overflow", "global_buffer_overflow"),
        cli("asan-heap-use-after-free", "heap_use_after_free"),
        cli("asan-stack-use-after-return", "stack_use_after_return"),
        cli("asan-double-free", "double_free"),
        cli("asan-invalid-free", "invalid_free"),
        cli("asan-stack-overflow", "stack_overflow"),
        cli("asan-null-deref", "null_deref"),
        cli("asan-segv-unknown-address", "segv_unknown_address"),
        cli("asan-abort", "abort"),
        cli("asan-memcpy-overflow", "memcpy_overflow"),
        cli("asan-new-out-of-memory", "new_out_of_memory"),
        cli("asan-dependency-frame", "dependency_frame"),
        cli("asan-unsymbolized", "unsymbolized"),
        cli("ubsan-signed-integer-overflow", "signed_integer_overflow"),
        cli("ubsan-shift", "shift"),
        cli("ubsan-division-by-zero", "division_by_zero"),
        cli("ubsan-out-of-bounds-index", "out_of_bounds_index"),
        cli("ubsan-misaligned-access", "misaligned_access"),
        cli("ubsan-null-pointer", "null_pointer_ub"),
        cli("ubsan-invalid-bool", "invalid_bool"),
        Fixture {
            name: "libfuzzer-asan-heap-buffer-overflow",
            run: Run::Fuzz("fuzz_heap_overflow"),
            input: Input::Bytes(b"ABCDEFGH"),
            limits: defaults,
        },
        Fixture {
            name: "libfuzzer-timeout",
            run: Run::Fuzz("fuzz_timeout"),
            input: Input::Bytes(b"x"),
            // libFuzzer's -timeout becomes 3 s.
            limits: |l| {
                l.cpu_seconds = 8;
                l.wall_seconds = 30;
            },
        },
        Fixture {
            name: "libfuzzer-out-of-memory",
            run: Run::Fuzz("fuzz_oom"),
            input: Input::Bytes(b"x"),
            // -rss_limit_mb (and so -malloc_limit_mb) becomes 896.
            limits: |l| l.memory_mb = 1024,
        },
        Fixture {
            name: "libfuzzer-deadly-signal",
            run: Run::Fuzz("fuzz_deadly_signal"),
            input: Input::Bytes(b"x"),
            limits: defaults,
        },
        Fixture {
            name: "libfuzzer-ubsan-segv",
            run: Run::Fuzz("fuzz_segv"),
            input: Input::Bytes(b"x"),
            limits: defaults,
        },
        Fixture {
            name: "fake-asan-report-echoed",
            run: Run::Cli("echo"),
            input: Input::StderrOf("asan-heap-buffer-overflow-write"),
            limits: defaults,
        },
        cli("clean-exit-0", "clean"),
        Fixture {
            name: "clean-rejects-input",
            run: Run::Cli("echo"),
            input: Input::Bytes(b"not a valid header\n"),
            limits: defaults,
        },
    ]
}

fn enabled() -> bool {
    std::env::var("PROBATIVE_FIXTURES").is_ok_and(|v| v == "1")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn docker() -> Docker {
    let socket = std::env::var("DOCKER_HOST")
        .ok()
        .and_then(|h| h.strip_prefix("unix://").map(str::to_owned))
        .unwrap_or_else(|| "/var/run/docker.sock".to_owned());
    Docker::connect_with_unix(&socket, 600, bollard::API_DEFAULT_VERSION).unwrap()
}

/// A tar of `fixtures/synthetic/`, rooted at `src/fixtures/`.
fn sources_tar() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    builder.mode(tar::HeaderMode::Deterministic);
    builder
        .append_dir_all("src/fixtures", repo_root().join("fixtures/synthetic"))
        .unwrap();
    builder.into_inner().unwrap()
}

/// Compiles the programs in a container without network or capabilities
/// and commits it as the fixtures' build image.
async fn build_image() -> BuiltImage {
    let docker = docker();
    if docker.inspect_image(TOOLCHAIN).await.is_err() {
        let options = bollard::query_parameters::CreateImageOptionsBuilder::new()
            .from_image(TOOLCHAIN)
            .platform("linux/amd64")
            .build();
        let mut pull = docker.create_image(Some(options), None, None);
        while let Some(progress) = pull.next().await {
            progress.unwrap();
        }
    }
    let body = ContainerCreateBody {
        image: Some(TOOLCHAIN.to_owned()),
        entrypoint: Some(vec!["/bin/sh".to_owned()]),
        cmd: Some(vec!["/src/fixtures/build.sh".to_owned()]),
        user: Some("0:0".to_owned()),
        network_disabled: Some(true),
        host_config: Some(HostConfig {
            network_mode: Some("none".to_owned()),
            cap_drop: Some(vec!["ALL".to_owned()]),
            security_opt: Some(vec!["no-new-privileges".to_owned()]),
            memory: Some(4 << 30),
            memory_swap: Some(4 << 30),
            pids_limit: Some(512),
            ..HostConfig::default()
        }),
        ..ContainerCreateBody::default()
    };
    let options = CreateContainerOptionsBuilder::new()
        .platform("linux/amd64")
        .build();
    let id = docker
        .create_container(Some(options), body)
        .await
        .unwrap()
        .id;
    let upload = UploadToContainerOptionsBuilder::new().path("/").build();
    docker
        .upload_to_container(&id, Some(upload), bollard::body_full(sources_tar().into()))
        .await
        .unwrap();
    docker.start_container(&id, None).await.unwrap();
    let mut wait = docker.wait_container(&id, Some(WaitContainerOptionsBuilder::new().build()));
    let status = tokio::time::timeout(Duration::from_secs(600), wait.next())
        .await
        .expect("the fixture build timed out");
    let code = match status {
        Some(Ok(response)) => response.status_code,
        Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => code,
        other => panic!("waiting for the fixture build: {other:?}"),
    };
    if code != 0 {
        let logs = LogsOptionsBuilder::new().stdout(true).stderr(true).build();
        let mut stream = docker.logs(&id, Some(logs));
        while let Some(Ok(line)) = stream.next().await {
            print!("{line}");
        }
        let remove = RemoveContainerOptionsBuilder::new().force(true).build();
        let _ = docker.remove_container(&id, Some(remove)).await;
        panic!("the fixture build failed with {code}");
    }
    let commit = CommitContainerOptionsBuilder::new()
        .container(&id)
        .repo("probative-fixtures")
        .tag("latest")
        .build();
    let image = docker
        .commit_container(commit, bollard::models::ContainerConfig::default())
        .await
        .unwrap();
    let remove = RemoveContainerOptionsBuilder::new().force(true).build();
    docker.remove_container(&id, Some(remove)).await.unwrap();
    BuiltImage {
        digest: ImageDigest::new(image.id).unwrap(),
        repo_dir: Some("/src/fixtures".to_owned()),
    }
}

#[tokio::test]
#[ignore = "needs Docker, the pinned base-builder image (3 GB) and PROBATIVE_FIXTURES=1"]
async fn generate_sanitizer_fixtures() {
    // An opt-in test fails without its variable rather than pass without
    // running; `cargo test-docker` skips it by name.
    assert!(
        enabled(),
        "set PROBATIVE_FIXTURES=1 to build and run the synthetic fixtures"
    );
    let backend = DockerBackend::new(&DockerHost::connect().unwrap());
    let build = build_image().await;
    let out_dir = repo_root().join("fixtures/sanitizer/synthetic");
    std::fs::create_dir_all(&out_dir).unwrap();

    println!("{:<40} {:>7} {:>4}  bytes", "fixture", "exit", "N");
    for fixture in fixtures() {
        let bytes = match fixture.input {
            Input::Bytes(bytes) => bytes.to_vec(),
            Input::StderrOf(name) => std::fs::read(out_dir.join(format!("{name}.txt"))).unwrap(),
        };
        let poc = PocBundle {
            file_name: "input".into(),
            sha256: Sha256::of(&bytes),
            bytes,
        };
        let image = backend.make_run_image(&build, &poc).await.unwrap();
        let mut limits = RunLimits::default();
        (fixture.limits)(&mut limits);
        let exec = match fixture.run {
            Run::Cli(program) => ExecSpec::new(
                vec![format!("/out/bin/{program}"), image.poc_path.clone()],
                Some(SYMBOLIZER.to_owned()),
            )
            .unwrap(),
            Run::Fuzz(target) => fuzz_input_exec(target, &image.poc_path, &limits).unwrap(),
        };
        let record = backend.run(&image, &exec, &limits).await.unwrap();
        assert!(!record.stderr_truncated, "{}", fixture.name);
        std::fs::write(
            out_dir.join(format!("{}.txt", fixture.name)),
            &record.stderr_tail,
        )
        .unwrap();
        let meta = serde_json::json!({
            "argv": exec.argv(),
            "exit_code": record.exit_code,
            "sanitizer_exit_code": record.sanitizer_exit_code,
            "timed_out": record.timed_out,
            "oom_killed": record.oom_killed,
            "repo_dir": build.repo_dir,
        });
        std::fs::write(
            out_dir.join(format!("{}.json", fixture.name)),
            format!("{}\n", serde_json::to_string_pretty(&meta).unwrap()),
        )
        .unwrap();
        println!(
            "{:<40} {:>7} {:>4}  {}",
            fixture.name,
            record.exit_code.map_or("-".to_owned(), |c| c.to_string()),
            record.sanitizer_exit_code,
            record.stderr_tail.len()
        );
    }
}
