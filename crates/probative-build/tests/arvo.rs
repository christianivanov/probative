//! The ARVO vertical slice: five ARVO cases, each pulled by digest from the
//! reviewed table, with the case's own testcase injected as the PoC, run once
//! in the hardened sandbox and parsed by the minimal ASan parser.
//!
//! They need Docker, about 3 GB of downloads the first time, and an explicit
//! opt-in, so the CI job for Docker tests (minimal images only) skips them:
//!
//! ```sh
//! PROBATIVE_ARVO=1 cargo test -p probative-build --test arvo -- --ignored --nocapture
//! ```
//!
//! The testcase is copied out of a container that is never started; ARVO's
//! testcases are not committed to this repository. Each run's stderr is kept
//! under Cargo's target directory for inspection.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use bollard::Docker;
use bollard::models::{ContainerCreateBody, HostConfig};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, DownloadFromContainerOptionsBuilder,
    RemoveContainerOptionsBuilder, RemoveImageOptionsBuilder,
};
use futures_util::StreamExt;
use probative_build::arvo::{self, Variant};
use probative_build::fuzz::fuzz_input_exec;
use probative_core::config::{BuildLimits, RunLimits};
use probative_core::{Access, BugKind, PocBundle, Sha256};
use probative_oracle::parse_report;
use probative_sandbox::docker::DockerHost;
use probative_sandbox::{BuiltImage, DockerBackend, SandboxBackend};

/// A case of docs/EVAL_PLAN.md, group 1, with what ASan reports for it.
struct Case {
    id: &'static str,
    fuzz_target: &'static str,
    kind: BugKind,
    access: Option<Access>,
    /// The top project frame: its function starts with this…
    function: &'static str,
    /// …and its file ends with this.
    file: &'static str,
}

fn cases() -> [Case; 5] {
    [
        Case {
            id: "42522326",
            fuzz_target: "rpc_fuzzer",
            kind: BugKind::GlobalBufferOverflow,
            access: Some(Access::Read),
            function: "base_C_MessageEncryptInit",
            file: "/virtual.c",
        },
        Case {
            id: "42520883",
            fuzz_target: "broker_fuzz_test_config",
            // ARVO labels it "Invalid-free"; ASan reports a call to
            // malloc_usable_size() on a pointer it does not own.
            kind: BugKind::Other("bad-malloc_usable_size".to_owned()),
            access: None,
            function: "mosquitto__free",
            file: "/memory_mosq.c",
        },
        Case {
            id: "42521899",
            fuzz_target: "affdicfuzzer",
            kind: BugKind::HeapUseAfterFree,
            access: Some(Access::Read),
            function: "HashMgr::add_word",
            file: "/hashmgr.cxx",
        },
        Case {
            id: "42533687",
            fuzz_target: "hts_open_fuzzer",
            kind: BugKind::NullDeref,
            access: Some(Access::Read),
            function: "bgzf_open_ref",
            file: "/cram_io.c",
        },
        Case {
            id: "42490980",
            fuzz_target: "ftfuzzer",
            kind: BugKind::HeapBufferOverflow,
            access: Some(Access::Write),
            function: "cff_parser_run",
            file: "/cffparse.c",
        },
    ]
}

/// Largest testcase accepted, as the default PoC size limit.
const MAX_POC_BYTES: usize = 10 * 1024 * 1024;

fn enabled() -> bool {
    std::env::var("PROBATIVE_ARVO").is_ok_and(|v| v == "1")
}

fn docker() -> Docker {
    let socket = std::env::var("DOCKER_HOST")
        .ok()
        .and_then(|h| h.strip_prefix("unix://").map(str::to_owned))
        .unwrap_or_else(|| "/var/run/docker.sock".to_owned());
    Docker::connect_with_unix(&socket, 120, bollard::API_DEFAULT_VERSION).unwrap()
}

/// Copies ARVO's testcase out of a container that is never started.
async fn testcase(build: &BuiltImage) -> Vec<u8> {
    let docker = docker();
    let body = ContainerCreateBody {
        image: Some(build.digest.as_str().to_owned()),
        network_disabled: Some(true),
        host_config: Some(HostConfig {
            network_mode: Some("none".to_owned()),
            ..HostConfig::default()
        }),
        ..ContainerCreateBody::default()
    };
    let options = CreateContainerOptionsBuilder::new()
        .platform("linux/amd64")
        .build();
    let created = docker.create_container(Some(options), body).await.unwrap();
    let download = DownloadFromContainerOptionsBuilder::new()
        .path(arvo::POC_PATH)
        .build();
    let mut stream = docker.download_from_container(&created.id, Some(download));
    let mut archive = Vec::new();
    while let Some(chunk) = stream.next().await {
        archive.extend_from_slice(&chunk.unwrap());
        assert!(
            archive.len() <= MAX_POC_BYTES + 64 * 1024,
            "testcase too large"
        );
    }
    let remove = RemoveContainerOptionsBuilder::new().force(true).build();
    docker
        .remove_container(&created.id, Some(remove))
        .await
        .unwrap();

    let mut reader = tar::Archive::new(archive.as_slice());
    let mut entries = reader.entries().unwrap();
    let mut entry = entries.next().unwrap().unwrap();
    assert_eq!(entry.header().entry_type(), tar::EntryType::Regular);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut entry, &mut bytes).unwrap();
    assert!(bytes.len() <= MAX_POC_BYTES);
    bytes
}

#[tokio::test]
#[ignore = "needs Docker, ~3 GB of ARVO images and PROBATIVE_ARVO=1"]
async fn five_arvo_cases_produce_an_asan_report() {
    // An opt-in test fails without its variable rather than pass without
    // running; `cargo test-docker` skips it by name.
    assert!(
        enabled(),
        "set PROBATIVE_ARVO=1 to pull the ARVO images and run these cases"
    );
    let backend = DockerBackend::new(&DockerHost::connect().unwrap());
    let limits = RunLimits::default();
    let out_dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("arvo");
    std::fs::create_dir_all(&out_dir).unwrap();

    let mut failures = Vec::new();
    println!(
        "{:<9} {:<10} {:<23} {:<6} {:>7} {:>7}  top project frame",
        "case", "project", "kind", "access", "exit/N", "wall_ms"
    );
    for case in cases() {
        let arvo_case = arvo::case(case.id).unwrap();
        let build = backend
            .ensure_build_image(
                &arvo_case.build_plan(Variant::Vulnerable),
                &BuildLimits::default(),
            )
            .await
            .unwrap();
        let bytes = testcase(&build).await;
        let poc = PocBundle {
            file_name: "testcase".into(),
            sha256: Sha256::of(&bytes),
            bytes,
        };
        let image = backend.make_run_image(&build, &poc).await.unwrap();
        let exec = fuzz_input_exec(case.fuzz_target, &image.poc_path, &limits).unwrap();
        let record = backend.run(&image, &exec, &limits).await.unwrap();
        std::fs::write(
            out_dir.join(format!("{}.stderr", case.id)),
            &record.stderr_tail,
        )
        .unwrap();
        let remove = RemoveImageOptionsBuilder::new().force(true).build();
        let _ = docker()
            .remove_image(image.digest.as_str(), Some(remove), None)
            .await;

        let report = parse_report(&record.stderr_tail);
        let top = report.as_ref().and_then(|r| {
            r.frames.iter().find(|f| {
                f.function
                    .as_deref()
                    .is_some_and(|name| name.starts_with(case.function))
                    && f.file
                        .as_deref()
                        .is_some_and(|file| file.ends_with(case.file))
            })
        });
        println!(
            "{:<9} {:<10} {:<23} {:<6} {:>7} {:>7}  {}",
            case.id,
            arvo_case.project,
            report
                .as_ref()
                .map_or("none".into(), |r| r.kind.to_string()),
            report
                .as_ref()
                .and_then(|r| r.access)
                .map_or("-", |a| match a {
                    Access::Read => "read",
                    Access::Write => "write",
                }),
            record.exit_code.map_or("-".into(), |c| format!(
                "{c}/{}",
                record.sanitizer_exit_code
            )),
            record.wall_ms,
            top.map_or("NOT FOUND".to_owned(), |f| format!(
                "#{} {} {}:{}",
                f.index,
                case.function,
                f.file.as_deref().unwrap_or_default(),
                f.line.unwrap_or_default()
            )),
        );

        // Question Q1: the sanitizer runtime exits with the run's secret code.
        let ok = !record.timed_out
            && !record.oom_killed
            && record.exit_code == Some(i64::from(record.sanitizer_exit_code))
            && report.as_ref().is_some_and(|r| {
                r.kind == case.kind
                    && r.access == case.access
                    && r.summary_line.is_some()
                    && !r.frames.is_empty()
            })
            && top.is_some();
        if !ok {
            failures.push(case.id);
        }
    }
    assert!(failures.is_empty(), "cases that failed: {failures:?}");
}
