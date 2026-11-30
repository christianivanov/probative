//! `probative verify` end to end with the three recipes, and the refusal of
//! a commit that only exists in a pull request. It needs Docker, network,
//! the images and builds of the recipe tests (or the time to make them) and
//! an explicit opt-in:
//!
//! ```sh
//! PROBATIVE_VERIFY=1 cargo test -p probative-cli --test verify_e2e -- --ignored --nocapture
//! ```
//!
//! PoCs are never committed: the ARVO testcase is copied out of its pinned
//! image, the Exiv2 one is downloaded at a pinned commit and checked against
//! its hash, and the libxml2 input is a harmless word.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::path::Path;
use std::process::Command;

use bollard::Docker;
use bollard::models::{ContainerCreateBody, HostConfig};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, DownloadFromContainerOptionsBuilder,
    RemoveContainerOptionsBuilder,
};
use futures_util::StreamExt;

const ARVO_VUL: &str =
    "n132/arvo@sha256:0c6e054a9f9087e4d4312bada36de7dc33429c1dc91ee88b1e5515ee04f9693a";
const EXIV2_POC: &str = "https://raw.githubusercontent.com/Exiv2/exiv2/95e9f03b7ffb95083900a0e19c9bfbb64d4ca29e/test/data/issue_3511_poc.eps";
const EXIV2_POC_SHA256: &str = "22cbe45b73aaed737934ed39cc5fcdb3d1910d246782d7ca3a1c71719d06b69d";

fn enabled() -> bool {
    std::env::var("PROBATIVE_VERIFY").is_ok_and(|v| v == "1")
}

fn write(path: &Path, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

fn docker() -> Docker {
    let socket = std::env::var("DOCKER_HOST")
        .ok()
        .and_then(|h| h.strip_prefix("unix://").map(str::to_owned))
        .unwrap_or_else(|| "/var/run/docker.sock".to_owned());
    Docker::connect_with_unix(&socket, 120, bollard::API_DEFAULT_VERSION).unwrap()
}

/// Copies ARVO's testcase out of a container that is never started. The
/// image is pulled by `verify`'s own first step if needed, so pull it here.
async fn arvo_testcase() -> Vec<u8> {
    let docker = docker();
    let options = bollard::query_parameters::CreateImageOptionsBuilder::new()
        .from_image(ARVO_VUL)
        .platform("linux/amd64")
        .build();
    let mut pull = docker.create_image(Some(options), None, None);
    while let Some(progress) = pull.next().await {
        progress.unwrap();
    }
    let body = ContainerCreateBody {
        image: Some(ARVO_VUL.to_owned()),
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
        .path("/tmp/poc")
        .build();
    let mut stream = docker.download_from_container(&created.id, Some(download));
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
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut entry, &mut bytes).unwrap();
    bytes
}

fn exiv2_poc() -> Vec<u8> {
    let output = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            EXIV2_POC,
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let hash = probative_core::Sha256::of(&output.stdout);
    assert_eq!(hash.as_str(), EXIV2_POC_SHA256);
    output.stdout
}

struct Run {
    code: Option<i32>,
    stderr: String,
    report: Option<serde_json::Value>,
}

fn verify(root: &Path, case: &str) -> Run {
    let out = root.join(format!("{case}.json"));
    let output = Command::new(env!("CARGO_BIN_EXE_probative"))
        .args(["verify", "--manifest"])
        .arg(root.join(case).join("probative.toml"))
        .arg("--out")
        .arg(&out)
        .env("PROBATIVE_CONFIG", root.join("config.toml"))
        .output()
        .unwrap();
    let report = std::fs::read_to_string(&out)
        .ok()
        .map(|text| serde_json::from_str(&text).unwrap());
    if let Some(report) = &report {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the raw report is private");
        println!("{case}: {}", summary(report));
    }
    Run {
        code: output.status.code(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        report,
    }
}

fn kinds(side: &serde_json::Value) -> Vec<String> {
    side["runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|run| run["asan"]["kind"].as_str().unwrap_or("none").to_owned())
        .collect()
}

fn summary(report: &serde_json::Value) -> String {
    let mut text = format!("affected {:?}", kinds(&report["vulnerable"]));
    if !report["fix"].is_null() {
        text.push_str(&format!(", fix {:?}", kinds(&report["fix"])));
    }
    text
}

const CONFIG: &str = r#"[allowlist]
repos = [
    "https://github.com/p11-glue/p11-kit",
    "https://gitlab.gnome.org/GNOME/libxml2",
    "https://github.com/Exiv2/exiv2",
    "https://github.com/curl/curl",
]

[limits.run]
memory_mb = 5120    # Exiv2 CVE-2026-27596 allocates about 4 GB before the read

[limits.build]
memory_mb = 5120    # below a 6 GiB Docker VM
"#;

#[tokio::test]
#[ignore = "needs Docker, network, builds and PROBATIVE_VERIFY=1"]
async fn verify_runs_the_three_recipes_and_refuses_unreviewed_commits() {
    if !enabled() {
        eprintln!("skipped: set PROBATIVE_VERIFY=1 to run verify end to end");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let recipes = root.join("recipes");
    std::fs::create_dir(&recipes).unwrap();
    let config = format!(
        "{CONFIG}\n[recipes]\nlocal_dir = {:?}\n",
        recipes.display().to_string()
    );
    write(&root.join("config.toml"), config.as_bytes());

    // ARVO, with the fix image as the fix commit.
    write(
        &root.join("arvo/probative.toml"),
        br#"schema_version = "0.1"
[target]
repo_url = "https://github.com/p11-glue/p11-kit"
commit = "7fe7e5d95d9197e7f52aab314468d424acc6ac88"
fix_commit = "80d25c5ec55243f5d74ec109cd8cbe54352ea9a8"
[build]
recipe = "arvo"
sanitizer = "address"
arvo_id = "42522326"
[poc]
type = "fuzz_input"
file = "poc/testcase"
fuzz_target = "rpc_fuzzer"
"#,
    );
    write(&root.join("arvo/poc/testcase"), &arvo_testcase().await);
    let run = verify(root, "arvo");
    assert_eq!(run.code, Some(20), "{}", run.stderr);
    let report = run.report.unwrap();
    assert_eq!(report["provisional"], true);
    assert_eq!(report["recipe"]["arvo_id"], "42522326");
    assert_eq!(kinds(&report["vulnerable"]), ["global-buffer-overflow"; 3]);
    assert_eq!(kinds(&report["fix"]), ["none"; 3]);

    // OSS-Fuzz, with a harmless input: three clean runs.
    write(
        &root.join("oss_fuzz/probative.toml"),
        br#"schema_version = "0.1"
[target]
repo_url = "https://gitlab.gnome.org/GNOME/libxml2"
commit = "21c8223ac091b81d5914c52eb20b1b063e29cb92"
[build]
recipe = "oss_fuzz"
sanitizer = "address"
oss_fuzz_project = "libxml2"
[poc]
type = "fuzz_input"
file = "poc/input"
fuzz_target = "xml"
"#,
    );
    write(&root.join("oss_fuzz/poc/input"), b"probative");
    let run = verify(root, "oss_fuzz");
    assert_eq!(run.code, Some(20), "{}", run.stderr);
    let report = run.report.unwrap();
    assert_eq!(kinds(&report["vulnerable"]), ["none"; 3]);
    assert!(
        report["vulnerable"]["runs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["exit_code"] == 0)
    );

    // A manual recipe and a cli PoC: Exiv2 CVE-2026-27596.
    write(
        &root.join("manual/probative.toml"),
        br#"schema_version = "0.1"
[target]
repo_url = "https://github.com/Exiv2/exiv2"
commit = "afcb7a8ba84a7de36d2f1ee7689394e078697956"
[build]
recipe = "manual"
sanitizer = "address"
manual = "exiv2-cli"
[poc]
type = "cli"
file = "poc/issue_3511_poc.eps"
binary = "exiv2"
argv = ["-pp", "{poc}"]
"#,
    );
    write(&root.join("manual/poc/issue_3511_poc.eps"), &exiv2_poc());
    let run = verify(root, "manual");
    assert_eq!(run.code, Some(20), "{}", run.stderr);
    let report = run.report.unwrap();
    assert_eq!(report["recipe"]["recipe_source"], "builtin");
    assert_eq!(kinds(&report["vulnerable"]), ["heap-buffer-overflow"; 3]);

    // A commit only in a closed, unmerged pull request from a fork.
    write(
        &root.join("unreviewed/probative.toml"),
        br#"schema_version = "0.1"
[target]
repo_url = "https://github.com/curl/curl"
commit = "d132b4e0c0fa7d8f75bc6cc98742fb5d8dd8ecd6"
[build]
recipe = "oss_fuzz"
sanitizer = "address"
oss_fuzz_project = "curl"
[poc]
type = "fuzz_input"
file = "poc/input"
fuzz_target = "curl_fuzzer_proto_http"
"#,
    );
    write(&root.join("unreviewed/poc/input"), b"probative");
    let before = std::fs::read(root.join("config.toml")).unwrap();
    let run = verify(root, "unreviewed");
    assert_eq!(run.code, Some(3), "{}", run.stderr);
    assert!(run.report.is_none());
    assert!(
        run.stderr
            .contains("\ncommits = [\"d132b4e0c0fa7d8f75bc6cc98742fb5d8dd8ecd6\"]\n"),
        "{}",
        run.stderr
    );
    assert_eq!(std::fs::read(root.join("config.toml")).unwrap(), before);
    println!("unreviewed: refused with exit code 3");
}
