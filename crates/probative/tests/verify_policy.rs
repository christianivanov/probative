//! `probative verify` refuses what the policy forbids, says exactly which
//! line to add to the configuration, and never changes the configuration.
//! These refusals happen before Docker is needed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::process::Command;

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

const MANIFEST: &str = r#"schema_version = "0.1"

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
"#;

fn verify(dir: &Path) -> (Option<i32>, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_probative"))
        .args(["verify", "--manifest"])
        .arg(dir.join("probative.toml"))
        .env("PROBATIVE_CONFIG", dir.join("config.toml"))
        .env("DOCKER_HOST", "unix:///nonexistent/docker.sock")
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn a_repository_outside_the_allowlist_gets_the_line_to_add() {
    let dir = tempfile::tempdir().unwrap();
    let config = "[allowlist]\nrepos = [\"https://github.com/curl/curl\"]\n";
    write(&dir.path().join("config.toml"), config);
    write(&dir.path().join("probative.toml"), MANIFEST);
    write(&dir.path().join("poc/input"), "probative");

    let (code, stderr) = verify(dir.path());
    assert_eq!(code, Some(3), "{stderr}");
    assert!(
        stderr.contains(
            "\nrepos = [\"https://github.com/curl/curl\", \"https://gitlab.gnome.org/GNOME/libxml2\"]\n"
        ),
        "{stderr}"
    );
    assert!(stderr.contains("[allowlist]"), "{stderr}");
    assert!(
        stderr.contains("never changes your configuration"),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("config.toml")).unwrap(),
        config
    );
}

#[test]
fn a_poc_over_the_size_limit_gets_the_line_to_change() {
    let dir = tempfile::tempdir().unwrap();
    let config = "[allowlist]\nrepos = [\"https://gitlab.gnome.org/GNOME/libxml2\"]\n\n[limits.poc]\nmax_bytes = 4\n";
    write(&dir.path().join("config.toml"), config);
    write(&dir.path().join("probative.toml"), MANIFEST);
    write(&dir.path().join("poc/input"), "probative");

    let (code, stderr) = verify(dir.path());
    assert_eq!(code, Some(3), "{stderr}");
    assert!(stderr.contains("\nmax_bytes = 8\n"), "{stderr}");
    assert!(stderr.contains("[limits.poc]"), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("config.toml")).unwrap(),
        config
    );
}
