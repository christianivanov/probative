//! `probative doctor`: checks that this machine can run Probative.
//!
//! [`observe`] gathers facts (the configuration, the host, the Docker daemon
//! and the configured base images) and [`evaluate`] turns them into checks.
//! Keeping the two apart lets every rule be tested without Docker.

use probative_core::config::Config;
use probative_core::{LoadedConfig, config_path, load_config};
use probative_sandbox::docker::{DockerError, DockerHost, HostFacts, ImageStatus};

const MIB: u64 = 1024 * 1024;
const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

/// The outcome of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Fine.
    Ok,
    /// Works, but something should be improved.
    Warn,
    /// Probative cannot work until this is fixed.
    Fail,
}

/// One line of the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// What was checked.
    pub name: &'static str,
    /// The outcome.
    pub status: Status,
    /// What was found and, if it is not fine, what to do.
    pub detail: String,
}

/// The facts the checks are based on.
#[derive(Debug, Clone)]
pub struct Observed {
    /// The configuration, or why it could not be loaded.
    pub config: Result<LoadedConfig, String>,
    /// Whether the configuration file is writable by its group or by others.
    pub config_writable_by_others: bool,
    /// The host's CPU architecture, as Rust names it (`x86_64`, `aarch64`).
    pub host_arch: String,
    /// The host's operating system, as Rust names it (`linux`, `macos`).
    pub host_os: String,
    /// What the Docker daemon reports, or why it could not be reached.
    pub docker: Result<HostFacts, String>,
    /// Each base image, whether Probative pulls it by digest when a build
    /// needs it, and whether it is present.
    pub images: Vec<(String, bool, Result<ImageStatus, String>)>,
    /// The cloud provider this host runs on, if its firmware says so.
    pub cloud: Option<&'static str>,
}

/// Gathers the facts. Never pulls images and never starts a container.
pub async fn observe() -> Observed {
    let config = config_path()
        .and_then(|path| load_config(&path))
        .map_err(|e| e.to_string());
    let config_writable_by_others = match &config {
        Ok(loaded) if loaded.found => writable_by_others(&loaded.path),
        _ => false,
    };

    let mut images = Vec::new();
    let docker = match DockerHost::connect() {
        Err(e) => Err(docker_error(&e)),
        Ok(host) => match host.facts().await {
            Err(e) => Err(docker_error(&e)),
            Ok(facts) => {
                if let Ok(loaded) = &config {
                    for (image, on_demand) in base_images(&loaded.config) {
                        let status = host.image_status(&image).await.map_err(|e| e.to_string());
                        images.push((image, on_demand, status));
                    }
                }
                Ok(facts)
            }
        },
    };

    Observed {
        config,
        config_writable_by_others,
        host_arch: std::env::consts::ARCH.to_owned(),
        host_os: std::env::consts::OS.to_owned(),
        docker,
        images,
        cloud: detect_cloud(),
    }
}

/// Firmware strings (DMI) of the host, on Linux.
fn dmi_strings() -> String {
    [
        "sys_vendor",
        "product_name",
        "bios_vendor",
        "chassis_asset_tag",
    ]
    .iter()
    .filter_map(|name| std::fs::read_to_string(format!("/sys/class/dmi/id/{name}")).ok())
    .collect::<Vec<_>>()
    .join("\n")
}

fn detect_cloud() -> Option<&'static str> {
    if std::env::consts::OS == "linux" {
        cloud_provider(&dmi_strings())
    } else {
        None
    }
}

/// The cloud provider named in a host's firmware strings.
fn cloud_provider(dmi: &str) -> Option<&'static str> {
    const PROVIDERS: [(&str, &str); 11] = [
        ("Amazon EC2", "AWS"),
        ("Google Compute Engine", "Google Cloud"),
        ("Google", "Google Cloud"),
        ("Microsoft Corporation", "Azure or Hyper-V"),
        ("DigitalOcean", "DigitalOcean"),
        ("Hetzner", "Hetzner"),
        ("OpenStack", "OpenStack"),
        ("Alibaba Cloud", "Alibaba Cloud"),
        ("OracleCloud", "Oracle Cloud"),
        ("Scaleway", "Scaleway"),
        ("Linode", "Akamai (Linode)"),
    ];
    PROVIDERS
        .iter()
        .find(|(needle, _)| dmi.contains(needle))
        .map(|(_, provider)| *provider)
}

/// The base images Probative uses, and whether it pulls each one by digest
/// when a build needs it: the OSS-Fuzz base images of the reviewed table and
/// the configured Python image.
fn base_images(config: &Config) -> Vec<(String, bool)> {
    let oss_fuzz = probative_build::oss_fuzz::base_images()
        .unwrap_or_default()
        .into_iter()
        .map(|image| (image.as_str().to_owned(), true));
    config
        .network
        .python_image
        .iter()
        .map(|image| (image.as_str().to_owned(), false))
        .chain(oss_fuzz)
        .collect()
}

#[cfg(unix)]
fn writable_by_others(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|meta| meta.permissions().mode() & 0o022 != 0)
}

#[cfg(not(unix))]
fn writable_by_others(_path: &std::path::Path) -> bool {
    false
}

fn docker_error(error: &DockerError) -> String {
    match error {
        DockerError::Connect { .. } => format!(
            "{error}. Start Docker, Docker Desktop or Colima. With Colima, point DOCKER_HOST at its socket: \
             export DOCKER_HOST=unix://$HOME/.colima/default/docker.sock"
        ),
        _ => error.to_string(),
    }
}

/// Turns the facts into checks, in the order they are shown.
pub fn evaluate(observed: &Observed) -> Vec<Check> {
    let mut checks = Vec::new();
    let mut push = |name, status, detail: String| {
        checks.push(Check {
            name,
            status,
            detail,
        });
    };

    // Configuration.
    let defaults;
    let config = match &observed.config {
        Ok(loaded) => {
            let path = loaded.path.display();
            if loaded.found {
                push("config", Status::Ok, format!("{path}"));
            } else {
                push(
                    "config",
                    Status::Ok,
                    format!("{path} not found; using the defaults"),
                );
            }
            if observed.config_writable_by_others {
                push(
                    "config",
                    Status::Warn,
                    format!(
                        "{path} is writable by other users, who could add repositories or trusted keys; run chmod go-w on it"
                    ),
                );
            }
            if loaded.config.allowlist.is_empty() {
                push(
                    "allowlist",
                    Status::Warn,
                    "empty: list the repositories you want to verify (usually your own projects) in [allowlist] repos; building a commit runs its build scripts, so verify only builds listed repositories"
                        .to_owned(),
                );
            } else {
                let n = loaded.config.allowlist.len() as u64;
                let commits = loaded.config.allowed_commits.len() as u64;
                let mut detail = format!("{n} {}", plural(n, "repository", "repositories"));
                if commits > 0 {
                    detail.push_str(&format!(
                        " and {commits} reviewed {}",
                        plural(commits, "commit", "commits")
                    ));
                }
                push("allowlist", Status::Ok, detail);
            }
            &loaded.config
        }
        Err(e) => {
            push("config", Status::Fail, e.clone());
            defaults = Config::defaults(std::path::Path::new("."));
            &defaults
        }
    };

    // Host.
    if observed.host_arch == "x86_64" {
        push(
            "host",
            Status::Ok,
            format!("{} on x86_64", observed.host_os),
        );
    } else {
        push(
            "host",
            Status::Fail,
            format!(
                "{} is not supported: Probative needs an x86_64 host and never emulates another architecture",
                observed.host_arch
            ),
        );
    }

    // Docker.
    let facts = match &observed.docker {
        Ok(facts) => facts,
        Err(e) => {
            push("docker", Status::Fail, e.clone());
            return checks;
        }
    };
    push(
        "docker",
        Status::Ok,
        format!(
            "Docker {} (API {}) on {}, socket {}",
            facts.server_version.as_deref().unwrap_or("unknown"),
            facts.api_version.as_deref().unwrap_or("unknown"),
            facts
                .operating_system
                .as_deref()
                .unwrap_or("an unknown system"),
            facts.socket
        ),
    );

    let os_type = facts.os_type.as_deref().unwrap_or("unknown");
    let arch = facts.architecture.as_deref().unwrap_or("unknown");
    if os_type == "linux" && facts.is_x86_64() {
        push(
            "platform",
            Status::Ok,
            format!("{os_type}/{arch} containers"),
        );
    } else {
        push(
            "platform",
            Status::Fail,
            format!("{os_type}/{arch} containers: Probative needs Linux x86_64 containers"),
        );
    }

    match facts.seccomp_profile() {
        Some("unconfined") => push(
            "seccomp",
            Status::Fail,
            "the daemon's seccomp profile is unconfined; run containers rely on Docker's default profile"
                .to_owned(),
        ),
        Some(profile) => push("seccomp", Status::Ok, format!("profile {profile}")),
        None => push(
            "seccomp",
            Status::Fail,
            "seccomp is disabled; run containers rely on Docker's default profile".to_owned(),
        ),
    }

    if facts.is_rootless() {
        push(
            "rootless",
            Status::Ok,
            "the daemon runs rootless".to_owned(),
        );
    } else if observed.host_os == "linux" {
        push(
            "rootless",
            Status::Warn,
            "the daemon runs as root; rootless Docker is recommended on Linux".to_owned(),
        );
    } else {
        push(
            "rootless",
            Status::Ok,
            "containers run inside a virtual machine".to_owned(),
        );
    }

    push_resources(&mut push, facts, config);

    // Network of the build zone (threat model, Q3).
    match observed.cloud {
        Some(provider) => push(
            "network",
            Status::Warn,
            format!(
                "this host runs on {provider}: build scripts have network access and could reach its metadata endpoint (169.254.169.254) or private networks; block those for containers or run on an isolated network"
            ),
        ),
        None => push(
            "network",
            Status::Ok,
            "builds have network access on their own network; run Probative on a network you are comfortable exposing to build scripts"
                .to_owned(),
        ),
    }

    // Base images.
    if observed.images.is_empty() {
        push(
            "images",
            Status::Ok,
            "no base images configured yet ([network] python_image is not set)".to_owned(),
        );
    }
    for (image, on_demand, status) in &observed.images {
        match status {
            Ok(ImageStatus::Present { .. }) => {
                push("images", Status::Ok, format!("{image} present"))
            }
            Ok(ImageStatus::Missing) if *on_demand => push(
                "images",
                Status::Ok,
                format!(
                    "{image} not present yet; pulled by digest on the first build that needs it"
                ),
            ),
            Ok(ImageStatus::Missing) => push(
                "images",
                Status::Warn,
                format!("{image} is not present; pull it with: docker pull {image}"),
            ),
            Err(e) => push("images", Status::Fail, format!("{image}: {e}")),
        }
    }

    checks
}

fn push_resources(
    push: &mut impl FnMut(&'static str, Status, String),
    facts: &HostFacts,
    config: &Config,
) {
    let (Some(cpus), Some(memory)) = (facts.cpus, facts.memory_bytes) else {
        push(
            "resources",
            Status::Warn,
            "Docker did not report its CPUs and memory".to_owned(),
        );
        return;
    };
    let build = config.limits.build;
    let run = config.limits.run;
    let needed_memory = build.memory_mb.max(run.memory_mb).saturating_mul(MIB);
    let have = format!(
        "Docker has {cpus} {} and {:.1} GiB",
        plural(cpus, "CPU", "CPUs"),
        memory as f64 / GIB
    );
    if cpus >= build.cpus && memory >= needed_memory {
        push("resources", Status::Ok, have);
    } else {
        push(
            "resources",
            Status::Warn,
            format!(
                "{have}, less than the build limits ({} {} and {:.1} GiB), so large builds may fail. \
                 Give Docker more resources (with Colima: colima stop, then colima start --cpu {} --memory {}) \
                 or lower [limits.build]",
                build.cpus,
                plural(build.cpus, "CPU", "CPUs"),
                needed_memory as f64 / GIB,
                build.cpus,
                needed_memory.div_ceil(1024 * MIB),
            ),
        );
    }
}

fn plural(n: u64, one: &'static str, many: &'static str) -> &'static str {
    if n == 1 { one } else { many }
}

/// Whether any check failed.
pub fn any_failed(checks: &[Check]) -> bool {
    checks.iter().any(|check| check.status == Status::Fail)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use probative_core::RepoUrl;

    use super::*;

    fn loaded(found: bool) -> LoadedConfig {
        let mut config = Config::defaults(Path::new("/home/alice/.config/probative"));
        config.allowlist = vec![RepoUrl::new("https://github.com/curl/curl").unwrap()];
        LoadedConfig {
            config,
            path: PathBuf::from("/home/alice/.config/probative/config.toml"),
            found,
        }
    }

    fn good_facts() -> HostFacts {
        HostFacts {
            socket: "/var/run/docker.sock".into(),
            server_version: Some("27.3.1".into()),
            api_version: Some("1.47".into()),
            operating_system: Some("Ubuntu 24.04 LTS".into()),
            os_type: Some("linux".into()),
            architecture: Some("x86_64".into()),
            cpus: Some(8),
            memory_bytes: Some(16 * 1024 * MIB),
            security_options: vec![
                "name=seccomp,profile=builtin".into(),
                "name=rootless".into(),
            ],
        }
    }

    fn good() -> Observed {
        Observed {
            config: Ok(loaded(true)),
            config_writable_by_others: false,
            host_arch: "x86_64".into(),
            host_os: "linux".into(),
            docker: Ok(good_facts()),
            images: Vec::new(),
            cloud: None,
        }
    }

    fn status_of(checks: &[Check], name: &str) -> Vec<Status> {
        checks
            .iter()
            .filter(|c| c.name == name)
            .map(|c| c.status)
            .collect()
    }

    #[test]
    fn a_healthy_machine_passes_every_check() {
        let checks = evaluate(&good());
        assert!(checks.iter().all(|c| c.status == Status::Ok), "{checks:#?}");
        for name in [
            "config",
            "allowlist",
            "host",
            "docker",
            "platform",
            "seccomp",
            "rootless",
            "resources",
            "network",
            "images",
        ] {
            assert_eq!(status_of(&checks, name).len(), 1, "{name}");
        }
    }

    #[test]
    fn a_missing_config_file_is_fine_but_an_invalid_one_fails() {
        let mut observed = good();
        observed.config = Ok(loaded(false));
        let checks = evaluate(&observed);
        assert_eq!(status_of(&checks, "config"), [Status::Ok]);
        assert!(checks[0].detail.contains("using the defaults"));

        observed.config = Err("limits.run.pids: must be greater than 0".into());
        let checks = evaluate(&observed);
        assert_eq!(status_of(&checks, "config"), [Status::Fail]);
        assert!(any_failed(&checks));
        assert_eq!(status_of(&checks, "docker"), [Status::Ok]);
    }

    #[test]
    fn an_empty_allowlist_and_a_shared_config_file_are_warnings() {
        let mut observed = good();
        if let Ok(loaded) = &mut observed.config {
            loaded.config.allowlist.clear();
        }
        observed.config_writable_by_others = true;
        let checks = evaluate(&observed);
        assert_eq!(status_of(&checks, "allowlist"), [Status::Warn]);
        assert_eq!(status_of(&checks, "config"), [Status::Ok, Status::Warn]);
        assert!(!any_failed(&checks));
    }

    #[test]
    fn an_arm64_host_fails() {
        let mut observed = good();
        observed.host_arch = "aarch64".into();
        let checks = evaluate(&observed);
        assert_eq!(status_of(&checks, "host"), [Status::Fail]);
    }

    #[test]
    fn without_docker_the_docker_checks_stop() {
        let mut observed = good();
        observed.docker = Err("cannot connect to Docker".into());
        let checks = evaluate(&observed);
        assert_eq!(status_of(&checks, "docker"), [Status::Fail]);
        assert!(status_of(&checks, "platform").is_empty());
        assert_eq!(checks.last().map(|c| c.name), Some("docker"));
    }

    #[test]
    fn non_linux_or_non_x86_64_containers_fail() {
        for (os_type, arch) in [("windows", "x86_64"), ("linux", "aarch64")] {
            let mut observed = good();
            if let Ok(facts) = &mut observed.docker {
                facts.os_type = Some(os_type.into());
                facts.architecture = Some(arch.into());
            }
            let checks = evaluate(&observed);
            assert_eq!(
                status_of(&checks, "platform"),
                [Status::Fail],
                "{os_type}/{arch}"
            );
        }
    }

    #[test]
    fn seccomp_must_be_enabled_and_confined() {
        for (options, expected) in [
            (vec![], Status::Fail),
            (vec!["name=seccomp,profile=unconfined"], Status::Fail),
            (vec!["name=seccomp,profile=default"], Status::Ok),
        ] {
            let mut observed = good();
            if let Ok(facts) = &mut observed.docker {
                facts.security_options = options.iter().map(|&o| o.into()).collect();
            }
            let checks = evaluate(&observed);
            assert_eq!(status_of(&checks, "seccomp"), [expected], "{options:?}");
        }
    }

    #[test]
    fn rootful_docker_is_a_warning_on_linux_only() {
        let mut observed = good();
        if let Ok(facts) = &mut observed.docker {
            facts.security_options = vec!["name=seccomp,profile=builtin".into()];
        }
        assert_eq!(status_of(&evaluate(&observed), "rootless"), [Status::Warn]);
        observed.host_os = "macos".into();
        assert_eq!(status_of(&evaluate(&observed), "rootless"), [Status::Ok]);
    }

    #[test]
    fn a_vm_smaller_than_the_build_limits_is_a_warning() {
        let mut observed = good();
        if let Ok(facts) = &mut observed.docker {
            facts.cpus = Some(2);
            facts.memory_bytes = Some(2 * 1024 * MIB);
        }
        let checks = evaluate(&observed);
        assert_eq!(status_of(&checks, "resources"), [Status::Warn]);
        let detail = &checks
            .iter()
            .find(|c| c.name == "resources")
            .unwrap()
            .detail;
        assert!(detail.contains("Docker has 2 CPUs and 2.0 GiB"), "{detail}");
        assert!(detail.contains("--cpu 4 --memory 8"), "{detail}");
        assert!(!any_failed(&checks));
    }

    #[test]
    fn missing_images_are_warnings_and_errors_fail() {
        let mut observed = good();
        observed.images = vec![
            (
                "a@sha256:1".into(),
                false,
                Ok(ImageStatus::Present {
                    id: "sha256:1".into(),
                }),
            ),
            ("b@sha256:2".into(), false, Ok(ImageStatus::Missing)),
            ("c@sha256:3".into(), true, Ok(ImageStatus::Missing)),
            ("d@sha256:4".into(), true, Err("boom".into())),
        ];
        let checks = evaluate(&observed);
        assert_eq!(
            status_of(&checks, "images"),
            [Status::Ok, Status::Warn, Status::Ok, Status::Fail]
        );
    }

    #[test]
    fn base_images_are_the_oss_fuzz_ones_and_the_python_image() {
        let mut config = Config::defaults(Path::new("."));
        // The default Python image first, then the OSS-Fuzz builders.
        let images = base_images(&config);
        assert_eq!(images.len(), 4);
        assert_eq!(
            images[0],
            (
                probative_core::config::DEFAULT_PYTHON_IMAGE.to_owned(),
                false
            )
        );
        assert!(images[1..].iter().all(|(image, on_demand)| *on_demand
            && image.starts_with("gcr.io/oss-fuzz-base/base-builder@sha256:")));
        let image = format!("python:3.13-slim@sha256:{}", "c".repeat(64));
        config.network.python_image =
            Some(probative_core::PinnedImage::new(image.clone()).unwrap());
        assert_eq!(base_images(&config)[0], (image, false));
    }

    #[test]
    fn a_cloud_host_is_a_network_warning() {
        let mut observed = good();
        observed.cloud = Some("AWS");
        let checks = evaluate(&observed);
        assert_eq!(status_of(&checks, "network"), [Status::Warn]);
        assert!(checks.iter().any(|c| c.detail.contains("169.254.169.254")));
    }

    #[test]
    fn cloud_providers_are_read_from_firmware_strings() {
        assert_eq!(cloud_provider("Amazon EC2\nm5.large"), Some("AWS"));
        assert_eq!(
            cloud_provider("Google\nGoogle Compute Engine"),
            Some("Google Cloud")
        );
        assert_eq!(cloud_provider("Hetzner\nvServer"), Some("Hetzner"));
        assert_eq!(cloud_provider("Dell Inc.\nPowerEdge R640"), None);
        assert_eq!(cloud_provider(""), None);
    }
}
