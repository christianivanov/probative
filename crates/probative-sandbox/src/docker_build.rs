//! Builds from source on Docker, in the build zone.
//!
//! A [`StepsPlan`] runs in three stages, all inside containers on Probative's
//! own build network, as root but with only the `CHOWN`, `DAC_OVERRIDE` and
//! `FOWNER` capabilities, `no-new-privileges`, the default seccomp profile,
//! no Docker socket, no host mounts and the build limits:
//!
//! 1. The project image: the pinned base image plus the plan's steps, each
//!    `Run` in a fresh container that is committed afterwards. No builder
//!    (BuildKit or the classic one) is involved. The result is cached by the
//!    plan's `image_key`.
//! 2. The checkout, before anything from the target repository runs: find the
//!    checkout under `/src` whose `origin` is the manifest's repository, fetch
//!    every branch and tag, and refuse the commit unless one of them contains
//!    it (C21) or the operator listed it. Only git commands that Probative
//!    starts, never a shell.
//! 3. The compile command, then the build metadata in
//!    `/out/probative-build.json`. The source and build tree are removed and
//!    the container is committed as the build image, which keeps the project
//!    image and `/out`, cached by the plan's `cache_key`. The expected outputs
//!    are checked last, so a build is cached even if a manifest names a fuzz
//!    target it does not produce.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use bollard::errors::Error as BollardError;
use bollard::exec::{StartExecOptions, StartExecResults};
use bollard::models::{
    ContainerConfig, ContainerCreateBody, ExecConfig, HostConfig, HostConfigLogConfig,
    ImageInspect, NetworkCreateRequest, ResourcesUlimits,
};
use bollard::query_parameters::{
    AttachContainerOptionsBuilder, CommitContainerOptionsBuilder, CreateContainerOptionsBuilder,
    DownloadFromContainerOptionsBuilder, KillContainerOptionsBuilder,
    UploadToContainerOptionsBuilder,
};
use futures_util::StreamExt;
use probative_core::config::BuildLimits;
use probative_core::{GitSha, PinnedImage, RepoUrl, Sha256};

use crate::backend::{
    BuiltImage, HARNESS_SOURCE_DIR, HarnessPlan, ImageDigest, SandboxError, TailBuffer,
};
use crate::docker_backend::{
    DockerBackend, LABEL_KIND, MIB, NOFILE, PLATFORM, backend_error, to_i64,
};
use crate::plan::{
    BUILD_INFO_PATH, FileEntry, ImageStep, OUT_DIR, SOURCE_ROOT, SourceSpec, StepsPlan, TreeFile,
    expand_vars, resolve_path,
};

/// The bridge network of every build container. Containers on it cannot
/// reach each other (`enable_icc = false`).
pub(crate) const BUILD_NETWORK: &str = "probative-build";
/// The only capabilities of a build container: enough for a package manager
/// running as root to handle files owned by other users.
pub(crate) const BUILD_CAPABILITIES: [&str; 3] = ["CHOWN", "DAC_OVERRIDE", "FOWNER"];
const PROJECT_IMAGE_REPO: &str = "probative-project";
const BUILD_IMAGE_REPO: &str = "probative-build";
const TREE_IMAGE_REPO: &str = "probative-tree";
const HARNESS_IMAGE_REPO: &str = "probative-harness";
/// Label with the layout of a build image: how its labels and files are
/// organized. A cached image with another layout is rebuilt, never reused.
const LABEL_LAYOUT: &str = "dev.probative.layout";
/// The current layout: `/out` only, outputs listed one directory deep.
const BUILD_LAYOUT: &str = "2";
/// Label with the files in `/out` of a build image, relative to it and
/// separated by `,`.
const LABEL_OUTPUTS: &str = "dev.probative.outputs";
/// Output kept from a failing build command.
const LOG_TAIL_BYTES: usize = 64 * 1024;
/// Largest output read in full from a git command (the commit list).
const MAX_GIT_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
/// Largest repository tree fetched with `fetch_tree`.
const MAX_TREE_BYTES: usize = 16 * 1024 * 1024;
/// Where branches and tags are fetched for the reachability check.
const PROBATIVE_REFS: &str = "refs/probative/";
/// OSS-Fuzz's scratch directory for builds, removed with the source.
const WORK_DIR: &str = "/work";
/// Where `fetch_tree` checks a repository out.
const TREE_DIR: &str = "/probative/tree";
/// Where `fetch_tree` fetches the commits of every branch and tag, without
/// trees or blobs, to check that a commit is reachable.
const REACH_DIR: &str = "/probative/reach";
/// How long to wait for a killed container to stop.
const KILL_GRACE: Duration = Duration::from_secs(10);

fn build_failed(stage: impl Into<String>, detail: impl Into<String>) -> SandboxError {
    SandboxError::BuildFailed {
        stage: stage.into(),
        detail: detail.into(),
        timed_out: false,
        log_tail: Vec::new(),
    }
}

fn timed_out(stage: impl Into<String>) -> SandboxError {
    SandboxError::BuildFailed {
        stage: stage.into(),
        detail: "the build ran out of time (limits.build.wall_minutes)".to_owned(),
        timed_out: true,
        log_tail: Vec::new(),
    }
}

/// The settings of every build container.
pub(crate) fn build_host_config(limits: &BuildLimits) -> Result<HostConfig, SandboxError> {
    let memory = to_i64("limits.build.memory_mb", limits.memory_mb)?
        .checked_mul(MIB)
        .ok_or_else(|| SandboxError::Invalid("limits.build.memory_mb is too large".to_owned()))?;
    let nano_cpus = to_i64("limits.build.cpus", limits.cpus)?
        .checked_mul(1_000_000_000)
        .ok_or_else(|| SandboxError::Invalid("limits.build.cpus is too large".to_owned()))?;
    let ulimit = |name: &str, value: i64| ResourcesUlimits {
        name: Some(name.to_owned()),
        soft: Some(value),
        hard: Some(value),
    };
    Ok(HostConfig {
        network_mode: Some(BUILD_NETWORK.to_owned()),
        readonly_rootfs: Some(false),
        cap_drop: Some(vec!["ALL".to_owned()]),
        cap_add: Some(BUILD_CAPABILITIES.iter().map(|&c| c.to_owned()).collect()),
        security_opt: Some(vec!["no-new-privileges".to_owned()]),
        memory: Some(memory),
        memory_swap: Some(memory),
        nano_cpus: Some(nano_cpus),
        pids_limit: Some(to_i64("limits.build.pids", limits.pids)?),
        ulimits: Some(vec![ulimit("core", 0), ulimit("nofile", NOFILE)]),
        log_config: Some(HostConfigLogConfig {
            typ: Some("none".to_owned()),
            config: None,
        }),
        privileged: Some(false),
        publish_all_ports: Some(false),
        auto_remove: Some(false),
        ..HostConfig::default()
    })
}

/// A container that is created but never started, only to add files to an
/// image or read files from it.
fn inert_host_config() -> HostConfig {
    HostConfig {
        network_mode: Some("none".to_owned()),
        log_config: Some(HostConfigLogConfig {
            typ: Some("none".to_owned()),
            config: None,
        }),
        ..HostConfig::default()
    }
}

fn labels(kind: &str) -> Option<HashMap<String, String>> {
    Some(HashMap::from([(LABEL_KIND.to_owned(), kind.to_owned())]))
}

/// An image during a build: its id and the configuration that later steps
/// see.
#[derive(Debug, Clone)]
struct ImageState {
    id: String,
    env: Vec<(String, String)>,
    workdir: String,
    entrypoint: Option<Vec<String>>,
    cmd: Option<Vec<String>>,
}

impl ImageState {
    fn from_inspect(image: ImageInspect) -> Result<Self, SandboxError> {
        let id = image
            .id
            .ok_or_else(|| SandboxError::Invalid("an image has no id".to_owned()))?;
        let config = image.config.unwrap_or_default();
        let env = config
            .env
            .unwrap_or_default()
            .into_iter()
            .map(|pair| match pair.split_once('=') {
                Some((key, value)) => (key.to_owned(), value.to_owned()),
                None => (pair, String::new()),
            })
            .collect();
        let workdir = config
            .working_dir
            .filter(|dir| !dir.is_empty())
            .unwrap_or_else(|| "/".to_owned());
        Ok(Self {
            id,
            env,
            workdir,
            entrypoint: config.entrypoint,
            cmd: config.cmd,
        })
    }

    fn env_strings(&self, extra: &[(String, String)]) -> Vec<String> {
        self.env
            .iter()
            .chain(extra)
            .map(|(key, value)| format!("{key}={value}"))
            .collect()
    }

    fn set_env(&mut self, key: &str, value: String) {
        self.env.retain(|(k, _)| k != key);
        self.env.push((key.to_owned(), value));
    }

    /// Commit changes that restore the image's entrypoint and command after
    /// a container ran something else.
    fn restore_changes(&self) -> String {
        let json = |value: &Option<Vec<String>>| {
            serde_json::to_string(value.as_deref().unwrap_or_default())
                .unwrap_or_else(|_| "[]".to_owned())
        };
        format!(
            "ENTRYPOINT {}\nCMD {}",
            json(&self.entrypoint),
            json(&self.cmd)
        )
    }

    /// A container body with this image's configuration.
    fn body(&self, host_config: HostConfig, kind: &str) -> ContainerCreateBody {
        ContainerCreateBody {
            image: Some(self.id.clone()),
            env: Some(self.env_strings(&[])),
            working_dir: Some(self.workdir.clone()),
            user: Some("0:0".to_owned()),
            tty: Some(false),
            open_stdin: Some(false),
            labels: labels(kind),
            host_config: Some(host_config),
            ..ContainerCreateBody::default()
        }
    }
}

/// The output of a command run with `exec`.
struct ExecOutput {
    exit_code: Option<i64>,
    stdout: Vec<u8>,
    stdout_truncated: bool,
    stderr: Vec<u8>,
}

impl ExecOutput {
    fn ok(&self) -> bool {
        self.exit_code == Some(0)
    }

    fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    fn log_tail(&self) -> Vec<u8> {
        let mut log = self.stdout.clone();
        log.extend_from_slice(&self.stderr);
        let start = log.len().saturating_sub(LOG_TAIL_BYTES);
        log.split_off(start)
    }

    fn failure(&self, stage: impl Into<String>, what: &str) -> SandboxError {
        SandboxError::BuildFailed {
            stage: stage.into(),
            detail: format!(
                "{what} exited with {}",
                self.exit_code
                    .map_or("no exit code".to_owned(), |c| c.to_string())
            ),
            timed_out: false,
            log_tail: self.log_tail(),
        }
    }
}

/// A tar archive with `files` under `dir` (an absolute path), owned by root.
/// Largest build metadata file read back from an image.
const MAX_BUILD_INFO_BYTES: usize = 1024 * 1024;

/// `repo_dir` from a tar archive that holds `probative-build.json`.
fn repo_dir_from_archive(archive: &[u8]) -> Option<String> {
    let mut reader = tar::Archive::new(archive);
    let mut entry = reader.entries().ok()?.next()?.ok()?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut entry, &mut bytes).ok()?;
    let info: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    info.get("repo_dir")?
        .as_str()
        .filter(|dir| dir.starts_with('/'))
        .map(str::to_owned)
}

fn files_archive(dir: &str, files: &[(String, &[u8], u32)]) -> Result<Vec<u8>, SandboxError> {
    let io_error = |source: std::io::Error| SandboxError::Backend {
        context: "building a file archive",
        source: Box::new(source),
    };
    let mut builder = tar::Builder::new(Vec::new());
    for (name, bytes, mode) in files {
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
            return Err(SandboxError::Invalid(format!(
                "{name:?} is not a plain file name"
            )));
        }
        let path = format!("{}/{name}", dir.trim_matches('/'));
        let mut header = tar::Header::new_gnu();
        header
            .set_path(path.trim_start_matches('/'))
            .map_err(io_error)?;
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(*mode & 0o777);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_size(bytes.len() as u64);
        header.set_cksum();
        builder.append(&header, *bytes).map_err(io_error)?;
    }
    builder.into_inner().map_err(io_error)
}

/// The destination directory and file names of a `Copy` step.
fn copy_targets(dest: &str, files: &[FileEntry]) -> Result<(String, Vec<String>), SandboxError> {
    let as_dir = dest.ends_with('/') || files.len() > 1;
    if as_dir {
        Ok((
            dest.to_owned(),
            files.iter().map(|f| f.name.clone()).collect(),
        ))
    } else {
        let (dir, name) = dest
            .rsplit_once('/')
            .ok_or_else(|| SandboxError::Invalid(format!("invalid copy destination {dest:?}")))?;
        Ok((
            if dir.is_empty() {
                "/".to_owned()
            } else {
                dir.to_owned()
            },
            vec![name.to_owned()],
        ))
    }
}

/// The git command line for a repository: no prompts, any owner.
fn git(dir: &str, args: &[&str]) -> Vec<String> {
    ["git", "-c", "safe.directory=*", "-C", dir]
        .iter()
        .chain(args)
        .map(|&a| a.to_owned())
        .collect()
}

/// Reads a tar archive of a directory: regular files only, with paths
/// relative to the archived directory.
fn read_tree(archive: &[u8]) -> Result<Vec<TreeFile>, SandboxError> {
    let io_error = |source: std::io::Error| SandboxError::Backend {
        context: "reading a repository tree",
        source: Box::new(source),
    };
    let mut files = Vec::new();
    let mut reader = tar::Archive::new(archive);
    for entry in reader.entries().map_err(io_error)? {
        let mut entry = entry.map_err(io_error)?;
        if entry.header().entry_type() != tar::EntryType::Regular {
            continue;
        }
        let path = entry
            .path()
            .map_err(io_error)?
            .to_string_lossy()
            .into_owned();
        // The first component is the fetched directory itself.
        let Some((_, relative)) = path.split_once('/') else {
            continue;
        };
        let mode = entry.header().mode().map_err(io_error)?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut bytes).map_err(io_error)?;
        files.push(TreeFile {
            path: relative.to_owned(),
            bytes,
            mode,
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

fn is_tree_dir(dir: &str) -> bool {
    !dir.is_empty()
        && dir.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
        })
}

impl DockerBackend {
    /// Creates the build network if it does not exist yet.
    async fn ensure_build_network(&self) -> Result<(), SandboxError> {
        match self.docker.inspect_network(BUILD_NETWORK, None).await {
            Ok(network) => {
                let ours = network
                    .labels
                    .as_ref()
                    .and_then(|l| l.get(LABEL_KIND))
                    .is_some_and(|kind| kind == "build-network");
                if ours {
                    Ok(())
                } else {
                    Err(SandboxError::Invalid(format!(
                        "a Docker network named {BUILD_NETWORK} exists but Probative did not create it"
                    )))
                }
            }
            Err(BollardError::DockerResponseServerError {
                status_code: 404, ..
            }) => {
                let request = NetworkCreateRequest {
                    name: BUILD_NETWORK.to_owned(),
                    driver: Some("bridge".to_owned()),
                    internal: Some(false),
                    attachable: Some(false),
                    options: Some(HashMap::from([(
                        "com.docker.network.bridge.enable_icc".to_owned(),
                        "false".to_owned(),
                    )])),
                    labels: labels("build-network"),
                    ..NetworkCreateRequest::default()
                };
                self.docker
                    .create_network(request)
                    .await
                    .map_err(backend_error("creating the build network"))?;
                Ok(())
            }
            Err(e) => Err(backend_error("inspecting the build network")(e)),
        }
    }

    async fn create(&self, body: ContainerCreateBody) -> Result<String, SandboxError> {
        let options = CreateContainerOptionsBuilder::new()
            .platform(PLATFORM)
            .build();
        Ok(self
            .docker
            .create_container(Some(options), body)
            .await
            .map_err(backend_error("creating a build container"))?
            .id)
    }

    async fn commit(
        &self,
        container: &str,
        changes: &str,
        tag: Option<(&str, &str)>,
        deadline: Instant,
    ) -> Result<String, SandboxError> {
        let mut options = CommitContainerOptionsBuilder::new()
            .container(container)
            .pause(false);
        // Docker refuses an empty list of changes.
        if !changes.is_empty() {
            options = options.changes(changes);
        }
        if let Some((repo, tag)) = tag {
            options = options.repo(repo).tag(tag);
        }
        // Committing a large build tree takes longer than the client's
        // per-request timeout, so the commit gets what is left of the build.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timed_out("committing a build image"));
        }
        Ok(self
            .docker
            .clone()
            .with_timeout(remaining)
            .commit_container(options.build(), ContainerConfig::default())
            .await
            .map_err(|e| match e {
                BollardError::RequestTimeoutError => timed_out("committing a build image"),
                e => backend_error("committing a build image")(e),
            })?
            .id)
    }

    async fn kill(&self, container: &str) {
        let options = KillContainerOptionsBuilder::new().signal("SIGKILL").build();
        if let Err(e) = self.docker.kill_container(container, Some(options)).await {
            tracing::debug!(error = %e, "killing a build container failed");
        }
        let mut wait = self.docker.wait_container(container, None);
        let _ = tokio::time::timeout(KILL_GRACE, wait.next()).await;
    }

    async fn upload(&self, container: &str, archive: Vec<u8>) -> Result<(), SandboxError> {
        let options = UploadToContainerOptionsBuilder::new().path("/").build();
        self.docker
            .upload_to_container(container, Some(options), bollard::body_full(archive.into()))
            .await
            .map_err(backend_error("copying files into a build container"))
    }

    /// Reads `repo_dir` from the build metadata of a cached build image,
    /// through a container that is created without network and never
    /// started.
    async fn read_repo_dir(&self, image: &ImageDigest) -> Result<Option<String>, SandboxError> {
        let body = ContainerCreateBody {
            image: Some(image.as_str().to_owned()),
            network_disabled: Some(true),
            labels: Some(HashMap::from([(
                LABEL_KIND.to_owned(),
                "inspect".to_owned(),
            )])),
            host_config: Some(HostConfig {
                network_mode: Some("none".to_owned()),
                ..HostConfig::default()
            }),
            ..ContainerCreateBody::default()
        };
        let options = CreateContainerOptionsBuilder::new()
            .platform(PLATFORM)
            .build();
        let created = self
            .docker
            .create_container(Some(options), body)
            .await
            .map_err(backend_error(
                "creating a container to read the build metadata",
            ))?;
        let archive = self
            .download(&created.id, BUILD_INFO_PATH, MAX_BUILD_INFO_BYTES)
            .await;
        self.remove(&created.id).await;
        Ok(repo_dir_from_archive(&archive?))
    }

    async fn download(
        &self,
        container: &str,
        path: &str,
        max: usize,
    ) -> Result<Vec<u8>, SandboxError> {
        let options = DownloadFromContainerOptionsBuilder::new()
            .path(path)
            .build();
        let mut stream = self
            .docker
            .download_from_container(container, Some(options));
        let mut archive = Vec::new();
        while let Some(chunk) = stream.next().await {
            archive.extend_from_slice(
                &chunk.map_err(backend_error("reading files from a container"))?,
            );
            if archive.len() > max {
                return Err(SandboxError::Invalid(format!(
                    "{path} is larger than {} MiB",
                    max / (1024 * 1024)
                )));
            }
        }
        Ok(archive)
    }

    /// Runs a command in a running container, until it ends or the deadline.
    async fn exec(
        &self,
        container: &str,
        argv: Vec<String>,
        env: Vec<String>,
        stdout_limit: usize,
        deadline: Instant,
    ) -> Result<ExecOutput, SandboxError> {
        let config = ExecConfig {
            cmd: Some(argv),
            env: Some(env),
            user: Some("0:0".to_owned()),
            attach_stdin: Some(false),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            tty: Some(false),
            privileged: Some(false),
            ..ExecConfig::default()
        };
        let exec = self
            .docker
            .create_exec(container, config)
            .await
            .map_err(backend_error("starting a command in a build container"))?;
        let started = self
            .docker
            .start_exec(&exec.id, None::<StartExecOptions>)
            .await
            .map_err(backend_error("starting a command in a build container"))?;
        let StartExecResults::Attached { mut output, .. } = started else {
            return Err(SandboxError::Invalid(
                "a command started detached".to_owned(),
            ));
        };
        let mut stdout = TailBuffer::new(stdout_limit);
        let mut stderr = TailBuffer::new(LOG_TAIL_BYTES);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remaining, output.next()).await {
                Err(_) => {
                    self.kill(container).await;
                    return Err(timed_out("running a build command"));
                }
                Ok(None) => break,
                Ok(Some(Ok(bollard::container::LogOutput::StdOut { message }))) => {
                    stdout.push(&message);
                }
                Ok(Some(Ok(bollard::container::LogOutput::StdErr { message }))) => {
                    stderr.push(&message);
                }
                Ok(Some(Ok(_))) => {}
                Ok(Some(Err(e))) => {
                    tracing::debug!(error = %e, "the output of a build command ended with an error");
                    break;
                }
            }
        }
        let exit_code = self
            .docker
            .inspect_exec(&exec.id)
            .await
            .map_err(backend_error("inspecting a build command"))?
            .exit_code;
        let (stdout, stdout_truncated) = stdout.finish();
        let (stderr, _) = stderr.finish();
        Ok(ExecOutput {
            exit_code,
            stdout,
            stdout_truncated,
            stderr,
        })
    }

    /// Creates a container from `state` that runs `sleep infinity`, so
    /// commands can run in it with `exec`, and starts it.
    async fn start_idle(
        &self,
        state: &ImageState,
        limits: &BuildLimits,
        kind: &str,
    ) -> Result<String, SandboxError> {
        let mut body = state.body(build_host_config(limits)?, kind);
        body.entrypoint = Some(vec!["sleep".to_owned()]);
        body.cmd = Some(vec!["infinity".to_owned()]);
        let id = self.create(body).await?;
        if let Err(e) = self.docker.start_container(&id, None).await {
            self.remove(&id).await;
            return Err(backend_error("starting a build container")(e));
        }
        Ok(id)
    }

    /// Compiles a harness PoC against a build image, without network or
    /// capabilities, and caches the result by its inputs.
    pub(crate) async fn compile_harness_image(
        &self,
        build: &BuiltImage,
        harness: &HarnessPlan,
        limits: &BuildLimits,
    ) -> Result<BuiltImage, SandboxError> {
        if harness.source_name.is_empty()
            || harness.source_name.contains(['/', '\\', '\0'])
            || harness.source_name.starts_with('.')
        {
            return Err(SandboxError::Invalid(
                "the harness source name must be a plain file name".to_owned(),
            ));
        }
        let key = Sha256::of(
            format!(
                "{}\n{}\n{}\n{}",
                build.digest,
                Sha256::of(&harness.source),
                harness.source_name,
                harness.argv.join("\u{1f}")
            )
            .as_bytes(),
        );
        let tag = &key.as_str()[..32];
        let reference = format!("{HARNESS_IMAGE_REPO}:{tag}");
        if let Some(image) = self.inspect_image(&reference).await? {
            return Ok(BuiltImage {
                digest: ImageDigest::new(image.id.unwrap_or_default())?,
                repo_dir: build.repo_dir.clone(),
            });
        }
        let image = self
            .inspect_image(build.digest.as_str())
            .await?
            .ok_or_else(|| SandboxError::ImageNotFound(build.digest.to_string()))?;
        let state = ImageState::from_inspect(image)?;
        let mut host_config = build_host_config(limits)?;
        host_config.network_mode = Some("none".to_owned());
        host_config.cap_add = None;
        let dir = HARNESS_SOURCE_DIR.trim_start_matches('/');
        let files = files_archive(
            &format!("/{dir}"),
            &[(harness.source_name.clone(), &harness.source, 0o444)],
        )?;
        let deadline = Instant::now() + Duration::from_secs(limits.wall_minutes.saturating_mul(60));
        let container_image = self
            .run_step_with(
                &state,
                &harness.argv,
                &[],
                host_config,
                Some(files),
                deadline,
                "compiling the harness",
            )
            .await?;
        // Tag the committed image for the cache.
        let tagged = self
            .tag_image(&container_image, HARNESS_IMAGE_REPO, tag)
            .await;
        if let Err(e) = tagged {
            tracing::debug!(error = %e, "could not tag the harness image");
        }
        Ok(BuiltImage {
            digest: ImageDigest::new(container_image)?,
            repo_dir: build.repo_dir.clone(),
        })
    }

    async fn tag_image(&self, image: &str, repo: &str, tag: &str) -> Result<(), SandboxError> {
        let options = bollard::query_parameters::TagImageOptionsBuilder::new()
            .repo(repo)
            .tag(tag)
            .build();
        self.docker
            .tag_image(image, Some(options))
            .await
            .map_err(backend_error("tagging the harness image"))
    }

    /// Fetches `dir` of `repo` at `commit` with a sparse, blobless checkout,
    /// and caches the result as an image. With `reachable_only`, first
    /// refuses the commit unless a branch or tag of `repo` contains it.
    pub(crate) async fn fetch_tree_files(
        &self,
        tool: &PinnedImage,
        repo: &RepoUrl,
        commit: &GitSha,
        reachable_only: bool,
        dir: &str,
        limits: &BuildLimits,
    ) -> Result<Vec<TreeFile>, SandboxError> {
        if !is_tree_dir(dir) {
            return Err(SandboxError::Invalid(format!(
                "{dir:?} is not a plain relative directory"
            )));
        }
        // A tree fetched without the check is never reused for a request
        // that needs it.
        let key = Sha256::of(
            format!(
                "{repo}\n{commit}\n{dir}{checked}",
                repo = repo.as_str(),
                commit = commit.as_str(),
                checked = if reachable_only { "\nreachable" } else { "" },
            )
            .as_bytes(),
        );
        let tag = &key.as_str()[..32];
        let reference = format!("{TREE_IMAGE_REPO}:{tag}");
        let path = format!("{TREE_DIR}/{dir}");
        if let Some(image) = self.inspect_image(&reference).await? {
            let state = ImageState::from_inspect(image)?;
            let id = self.create(state.body(inert_host_config(), "tree")).await?;
            let archive = self.download(&id, &path, MAX_TREE_BYTES).await;
            self.remove(&id).await;
            return read_tree(&archive?);
        }

        self.ensure_build_network().await?;
        let tool_image = self.pull_pinned(tool).await?;
        let state = ImageState::from_inspect(
            self.inspect_image(tool_image.digest.as_str())
                .await?
                .ok_or_else(|| SandboxError::ImageNotFound(tool.to_string()))?,
        )?;
        let deadline = Instant::now() + Duration::from_secs(limits.wall_minutes.saturating_mul(60));
        let id = self.start_idle(&state, limits, "tree").await?;
        let result = async {
            let env = vec!["GIT_TERMINAL_PROMPT=0".to_owned()];
            if reachable_only {
                self.check_reachable(&id, repo, commit, &env, deadline)
                    .await?;
            }
            let sparse = format!("/{dir}/");
            let steps: [Vec<String>; 5] = [
                vec!["git".into(), "init".into(), "-q".into(), TREE_DIR.into()],
                git(TREE_DIR, &["remote", "add", "origin", repo.as_str()]),
                git(
                    TREE_DIR,
                    &[
                        "fetch",
                        "--quiet",
                        "--no-tags",
                        "--depth=1",
                        "--filter=blob:none",
                        "origin",
                        commit.as_str(),
                    ],
                ),
                git(TREE_DIR, &["sparse-checkout", "set", "--no-cone", &sparse]),
                git(
                    TREE_DIR,
                    &[
                        "-c",
                        "advice.detachedHead=false",
                        "checkout",
                        "--quiet",
                        "--detach",
                        commit.as_str(),
                    ],
                ),
            ];
            for argv in steps {
                let output = self
                    .exec(&id, argv, env.clone(), LOG_TAIL_BYTES, deadline)
                    .await?;
                if !output.ok() {
                    return Err(output.failure(
                        format!("fetching {dir} of {repo}", repo = repo.as_str()),
                        "git",
                    ));
                }
            }
            let files = read_tree(&self.download(&id, &path, MAX_TREE_BYTES).await?)?;
            self.kill(&id).await;
            self.commit(
                &id,
                &state.restore_changes(),
                Some((TREE_IMAGE_REPO, tag)),
                deadline,
            )
            .await?;
            Ok(files)
        }
        .await;
        self.remove(&id).await;
        result
    }

    /// Fetches the commits of every branch and tag of `repo` into a separate
    /// repository, without trees or blobs, and refuses `commit` unless one of
    /// them contains it. Only commits already fetched are walked, so the
    /// commit itself is never downloaded on demand.
    async fn check_reachable(
        &self,
        id: &str,
        repo: &RepoUrl,
        commit: &GitSha,
        env: &[String],
        deadline: Instant,
    ) -> Result<(), SandboxError> {
        let heads = format!("+refs/heads/*:{PROBATIVE_REFS}heads/*");
        let tags = format!("+refs/tags/*:{PROBATIVE_REFS}tags/*");
        let glob = format!("--glob={PROBATIVE_REFS}");
        let steps: [(Vec<String>, &str); 3] = [
            (
                vec!["git".into(), "init".into(), "-q".into(), REACH_DIR.into()],
                "git init",
            ),
            (
                git(REACH_DIR, &["remote", "add", "origin", repo.as_str()]),
                "git remote",
            ),
            (
                git(
                    REACH_DIR,
                    &[
                        "fetch",
                        "--quiet",
                        "--no-tags",
                        "--filter=tree:0",
                        "origin",
                        &heads,
                        &tags,
                    ],
                ),
                "git fetch",
            ),
        ];
        for (argv, tool) in steps {
            let output = self
                .exec(id, argv, env.to_vec(), LOG_TAIL_BYTES, deadline)
                .await?;
            if !output.ok() {
                return Err(output.failure("fetching the branches and tags", tool));
            }
        }
        let listed = self
            .exec(
                id,
                git(REACH_DIR, &["rev-list", &glob]),
                env.to_vec(),
                MAX_GIT_OUTPUT_BYTES,
                deadline,
            )
            .await?;
        if !listed.ok() || listed.stdout_truncated {
            return Err(listed.failure(
                "listing the commits of the branches and tags",
                "git rev-list",
            ));
        }
        if listed
            .stdout_text()
            .lines()
            .any(|line| line == commit.as_str())
        {
            tracing::info!(
                commit = commit.as_str(),
                "the commit is on a branch or tag of {}",
                repo.as_str()
            );
            Ok(())
        } else {
            Err(SandboxError::CommitNotReachable {
                repo_url: repo.as_str().to_owned(),
                commit: commit.as_str().to_owned(),
            })
        }
    }

    /// Builds the image of `plan`, or returns it from the cache.
    pub(crate) async fn build_steps(
        &self,
        plan: &StepsPlan,
        limits: &BuildLimits,
    ) -> Result<BuiltImage, SandboxError> {
        let reference = format!("{BUILD_IMAGE_REPO}:{}", plan.cache_key);
        if let Some(image) = self.inspect_image(&reference).await? {
            let labels = image.config.as_ref().and_then(|c| c.labels.as_ref());
            let layout = labels.and_then(|l| l.get(LABEL_LAYOUT));
            if layout.map(String::as_str) == Some(BUILD_LAYOUT) {
                let outputs: Vec<String> = labels
                    .and_then(|l| l.get(LABEL_OUTPUTS))
                    .map(|list| list.split(',').map(str::to_owned).collect())
                    .unwrap_or_default();
                check_outputs(&plan.required_outputs, &outputs)?;
                let digest = ImageDigest::new(image.id.unwrap_or_default())?;
                let repo_dir = self.read_repo_dir(&digest).await?;
                return Ok(BuiltImage { digest, repo_dir });
            }
            tracing::info!(
                image = reference,
                "the cached build image has an older layout; building it again"
            );
        }
        self.ensure_build_network().await?;
        let deadline = Instant::now() + Duration::from_secs(limits.wall_minutes.saturating_mul(60));
        let project = self.project_image(plan, limits, deadline).await?;
        let id = self.start_idle(&project, limits, "build").await?;
        let result = self.build_in(&id, &project, plan, deadline).await;
        self.remove(&id).await;
        result
    }

    /// The base image plus the plan's steps, from the cache if possible.
    async fn project_image(
        &self,
        plan: &StepsPlan,
        limits: &BuildLimits,
        deadline: Instant,
    ) -> Result<ImageState, SandboxError> {
        let reference = format!("{PROJECT_IMAGE_REPO}:{}", plan.image_key);
        if let Some(image) = self.inspect_image(&reference).await? {
            return ImageState::from_inspect(image);
        }
        let base = self.pull_pinned(&plan.base).await?;
        let mut state = ImageState::from_inspect(
            self.inspect_image(base.digest.as_str())
                .await?
                .ok_or_else(|| SandboxError::ImageNotFound(plan.base.to_string()))?,
        )?;
        for (index, step) in plan.steps.iter().enumerate() {
            let stage = format!("preparing the project image (step {})", index + 1);
            match step {
                ImageStep::Workdir(dir) => {
                    state.workdir = resolve_path(&state.workdir, &expand_vars(dir, &state.env));
                }
                ImageStep::Env(pairs) => {
                    for (key, value) in pairs {
                        let value = expand_vars(value, &state.env);
                        state.set_env(key, value);
                    }
                }
                ImageStep::Copy { dest, files } => {
                    let dest = expand_vars(dest, &state.env);
                    let dest = if dest.ends_with('/') {
                        format!("{}/", resolve_path(&state.workdir, &dest))
                    } else {
                        resolve_path(&state.workdir, &dest)
                    };
                    let (dir, names) = copy_targets(&dest, files)?;
                    let entries: Vec<(String, &[u8], u32)> = names
                        .into_iter()
                        .zip(files)
                        .map(|(name, file)| (name, file.bytes.as_slice(), file.mode))
                        .collect();
                    let id = self
                        .create(state.body(inert_host_config(), "build-step"))
                        .await?;
                    let result = async {
                        self.upload(&id, files_archive(&dir, &entries)?).await?;
                        self.commit(&id, "", None, deadline).await
                    }
                    .await;
                    self.remove(&id).await;
                    state.id = result?;
                }
                ImageStep::Run { argv, env } => {
                    state.id = self
                        .run_step(&state, argv, env, limits, deadline, &stage)
                        .await?;
                }
            }
        }
        // A last commit records the final working directory and environment
        // and tags the project image.
        let id = self
            .create(state.body(inert_host_config(), "build-step"))
            .await?;
        let result = self
            .commit(
                &id,
                &state.restore_changes(),
                Some((PROJECT_IMAGE_REPO, &plan.image_key)),
                deadline,
            )
            .await;
        self.remove(&id).await;
        state.id = result?;
        Ok(state)
    }

    /// Runs one `Run` step in a fresh container and commits it.
    async fn run_step(
        &self,
        state: &ImageState,
        argv: &[String],
        env: &[(String, String)],
        limits: &BuildLimits,
        deadline: Instant,
        stage: &str,
    ) -> Result<String, SandboxError> {
        self.run_step_with(
            state,
            argv,
            env,
            build_host_config(limits)?,
            None,
            deadline,
            stage,
        )
        .await
    }

    /// Runs `argv` in a fresh container from `state` with `host_config`,
    /// after copying `files` (a tar archive) into it, and commits the result.
    #[allow(clippy::too_many_arguments)]
    async fn run_step_with(
        &self,
        state: &ImageState,
        argv: &[String],
        env: &[(String, String)],
        host_config: HostConfig,
        files: Option<Vec<u8>>,
        deadline: Instant,
        stage: &str,
    ) -> Result<String, SandboxError> {
        let (program, args) = argv
            .split_first()
            .ok_or_else(|| SandboxError::Invalid("an empty build command".to_owned()))?;
        let isolated = host_config.network_mode.as_deref() == Some("none");
        let mut body = state.body(host_config, "build-step");
        body.entrypoint = Some(vec![program.clone()]);
        body.cmd = Some(args.to_vec());
        body.env = Some(state.env_strings(env));
        body.attach_stdout = Some(true);
        body.attach_stderr = Some(true);
        if isolated {
            body.network_disabled = Some(true);
        }
        let id = self.create(body).await?;
        let result = async {
            if let Some(files) = files {
                self.upload(&id, files).await?;
            }
            let attach = AttachContainerOptionsBuilder::new()
                .stream(true)
                .stdout(true)
                .stderr(true)
                .stdin(false)
                .logs(false)
                .build();
            let mut output = self
                .docker
                .attach_container(&id, Some(attach))
                .await
                .map_err(backend_error("attaching to a build container"))?
                .output;
            self.docker
                .start_container(&id, None)
                .await
                .map_err(backend_error("starting a build container"))?;
            let mut log = TailBuffer::new(LOG_TAIL_BYTES);
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(remaining, output.next()).await {
                    Err(_) => {
                        self.kill(&id).await;
                        return Err(timed_out(stage));
                    }
                    Ok(None | Some(Err(_))) => break,
                    Ok(Some(Ok(chunk))) => log.push(&chunk.into_bytes()),
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let mut wait = self.docker.wait_container(&id, None);
            if tokio::time::timeout(remaining, wait.next()).await.is_err() {
                self.kill(&id).await;
                return Err(timed_out(stage));
            }
            let exit_code = self
                .docker
                .inspect_container(&id, None)
                .await
                .map_err(backend_error("inspecting a build container"))?
                .state
                .and_then(|s| s.exit_code);
            if exit_code != Some(0) {
                let (log_tail, _) = log.finish();
                return Err(SandboxError::BuildFailed {
                    stage: stage.to_owned(),
                    detail: format!(
                        "the command exited with {}",
                        exit_code.map_or("no exit code".to_owned(), |c| c.to_string())
                    ),
                    timed_out: false,
                    log_tail,
                });
            }
            self.commit(&id, &state.restore_changes(), None, deadline)
                .await
        }
        .await;
        self.remove(&id).await;
        result
    }

    /// Checks out and compiles the source in the running container `id`,
    /// then commits it as the build image.
    async fn build_in(
        &self,
        id: &str,
        project: &ImageState,
        plan: &StepsPlan,
        deadline: Instant,
    ) -> Result<BuiltImage, SandboxError> {
        let repo_dir = self
            .find_source(id, &plan.source.repo_url, deadline)
            .await?;
        self.checkout(id, &repo_dir, &plan.source, deadline).await?;

        let env: Vec<String> = plan
            .compile
            .env
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let output = self
            .exec(id, plan.compile.argv.clone(), env, LOG_TAIL_BYTES, deadline)
            .await?;
        if !output.ok() {
            return Err(output.failure("compiling", "the compile command"));
        }

        let listing = self
            .exec(
                id,
                ["find", OUT_DIR, "-maxdepth", "2", "-type", "f"]
                    .map(str::to_owned)
                    .to_vec(),
                Vec::new(),
                MAX_GIT_OUTPUT_BYTES,
                deadline,
            )
            .await?;
        if !listing.ok() {
            return Err(listing.failure("listing the build outputs", "find"));
        }
        let prefix = format!("{OUT_DIR}/");
        let mut outputs: Vec<String> = listing
            .stdout_text()
            .lines()
            .filter_map(|line| line.strip_prefix(&prefix))
            .map(str::to_owned)
            .collect();
        outputs.sort();

        let mut info: BTreeMap<String, serde_json::Value> = plan
            .metadata
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
            .collect();
        info.insert("repo_dir".to_owned(), repo_dir.clone().into());
        info.insert("outputs".to_owned(), outputs.clone().into());
        let json = serde_json::to_vec_pretty(&info).map_err(|e| SandboxError::Backend {
            context: "writing the build metadata",
            source: Box::new(e),
        })?;
        let (info_dir, info_name) = BUILD_INFO_PATH
            .rsplit_once('/')
            .ok_or_else(|| SandboxError::Invalid("invalid metadata path".to_owned()))?;
        self.upload(
            id,
            files_archive(info_dir, &[(info_name.to_owned(), &json, 0o444)])?,
        )
        .await?;

        // Only /out is kept: the source, the build tree and the fetched git
        // history would make the build image several times larger, and runs
        // never need them (the binaries carry their own debug information).
        let cleaned = self
            .exec(
                id,
                ["rm", "-rf", SOURCE_ROOT, WORK_DIR]
                    .map(str::to_owned)
                    .to_vec(),
                Vec::new(),
                LOG_TAIL_BYTES,
                deadline,
            )
            .await?;
        if !cleaned.ok() {
            return Err(cleaned.failure("removing the build tree", "rm"));
        }

        self.kill(id).await;
        let listed: Vec<&str> = outputs
            .iter()
            .map(String::as_str)
            .filter(|name| {
                name.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-/".contains(&b))
            })
            .collect();
        let changes = format!(
            "{}\nLABEL {LABEL_KIND}=build {LABEL_LAYOUT}={BUILD_LAYOUT} {LABEL_OUTPUTS}=\"{}\"",
            project.restore_changes(),
            listed.join(",")
        );
        let image = self
            .commit(
                id,
                &changes,
                Some((BUILD_IMAGE_REPO, &plan.cache_key)),
                deadline,
            )
            .await?;
        // The build image is cached even if a required output is missing, so
        // a manifest that names an existing target reuses it.
        check_outputs(&plan.required_outputs, &outputs)?;
        Ok(BuiltImage {
            digest: ImageDigest::new(image)?,
            repo_dir: Some(repo_dir),
        })
    }

    /// The checkout under [`SOURCE_ROOT`] whose `origin` is `repo_url`.
    async fn find_source(
        &self,
        id: &str,
        repo_url: &RepoUrl,
        deadline: Instant,
    ) -> Result<String, SandboxError> {
        let stage = "finding the source checkout";
        let found = self
            .exec(
                id,
                ["find", SOURCE_ROOT, "-maxdepth", "3", "-name", ".git"]
                    .map(str::to_owned)
                    .to_vec(),
                Vec::new(),
                LOG_TAIL_BYTES,
                deadline,
            )
            .await?;
        if !found.ok() {
            return Err(found.failure(stage, "find"));
        }
        let mut matches = Vec::new();
        let mut origins = Vec::new();
        for git_dir in found.stdout_text().lines() {
            let Some(dir) = git_dir.strip_suffix("/.git") else {
                continue;
            };
            let origin = self
                .exec(
                    id,
                    git(dir, &["config", "--get", "remote.origin.url"]),
                    Vec::new(),
                    LOG_TAIL_BYTES,
                    deadline,
                )
                .await?;
            let url = origin.stdout_text().trim().to_owned();
            if normalized_origin(&url).is_some_and(|url| &url == repo_url) {
                matches.push(dir.to_owned());
            } else if !url.is_empty() {
                origins.push(url);
            }
        }
        match matches.as_slice() {
            [dir] => Ok(dir.clone()),
            [] => Err(SandboxError::SourceNotFound(format!(
                "no checkout under {SOURCE_ROOT} has origin {}; the recipe clones {}",
                repo_url.as_str(),
                if origins.is_empty() {
                    "nothing".to_owned()
                } else {
                    origins.join(", ")
                }
            ))),
            _ => Err(SandboxError::SourceNotFound(format!(
                "several checkouts under {SOURCE_ROOT} have origin {}: {}",
                repo_url.as_str(),
                matches.join(", ")
            ))),
        }
    }

    /// Fetches every branch and tag, refuses the commit unless one of them
    /// contains it or the operator listed it, and checks it out.
    async fn checkout(
        &self,
        id: &str,
        dir: &str,
        source: &SourceSpec,
        deadline: Instant,
    ) -> Result<(), SandboxError> {
        let commit = source.commit.as_str();
        let env = || vec!["GIT_TERMINAL_PROMPT=0".to_owned()];
        let run = |args: Vec<String>, limit: usize| self.exec(id, args, env(), limit, deadline);

        let shallow = run(
            git(dir, &["rev-parse", "--is-shallow-repository"]),
            LOG_TAIL_BYTES,
        )
        .await?;
        let mut fetch = vec![
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-recurse-submodules",
            "--filter=blob:none",
        ];
        if shallow.stdout_text().trim() == "true" {
            fetch.push("--unshallow");
        }
        let heads = format!("+refs/heads/*:{PROBATIVE_REFS}heads/*");
        let tags = format!("+refs/tags/*:{PROBATIVE_REFS}tags/*");
        fetch.extend(["origin", heads.as_str(), tags.as_str()]);
        let fetched = run(git(dir, &fetch), LOG_TAIL_BYTES).await?;
        if !fetched.ok() {
            return Err(fetched.failure("fetching the branches and tags", "git fetch"));
        }

        // Every commit of every branch and tag. Only commits already fetched
        // are walked, so nothing else is downloaded.
        let glob = format!("--glob={PROBATIVE_REFS}");
        let listed = run(git(dir, &["rev-list", &glob]), MAX_GIT_OUTPUT_BYTES).await?;
        if !listed.ok() || listed.stdout_truncated {
            return Err(listed.failure(
                "listing the commits of the branches and tags",
                "git rev-list",
            ));
        }
        let reachable = listed.stdout_text().lines().any(|line| line == commit);
        if reachable {
            tracing::info!(commit, "the commit is on a branch or tag");
        } else if source.operator_allowed {
            tracing::info!(
                commit,
                "the commit is not on a branch or tag, but [allowlist] commits lists it"
            );
            let fetched = run(
                git(
                    dir,
                    &[
                        "fetch",
                        "--quiet",
                        "--no-tags",
                        "--filter=blob:none",
                        "origin",
                        commit,
                    ],
                ),
                LOG_TAIL_BYTES,
            )
            .await?;
            if !fetched.ok() {
                return Err(fetched.failure("fetching the commit", "git fetch"));
            }
        } else {
            return Err(SandboxError::CommitNotReachable {
                repo_url: source.repo_url.as_str().to_owned(),
                commit: commit.to_owned(),
            });
        }

        let checkout = run(
            git(
                dir,
                &[
                    "-c",
                    "advice.detachedHead=false",
                    "checkout",
                    "--quiet",
                    "--force",
                    "--detach",
                    commit,
                ],
            ),
            LOG_TAIL_BYTES,
        )
        .await?;
        if !checkout.ok() {
            return Err(checkout.failure("checking out the commit", "git checkout"));
        }
        let head = run(git(dir, &["rev-parse", "HEAD"]), LOG_TAIL_BYTES).await?;
        if head.stdout_text().trim() != commit {
            return Err(build_failed(
                "checking out the commit",
                "HEAD is not the requested commit after the checkout",
            ));
        }
        Ok(())
    }
}

/// An `origin` URL in the normalized form of manifests: no trailing slash and
/// no `.git` suffix, as Dockerfiles often clone `https://host/repo.git`.
fn normalized_origin(url: &str) -> Option<RepoUrl> {
    let url = url.trim().trim_end_matches('/');
    let url = url.strip_suffix(".git").unwrap_or(url);
    RepoUrl::new(url).ok()
}

/// Fails the build if a required output is missing.
fn check_outputs(required: &[String], outputs: &[String]) -> Result<(), SandboxError> {
    let missing: Vec<&str> = required
        .iter()
        .filter(|name| !outputs.contains(name))
        .map(String::as_str)
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        const SHOWN: usize = 40;
        let mut available = outputs
            .iter()
            .take(SHOWN)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        if outputs.len() > SHOWN {
            available.push_str(&format!(" and {} more", outputs.len() - SHOWN));
        }
        Err(build_failed(
            "checking the build outputs",
            format!(
                "missing in {OUT_DIR}: {}; the build produced: {}",
                missing.join(", "),
                if available.is_empty() {
                    "nothing"
                } else {
                    &available
                }
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_dir_comes_from_the_build_metadata() {
        let archive = |json: &[u8]| {
            files_archive("/out", &[("probative-build.json".to_owned(), json, 0o444)]).unwrap()
        };
        assert_eq!(
            repo_dir_from_archive(&archive(br#"{"repo_dir": "/src/libxml2", "outputs": []}"#)),
            Some("/src/libxml2".to_owned())
        );
        assert_eq!(
            repo_dir_from_archive(&archive(br#"{"repo_dir": "src/x"}"#)),
            None
        );
        assert_eq!(repo_dir_from_archive(&archive(br#"{"outputs": []}"#)), None);
        assert_eq!(repo_dir_from_archive(&archive(b"not json")), None);
        assert_eq!(repo_dir_from_archive(b""), None);
    }

    #[test]
    fn build_containers_have_three_capabilities_and_the_build_limits() {
        let host = build_host_config(&BuildLimits::default()).unwrap();
        assert_eq!(host.network_mode.as_deref(), Some("probative-build"));
        assert_eq!(host.cap_drop, Some(vec!["ALL".to_owned()]));
        assert_eq!(
            host.cap_add,
            Some(vec![
                "CHOWN".to_owned(),
                "DAC_OVERRIDE".to_owned(),
                "FOWNER".to_owned()
            ])
        );
        assert_eq!(
            host.security_opt,
            Some(vec!["no-new-privileges".to_owned()])
        );
        assert_eq!(host.privileged, Some(false));
        assert_eq!(host.binds, None);
        assert_eq!(host.devices, None);
        assert_eq!(host.memory, Some(8192 * MIB));
        assert_eq!(host.memory_swap, host.memory);
        assert_eq!(host.nano_cpus, Some(4_000_000_000));
        assert_eq!(host.pids_limit, Some(4096));
        assert_eq!(host.log_config.unwrap().typ.as_deref(), Some("none"));
        assert_eq!(host.readonly_rootfs, Some(false));
    }

    #[test]
    fn copies_go_to_a_directory_or_a_file() {
        let file = |name: &str| FileEntry {
            name: name.into(),
            bytes: Vec::new(),
            mode: 0o644,
        };
        assert_eq!(
            copy_targets("/src/", &[file("build.sh")]).unwrap(),
            ("/src/".to_owned(), vec!["build.sh".to_owned()])
        );
        assert_eq!(
            copy_targets("/src", &[file("a"), file("b")]).unwrap(),
            ("/src".to_owned(), vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(
            copy_targets("/etc/apt/apt.conf.d/99probative", &[file("x")]).unwrap(),
            (
                "/etc/apt/apt.conf.d".to_owned(),
                vec!["99probative".to_owned()]
            )
        );
    }

    #[test]
    fn tree_directories_are_plain_relative_paths() {
        assert!(is_tree_dir("projects/libxml2"));
        for bad in [
            "",
            "/projects",
            "projects/../x",
            "projects//x",
            "a b",
            "./x",
        ] {
            assert!(!is_tree_dir(bad), "{bad:?}");
        }
    }

    #[test]
    fn origins_are_normalized_before_comparison() {
        let curl = RepoUrl::new("https://github.com/curl/curl").unwrap();
        for origin in [
            "https://github.com/curl/curl",
            "https://github.com/curl/curl.git",
            "https://github.com/curl/curl/",
            "https://github.com/curl/curl.git\n",
        ] {
            assert_eq!(normalized_origin(origin), Some(curl.clone()), "{origin:?}");
        }
        for other in [
            "https://github.com/curl/curl-fuzzer.git",
            "git@github.com:curl/curl.git",
            "http://github.com/curl/curl",
            "",
        ] {
            assert_ne!(normalized_origin(other), Some(curl.clone()), "{other:?}");
        }
    }

    #[test]
    fn missing_outputs_fail_the_build() {
        let outputs = vec!["xml".to_owned(), "llvm-symbolizer".to_owned()];
        assert!(check_outputs(&["xml".to_owned()], &outputs).is_ok());
        let error = check_outputs(&["reader".to_owned()], &outputs).unwrap_err();
        assert!(
            matches!(&error, SandboxError::BuildFailed { timed_out: false, detail, .. }
                if detail.contains("missing in /out: reader") && detail.contains("xml, llvm-symbolizer")),
            "{error:?}"
        );
    }

    #[test]
    fn restoring_the_configuration_keeps_entrypoint_and_command() {
        let state = ImageState {
            id: String::new(),
            env: Vec::new(),
            workdir: "/src".into(),
            entrypoint: None,
            cmd: Some(vec!["compile".into()]),
        };
        assert_eq!(state.restore_changes(), "ENTRYPOINT []\nCMD [\"compile\"]");
    }
}
