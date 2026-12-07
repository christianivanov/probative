//! [`SandboxBackend`] on Docker.
//!
//! Every run container gets the same hardened settings, which are constants
//! here and never configuration: no network, a read-only root filesystem with
//! a small `/tmp`, every capability dropped, `no-new-privileges`, the default
//! seccomp profile, the `nobody` user, memory without swap, one CPU, and
//! process, core-file, open-file and CPU-time limits. Container logs are
//! disabled; the output is read from the attach stream and only the end of
//! stderr is kept.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use bollard::Docker;
use bollard::errors::Error as BollardError;
use bollard::models::{
    ContainerConfig, ContainerCreateBody, HostConfig, HostConfigLogConfig, ImageInspect,
    ResourcesUlimits,
};
use bollard::query_parameters::{
    AttachContainerOptionsBuilder, CommitContainerOptionsBuilder, CreateContainerOptionsBuilder,
    CreateImageOptionsBuilder, KillContainerOptionsBuilder, RemoveContainerOptionsBuilder,
    UploadToContainerOptionsBuilder,
};
use futures_util::StreamExt;
use probative_core::config::{BuildLimits, RunLimits};
use probative_core::{GitSha, PinnedImage, PocBundle, RepoUrl, Sha256};
use tokio::io::AsyncWriteExt;

use crate::RunRecord;
use crate::backend::{
    BuildPlan, BuiltImage, ExecSpec, HarnessPlan, ImageDigest, PEER_READY, POC_DIR, PeerSpec,
    RunImage, SandboxBackend, SandboxError, TailBuffer, sanitizer_exit_code,
};
use crate::docker::DockerHost;
use crate::plan::TreeFile;

/// The only platform Probative runs. Docker refuses an image built for another
/// one instead of emulating it.
pub(crate) const PLATFORM: &str = "linux/amd64";
/// The user every PoC runs as: `nobody`.
const RUN_USER: &str = "65534:65534";
/// Mount options of the run container's `/tmp`.
const TMPFS_OPTIONS: &str = "rw,nosuid,nodev,size=64m";
/// One CPU, in units of 10⁻⁹ CPUs.
const NANO_CPUS: i64 = 1_000_000_000;
/// Open files per process.
pub(crate) const NOFILE: i64 = 1024;
/// Repository of run images.
const RUN_IMAGE_REPO: &str = "probative-run";
/// Label on every container and image Probative creates.
pub(crate) const LABEL_KIND: &str = "dev.probative.kind";
/// How long committing a run image may take.
const RUN_IMAGE_COMMIT_TIMEOUT: Duration = Duration::from_secs(600);
/// How long to wait for a killed container to stop.
const KILL_GRACE: Duration = Duration::from_secs(10);
pub(crate) const MIB: i64 = 1024 * 1024;

/// A [`SandboxBackend`] on the local Docker daemon.
#[derive(Debug, Clone)]
pub struct DockerBackend {
    pub(crate) docker: Docker,
}

pub(crate) fn backend_error(context: &'static str) -> impl FnOnce(BollardError) -> SandboxError {
    move |source| SandboxError::Backend {
        context,
        source: Box::new(source),
    }
}

pub(crate) fn to_i64(field: &str, value: u64) -> Result<i64, SandboxError> {
    i64::try_from(value).map_err(|_| SandboxError::Invalid(format!("{field} is too large")))
}

/// The tag of the run image for a build image and a PoC: a hash of both, so
/// the same pair always maps to the same tag.
fn run_image_tag(build: &ImageDigest, poc_sha256: &Sha256) -> String {
    let key = format!("{}\n{}", build.as_str(), poc_sha256.as_str());
    Sha256::of(key.as_bytes()).as_str().to_owned()
}

/// A tar archive with `poc/` (mode 0555) and `poc/<file_name>` (mode 0444),
/// both owned by root and dated at the epoch.
fn poc_archive(poc: &PocBundle) -> Result<Vec<u8>, SandboxError> {
    let name = &poc.file_name;
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        return Err(SandboxError::Invalid(
            "the PoC file name must be a single, plain name".to_owned(),
        ));
    }
    let io_error = |source: std::io::Error| SandboxError::Backend {
        context: "building the PoC archive",
        source: Box::new(source),
    };
    let mut builder = tar::Builder::new(Vec::new());
    let mut entry = |path: &str, kind: tar::EntryType, mode: u32, data: &[u8]| {
        let mut header = tar::Header::new_gnu();
        header.set_path(path).map_err(io_error)?;
        header.set_entry_type(kind);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, data).map_err(io_error)
    };
    let dir = POC_DIR.trim_start_matches('/');
    entry(&format!("{dir}/"), tar::EntryType::Directory, 0o555, &[])?;
    entry(
        &format!("{dir}/{name}"),
        tar::EntryType::Regular,
        0o444,
        &poc.bytes,
    )?;
    builder.into_inner().map_err(io_error)
}

/// The hardened settings of every run container.
fn run_host_config(limits: &RunLimits) -> Result<HostConfig, SandboxError> {
    let memory = to_i64("limits.run.memory_mb", limits.memory_mb)?
        .checked_mul(MIB)
        .ok_or_else(|| SandboxError::Invalid("limits.run.memory_mb is too large".to_owned()))?;
    let cpu_seconds = to_i64("limits.run.cpu_seconds", limits.cpu_seconds)?;
    let ulimit = |name: &str, value: i64| ResourcesUlimits {
        name: Some(name.to_owned()),
        soft: Some(value),
        hard: Some(value),
    };
    Ok(HostConfig {
        network_mode: Some("none".to_owned()),
        readonly_rootfs: Some(true),
        tmpfs: Some(HashMap::from([(
            "/tmp".to_owned(),
            TMPFS_OPTIONS.to_owned(),
        )])),
        cap_drop: Some(vec!["ALL".to_owned()]),
        security_opt: Some(vec!["no-new-privileges".to_owned()]),
        memory: Some(memory),
        memory_swap: Some(memory),
        nano_cpus: Some(NANO_CPUS),
        pids_limit: Some(to_i64("limits.run.pids", limits.pids)?),
        ulimits: Some(vec![
            ulimit("core", 0),
            ulimit("nofile", NOFILE),
            ulimit("cpu", cpu_seconds),
        ]),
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

/// The settings of a run container: the program in exec form, overriding the
/// image's entrypoint, and only the sanitizer environment.
fn run_container_body(
    image: &RunImage,
    exec: &ExecSpec,
    limits: &RunLimits,
    exit_code: u8,
) -> Result<ContainerCreateBody, SandboxError> {
    let (program, args) = exec
        .argv()
        .split_first()
        .ok_or_else(|| SandboxError::Invalid("argv must not be empty".to_owned()))?;
    Ok(ContainerCreateBody {
        image: Some(image.digest.as_str().to_owned()),
        entrypoint: Some(vec![program.clone()]),
        cmd: Some(args.to_vec()),
        env: Some(exec.environment(exit_code)),
        user: Some(RUN_USER.to_owned()),
        working_dir: Some("/tmp".to_owned()),
        network_disabled: Some(true),
        attach_stdin: Some(exec.stdin().is_some()),
        attach_stdout: Some(true),
        attach_stderr: Some(true),
        open_stdin: Some(exec.stdin().is_some()),
        stdin_once: Some(exec.stdin().is_some()),
        tty: Some(false),
        labels: Some(HashMap::from([(LABEL_KIND.to_owned(), "run".to_owned())])),
        host_config: Some(run_host_config(limits)?),
        ..ContainerCreateBody::default()
    })
}

/// Makes a run container share another one's network namespace instead of
/// having its own: the namespace has only a loopback interface, because its
/// owner was created with `network_mode = none`.
fn join_namespace(body: &mut ContainerCreateBody, owner: &str) {
    body.network_disabled = None;
    if let Some(host) = body.host_config.as_mut() {
        host.network_mode = Some(format!("container:{owner}"));
    }
}

/// How long a server PoC may take to be ready, at most.
const PEER_READY_TIMEOUT: Duration = Duration::from_secs(30);
/// Interval between readiness probes of a server PoC.
const PROBE_INTERVAL: Duration = Duration::from_millis(250);
/// Longest a single readiness probe may run.
const PROBE_WALL_SECONDS: u64 = 10;
/// The readiness probe: prints the socket tables of the network namespace it
/// runs in, each after a `== <path>` line, to standard error. It only reads
/// files the kernel writes, and never connects to the PoC.
const SOCKET_TABLES: &str = "for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; \
do if [ -r \"$f\" ]; then echo \"== $f\" >&2; cat \"$f\" >&2; fi; done";
/// Checks for a running target before a client PoC starts.
const PEER_START_ATTEMPTS: u32 = 100;
/// Interval between those checks.
const PEER_START_INTERVAL: Duration = Duration::from_millis(100);
/// Largest readiness output read from a server PoC.
const PEER_READY_MAX_BYTES: usize = 64 * 1024;

impl DockerBackend {
    /// A backend on an existing connection.
    pub fn new(host: &DockerHost) -> Self {
        Self {
            docker: host.client().clone(),
        }
    }

    pub(crate) async fn inspect_image(
        &self,
        reference: &str,
    ) -> Result<Option<ImageInspect>, SandboxError> {
        match self.docker.inspect_image(reference).await {
            Ok(image) => Ok(Some(image)),
            Err(BollardError::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(None),
            Err(e) => Err(backend_error("inspecting an image")(e)),
        }
    }

    pub(crate) async fn image_id(
        &self,
        reference: &str,
    ) -> Result<Option<ImageDigest>, SandboxError> {
        match self.inspect_image(reference).await? {
            Some(image) => Ok(Some(ImageDigest::new(image.id.unwrap_or_default())?)),
            None => Ok(None),
        }
    }

    /// Pulls an image by digest unless it is already present, and checks that
    /// it is a `linux/amd64` image. Nothing in the image runs.
    pub(crate) async fn pull_pinned(
        &self,
        image: &PinnedImage,
    ) -> Result<BuiltImage, SandboxError> {
        let reference = image.as_str();
        if self.inspect_image(reference).await?.is_none() {
            tracing::info!(image = reference, "pulling a build image");
            let options = CreateImageOptionsBuilder::new()
                .from_image(reference)
                .platform(PLATFORM)
                .build();
            let mut pull = self.docker.create_image(Some(options), None, None);
            while let Some(progress) = pull.next().await {
                progress.map_err(backend_error("pulling a build image"))?;
            }
        }
        // Docker only resolves `name@sha256:…` to an image whose content has
        // that digest, so this also checks what was pulled.
        let inspected = self
            .inspect_image(reference)
            .await?
            .ok_or_else(|| SandboxError::ImageNotFound(reference.to_owned()))?;
        let platform = (inspected.os.as_deref(), inspected.architecture.as_deref());
        if platform != (Some("linux"), Some("amd64")) {
            return Err(SandboxError::Invalid(format!(
                "{reference} is for {}/{}, not {PLATFORM}",
                platform.0.unwrap_or("unknown"),
                platform.1.unwrap_or("unknown")
            )));
        }
        // A prebuilt image's working directory is not reliably the project's
        // source (ARVO's curl images work in `/src/curl_fuzzer`), so the
        // recipe that chose the image says where the source is.
        Ok(BuiltImage {
            digest: ImageDigest::new(inspected.id.unwrap_or_default())?,
            repo_dir: None,
        })
    }

    async fn create_run_container(
        &self,
        body: ContainerCreateBody,
        image: &RunImage,
    ) -> Result<String, SandboxError> {
        let options = CreateContainerOptionsBuilder::new()
            .platform(PLATFORM)
            .build();
        Ok(self
            .docker
            .create_container(Some(options), body)
            .await
            .map_err(|e| match e {
                BollardError::DockerResponseServerError {
                    status_code: 404, ..
                } => SandboxError::ImageNotFound(image.digest.to_string()),
                e => backend_error("creating a run container")(e),
            })?
            .id)
    }

    /// Starts a server PoC and waits until it is ready: it prints the line
    /// [`PEER_READY`], or a probe finds a socket of it listening on `port`
    /// (TCP) or bound to it (UDP). Returns `false` at the readiness timeout.
    async fn start_and_wait_ready(
        &self,
        id: &str,
        image: &RunImage,
        port: u16,
        limits: &RunLimits,
    ) -> Result<bool, SandboxError> {
        let attach = AttachContainerOptionsBuilder::new()
            .stream(true)
            .stdout(true)
            .stderr(false)
            .stdin(false)
            .logs(false)
            .build();
        let mut output = self
            .docker
            .attach_container(id, Some(attach))
            .await
            .map_err(backend_error("attaching to the network PoC"))?
            .output;
        self.docker
            .start_container(id, None)
            .await
            .map_err(backend_error("starting the network PoC"))?;
        let deadline = tokio::time::Instant::now()
            + PEER_READY_TIMEOUT.min(Duration::from_secs(limits.wall_seconds));
        let line = async {
            let mut seen: Vec<u8> = Vec::new();
            while let Some(Ok(chunk)) = output.next().await {
                seen.extend_from_slice(&chunk.into_bytes());
                if seen
                    .split(|&b| b == b'\n')
                    .any(|line| line.strip_suffix(b"\r").unwrap_or(line) == PEER_READY.as_bytes())
                {
                    return true;
                }
                if seen.len() > PEER_READY_MAX_BYTES {
                    let keep = seen.len() - PEER_READY.len() - 2;
                    seen.drain(..keep);
                }
            }
            false
        };
        tokio::pin!(line);
        let mut line_done = false;
        // Probes run outside `select!`, so none is ever cancelled half-way
        // and leaves a container behind.
        loop {
            let next = (tokio::time::Instant::now() + PROBE_INTERVAL).min(deadline);
            tokio::select! {
                found = &mut line, if !line_done => {
                    if found {
                        return Ok(true);
                    }
                    line_done = true;
                }
                () = tokio::time::sleep_until(next) => {}
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(false);
            }
            let wall = (deadline - now).as_secs().clamp(1, PROBE_WALL_SECONDS);
            match self.peer_listens(id, image, port, limits, wall).await {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(e) => {
                    tracing::debug!(error = %e, "a readiness probe of the network PoC failed")
                }
            }
        }
    }

    /// One readiness probe: a run container from the target's image, with
    /// the same hardening and limits (and at most `wall_seconds`), that
    /// joins the server PoC's network namespace and prints its socket
    /// tables. It shares only loopback with the PoC and never connects, so
    /// a server that accepts a single client still gets the target first.
    async fn peer_listens(
        &self,
        owner: &str,
        image: &RunImage,
        port: u16,
        limits: &RunLimits,
        wall_seconds: u64,
    ) -> Result<bool, SandboxError> {
        let exec = ExecSpec::new(
            vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                SOCKET_TABLES.to_owned(),
            ],
            None,
        )?;
        let limits = RunLimits {
            wall_seconds,
            ..*limits
        };
        let code = sanitizer_exit_code()?;
        let mut body = run_container_body(image, &exec, &limits, code)?;
        body.labels = Some(HashMap::from([(LABEL_KIND.to_owned(), "probe".to_owned())]));
        join_namespace(&mut body, owner);
        let probe = self.create_run_container(body, image).await?;
        let record = self.run_created(&probe, &exec, &limits, code).await;
        self.remove(&probe).await;
        Ok(crate::sockets::ready_on(&record?.stderr_tail, port))
    }

    pub(crate) async fn remove(&self, id: &str) {
        let options = RemoveContainerOptionsBuilder::new()
            .force(true)
            .v(true)
            .build();
        if let Err(e) = self.docker.remove_container(id, Some(options)).await {
            tracing::warn!(container = id, error = %e, "could not remove a container");
        }
    }

    /// Creates a stopped container from the build image, copies the PoC into
    /// it and commits the result. The container is never started.
    async fn commit_run_image(
        &self,
        build: &BuiltImage,
        poc: &PocBundle,
        tag: &str,
    ) -> Result<ImageDigest, SandboxError> {
        let body = ContainerCreateBody {
            image: Some(build.digest.as_str().to_owned()),
            network_disabled: Some(true),
            labels: Some(HashMap::from([(
                LABEL_KIND.to_owned(),
                "inject".to_owned(),
            )])),
            host_config: Some(HostConfig {
                network_mode: Some("none".to_owned()),
                log_config: Some(HostConfigLogConfig {
                    typ: Some("none".to_owned()),
                    config: None,
                }),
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
            .map_err(|e| match e {
                BollardError::DockerResponseServerError {
                    status_code: 404, ..
                } => SandboxError::ImageNotFound(build.digest.to_string()),
                e => backend_error("creating the container that injects the PoC")(e),
            })?;
        let result = async {
            let archive = poc_archive(poc)?;
            let upload = UploadToContainerOptionsBuilder::new().path("/").build();
            self.docker
                .upload_to_container(
                    &created.id,
                    Some(upload),
                    bollard::body_full(archive.into()),
                )
                .await
                .map_err(backend_error("copying the PoC into the image"))?;
            let changes = format!(
                "LABEL {LABEL_KIND}=run dev.probative.build={} dev.probative.poc-sha256={}",
                build.digest,
                poc.sha256.as_str()
            );
            let commit = CommitContainerOptionsBuilder::new()
                .container(&created.id)
                .repo(RUN_IMAGE_REPO)
                .tag(tag)
                .changes(&changes)
                .pause(false)
                .build();
            // Committing on top of a large build image can take longer than
            // the client's per-request timeout.
            let id = self
                .docker
                .clone()
                .with_timeout(RUN_IMAGE_COMMIT_TIMEOUT)
                .commit_container(commit, ContainerConfig::default())
                .await
                .map_err(backend_error("committing the run image"))?;
            ImageDigest::new(id.id)
        }
        .await;
        self.remove(&created.id).await;
        result
    }

    /// Runs a created container to completion or to its time limit.
    async fn run_created(
        &self,
        id: &str,
        exec: &ExecSpec,
        limits: &RunLimits,
        exit_code: u8,
    ) -> Result<RunRecord, SandboxError> {
        let attach = AttachContainerOptionsBuilder::new()
            .stream(true)
            .stdout(true)
            .stderr(true)
            .stdin(exec.stdin().is_some())
            .logs(false)
            .build();
        let attached = self
            .docker
            .attach_container(id, Some(attach))
            .await
            .map_err(backend_error("attaching to the run container"))?;
        let mut output = attached.output;
        let mut input = attached.input;
        // The PoC goes to the standard input, which is then closed. It is
        // written inside the loop below, so a program that never reads it
        // cannot hold the run past its time limit.
        let stdin = async {
            if let Some(bytes) = exec.stdin() {
                if let Err(e) = input.write_all(bytes).await {
                    tracing::debug!(error = %e, "the run closed its standard input early");
                }
                let _ = input.shutdown().await;
            }
        };
        tokio::pin!(stdin);
        let mut stdin_done = exec.stdin().is_none();
        self.docker
            .start_container(id, None)
            .await
            .map_err(backend_error("starting the run container"))?;
        let started = Instant::now();
        let deadline = tokio::time::sleep(Duration::from_secs(limits.wall_seconds));
        tokio::pin!(deadline);

        let limit = usize::try_from(limits.output_bytes).unwrap_or(usize::MAX);
        let mut stderr = TailBuffer::new(limit);
        let mut stdout_bytes: u64 = 0;
        let mut wait = self.docker.wait_container(id, None);
        let (mut output_done, mut exited, mut timed_out) = (false, false, false);

        while !(output_done && exited) {
            tokio::select! {
                () = &mut stdin, if !stdin_done => stdin_done = true,
                item = output.next(), if !output_done => match item {
                    Some(Ok(bollard::container::LogOutput::StdErr { message })) => stderr.push(&message),
                    Some(Ok(bollard::container::LogOutput::StdOut { message })) => {
                        stdout_bytes = stdout_bytes.saturating_add(message.len() as u64);
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        tracing::debug!(error = %e, "the output stream of a run ended with an error");
                        output_done = true;
                    }
                    None => output_done = true,
                },
                status = wait.next(), if !exited => {
                    match status {
                        Some(Ok(_)) | None
                        | Some(Err(BollardError::DockerContainerWaitError { .. })) => {}
                        Some(Err(e)) => return Err(backend_error("waiting for the run container")(e)),
                    }
                    exited = true;
                },
                () = &mut deadline, if !timed_out => {
                    timed_out = true;
                    let kill = KillContainerOptionsBuilder::new().signal("SIGKILL").build();
                    if let Err(e) = self.docker.kill_container(id, Some(kill)).await {
                        tracing::debug!(error = %e, "killing a timed-out run container failed");
                    }
                    // Give the daemon a bounded time to report the exit.
                    if tokio::time::timeout(KILL_GRACE, wait.next()).await.is_err() {
                        return Err(SandboxError::Invalid(
                            "the run container did not stop after SIGKILL".to_owned(),
                        ));
                    }
                    exited = true;
                    output_done = true;
                },
            }
        }
        let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let state = self
            .docker
            .inspect_container(id, None)
            .await
            .map_err(backend_error("inspecting the run container"))?
            .state
            .unwrap_or_default();
        let (stderr_tail, stderr_truncated) = stderr.finish();
        Ok(RunRecord {
            exit_code: state.exit_code,
            wall_ms,
            oom_killed: state.oom_killed.unwrap_or(false),
            timed_out,
            stderr_tail,
            stderr_truncated,
            stdout_bytes,
            sanitizer_exit_code: exit_code,
        })
    }
}

#[async_trait::async_trait]
impl SandboxBackend for DockerBackend {
    async fn ensure_build_image(
        &self,
        plan: &BuildPlan,
        limits: &BuildLimits,
    ) -> Result<BuiltImage, SandboxError> {
        match plan {
            BuildPlan::Prebuilt { image } => self.pull_pinned(image).await,
            BuildPlan::Steps(plan) => self.build_steps(plan, limits).await,
        }
    }

    async fn fetch_tree(
        &self,
        tool: &PinnedImage,
        repo: &RepoUrl,
        commit: &GitSha,
        reachable_only: bool,
        dir: &str,
        limits: &BuildLimits,
    ) -> Result<Vec<TreeFile>, SandboxError> {
        self.fetch_tree_files(tool, repo, commit, reachable_only, dir, limits)
            .await
    }

    async fn compile_harness(
        &self,
        build: &BuiltImage,
        harness: &HarnessPlan,
        limits: &BuildLimits,
    ) -> Result<BuiltImage, SandboxError> {
        self.compile_harness_image(build, harness, limits).await
    }

    async fn make_run_image(
        &self,
        build: &BuiltImage,
        poc: &PocBundle,
    ) -> Result<RunImage, SandboxError> {
        let tag = run_image_tag(&build.digest, &poc.sha256);
        let reference = format!("{RUN_IMAGE_REPO}:{tag}");
        let digest = match self.image_id(&reference).await? {
            Some(existing) => existing,
            None => self.commit_run_image(build, poc, &tag).await?,
        };
        Ok(RunImage {
            digest,
            build: build.digest.clone(),
            poc_sha256: poc.sha256.clone(),
            poc_path: format!("{POC_DIR}/{}", poc.file_name),
        })
    }

    async fn run_pair(
        &self,
        image: &RunImage,
        exec: &ExecSpec,
        peer: &PeerSpec,
        limits: &RunLimits,
    ) -> Result<RunRecord, SandboxError> {
        let target_code = sanitizer_exit_code()?;
        let mut target_body = run_container_body(image, exec, limits, target_code)?;
        let mut peer_body =
            run_container_body(&peer.image, &peer.exec, limits, sanitizer_exit_code()?)?;
        peer_body.labels = Some(HashMap::from([(LABEL_KIND.to_owned(), "peer".to_owned())]));
        // The peer's output is never read, except a server's readiness line.
        peer_body.attach_stdout = Some(peer.server);
        peer_body.attach_stderr = Some(false);
        peer_body.attach_stdin = Some(false);
        peer_body.open_stdin = Some(false);
        peer_body.stdin_once = Some(false);
        let started = Instant::now();

        if peer.server {
            // The server PoC owns the network namespace (loopback only) and
            // the target joins it once the PoC is listening.
            let peer_id = self.create_run_container(peer_body, &peer.image).await?;
            let result = async {
                if !self
                    .start_and_wait_ready(&peer_id, image, peer.port, limits)
                    .await?
                {
                    tracing::info!("the network PoC was not ready in time");
                    return Ok(RunRecord {
                        exit_code: None,
                        wall_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        oom_killed: false,
                        timed_out: true,
                        stderr_tail: Vec::new(),
                        stderr_truncated: false,
                        stdout_bytes: 0,
                        sanitizer_exit_code: target_code,
                    });
                }
                join_namespace(&mut target_body, &peer_id);
                let target_id = self.create_run_container(target_body, image).await?;
                let record = self
                    .run_created(&target_id, exec, limits, target_code)
                    .await;
                self.remove(&target_id).await;
                record
            }
            .await;
            self.remove(&peer_id).await;
            return result;
        }

        // A client PoC joins the target's namespace once the target runs.
        let target_id = self.create_run_container(target_body, image).await?;
        join_namespace(&mut peer_body, &target_id);
        let peer_id = match self.create_run_container(peer_body, &peer.image).await {
            Ok(id) => id,
            Err(e) => {
                self.remove(&target_id).await;
                return Err(e);
            }
        };
        let start_peer = async {
            for _ in 0..PEER_START_ATTEMPTS {
                tokio::time::sleep(PEER_START_INTERVAL).await;
                let running = self
                    .docker
                    .inspect_container(&target_id, None)
                    .await
                    .ok()
                    .and_then(|c| c.state)
                    .and_then(|s| s.running)
                    .unwrap_or(false);
                if running {
                    if let Err(e) = self.docker.start_container(&peer_id, None).await {
                        tracing::debug!(error = %e, "the network PoC did not start");
                    }
                    return;
                }
            }
        };
        let (record, ()) = tokio::join!(
            self.run_created(&target_id, exec, limits, target_code),
            start_peer
        );
        self.remove(&peer_id).await;
        self.remove(&target_id).await;
        record
    }

    async fn remove_image(&self, digest: &ImageDigest) -> Result<(), SandboxError> {
        let options = bollard::query_parameters::RemoveImageOptionsBuilder::new()
            .force(true)
            .build();
        match self
            .docker
            .remove_image(digest.as_str(), Some(options), None)
            .await
        {
            Ok(_)
            | Err(BollardError::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(()),
            Err(e) => Err(backend_error("removing an image")(e)),
        }
    }

    async fn run(
        &self,
        image: &RunImage,
        exec: &ExecSpec,
        limits: &RunLimits,
    ) -> Result<RunRecord, SandboxError> {
        let exit_code = sanitizer_exit_code()?;
        let body = run_container_body(image, exec, limits, exit_code)?;
        let options = CreateContainerOptionsBuilder::new()
            .platform(PLATFORM)
            .build();
        let created = self
            .docker
            .create_container(Some(options), body)
            .await
            .map_err(|e| match e {
                BollardError::DockerResponseServerError {
                    status_code: 404, ..
                } => SandboxError::ImageNotFound(image.digest.to_string()),
                e => backend_error("creating the run container")(e),
            })?;
        let result = self.run_created(&created.id, exec, limits, exit_code).await;
        self.remove(&created.id).await;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_image() -> RunImage {
        RunImage {
            digest: ImageDigest::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            build: ImageDigest::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
            poc_sha256: Sha256::of(b"poc"),
            poc_path: "/poc/crash".into(),
        }
    }

    #[test]
    fn run_containers_are_hardened() {
        let limits = RunLimits::default();
        let exec = ExecSpec::new(vec!["/out/fuzzer".into(), "/poc/crash".into()], None).unwrap();
        let body = run_container_body(&run_image(), &exec, &limits, 101).unwrap();
        assert_eq!(body.user.as_deref(), Some("65534:65534"));
        assert_eq!(body.network_disabled, Some(true));
        assert_eq!(body.tty, Some(false));
        assert_eq!(body.open_stdin, Some(false));
        assert_eq!(body.entrypoint, Some(vec!["/out/fuzzer".to_owned()]));
        assert_eq!(body.cmd, Some(vec!["/poc/crash".to_owned()]));
        assert_eq!(body.env, Some(exec.environment(101)));

        let host = body.host_config.unwrap();
        assert_eq!(host.network_mode.as_deref(), Some("none"));
        assert_eq!(host.readonly_rootfs, Some(true));
        assert_eq!(
            host.tmpfs.unwrap().get("/tmp").map(String::as_str),
            Some("rw,nosuid,nodev,size=64m")
        );
        assert_eq!(host.cap_drop, Some(vec!["ALL".to_owned()]));
        assert_eq!(host.cap_add, None);
        assert_eq!(
            host.security_opt,
            Some(vec!["no-new-privileges".to_owned()])
        );
        assert_eq!(host.memory, Some(2048 * MIB));
        assert_eq!(host.memory_swap, host.memory);
        assert_eq!(host.nano_cpus, Some(1_000_000_000));
        assert_eq!(host.pids_limit, Some(256));
        assert_eq!(host.privileged, Some(false));
        assert_eq!(host.publish_all_ports, Some(false));
        assert_eq!(host.binds, None);
        assert_eq!(host.devices, None);
        assert_eq!(host.port_bindings, None);
        assert_eq!(host.log_config.unwrap().typ.as_deref(), Some("none"));
        let ulimits: Vec<_> = host
            .ulimits
            .unwrap()
            .into_iter()
            .map(|u| (u.name.unwrap(), u.soft.unwrap(), u.hard.unwrap()))
            .collect();
        assert_eq!(
            ulimits,
            [
                ("core".to_owned(), 0, 0),
                ("nofile".to_owned(), 1024, 1024),
                ("cpu".to_owned(), 60, 60),
            ]
        );
    }

    #[test]
    fn run_image_tags_depend_on_the_build_and_the_poc() {
        let build = ImageDigest::new(format!("sha256:{}", "b".repeat(64))).unwrap();
        let other = ImageDigest::new(format!("sha256:{}", "c".repeat(64))).unwrap();
        let poc = Sha256::of(b"poc");
        let tag = run_image_tag(&build, &poc);
        assert_eq!(tag.len(), 64);
        assert_eq!(tag, run_image_tag(&build, &poc));
        assert_ne!(tag, run_image_tag(&other, &poc));
        assert_ne!(tag, run_image_tag(&build, &Sha256::of(b"other")));
    }

    #[test]
    fn the_poc_archive_is_read_only_and_owned_by_root() {
        let poc = PocBundle {
            file_name: "crash".into(),
            bytes: b"bytes".to_vec(),
            sha256: Sha256::of(b"bytes"),
        };
        let archive = poc_archive(&poc).unwrap();
        let mut reader = tar::Archive::new(archive.as_slice());
        let entries: Vec<_> = reader
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let h = e.header();
                (
                    e.path().unwrap().to_string_lossy().into_owned(),
                    h.mode().unwrap(),
                    h.uid().unwrap(),
                    h.size().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            entries,
            [
                ("poc/".to_owned(), 0o555, 0, 0),
                ("poc/crash".to_owned(), 0o444, 0, 5),
            ]
        );
        for bad in ["", ".", "..", "a/b", "a\\b"] {
            let poc = PocBundle {
                file_name: bad.into(),
                ..poc.clone()
            };
            assert!(poc_archive(&poc).is_err(), "{bad:?}");
        }
    }
}
