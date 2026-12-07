//! The backend-neutral sandbox interface.
//!
//! Nothing here mentions Docker: images are identified by their OCI digest,
//! and executions and limits are described in Probative's own types, so a
//! microVM backend can implement the same trait (ADR-001).

use probative_core::config::{BuildLimits, RunLimits};
use probative_core::{GitSha, PinnedImage, PocBundle, RepoUrl, Sha256};

use crate::RunRecord;
use crate::plan::{StepsPlan, TreeFile};

/// Directory of the PoC inside every run image.
pub const POC_DIR: &str = "/poc";
/// Maximum number of arguments of an execution.
pub const MAX_ARGS: usize = 64;
/// Maximum length of one argument, in bytes.
pub const MAX_ARG_BYTES: usize = 4096;

/// `ASAN_OPTIONS` for every run (section 8.1 of the design), followed by
/// `:exitcode=<N>` with the run's [sanitizer exit code](sanitizer_exit_code).
///
/// `detect_stack_use_after_return=1:max_uar_stack_size_log=16`, as OSS-Fuzz
/// runs its ASan builds: they are compiled in the runtime mode of
/// use-after-return detection, which only puts locals on ASan's fake stack
/// when the option is set. Without it, stack-use-after-return is never
/// reported, and bugs that only show on the fake stack, such as reads of
/// stale locals, do not reproduce.
///
/// `allocator_may_return_null=1`, as OSS-Fuzz runs every build: an
/// allocation the allocator cannot satisfy returns null instead of ending
/// the run with an out-of-memory report. Inputs that make a program ask for
/// a huge buffer often reach the memory error they were reported for only
/// after such a failed allocation. C++ `operator new`, which cannot return
/// null, still reports; the oracle counts that report as running out of
/// memory, never as a finding.
pub const ASAN_OPTIONS: &str = "abort_on_error=0:symbolize=1:detect_leaks=0:handle_abort=1:\
detect_stack_use_after_return=1:max_uar_stack_size_log=16:allocator_may_return_null=1";
/// `UBSAN_OPTIONS` for every run, followed by `:exitcode=<N>`.
///
/// `silence_unsigned_overflow=1`, as OSS-Fuzz runs its UBSan builds: unsigned
/// wraparound is defined behavior, and builds that check it for fuzzing
/// signal report it as recoverable. Without the option such a report, often
/// emitted at startup whatever the input, would be the run's first report.
pub const UBSAN_OPTIONS: &str = "print_stacktrace=1:halt_on_error=1:silence_unsigned_overflow=1";
/// The exit codes a run's sanitizer runtime may be told to use: above the
/// conventional codes (`sysexits.h` ends at 78, libFuzzer uses 70 and 77)
/// and below the shell's 126, 127 and the signal codes from 128.
pub const SANITIZER_EXIT_CODES: std::ops::RangeInclusive<u8> = 80..=125;

/// Picks a fresh, secret exit code for one run's sanitizer runtime.
///
/// A sanitizer report only counts if the process exits with this code
/// (threat T12, question Q1). The PoC is fixed before the code is chosen, so
/// a program that merely echoes its input cannot know it. Code that runs
/// inside the process, such as a `harness` PoC, can read its own environment:
/// those PoCs have weaker guarantees, which the threat model documents.
pub fn sanitizer_exit_code() -> Result<u8, SandboxError> {
    probative_core::random::random_in(SANITIZER_EXIT_CODES).map_err(|e| SandboxError::Backend {
        context: "reading random bytes for the sanitizer exit code",
        source: Box::new(e),
    })
}

/// Why a sandbox operation failed. Never turned into a verdict: a tool error
/// is reported as such.
#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    /// The execution or image description is invalid.
    #[error("invalid execution: {0}")]
    Invalid(String),
    /// The image does not exist in the backend.
    #[error("image {0} not found")]
    ImageNotFound(String),
    /// The build failed: the project image, the checkout or the compile
    /// step did not succeed, or the build ran out of time. Unlike the other
    /// errors, this is an outcome of the verification (`inconclusive`,
    /// `build_failed`), not a failure of Probative.
    #[error("build failed while {stage}: {detail}")]
    BuildFailed {
        /// What the build was doing.
        stage: String,
        /// What went wrong.
        detail: String,
        /// Whether the build ran out of time.
        timed_out: bool,
        /// The end of the failing command's output.
        log_tail: Vec<u8>,
    },
    /// The commit is not reachable from any branch or tag of its repository
    /// and the operator did not list it in `[allowlist] commits`. A policy
    /// refusal: nothing from the repository was built.
    #[error(
        "commit {commit} is not on any branch or tag of {repo_url}; if you reviewed it, add it to [allowlist] commits"
    )]
    CommitNotReachable {
        /// The repository.
        repo_url: String,
        /// The commit.
        commit: String,
    },
    /// The build image has no checkout of the manifest's repository.
    #[error("{0}")]
    SourceNotFound(String),
    /// The backend failed.
    #[error("{context}: {source}")]
    Backend {
        /// What Probative was doing.
        context: &'static str,
        /// The backend's error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

/// An OCI image digest: `sha256:` followed by 64 lowercase hex characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ImageDigest(String);

impl ImageDigest {
    /// Validates a digest.
    pub fn new(value: impl Into<String>) -> Result<Self, SandboxError> {
        let value = value.into();
        let valid = value.strip_prefix("sha256:").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if valid {
            Ok(Self(value))
        } else {
            Err(SandboxError::Invalid(format!(
                "{:?} is not an image digest (sha256:<64 hex characters>)",
                value.chars().take(80).collect::<String>()
            )))
        }
    }

    /// The digest as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ImageDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// How to obtain a build image.
///
/// Recipes that compile the project from source add their own variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildPlan {
    /// An image that already contains the instrumented project, such as an
    /// ARVO image. It is fetched by digest and nothing in it runs.
    Prebuilt {
        /// The image, pinned by digest.
        image: PinnedImage,
    },
    /// A build from source, in the isolated build zone.
    Steps(Box<StepsPlan>),
}

/// Directory of a harness PoC's source in the container that compiles it.
pub const HARNESS_SOURCE_DIR: &str = "/probative-harness";
/// The compiled harness in its image.
pub const HARNESS_BINARY: &str = "/out/probative-harness";

/// How to compile a `harness` PoC: reporter-written code, so it is compiled
/// in its own container from the build image, without network and without
/// capabilities, never in the project's build (section 8.5).
#[derive(Clone, PartialEq, Eq)]
pub struct HarnessPlan {
    /// The source file name, without directories (`poc.c`).
    pub source_name: String,
    /// The source.
    pub source: Vec<u8>,
    /// The compiler command in exec form, which reads the source from
    /// [`HARNESS_SOURCE_DIR`] and writes [`HARNESS_BINARY`].
    pub argv: Vec<String>,
}

impl std::fmt::Debug for HarnessPlan {
    /// Shows the size of the source, never its contents (the PoC).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HarnessPlan")
            .field("source_name", &self.source_name)
            .field("source_len", &self.source.len())
            .field("argv", &self.argv)
            .finish()
    }
}

/// The line a server PoC may print on its standard output when it is ready.
/// A server is also ready once it listens on the port (see [`PeerSpec`]).
pub const PEER_READY: &str = "PROBATIVE-READY";
/// The variable that holds the loopback port of a network PoC.
pub const PORT_VARIABLE: &str = "PROBATIVE_PORT";

/// The PoC side of a network run (section 8.5): a second container that
/// shares only the target's loopback interface.
#[derive(Debug, Clone)]
pub struct PeerSpec {
    /// The image the PoC runs in.
    pub image: RunImage,
    /// How it runs, with [`PORT_VARIABLE`] set.
    pub exec: ExecSpec,
    /// Whether the PoC is a server: it starts first, and the target starts
    /// once the PoC prints [`PEER_READY`] on its standard output or has a
    /// TCP socket listening on [`PeerSpec::port`] or a UDP socket bound to
    /// it. Otherwise the target starts first and the PoC connects to it.
    pub server: bool,
    /// The loopback port of the run.
    pub port: u16,
}

/// A build image: the instrumented project, before the PoC is added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltImage {
    /// The image digest.
    pub digest: ImageDigest,
    /// Where the project's source was when it was built, such as
    /// `/src/libxml2`: from `/out/probative-build.json` for builds from
    /// source, and `None` for prebuilt images, whose recipe knows it (the
    /// ARVO table). The oracle uses it to tell project frames from dependency
    /// frames.
    pub repo_dir: Option<String>,
}

/// A run image: a build image plus the PoC under [`POC_DIR`], read-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunImage {
    /// The run image digest, recorded in the verdict as `run_image_digest`.
    pub digest: ImageDigest,
    /// The build image it derives from.
    pub build: ImageDigest,
    /// SHA-256 of the PoC it contains.
    pub poc_sha256: Sha256,
    /// Absolute path of the PoC inside the image.
    pub poc_path: String,
}

/// One execution inside a run image. There is no shell and no environment
/// from the host: the backend sets only the sanitizer variables.
#[derive(Clone, PartialEq, Eq)]
pub struct ExecSpec {
    /// The program and its arguments, run directly (exec form).
    argv: Vec<String>,
    /// Absolute path of `llvm-symbolizer` in the image, if known.
    symbolizer: Option<String>,
    /// Bytes written to the program's standard input, which is then closed.
    /// Without them, the program has no standard input.
    stdin: Option<Vec<u8>>,
    /// Extra variables set by Probative itself, only `PROBATIVE_*` names
    /// (the loopback port of a network PoC).
    env: Vec<(String, String)>,
}

impl std::fmt::Debug for ExecSpec {
    /// Shows the size of the standard input, never its bytes (the PoC).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecSpec")
            .field("argv", &self.argv)
            .field("symbolizer", &self.symbolizer)
            .field("stdin_len", &self.stdin.as_ref().map(Vec::len))
            .field("env", &self.env)
            .finish()
    }
}

impl ExecSpec {
    /// Validates an execution: 1 to [`MAX_ARGS`] arguments of at most
    /// [`MAX_ARG_BYTES`] bytes, without NUL bytes, and an absolute
    /// symbolizer path.
    pub fn new(argv: Vec<String>, symbolizer: Option<String>) -> Result<Self, SandboxError> {
        let invalid = |reason: &str| Err(SandboxError::Invalid(reason.to_owned()));
        if argv.is_empty() {
            return invalid("argv must not be empty");
        }
        if argv.len() > MAX_ARGS {
            return invalid("argv has too many elements");
        }
        if argv
            .iter()
            .any(|arg| arg.len() > MAX_ARG_BYTES || arg.contains('\0'))
        {
            return invalid("argv elements must be short and must not contain NUL bytes");
        }
        if argv[0].is_empty() {
            return invalid("the program must not be empty");
        }
        if let Some(path) = &symbolizer
            && (!path.starts_with('/') || path.contains('\0') || path.len() > MAX_ARG_BYTES)
        {
            return invalid("the symbolizer path must be absolute");
        }
        Ok(Self {
            argv,
            symbolizer,
            stdin: None,
            env: Vec::new(),
        })
    }

    /// The same execution with the variable `name` set to `value`. Only
    /// names that start with `PROBATIVE_` are accepted: the run environment
    /// is otherwise fixed.
    pub fn with_env(mut self, name: &str, value: &str) -> Result<Self, SandboxError> {
        let valid_name = name.starts_with("PROBATIVE_")
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if !valid_name || value.contains('\0') || value.len() > MAX_ARG_BYTES {
            return Err(SandboxError::Invalid(format!(
                "{name:?} is not a variable Probative sets"
            )));
        }
        self.env.retain(|(n, _)| n != name);
        self.env.push((name.to_owned(), value.to_owned()));
        Ok(self)
    }

    /// The same execution, with `bytes` on its standard input.
    pub fn with_stdin(mut self, bytes: Vec<u8>) -> Self {
        self.stdin = Some(bytes);
        self
    }

    /// The bytes for the standard input, if any.
    pub fn stdin(&self) -> Option<&[u8]> {
        self.stdin.as_deref()
    }

    /// The program and its arguments.
    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    /// The symbolizer path, if any.
    pub fn symbolizer(&self) -> Option<&str> {
        self.symbolizer.as_deref()
    }

    /// The complete environment of the run: the sanitizer options, with
    /// the run's secret `exit_code`, and, if known, the symbolizer. Nothing
    /// else, and nothing from the host.
    pub fn environment(&self, exit_code: u8) -> Vec<String> {
        let mut env = vec![
            format!("ASAN_OPTIONS={ASAN_OPTIONS}:exitcode={exit_code}"),
            format!("UBSAN_OPTIONS={UBSAN_OPTIONS}:exitcode={exit_code}"),
        ];
        if let Some(path) = &self.symbolizer {
            env.push(format!("ASAN_SYMBOLIZER_PATH={path}"));
        }
        env.extend(self.env.iter().map(|(n, v)| format!("{n}={v}")));
        env
    }
}

/// Where PoCs run. Implemented by the Docker backend and, later, a microVM
/// backend.
///
/// Running network PoCs is added to this trait with the network PoC task.
#[async_trait::async_trait]
pub trait SandboxBackend: Send + Sync {
    /// Fetches the files under `dir` of `repo` at `commit`, with the git of
    /// the `tool` image, in the build zone. Nothing from the repository runs.
    /// Used to read trusted configuration such as an OSS-Fuzz project.
    ///
    /// With `reachable_only`, the commit is refused with
    /// [`SandboxError::CommitNotReachable`] unless a branch or tag of `repo`
    /// contains it, checked before anything is checked out; for a commit
    /// that comes from a manifest rather than from the configuration.
    async fn fetch_tree(
        &self,
        tool: &PinnedImage,
        repo: &RepoUrl,
        commit: &GitSha,
        reachable_only: bool,
        dir: &str,
        limits: &BuildLimits,
    ) -> Result<Vec<TreeFile>, SandboxError>;

    /// Makes the build image of `plan` available: from the cache, by
    /// fetching it, or by building it within `limits`. A build from source
    /// first checks that the commit is on a branch or tag of its repository
    /// ([`SandboxError::CommitNotReachable`]).
    async fn ensure_build_image(
        &self,
        plan: &BuildPlan,
        limits: &BuildLimits,
    ) -> Result<BuiltImage, SandboxError>;

    /// Compiles a harness PoC against `build` in an isolated container (no
    /// network, no capabilities, the build limits) and returns the build
    /// image plus [`HARNESS_BINARY`]. A compile error is
    /// [`SandboxError::BuildFailed`].
    async fn compile_harness(
        &self,
        build: &BuiltImage,
        harness: &HarnessPlan,
        limits: &BuildLimits,
    ) -> Result<BuiltImage, SandboxError>;

    /// Derives a run image that contains `poc` under [`POC_DIR`], read-only.
    /// Nothing runs while the image is made.
    async fn make_run_image(
        &self,
        build: &BuiltImage,
        poc: &PocBundle,
    ) -> Result<RunImage, SandboxError>;

    /// Runs a network PoC: `peer` and the target `exec` in two hardened
    /// containers that share only a loopback interface, with separate
    /// process and file system namespaces. Only the target's output is
    /// recorded; the peer's is discarded. A server peer that is not ready in
    /// time (see [`PeerSpec::server`]) gives a run that timed out.
    async fn run_pair(
        &self,
        image: &RunImage,
        exec: &ExecSpec,
        peer: &PeerSpec,
        limits: &RunLimits,
    ) -> Result<RunRecord, SandboxError>;

    /// Removes an image this backend made or pulled, to free space between
    /// evaluation cases. A missing image is not an error.
    async fn remove_image(&self, digest: &ImageDigest) -> Result<(), SandboxError>;

    /// Runs `exec` once in a fresh, hardened sandbox and removes it.
    async fn run(
        &self,
        image: &RunImage,
        exec: &ExecSpec,
        limits: &RunLimits,
    ) -> Result<RunRecord, SandboxError>;
}

/// Keeps the last `limit` bytes of a stream, and counts what it drops.
#[derive(Debug)]
pub(crate) struct TailBuffer {
    limit: usize,
    bytes: std::collections::VecDeque<u8>,
    dropped: bool,
}

impl TailBuffer {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            limit,
            bytes: std::collections::VecDeque::new(),
            dropped: false,
        }
    }

    pub(crate) fn push(&mut self, chunk: &[u8]) {
        let chunk = if chunk.len() > self.limit {
            self.dropped = true;
            &chunk[chunk.len() - self.limit..]
        } else {
            chunk
        };
        let overflow = (self.bytes.len() + chunk.len()).saturating_sub(self.limit);
        if overflow > 0 {
            self.dropped = true;
            self.bytes.drain(..overflow);
        }
        self.bytes.extend(chunk);
    }

    /// The kept bytes, and whether anything was dropped.
    pub(crate) fn finish(self) -> (Vec<u8>, bool) {
        (self.bytes.into(), self.dropped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_digests_are_validated() {
        let hex = "a".repeat(64);
        assert!(ImageDigest::new(format!("sha256:{hex}")).is_ok());
        for bad in [
            hex.clone(),
            format!("sha512:{hex}"),
            format!("sha256:{}", "A".repeat(64)),
            "sha256:abc".to_owned(),
            format!("busybox@sha256:{hex}"),
        ] {
            assert!(ImageDigest::new(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn executions_are_validated() {
        let ok = |argv: &[&str]| ExecSpec::new(argv.iter().map(|&a| a.to_owned()).collect(), None);
        assert!(ok(&["/out/fuzzer", "/poc/crash"]).is_ok());
        assert!(ok(&[]).is_err());
        assert!(ok(&[""]).is_err());
        assert!(ok(&["/bin/x", "a\0b"]).is_err());
        let long = "x".repeat(MAX_ARG_BYTES + 1);
        assert!(ok(&["/bin/x", &long]).is_err());
        let many = vec!["a"; MAX_ARGS + 1];
        assert!(ok(&many).is_err());
        assert!(ExecSpec::new(vec!["/bin/x".into()], Some("llvm-symbolizer".into())).is_err());
    }

    #[test]
    fn standard_input_is_optional_and_never_printed() {
        let exec = ExecSpec::new(vec!["/out/bin/x".into()], None).unwrap();
        assert_eq!(exec.stdin(), None);
        let exec = exec.with_stdin(b"secret poc bytes".to_vec());
        assert_eq!(exec.stdin(), Some(&b"secret poc bytes"[..]));
        let debug = format!("{exec:?}");
        assert!(
            !debug.contains("secret") && debug.contains("stdin_len: Some(16)"),
            "{debug}"
        );
    }

    #[test]
    fn only_probative_variables_can_be_added() {
        let exec = ExecSpec::new(vec!["/out/bin/x".into()], None)
            .unwrap()
            .with_env("PROBATIVE_PORT", "40123")
            .unwrap()
            .with_env("PROBATIVE_PORT", "40124")
            .unwrap();
        assert_eq!(exec.environment(90).last().unwrap(), "PROBATIVE_PORT=40124");
        assert_eq!(exec.environment(90).len(), 3);
        for name in [
            "LD_PRELOAD",
            "PATH",
            "probative_port",
            "PROBATIVE-PORT",
            "ASAN_OPTIONS",
        ] {
            let base = ExecSpec::new(vec!["/out/bin/x".into()], None).unwrap();
            assert!(base.with_env(name, "1").is_err(), "{name}");
        }
    }

    #[test]
    fn the_environment_holds_only_sanitizer_settings() {
        let exec = ExecSpec::new(
            vec!["/out/fuzzer".into()],
            Some("/usr/local/bin/llvm-symbolizer".into()),
        )
        .unwrap();
        assert_eq!(
            exec.environment(97),
            [
                "ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:handle_abort=1:\
detect_stack_use_after_return=1:max_uar_stack_size_log=16:allocator_may_return_null=1:exitcode=97",
                "UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1:silence_unsigned_overflow=1:exitcode=97",
                "ASAN_SYMBOLIZER_PATH=/usr/local/bin/llvm-symbolizer",
            ]
        );
        let plain = ExecSpec::new(vec!["/out/fuzzer".into()], None).unwrap();
        assert_eq!(plain.environment(80).len(), 2);
    }

    #[test]
    fn sanitizer_exit_codes_are_fresh_and_in_range() {
        let codes: std::collections::BTreeSet<u8> =
            (0..200).map(|_| sanitizer_exit_code().unwrap()).collect();
        assert!(codes.iter().all(|c| SANITIZER_EXIT_CODES.contains(c)));
        assert!(codes.len() > 10, "{codes:?}");
    }

    #[test]
    fn the_tail_buffer_keeps_the_end() {
        let mut tail = TailBuffer::new(5);
        tail.push(b"abc");
        tail.push(b"de");
        assert_eq!(tail.finish(), (b"abcde".to_vec(), false));

        let mut tail = TailBuffer::new(5);
        tail.push(b"abc");
        tail.push(b"defg");
        assert_eq!(tail.finish(), (b"cdefg".to_vec(), true));

        let mut tail = TailBuffer::new(3);
        tail.push(b"0123456789");
        assert_eq!(tail.finish(), (b"789".to_vec(), true));
    }

    /// A backend with no container runtime at all: the trait must be usable
    /// without anything from Docker.
    struct FakeBackend {
        record: RunRecord,
    }

    #[async_trait::async_trait]
    impl SandboxBackend for FakeBackend {
        async fn fetch_tree(
            &self,
            _tool: &PinnedImage,
            _repo: &RepoUrl,
            _commit: &GitSha,
            _reachable_only: bool,
            _dir: &str,
            _limits: &BuildLimits,
        ) -> Result<Vec<TreeFile>, SandboxError> {
            Ok(Vec::new())
        }

        async fn ensure_build_image(
            &self,
            plan: &BuildPlan,
            _limits: &BuildLimits,
        ) -> Result<BuiltImage, SandboxError> {
            match plan {
                BuildPlan::Prebuilt { image } => Ok(BuiltImage {
                    digest: ImageDigest::new(image.digest())?,
                    repo_dir: None,
                }),
                BuildPlan::Steps(plan) => Ok(BuiltImage {
                    digest: ImageDigest::new(format!("sha256:{}", plan.cache_key))?,
                    repo_dir: Some("/src/example".to_owned()),
                }),
            }
        }

        async fn compile_harness(
            &self,
            build: &BuiltImage,
            _harness: &HarnessPlan,
            _limits: &BuildLimits,
        ) -> Result<BuiltImage, SandboxError> {
            Ok(build.clone())
        }

        async fn make_run_image(
            &self,
            build: &BuiltImage,
            poc: &PocBundle,
        ) -> Result<RunImage, SandboxError> {
            Ok(RunImage {
                digest: ImageDigest::new(format!("sha256:{}", poc.sha256.as_str()))?,
                build: build.digest.clone(),
                poc_sha256: poc.sha256.clone(),
                poc_path: format!("{POC_DIR}/{}", poc.file_name),
            })
        }

        async fn remove_image(&self, _digest: &ImageDigest) -> Result<(), SandboxError> {
            Ok(())
        }

        async fn run_pair(
            &self,
            _image: &RunImage,
            _exec: &ExecSpec,
            _peer: &PeerSpec,
            _limits: &RunLimits,
        ) -> Result<RunRecord, SandboxError> {
            Ok(self.record.clone())
        }

        async fn run(
            &self,
            _image: &RunImage,
            _exec: &ExecSpec,
            _limits: &RunLimits,
        ) -> Result<RunRecord, SandboxError> {
            Ok(self.record.clone())
        }
    }

    #[tokio::test]
    async fn a_fake_backend_implements_the_trait() {
        let backend: Box<dyn SandboxBackend> = Box::new(FakeBackend {
            record: RunRecord {
                exit_code: Some(1),
                wall_ms: 5,
                oom_killed: false,
                timed_out: false,
                stderr_tail: b"==1==ERROR: AddressSanitizer".to_vec(),
                stderr_truncated: false,
                stdout_bytes: 0,
                sanitizer_exit_code: 90,
            },
        });
        let pinned = PinnedImage::new(format!("example/arvo@sha256:{}", "b".repeat(64))).unwrap();
        let build = backend
            .ensure_build_image(
                &BuildPlan::Prebuilt { image: pinned },
                &BuildLimits::default(),
            )
            .await
            .unwrap();
        assert_eq!(build.digest.as_str(), format!("sha256:{}", "b".repeat(64)));
        let poc = PocBundle {
            file_name: "crash".into(),
            bytes: b"x".to_vec(),
            sha256: Sha256::of(b"x"),
        };
        let image = backend.make_run_image(&build, &poc).await.unwrap();
        assert_eq!(image.poc_path, "/poc/crash");
        let exec = ExecSpec::new(vec!["/out/fuzzer".into(), image.poc_path.clone()], None).unwrap();
        let record = backend
            .run(&image, &exec, &RunLimits::default())
            .await
            .unwrap();
        assert_eq!(record.exit_code, Some(1));
    }
}
