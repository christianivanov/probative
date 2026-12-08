//! The operator's configuration file, `config.toml`.
//!
//! The file is optional: without it, every setting takes its default, and the
//! allowlist is empty, so `verify` refuses every repository until the operator
//! adds one. Unknown keys are errors, because a misspelt security setting must
//! never be ignored silently.
//!
//! The file lives in the platform's configuration directory
//! (`~/.config/probative/config.toml` on Linux,
//! `~/Library/Application Support/probative/config.toml` on macOS), or wherever
//! the `PROBATIVE_CONFIG` environment variable points.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::load::{DEFAULT_MAX_POC_BYTES, LoadPolicy};
use crate::values::{GitSha, PinnedImage, RepoUrl};

/// Environment variable that overrides the path of the configuration file.
pub const CONFIG_ENV: &str = "PROBATIVE_CONFIG";
/// Environment variable that overrides the data directory (the verdict
/// store).
pub const DATA_ENV: &str = "PROBATIVE_DATA";
/// File name of the configuration inside the configuration directory.
pub const CONFIG_FILE_NAME: &str = "config.toml";
/// Maximum size of the configuration file: 1 MiB.
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// The OSS-Fuzz repository used by default.
pub const DEFAULT_OSS_FUZZ_REPO: &str = "https://github.com/google/oss-fuzz";
/// The OSS-Fuzz commit used by default: reviewed on 2026-11-30 (ADR-006).
pub const DEFAULT_OSS_FUZZ_COMMIT: &str = "13df93cc67be7b3e0208a65cd82e1d9a875aee44";
/// The LLM endpoint used by default (Phase 3; the LLM is off by default).
pub const DEFAULT_LLM_ENDPOINT: &str = "http://127.0.0.1:8787";
/// The MCP workspace used by default (Phase 3).
pub const DEFAULT_MCP_WORKSPACE: &str = "~/probative-cases";
/// Directories whose frames are classified as dependencies by default.
pub const DEFAULT_DEPENDENCY_DIRS: [&str; 4] = ["third_party", "vendor", "deps", "external"];

/// Why the configuration could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Neither `PROBATIVE_CONFIG` nor a home directory is available.
    #[error("cannot find a configuration directory; set {CONFIG_ENV} to the configuration file")]
    NoConfigDir,
    /// Neither `PROBATIVE_DATA` nor a home directory is available.
    #[error("cannot find a data directory; set {DATA_ENV} to the directory for verdicts")]
    NoDataDir,
    /// Reading the file failed.
    #[error("cannot read {path}: {source}")]
    Io {
        /// The file that could not be read.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The file is larger than [`MAX_CONFIG_BYTES`].
    #[error("{path} is larger than {MAX_CONFIG_BYTES} bytes")]
    TooLarge {
        /// The file.
        path: PathBuf,
    },
    /// The file is not valid TOML, has an unknown key or a value of the wrong type.
    #[error("invalid configuration: {0}")]
    Toml(#[from] toml::de::Error),
    /// A setting has an invalid value.
    #[error("{field}: {reason}")]
    Invalid {
        /// The setting, for example `limits.run.memory_mb`.
        field: String,
        /// Why the value was rejected.
        reason: String,
    },
    /// An error in a configuration file.
    #[error("{path}: {source}")]
    InFile {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        #[source]
        source: Box<ConfigError>,
    },
}

/// The validated configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Repositories Probative may build (`[allowlist] repos`).
    pub allowlist: Vec<RepoUrl>,
    /// Commits the operator has reviewed and allows even though they are not
    /// reachable from a branch or tag of their repository (`[allowlist]
    /// commits`), such as an embargoed fix. Never taken from a manifest.
    pub allowed_commits: Vec<GitSha>,
    /// The OSS-Fuzz checkout used by the `oss_fuzz` recipe.
    pub oss_fuzz: OssFuzzConfig,
    /// Resource limits.
    pub limits: Limits,
    /// Network PoC settings.
    pub network: NetworkConfig,
    /// The operator's local recipe directory (`[recipes] local_dir`), resolved
    /// against the configuration directory.
    pub recipes_dir: PathBuf,
    /// Directory names whose frames are classified as dependencies
    /// (`[oracle] dependency_dirs`).
    pub dependency_dirs: Vec<String>,
    /// Trusted verdict keys, as `<key_id>=<base64 public key>` (`[trust] keys`).
    /// Their format is checked when verdicts are signed and checked.
    pub trusted_keys: Vec<String>,
    /// LLM settings for `extract` (Phase 3).
    pub llm: LlmConfig,
    /// The MCP server workspace (`[mcp] workspace`, Phase 3).
    pub mcp_workspace: String,
    /// How `--from-report` maps reports to repositories and recipes.
    pub intake: IntakeConfig,
}

/// How `--from-report` maps a report to a repository and a recipe. The
/// report never chooses either; these tables do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeConfig {
    /// Bug bounty program (HackerOne team handle) to repository.
    pub programs: BTreeMap<String, RepoUrl>,
    /// Repository to its recipe and release tags.
    pub repos: BTreeMap<RepoUrl, IntakeRepo>,
}

/// How a repository is built when a report names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeRepo {
    /// `manual:<recipe>` or `oss_fuzz:<project>`.
    pub recipe: String,
    /// The tag of a release, with `{version}` (`v{version}`) or `{version_}`
    /// (dots as underscores: `curl-{version_}`).
    pub tag: Option<String>,
}

/// The programs `--from-report` knows without configuration.
pub const DEFAULT_INTAKE_PROGRAMS: [(&str, &str); 1] = [("curl", "https://github.com/curl/curl")];
/// The repositories `--from-report` knows without configuration: repository,
/// recipe and tag pattern. They still have to be in the allowlist.
pub const DEFAULT_INTAKE_REPOS: [(&str, &str, &str); 2] = [
    (
        "https://github.com/curl/curl",
        "manual:curl",
        "curl-{version_}",
    ),
    (
        "https://github.com/exiv2/exiv2",
        "manual:exiv2-cli",
        "v{version}",
    ),
];

impl IntakeConfig {
    /// The built-in tables.
    pub fn defaults() -> Self {
        let programs = DEFAULT_INTAKE_PROGRAMS
            .iter()
            .filter_map(|(p, r)| Some(((*p).to_owned(), RepoUrl::new(*r).ok()?)))
            .collect();
        let repos = DEFAULT_INTAKE_REPOS
            .iter()
            .filter_map(|(r, recipe, tag)| {
                Some((
                    RepoUrl::new(*r).ok()?,
                    IntakeRepo {
                        recipe: (*recipe).to_owned(),
                        tag: Some((*tag).to_owned()),
                    },
                ))
            })
            .collect();
        Self { programs, repos }
    }
}

/// Whether `recipe` is `manual:<name>` or `oss_fuzz:<project>` with a
/// plausible name.
fn intake_recipe_ok(recipe: &str) -> bool {
    let Some((kind, name)) = recipe.split_once(':') else {
        return false;
    };
    matches!(kind, "manual" | "oss_fuzz")
        && !name.is_empty()
        && name.len() <= 100
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && name != "."
        && name != ".."
}

/// The OSS-Fuzz checkout used by the `oss_fuzz` recipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OssFuzzConfig {
    /// The OSS-Fuzz repository.
    pub repo: RepoUrl,
    /// The pinned OSS-Fuzz commit, used by the `oss_fuzz` recipe unless the
    /// manifest sets `oss_fuzz_commit`. Defaults to
    /// [`DEFAULT_OSS_FUZZ_COMMIT`].
    pub commit: GitSha,
    /// Strict mode (`strict`): a manifest's `oss_fuzz_commit` is accepted
    /// only if it is [`commit`](Self::commit) or listed in `[allowlist]
    /// commits`. Otherwise it must be reachable from a branch or tag of
    /// [`repo`](Self::repo).
    pub strict: bool,
    /// The repository the operator vouches for, per OSS-Fuzz project
    /// (`[oss_fuzz.main_repos]`). It replaces the project's `main_repo` in
    /// `project.yaml` when checking that the project builds the manifest's
    /// `repo_url`, for projects without `main_repo` or that build a mirror.
    pub main_repos: BTreeMap<String, RepoUrl>,
}

/// Resource limits for runs, builds and PoCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Limits of each PoC run.
    pub run: RunLimits,
    /// Limits of each build.
    pub build: BuildLimits,
    /// Maximum PoC size, in bytes (`[limits.poc] max_bytes`).
    pub max_poc_bytes: u64,
}

/// Limits of each PoC run (`[limits.run]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunLimits {
    /// CPU time, in seconds.
    pub cpu_seconds: u64,
    /// Wall-clock time, in seconds.
    pub wall_seconds: u64,
    /// Memory, in MiB, with no swap.
    pub memory_mb: u64,
    /// Maximum number of processes.
    pub pids: u64,
    /// Bytes of stderr kept from the end of the output.
    pub output_bytes: u64,
}

/// Limits of each build (`[limits.build]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildLimits {
    /// Wall-clock time, in minutes.
    pub wall_minutes: u64,
    /// Memory, in MiB.
    pub memory_mb: u64,
    /// CPUs.
    pub cpus: u64,
    /// Maximum number of processes.
    pub pids: u64,
}

/// The default image of Python peers: CPython 3.13.18 (`python:3.13-slim`),
/// pinned by digest on 2026-12-01.
pub const DEFAULT_PYTHON_IMAGE: &str =
    "python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7";

/// Network PoC settings (`[network]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConfig {
    /// The image Python peers run on: CPython 3 with only the standard
    /// library, pinned by digest. [`DEFAULT_PYTHON_IMAGE`] unless the
    /// operator sets another.
    pub python_image: Option<PinnedImage>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            python_image: PinnedImage::new(DEFAULT_PYTHON_IMAGE).ok(),
        }
    }
}

/// LLM settings for `extract` (`[llm]`, Phase 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmConfig {
    /// Whether `extract` may call the LLM. Off by default.
    pub enabled: bool,
    /// The endpoint, always behind the Resguardo proxy.
    pub endpoint: String,
    /// The model name.
    pub model: String,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            cpu_seconds: 60,
            wall_seconds: 120,
            memory_mb: 2048,
            pids: 256,
            output_bytes: 1024 * 1024,
        }
    }
}

impl Default for BuildLimits {
    fn default() -> Self {
        Self {
            wall_minutes: 45,
            memory_mb: 8192,
            cpus: 4,
            pids: 4096,
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            run: RunLimits::default(),
            build: BuildLimits::default(),
            max_poc_bytes: DEFAULT_MAX_POC_BYTES,
        }
    }
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: DEFAULT_LLM_ENDPOINT.to_owned(),
            model: String::new(),
        }
    }
}

impl Config {
    /// The default configuration, with `config_dir` as the configuration
    /// directory.
    pub fn defaults(config_dir: &Path) -> Self {
        Self {
            allowlist: Vec::new(),
            allowed_commits: Vec::new(),
            oss_fuzz: OssFuzzConfig {
                repo: default_oss_fuzz_repo(),
                commit: default_oss_fuzz_commit(),
                strict: false,
                main_repos: BTreeMap::new(),
            },
            limits: Limits::default(),
            network: NetworkConfig::default(),
            recipes_dir: config_dir.join("recipes"),
            dependency_dirs: DEFAULT_DEPENDENCY_DIRS.map(str::to_owned).to_vec(),
            trusted_keys: Vec::new(),
            llm: LlmConfig::default(),
            mcp_workspace: DEFAULT_MCP_WORKSPACE.to_owned(),
            intake: IntakeConfig::defaults(),
        }
    }

    /// Parses and validates a configuration. Relative paths are resolved
    /// against `config_dir`.
    pub fn from_toml_str(text: &str, config_dir: &Path) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text)?;
        Self::validate(raw, config_dir)
    }

    /// The policy manifests are loaded against.
    pub fn load_policy(&self) -> LoadPolicy<'_> {
        LoadPolicy {
            allowlist: &self.allowlist,
            max_poc_bytes: self.limits.max_poc_bytes,
        }
    }

    fn validate(raw: RawConfig, config_dir: &Path) -> Result<Self, ConfigError> {
        let defaults = Self::defaults(config_dir);
        let run = raw.limits.run;
        let build = raw.limits.build;
        let d = defaults.limits;
        let limits = Limits {
            run: RunLimits {
                cpu_seconds: positive(
                    "limits.run.cpu_seconds",
                    run.cpu_seconds,
                    d.run.cpu_seconds,
                )?,
                wall_seconds: positive(
                    "limits.run.wall_seconds",
                    run.wall_seconds,
                    d.run.wall_seconds,
                )?,
                memory_mb: positive("limits.run.memory_mb", run.memory_mb, d.run.memory_mb)?,
                pids: positive("limits.run.pids", run.pids, d.run.pids)?,
                output_bytes: positive(
                    "limits.run.output_bytes",
                    run.output_bytes,
                    d.run.output_bytes,
                )?,
            },
            build: BuildLimits {
                wall_minutes: positive(
                    "limits.build.wall_minutes",
                    build.wall_minutes,
                    d.build.wall_minutes,
                )?,
                memory_mb: positive("limits.build.memory_mb", build.memory_mb, d.build.memory_mb)?,
                cpus: positive("limits.build.cpus", build.cpus, d.build.cpus)?,
                pids: positive("limits.build.pids", build.pids, d.build.pids)?,
            },
            max_poc_bytes: positive(
                "limits.poc.max_bytes",
                raw.limits.poc.max_bytes,
                d.max_poc_bytes,
            )?,
        };

        let recipes_dir = match raw.recipes.local_dir {
            None => defaults.recipes_dir,
            Some(dir) => resolve_dir("recipes.local_dir", &dir, config_dir)?,
        };

        let dependency_dirs = match raw.oracle.dependency_dirs {
            None => defaults.dependency_dirs,
            Some(dirs) => {
                for (i, dir) in dirs.iter().enumerate() {
                    check_dir_name(i, dir)?;
                }
                dirs
            }
        };

        let main_repos = raw.oss_fuzz.main_repos.unwrap_or_default();
        for project in main_repos.keys() {
            let valid = !project.is_empty()
                && project.len() <= 100
                && project != "."
                && project != ".."
                && project
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
            if !valid {
                return Err(invalid(
                    format!(
                        "oss_fuzz.main_repos.{}",
                        project.chars().take(80).collect::<String>()
                    ),
                    "must be an OSS-Fuzz project name",
                ));
            }
        }
        let trusted_keys = raw.trust.keys.unwrap_or_default();
        for (i, key) in trusted_keys.iter().enumerate() {
            let valid = key
                .split_once('=')
                .is_some_and(|(id, value)| !id.is_empty() && !value.is_empty());
            if !valid {
                return Err(invalid(
                    format!("trust.keys[{i}]"),
                    "must look like <key_id>=<base64 public key>",
                ));
            }
        }

        let mut intake = defaults.intake;
        for (program, repo) in raw.intake.programs.unwrap_or_default() {
            let valid = !program.is_empty()
                && program.len() <= 100
                && program
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
            if !valid {
                return Err(invalid(
                    format!(
                        "intake.programs.{}",
                        program.chars().take(80).collect::<String>()
                    ),
                    "must be a program handle such as curl",
                ));
            }
            intake.programs.insert(program, repo);
        }
        for (repo, entry) in raw.intake.repos.unwrap_or_default() {
            let repo = RepoUrl::new(repo).map_err(|e| invalid("intake.repos", e.to_string()))?;
            if !intake_recipe_ok(&entry.recipe) {
                return Err(invalid(
                    format!("intake.repos.\"{repo}\".recipe"),
                    "must be manual:<recipe> or oss_fuzz:<project>",
                ));
            }
            let tag_ok = entry.tag.as_deref().is_none_or(|t| {
                !t.is_empty()
                    && t.len() <= 100
                    && (t.contains("{version}") || t.contains("{version_}"))
                    && !t.contains("..")
                    && t.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-/{}".contains(&b))
            });
            if !tag_ok {
                return Err(invalid(
                    format!("intake.repos.\"{repo}\".tag"),
                    "must be a tag name with {version} or {version_}, such as v{version}",
                ));
            }
            intake.repos.insert(
                repo,
                IntakeRepo {
                    recipe: entry.recipe,
                    tag: entry.tag,
                },
            );
        }

        Ok(Self {
            allowlist: raw.allowlist.repos.unwrap_or_default(),
            allowed_commits: raw.allowlist.commits.unwrap_or_default(),
            oss_fuzz: OssFuzzConfig {
                repo: raw.oss_fuzz.repo.unwrap_or(defaults.oss_fuzz.repo),
                commit: raw.oss_fuzz.commit.unwrap_or(defaults.oss_fuzz.commit),
                strict: raw.oss_fuzz.strict.unwrap_or(defaults.oss_fuzz.strict),
                main_repos,
            },
            limits,
            network: NetworkConfig {
                python_image: raw.network.python_image.or(defaults.network.python_image),
            },
            recipes_dir,
            dependency_dirs,
            trusted_keys,
            llm: LlmConfig {
                enabled: raw.llm.enabled.unwrap_or(defaults.llm.enabled),
                endpoint: raw.llm.endpoint.unwrap_or(defaults.llm.endpoint),
                model: raw.llm.model.unwrap_or(defaults.llm.model),
            },
            mcp_workspace: raw.mcp.workspace.unwrap_or(defaults.mcp_workspace),
            intake,
        })
    }
}

/// A configuration together with where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedConfig {
    /// The validated configuration.
    pub config: Config,
    /// The path of the configuration file.
    pub path: PathBuf,
    /// Whether the file exists. Without it, every setting is a default.
    pub found: bool,
}

/// The path of the configuration file: `PROBATIVE_CONFIG` if it is set and
/// not empty, otherwise `config.toml` in the platform's configuration
/// directory.
pub fn config_path() -> Result<PathBuf, ConfigError> {
    let platform_dir = directories::ProjectDirs::from("", "", "probative")
        .map(|dirs| dirs.config_dir().to_path_buf());
    config_path_from(std::env::var_os(CONFIG_ENV), platform_dir)
}

/// The data directory, which holds the verdict store: `PROBATIVE_DATA` if it
/// is set and not empty, otherwise the platform's data directory (on Linux,
/// `~/.local/share/probative`).
pub fn data_dir() -> Result<PathBuf, ConfigError> {
    match std::env::var_os(DATA_ENV).filter(|value| !value.is_empty()) {
        Some(path) => Ok(PathBuf::from(path)),
        None => directories::ProjectDirs::from("", "", "probative")
            .map(|dirs| dirs.data_dir().to_path_buf())
            .ok_or(ConfigError::NoDataDir),
    }
}

/// The signing key of the configuration at `config_path`:
/// `<config dir>/keys/ed25519.key`.
pub fn signing_key_path(config_path: &Path) -> PathBuf {
    let dir = match config_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    dir.join("keys").join("ed25519.key")
}

/// [`config_path`] with its inputs made explicit, for testing.
fn config_path_from(
    env: Option<OsString>,
    platform_dir: Option<PathBuf>,
) -> Result<PathBuf, ConfigError> {
    match env.filter(|value| !value.is_empty()) {
        Some(path) => Ok(PathBuf::from(path)),
        None => platform_dir
            .map(|dir| dir.join(CONFIG_FILE_NAME))
            .ok_or(ConfigError::NoConfigDir),
    }
}

/// Loads the configuration file at `path`. A missing file gives the defaults.
pub fn load_config(path: &Path) -> Result<LoadedConfig, ConfigError> {
    let config_dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LoadedConfig {
                config: Config::defaults(config_dir),
                path: path.to_path_buf(),
                found: false,
            });
        }
        Err(source) => {
            return Err(ConfigError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let mut text = String::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if text.len() as u64 > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge {
            path: path.to_path_buf(),
        });
    }
    let config =
        Config::from_toml_str(&text, config_dir).map_err(|source| ConfigError::InFile {
            path: path.to_path_buf(),
            source: Box::new(source),
        })?;
    Ok(LoadedConfig {
        config,
        path: path.to_path_buf(),
        found: true,
    })
}

fn default_oss_fuzz_repo() -> RepoUrl {
    // `the_default_oss_fuzz_repository_is_valid` checks that this constant
    // passes validation.
    RepoUrl::from_constant(DEFAULT_OSS_FUZZ_REPO)
}

fn default_oss_fuzz_commit() -> GitSha {
    // `the_default_oss_fuzz_commit_is_valid` checks that this constant passes
    // validation.
    GitSha::from_constant(DEFAULT_OSS_FUZZ_COMMIT)
}

fn invalid(field: impl Into<String>, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        field: field.into(),
        reason: reason.into(),
    }
}

/// Zero means "unlimited" to Docker for several limits, so it is refused.
fn positive(field: &str, value: Option<u64>, default: u64) -> Result<u64, ConfigError> {
    match value {
        None => Ok(default),
        Some(0) => Err(invalid(field, "must be greater than 0")),
        Some(value) => Ok(value),
    }
}

fn resolve_dir(field: &str, dir: &str, config_dir: &Path) -> Result<PathBuf, ConfigError> {
    if dir.is_empty() {
        return Err(invalid(field, "must not be empty"));
    }
    if dir.starts_with('~') {
        return Err(invalid(
            field,
            "~ is not expanded; use an absolute path or one relative to the configuration directory",
        ));
    }
    let path = Path::new(dir);
    Ok(if path.is_absolute() {
        path.to_path_buf()
    } else {
        config_dir.join(path)
    })
}

fn check_dir_name(index: usize, dir: &str) -> Result<(), ConfigError> {
    let field = || format!("oracle.dependency_dirs[{index}]");
    if dir.is_empty() || dir == "." || dir == ".." {
        return Err(invalid(field(), "must be a directory name"));
    }
    if dir.contains(['/', '\\', '\0']) {
        return Err(invalid(
            field(),
            "must be a single directory name, without separators",
        ));
    }
    Ok(())
}

// The file format. Every field is optional; defaults are applied in
// `Config::validate`.

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawConfig {
    allowlist: RawAllowlist,
    oss_fuzz: RawOssFuzz,
    limits: RawLimits,
    network: RawNetwork,
    recipes: RawRecipes,
    oracle: RawOracle,
    trust: RawTrust,
    llm: RawLlm,
    mcp: RawMcp,
    intake: RawIntake,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawIntake {
    programs: Option<BTreeMap<String, RepoUrl>>,
    repos: Option<BTreeMap<String, RawIntakeRepo>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIntakeRepo {
    recipe: String,
    tag: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawAllowlist {
    repos: Option<Vec<RepoUrl>>,
    commits: Option<Vec<GitSha>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawOssFuzz {
    repo: Option<RepoUrl>,
    commit: Option<GitSha>,
    strict: Option<bool>,
    main_repos: Option<BTreeMap<String, RepoUrl>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawLimits {
    run: RawRunLimits,
    build: RawBuildLimits,
    poc: RawPocLimits,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawRunLimits {
    cpu_seconds: Option<u64>,
    wall_seconds: Option<u64>,
    memory_mb: Option<u64>,
    pids: Option<u64>,
    output_bytes: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawBuildLimits {
    wall_minutes: Option<u64>,
    memory_mb: Option<u64>,
    cpus: Option<u64>,
    pids: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawPocLimits {
    max_bytes: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawNetwork {
    python_image: Option<PinnedImage>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawRecipes {
    local_dir: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawOracle {
    dependency_dirs: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawTrust {
    keys: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawLlm {
    enabled: Option<bool>,
    endpoint: Option<String>,
    model: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawMcp {
    workspace: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> &'static Path {
        Path::new("/home/alice/.config/probative")
    }

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::from_toml_str(text, dir())
    }

    fn invalid_field(text: &str) -> String {
        match parse(text) {
            Err(ConfigError::Invalid { field, .. }) => field,
            other => panic!("expected an invalid field, got {other:?}"),
        }
    }

    #[test]
    fn an_empty_file_gives_the_defaults() {
        let config = parse("").unwrap();
        assert_eq!(config, Config::defaults(dir()));
        assert!(config.allowlist.is_empty());
        assert!(!config.llm.enabled);
        assert_eq!(config.limits.run.memory_mb, 2048);
        assert_eq!(config.limits.build.pids, 4096);
        assert_eq!(config.limits.max_poc_bytes, DEFAULT_MAX_POC_BYTES);
        assert_eq!(config.recipes_dir, dir().join("recipes"));
        assert_eq!(config.oss_fuzz.repo.as_str(), DEFAULT_OSS_FUZZ_REPO);
        assert_eq!(config.oss_fuzz.commit.as_str(), DEFAULT_OSS_FUZZ_COMMIT);
        assert_eq!(
            config
                .network
                .python_image
                .as_ref()
                .map(PinnedImage::as_str),
            Some(DEFAULT_PYTHON_IMAGE)
        );
    }

    #[test]
    fn the_documented_example_parses_to_the_defaults_plus_its_values() {
        let text = include_str!("../../../docs/examples/config.toml");
        let config = parse(text).unwrap();
        let mut expected = Config::defaults(dir());
        expected.allowlist = vec![
            RepoUrl::new("https://github.com/GNOME/libxml2").unwrap(),
            RepoUrl::new("https://github.com/curl/curl").unwrap(),
        ];
        assert_eq!(config, expected);
    }

    #[test]
    fn values_are_read() {
        let digest = "b".repeat(64);
        let config = parse(&format!(
            r#"
[allowlist]
repos = ["https://github.com/curl/curl"]
commits = ["89abcdef0123456789abcdef0123456789abcdef"]

[oss_fuzz]
commit = "0123456789abcdef0123456789abcdef01234567"
strict = true

[oss_fuzz.main_repos]
"libxml2" = "https://github.com/gnome/libxml2"

[limits.run]
memory_mb = 1024

[limits.build]
cpus = 2

[limits.poc]
max_bytes = 4096

[network]
python_image = "python:3.13-slim@sha256:{digest}"

[recipes]
local_dir = "/srv/recipes"

[oracle]
dependency_dirs = ["third_party"]

[trust]
keys = ["k1=AAAA"]

[llm]
model = "local"
"#
        ))
        .unwrap();
        assert_eq!(config.allowlist.len(), 1);
        assert_eq!(
            config.allowed_commits,
            [GitSha::new("89abcdef0123456789abcdef0123456789abcdef").unwrap()]
        );
        assert_eq!(
            config.oss_fuzz.commit.as_str(),
            "0123456789abcdef0123456789abcdef01234567"
        );
        assert!(config.oss_fuzz.strict);
        assert_eq!(
            config
                .oss_fuzz
                .main_repos
                .get("libxml2")
                .map(RepoUrl::as_str),
            Some("https://github.com/gnome/libxml2")
        );
        assert_eq!(config.limits.run.memory_mb, 1024);
        assert_eq!(config.limits.run.pids, 256);
        assert_eq!(config.limits.build.cpus, 2);
        assert_eq!(config.load_policy().max_poc_bytes, 4096);
        assert_eq!(config.load_policy().allowlist.len(), 1);
        assert!(config.network.python_image.is_some());
        assert_eq!(config.recipes_dir, PathBuf::from("/srv/recipes"));
        assert_eq!(config.dependency_dirs, ["third_party"]);
        assert_eq!(config.trusted_keys, ["k1=AAAA"]);
        assert_eq!(config.llm.model, "local");
        assert!(!config.llm.enabled);
    }

    #[test]
    fn unknown_keys_and_wrong_types_are_errors() {
        for text in [
            "unknown = 1",
            "[allowlist]\nrepo = []",
            "[limits.run]\nmemory = 1",
            "[limits.run]\nmemory_mb = -1",
            "[limits.run]\nmemory_mb = \"2048\"",
            "[llm]\nenabled = \"yes\"",
            "[sandbox]\nprivileged = true",
        ] {
            assert!(
                matches!(parse(text), Err(ConfigError::Toml(_))),
                "{text:?} was accepted"
            );
        }
    }

    #[test]
    fn invalid_values_are_errors() {
        for text in [
            "[allowlist]\nrepos = [\"http://github.com/curl/curl\"]",
            "[oss_fuzz]\ncommit = \"main\"",
            "[allowlist]\ncommits = [\"0123456\"]",
            "[network]\npython_image = \"python:3.13-slim\"",
        ] {
            assert!(
                matches!(parse(text), Err(ConfigError::Toml(_))),
                "{text:?} was accepted"
            );
        }
    }

    #[test]
    fn main_repos_keys_are_project_names() {
        for project in ["Lib", "a/b", "..", ""] {
            let text =
                format!("[oss_fuzz.main_repos]\n\"{project}\" = \"https://github.com/curl/curl\"");
            assert!(
                invalid_field(&text).starts_with("oss_fuzz.main_repos."),
                "{project:?} was accepted"
            );
        }
        assert!(matches!(
            parse("[oss_fuzz.main_repos]\ncurl = \"http://github.com/curl/curl\""),
            Err(ConfigError::Toml(_))
        ));
        assert!(!parse("").unwrap().oss_fuzz.strict);
    }

    #[test]
    fn zero_limits_are_refused() {
        for (section, key) in [
            ("run", "cpu_seconds"),
            ("run", "wall_seconds"),
            ("run", "memory_mb"),
            ("run", "pids"),
            ("run", "output_bytes"),
            ("build", "wall_minutes"),
            ("build", "memory_mb"),
            ("build", "cpus"),
            ("build", "pids"),
            ("poc", "max_bytes"),
        ] {
            let text = format!("[limits.{section}]\n{key} = 0");
            assert_eq!(invalid_field(&text), format!("limits.{section}.{key}"));
        }
    }

    #[test]
    fn the_recipe_directory_is_resolved_against_the_configuration_directory() {
        let config = parse("[recipes]\nlocal_dir = \"my-recipes\"").unwrap();
        assert_eq!(config.recipes_dir, dir().join("my-recipes"));
        assert_eq!(
            invalid_field("[recipes]\nlocal_dir = \"~/recipes\""),
            "recipes.local_dir"
        );
        assert_eq!(
            invalid_field("[recipes]\nlocal_dir = \"\""),
            "recipes.local_dir"
        );
    }

    #[test]
    fn dependency_dirs_are_single_names() {
        for bad in ["", "..", "third_party/x", "a\\\\b"] {
            let text = format!("[oracle]\ndependency_dirs = [\"vendor\", \"{bad}\"]");
            assert_eq!(invalid_field(&text), "oracle.dependency_dirs[1]", "{bad:?}");
        }
    }

    #[test]
    fn trusted_keys_need_an_id_and_a_value() {
        for bad in ["k1", "=AAAA", "k1="] {
            let text = format!("[trust]\nkeys = [\"{bad}\"]");
            assert_eq!(invalid_field(&text), "trust.keys[0]", "{bad:?}");
        }
    }

    #[test]
    fn the_default_oss_fuzz_commit_is_valid() {
        assert_eq!(
            GitSha::new(DEFAULT_OSS_FUZZ_COMMIT).unwrap(),
            default_oss_fuzz_commit()
        );
    }

    #[test]
    fn the_default_oss_fuzz_repository_is_valid() {
        assert_eq!(
            RepoUrl::new(DEFAULT_OSS_FUZZ_REPO).unwrap(),
            default_oss_fuzz_repo()
        );
    }

    #[test]
    fn the_environment_variable_overrides_the_platform_directory() {
        let platform = Some(PathBuf::from("/home/alice/.config/probative"));
        assert_eq!(
            config_path_from(Some("/etc/probative.toml".into()), platform.clone()).unwrap(),
            PathBuf::from("/etc/probative.toml")
        );
        assert_eq!(
            config_path_from(Some(OsString::new()), platform.clone()).unwrap(),
            PathBuf::from("/home/alice/.config/probative/config.toml")
        );
        assert_eq!(
            config_path_from(None, platform).unwrap(),
            PathBuf::from("/home/alice/.config/probative/config.toml")
        );
        assert!(matches!(
            config_path_from(None, None),
            Err(ConfigError::NoConfigDir)
        ));
    }

    #[test]
    fn a_missing_file_gives_the_defaults() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        let loaded = load_config(&path).unwrap();
        assert!(!loaded.found);
        assert_eq!(loaded.config, Config::defaults(tmp.path()));
        assert_eq!(loaded.path, path);
    }

    #[test]
    fn a_file_is_loaded_and_its_errors_name_it() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        std::fs::write(
            &path,
            "[allowlist]\nrepos = [\"https://github.com/curl/curl\"]\n",
        )
        .unwrap();
        let loaded = load_config(&path).unwrap();
        assert!(loaded.found);
        assert_eq!(loaded.config.allowlist.len(), 1);

        std::fs::write(&path, "[limits.run]\npids = 0\n").unwrap();
        let message = load_config(&path).unwrap_err().to_string();
        assert!(message.contains("config.toml"), "{message}");
        assert!(message.contains("limits.run.pids"), "{message}");
    }

    #[test]
    fn an_oversized_file_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        let comment = format!("# {}\n", "x".repeat(1000));
        std::fs::write(&path, comment.repeat(1100)).unwrap();
        assert!(matches!(
            load_config(&path),
            Err(ConfigError::TooLarge { .. })
        ));
    }

    #[test]
    fn intake_tables_extend_the_defaults() {
        let defaults = IntakeConfig::defaults();
        assert_eq!(defaults.programs.len(), DEFAULT_INTAKE_PROGRAMS.len());
        assert_eq!(defaults.repos.len(), DEFAULT_INTAKE_REPOS.len());
        let config = parse(
            "[intake.programs]\nlibxml2 = \"https://gitlab.gnome.org/GNOME/libxml2\"\n\n\
             [intake.repos.\"https://gitlab.gnome.org/GNOME/libxml2\"]\n\
             recipe = \"oss_fuzz:libxml2\"\ntag = \"v{version}\"\n",
        )
        .unwrap();
        assert_eq!(config.intake.programs.len(), 2);
        let libxml2 = RepoUrl::new("https://gitlab.gnome.org/GNOME/libxml2").unwrap();
        assert_eq!(config.intake.repos[&libxml2].recipe, "oss_fuzz:libxml2");
        assert_eq!(
            invalid_field("[intake.repos.\"https://github.com/a/b\"]\nrecipe = \"make all\"\n"),
            "intake.repos.\"https://github.com/a/b\".recipe"
        );
        assert_eq!(
            invalid_field(
                "[intake.repos.\"https://github.com/a/b\"]\nrecipe = \"manual:b\"\ntag = \"$(x)\"\n"
            ),
            "intake.repos.\"https://github.com/a/b\".tag"
        );
    }
}
