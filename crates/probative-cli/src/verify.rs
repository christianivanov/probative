//! `probative verify`, before the oracle exists: build, run the PoC three
//! times and report the raw runs.
//!
//! The flow follows the design (section 4): load the configuration and the
//! manifest, check the allowlist, build with the manifest's recipe, derive
//! the run image with the PoC, run it three times and, with a `fix_commit`,
//! do the same on the fix. No decision is taken: the result is always
//! reported as provisional, and the exit code is `inconclusive` (20), never
//! `reproduced`.
//!
//! Policy refusals say exactly which line to add to the configuration, and
//! Probative never adds it.

use std::path::{Path, PathBuf};

use probative_build::BuildError;
use probative_build::arvo::{self, Variant};
use probative_build::cli::cli_exec;
use probative_build::fuzz::fuzz_input_exec;
use probative_build::manual::{self, ManualBuild, ManualRecipe, RecipeStore};
use probative_build::oss_fuzz::{self, OssFuzzBuild};
use probative_core::config::Config;
use probative_core::{
    GitSha, LoadedManifest, ManifestError, PocBundle, PocSpec, Recipe, RepoUrl, load_manifest,
};
use probative_oracle::parse_report;
use probative_sandbox::docker::DockerHost;
use probative_sandbox::{
    BuildPlan, BuiltImage, DockerBackend, ExecSpec, RunImage, RunRecord, SandboxBackend,
    SandboxError,
};
use serde::Serialize;

/// Runs per build, as in the decision table.
pub const RUNS: usize = 3;
/// The name of this provisional output format.
pub const FORMAT: &str = "probative-raw-runs/0";
/// Frames of each ASan stack shown in the report.
const SHOWN_FRAMES: usize = 5;

/// Why `verify` stopped without running.
#[derive(Debug)]
pub enum VerifyError {
    /// A policy refusal (exit code 3), with what the operator can do.
    Policy(String),
    /// An error in Probative, Docker or the input (exit code 1).
    Tool(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for VerifyError {
    fn from(error: E) -> Self {
        Self::Tool(error.into())
    }
}

/// The provisional report of `verify`. Not a verdict: nothing in it is
/// signed, and it takes no decision.
#[derive(Debug, Serialize)]
pub struct RawReport {
    /// [`FORMAT`].
    pub format: &'static str,
    /// Always `true`: this is not a verdict.
    pub provisional: bool,
    /// The Probative version.
    pub probative_version: &'static str,
    /// SHA-256 of the manifest file.
    pub manifest_sha256: String,
    /// The repository.
    pub repo_url: String,
    /// The recipe, as in the verdict's `build` object.
    pub recipe: RecipeInfo,
    /// The sanitizer.
    pub sanitizer: &'static str,
    /// The PoC.
    pub poc: PocInfo,
    /// The affected commit.
    pub vulnerable: Side,
    /// The fix commit, when the manifest has one and `--no-fix` is not given.
    pub fix: Option<Side>,
}

/// The recipe of a report.
#[derive(Debug, Serialize)]
pub struct RecipeInfo {
    /// `arvo`, `oss_fuzz` or `manual`.
    pub kind: &'static str,
    /// The ARVO id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arvo_id: Option<String>,
    /// The OSS-Fuzz project.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oss_fuzz_project: Option<String>,
    /// The OSS-Fuzz commit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oss_fuzz_commit: Option<String>,
    /// The manual recipe's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manual: Option<String>,
    /// `builtin` or `local`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipe_source: Option<&'static str>,
    /// SHA-256 of the manual recipe file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipe_sha256: Option<String>,
}

/// The PoC of a report.
#[derive(Debug, Serialize)]
pub struct PocInfo {
    /// `fuzz_input` or `cli`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// SHA-256 of the PoC.
    pub sha256: String,
    /// The fuzz target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fuzz_target: Option<String>,
    /// The binary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    /// The arguments, with `{poc}` unreplaced.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    /// Whether the PoC goes to the standard input.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdin: Option<bool>,
}

/// One commit: its build and its runs.
#[derive(Debug, Serialize)]
pub struct Side {
    /// The commit.
    pub commit: String,
    /// The build image digest, if the build succeeded.
    pub build_image_digest: Option<String>,
    /// The run image digest, if the build succeeded.
    pub run_image_digest: Option<String>,
    /// Why the build failed, if it did.
    pub build_failed: Option<BuildFailure>,
    /// The runs, empty if the build failed.
    pub runs: Vec<RawRun>,
}

/// A failed build: an `inconclusive` (`build_failed`) outcome, not a tool
/// error.
#[derive(Debug, Serialize)]
pub struct BuildFailure {
    /// What the build was doing.
    pub stage: String,
    /// What went wrong.
    pub detail: String,
    /// Whether it ran out of time.
    pub timed_out: bool,
}

/// One run, as the sandbox recorded it.
#[derive(Debug, Serialize)]
pub struct RawRun {
    /// The exit code, if the process exited.
    pub exit_code: Option<i64>,
    /// Wall-clock time.
    pub wall_ms: u64,
    /// Killed for memory.
    pub oom_killed: bool,
    /// Killed at the time limit.
    pub timed_out: bool,
    /// Whether stderr was longer than the kept tail.
    pub stderr_truncated: bool,
    /// Bytes written to stdout.
    pub stdout_bytes: u64,
    /// The AddressSanitizer report found in stderr, if any.
    pub asan: Option<AsanSummary>,
    /// The end of stderr. It may echo the PoC.
    pub stderr_tail: String,
}

/// The first AddressSanitizer report of a run, unclassified.
#[derive(Debug, Serialize)]
pub struct AsanSummary {
    /// The bug kind.
    pub kind: String,
    /// `read` or `write`, when ASan says.
    pub access: Option<&'static str>,
    /// The first frames of the stack: `function file:line`.
    pub frames: Vec<String>,
    /// The `SUMMARY:` line.
    pub summary_line: Option<String>,
}

impl RawRun {
    fn from_record(record: &RunRecord) -> Self {
        let asan = parse_report(&record.stderr_tail).map(|report| AsanSummary {
            kind: report.kind.to_string(),
            access: report.access.map(|a| match a {
                probative_core::Access::Read => "read",
                probative_core::Access::Write => "write",
            }),
            frames: report
                .frames
                .iter()
                .take(SHOWN_FRAMES)
                .map(|f| {
                    let function = f.function.as_deref().unwrap_or("??");
                    match (&f.file, f.line, &f.module) {
                        (Some(file), Some(line), _) => format!("{function} {file}:{line}"),
                        (Some(file), None, _) => format!("{function} {file}"),
                        (None, _, Some(module)) => format!("{function} ({module})"),
                        (None, _, None) => function.to_owned(),
                    }
                })
                .collect(),
            summary_line: report.summary_line,
        });
        Self {
            exit_code: record.exit_code,
            wall_ms: record.wall_ms,
            oom_killed: record.oom_killed,
            timed_out: record.timed_out,
            stderr_truncated: record.stderr_truncated,
            stdout_bytes: record.stdout_bytes,
            asan,
            stderr_tail: String::from_utf8_lossy(&record.stderr_tail).into_owned(),
        }
    }
}

/// A TOML array of strings: `["a", "b"]`.
fn toml_array(items: impl IntoIterator<Item = String>) -> String {
    let quoted: Vec<String> = items
        .into_iter()
        .map(|item| serde_json::to_string(&item).unwrap_or_default())
        .collect();
    format!("[{}]", quoted.join(", "))
}

/// The refusal of a repository that is not on the allowlist.
pub fn repo_not_allowed(repo: &RepoUrl, config: &Config, config_path: &Path) -> String {
    let mut repos: Vec<String> = config
        .allowlist
        .iter()
        .map(|r| r.as_str().to_owned())
        .collect();
    repos.push(repo.as_str().to_owned());
    format!(
        "{repo} is not in your allowlist, so Probative will not build it: building a commit runs its build scripts.\n\
         If you trust this repository, set this line in the [allowlist] section of {path}:\n\n\
         repos = {line}\n\n\
         Probative never changes your configuration itself.",
        repo = repo.as_str(),
        path = config_path.display(),
        line = toml_array(repos),
    )
}

/// The refusal of a commit that is not on a branch or tag.
pub fn commit_not_reachable(
    repo: &str,
    commit: &str,
    config: &Config,
    config_path: &Path,
) -> String {
    let mut commits: Vec<String> = config
        .allowed_commits
        .iter()
        .map(|c| c.as_str().to_owned())
        .collect();
    commits.push(commit.to_owned());
    format!(
        "commit {commit} is not on any branch or tag of {repo}, so it may only exist in a fork or a pull request.\n\
         If you have reviewed it (for example, an embargoed fix), set this line in the [allowlist] section of {path}:\n\n\
         commits = {line}\n\n\
         Probative never changes your configuration itself.",
        path = config_path.display(),
        line = toml_array(commits),
    )
}

/// The refusal of a PoC over the size limit.
pub fn poc_too_large(max: u64, config_path: &Path) -> String {
    format!(
        "the PoC is larger than the limit of {max} bytes.\n\
         If you want to accept larger PoCs, set this line in the [limits.poc] section of {path}, with the size you need:\n\n\
         max_bytes = {suggested}\n\n\
         Probative never changes your configuration itself.",
        path = config_path.display(),
        suggested = max.saturating_mul(2),
    )
}

/// Turns errors that are policy refusals into [`VerifyError::Policy`].
fn build_error(error: BuildError) -> VerifyError {
    match error {
        BuildError::UnknownArvoId(_) | BuildError::RecipePolicy(_) => {
            VerifyError::Policy(error.to_string())
        }
        other => VerifyError::Tool(other.into()),
    }
}

/// The plan, recipe information and recipe for one commit.
struct Prepared {
    plan: BuildPlan,
    manual: Option<ManualRecipe>,
}

async fn prepare(
    backend: &DockerBackend,
    loaded: &LoadedManifest,
    config: &Config,
    commit: &GitSha,
    variant: Variant,
) -> Result<Prepared, VerifyError> {
    let manifest = &loaded.manifest;
    let operator_allowed = config.allowed_commits.contains(commit);
    match &manifest.build.recipe {
        Recipe::Arvo { id } => {
            let case = arvo::case(id).map_err(build_error)?;
            Ok(Prepared {
                plan: case.build_plan(variant),
                manual: None,
            })
        }
        Recipe::OssFuzz {
            project,
            oss_fuzz_commit,
        } => {
            let fuzz_target = match &manifest.poc {
                PocSpec::FuzzInput { fuzz_target, .. } => Some(fuzz_target.as_str()),
                _ => None,
            };
            let build = OssFuzzBuild {
                project,
                oss_fuzz_repo: &config.oss_fuzz.repo,
                oss_fuzz_commit: oss_fuzz_commit.as_ref().unwrap_or(&config.oss_fuzz.commit),
                repo_url: &manifest.target.repo_url,
                commit,
                sanitizer: manifest.build.sanitizer,
                operator_allowed,
                fuzz_target,
            };
            let plan = oss_fuzz::plan(backend, &build, &config.limits.build)
                .await
                .map_err(build_error)?;
            Ok(Prepared { plan, manual: None })
        }
        Recipe::Manual { name } => {
            let store = RecipeStore::load(&config.recipes_dir).map_err(build_error)?;
            let recipe = store.get(name).map_err(build_error)?.clone();
            let plan = manual::plan(&ManualBuild {
                recipe: &recipe,
                repo_url: &manifest.target.repo_url,
                commit,
                sanitizer: manifest.build.sanitizer,
                operator_allowed,
            })
            .map_err(build_error)?;
            Ok(Prepared {
                plan,
                manual: Some(recipe),
            })
        }
    }
}

fn exec_for(
    loaded: &LoadedManifest,
    manual: Option<&ManualRecipe>,
    image: &RunImage,
    config: &Config,
) -> Result<ExecSpec, VerifyError> {
    let poc: &PocBundle = &loaded.poc;
    match &loaded.manifest.poc {
        PocSpec::FuzzInput { fuzz_target, .. } => Ok(fuzz_input_exec(
            fuzz_target,
            &image.poc_path,
            &config.limits.run,
        )?),
        PocSpec::Cli {
            binary,
            argv,
            stdin,
            ..
        } => {
            let recipe = manual.ok_or_else(|| {
                VerifyError::Tool(anyhow::anyhow!(
                    "cli PoCs need a manual recipe that declares the binary {binary:?}"
                ))
            })?;
            Ok(cli_exec(
                recipe,
                binary,
                argv,
                *stdin,
                &image.poc_path,
                &poc.bytes,
            )?)
        }
        PocSpec::Harness { .. } | PocSpec::Network { .. } => {
            Err(VerifyError::Tool(anyhow::anyhow!(
                "harness and network PoCs come in the Verdict phase; this version runs fuzz_input and cli PoCs"
            )))
        }
    }
}

/// Builds `commit` and runs the PoC three times.
async fn side(
    backend: &DockerBackend,
    loaded: &LoadedManifest,
    config: &Config,
    config_path: &Path,
    commit: &GitSha,
    variant: Variant,
    progress: &dyn Fn(&str),
) -> Result<Side, VerifyError> {
    let label = match variant {
        Variant::Vulnerable => "affected commit",
        Variant::Fixed => "fix commit",
    };
    progress(&format!("building the {label} {}", &commit.as_str()[..12]));
    let prepared = prepare(backend, loaded, config, commit, variant).await?;
    let built: BuiltImage = match backend
        .ensure_build_image(&prepared.plan, &config.limits.build)
        .await
    {
        Ok(image) => image,
        Err(SandboxError::BuildFailed {
            stage,
            detail,
            timed_out,
            ..
        }) => {
            return Ok(Side {
                commit: commit.as_str().to_owned(),
                build_image_digest: None,
                run_image_digest: None,
                build_failed: Some(BuildFailure {
                    stage,
                    detail,
                    timed_out,
                }),
                runs: Vec::new(),
            });
        }
        Err(SandboxError::CommitNotReachable { repo_url, commit }) => {
            return Err(VerifyError::Policy(commit_not_reachable(
                &repo_url,
                &commit,
                config,
                config_path,
            )));
        }
        Err(e) => return Err(e.into()),
    };
    let image = backend.make_run_image(&built, &loaded.poc).await?;
    let exec = exec_for(loaded, prepared.manual.as_ref(), &image, config)?;
    let mut runs = Vec::with_capacity(RUNS);
    for n in 1..=RUNS {
        progress(&format!("run {n} of {RUNS} on the {label}"));
        let record = backend.run(&image, &exec, &config.limits.run).await?;
        runs.push(RawRun::from_record(&record));
    }
    Ok(Side {
        commit: commit.as_str().to_owned(),
        build_image_digest: Some(built.digest.to_string()),
        run_image_digest: Some(image.digest.to_string()),
        build_failed: None,
        runs,
    })
}

fn recipe_info(loaded: &LoadedManifest, config: &Config) -> Result<RecipeInfo, VerifyError> {
    let empty = RecipeInfo {
        kind: "",
        arvo_id: None,
        oss_fuzz_project: None,
        oss_fuzz_commit: None,
        manual: None,
        recipe_source: None,
        recipe_sha256: None,
    };
    Ok(match &loaded.manifest.build.recipe {
        Recipe::Arvo { id } => RecipeInfo {
            kind: "arvo",
            arvo_id: Some(id.clone()),
            ..empty
        },
        Recipe::OssFuzz {
            project,
            oss_fuzz_commit,
        } => RecipeInfo {
            kind: "oss_fuzz",
            oss_fuzz_project: Some(project.clone()),
            oss_fuzz_commit: Some(
                oss_fuzz_commit
                    .as_ref()
                    .unwrap_or(&config.oss_fuzz.commit)
                    .as_str()
                    .to_owned(),
            ),
            ..empty
        },
        Recipe::Manual { name } => {
            let store = RecipeStore::load(&config.recipes_dir).map_err(build_error)?;
            let recipe = store.get(name).map_err(build_error)?;
            RecipeInfo {
                kind: "manual",
                manual: Some(name.clone()),
                recipe_source: Some(recipe.source.as_str()),
                recipe_sha256: Some(recipe.sha256.as_str().to_owned()),
                ..empty
            }
        }
    })
}

fn poc_info(loaded: &LoadedManifest) -> PocInfo {
    let sha256 = loaded.poc.sha256.as_str().to_owned();
    match &loaded.manifest.poc {
        PocSpec::FuzzInput { fuzz_target, .. } => PocInfo {
            kind: "fuzz_input",
            sha256,
            fuzz_target: Some(fuzz_target.clone()),
            binary: None,
            argv: None,
            stdin: None,
        },
        PocSpec::Cli {
            binary,
            argv,
            stdin,
            ..
        } => PocInfo {
            kind: "cli",
            sha256,
            fuzz_target: None,
            binary: Some(binary.clone()),
            argv: Some(argv.clone()),
            stdin: Some(*stdin),
        },
        PocSpec::Harness { .. } => PocInfo {
            kind: "harness",
            sha256,
            fuzz_target: None,
            binary: None,
            argv: None,
            stdin: None,
        },
        PocSpec::Network { binary, argv, .. } => PocInfo {
            kind: "network",
            sha256,
            fuzz_target: None,
            binary: Some(binary.clone()),
            argv: Some(argv.clone()),
            stdin: None,
        },
    }
}

/// What `verify` was asked to do.
#[derive(Debug, Clone)]
pub struct VerifyArgs {
    /// The manifest.
    pub manifest: PathBuf,
    /// Skip the fix commit.
    pub no_fix: bool,
}

/// Runs `verify`.
pub async fn verify(
    args: &VerifyArgs,
    config: &Config,
    config_path: &Path,
    progress: &dyn Fn(&str),
) -> Result<RawReport, VerifyError> {
    let loaded = match load_manifest(&args.manifest, &config.load_policy()) {
        Ok(loaded) => loaded,
        Err(ManifestError::RepoNotAllowed(repo)) => {
            return Err(VerifyError::Policy(repo_not_allowed(
                &repo,
                config,
                config_path,
            )));
        }
        Err(ManifestError::PocTooLarge { max }) => {
            return Err(VerifyError::Policy(poc_too_large(max, config_path)));
        }
        Err(e) if e.is_policy_violation() => return Err(VerifyError::Policy(e.to_string())),
        Err(e) => return Err(e.into()),
    };
    let recipe = recipe_info(&loaded, config)?;
    let backend = DockerBackend::new(&DockerHost::connect()?);
    let target = &loaded.manifest.target;
    let vulnerable = side(
        &backend,
        &loaded,
        config,
        config_path,
        &target.commit,
        Variant::Vulnerable,
        progress,
    )
    .await?;
    let fix = match (&target.fix_commit, args.no_fix) {
        (Some(fix_commit), false) => Some(
            side(
                &backend,
                &loaded,
                config,
                config_path,
                fix_commit,
                Variant::Fixed,
                progress,
            )
            .await?,
        ),
        _ => None,
    };
    Ok(RawReport {
        format: FORMAT,
        provisional: true,
        probative_version: env!("CARGO_PKG_VERSION"),
        manifest_sha256: loaded.manifest_sha256.as_str().to_owned(),
        repo_url: target.repo_url.as_str().to_owned(),
        recipe,
        sanitizer: match loaded.manifest.build.sanitizer {
            probative_core::Sanitizer::Address => "address",
            probative_core::Sanitizer::Undefined => "undefined",
        },
        poc: poc_info(&loaded),
        vulnerable,
        fix,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> Config {
        Config::from_toml_str(text, Path::new("/cfg")).unwrap()
    }

    /// Applying the suggested line must be enough, and keep what was there.
    #[test]
    fn a_refused_repository_gets_the_exact_line_to_add() {
        let before = config("[allowlist]\nrepos = [\"https://github.com/curl/curl\"]\n");
        let repo = RepoUrl::new("https://gitlab.gnome.org/GNOME/libxml2").unwrap();
        let message = repo_not_allowed(&repo, &before, Path::new("/cfg/config.toml"));
        assert!(message.contains("/cfg/config.toml"), "{message}");
        let line = message.lines().find(|l| l.starts_with("repos = ")).unwrap();
        assert_eq!(
            line,
            "repos = [\"https://github.com/curl/curl\", \"https://gitlab.gnome.org/GNOME/libxml2\"]"
        );
        let after = config(&format!("[allowlist]\n{line}\n"));
        assert!(after.allowlist.contains(&repo));
        assert!(after.allowlist.contains(&before.allowlist[0]));
        assert!(message.contains("never changes your configuration"));
    }

    #[test]
    fn a_refused_commit_gets_the_exact_line_to_add() {
        let before =
            config("[allowlist]\ncommits = [\"89abcdef0123456789abcdef0123456789abcdef\"]\n");
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let message = commit_not_reachable(
            "https://github.com/curl/curl",
            commit,
            &before,
            Path::new("/cfg/config.toml"),
        );
        let line = message
            .lines()
            .find(|l| l.starts_with("commits = "))
            .unwrap();
        let after = config(&format!("[allowlist]\n{line}\n"));
        assert_eq!(after.allowed_commits.len(), 2);
        assert!(
            after
                .allowed_commits
                .contains(&GitSha::new(commit).unwrap())
        );
        assert!(message.contains("https://github.com/curl/curl"));
    }

    #[test]
    fn an_empty_allowlist_gets_a_one_entry_line() {
        let empty = config("");
        let repo = RepoUrl::new("https://github.com/curl/curl").unwrap();
        let message = repo_not_allowed(&repo, &empty, Path::new("/c.toml"));
        assert!(message.contains("\nrepos = [\"https://github.com/curl/curl\"]\n"));
    }

    #[test]
    fn a_large_poc_gets_a_limit_line() {
        let message = poc_too_large(10, Path::new("/c.toml"));
        let line = message
            .lines()
            .find(|l| l.starts_with("max_bytes = "))
            .unwrap();
        let after = config(&format!("[limits.poc]\n{line}\n"));
        assert_eq!(after.limits.max_poc_bytes, 20);
    }
}
