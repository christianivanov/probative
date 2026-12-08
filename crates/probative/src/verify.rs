//! `probative verify`: build, run the PoC three times, let the oracle decide,
//! and sign and store the verdict (section 4 of the design).
//!
//! The flow: load the configuration and the manifest, check the allowlist,
//! build with the manifest's recipe, derive the run image with the PoC, run
//! it three times, analyze each run and apply the decision table. If the
//! affected commit reproduces and the manifest has a `fix_commit`, the same
//! happens on the fix. The verdict is signed with the operator's key and
//! stored. `verify` never calls a model.
//!
//! Policy refusals say exactly which line to add to the configuration, and
//! Probative never adds it.

use std::path::{Path, PathBuf};

use probative_build::BuildError;
use probative_build::arvo::{self, Variant};
use probative_build::cli::cli_exec;
use probative_build::fuzz::{SYMBOLIZER, fuzz_input_exec_with};
use probative_build::manual::{self, ManualBuild, ManualRecipe, RecipeStore};
use probative_build::oss_fuzz::{self, OssFuzzBuild};
use probative_core::config::Config;
use probative_core::{
    GitSha, LoadedManifest, ManifestError, PocBundle, PocSpec, Recipe, RepoUrl, load_manifest,
};
use probative_oracle::{
    BuildInfo, DecideOptions, Decision, FixControl, Oracle, Outcome, Runs, SanitizerOracle, decide,
    fix_control,
};
use probative_sandbox::docker::DockerHost;
use probative_sandbox::{
    BuildPlan, BuiltImage, DockerBackend, ExecSpec, RunImage, SandboxBackend, SandboxError,
};
use probative_verdict::{
    BuildFacts, PocFacts, SignedVerdict, Store, UnsignedVerdict, VerdictContext,
};

/// Runs per build, as in the decision table.
pub const RUNS: usize = 3;

/// Why `verify` stopped without a verdict.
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

/// The refusal of an OSS-Fuzz project whose `main_repo` is not the
/// manifest's repository.
pub fn main_repo_mismatch(
    project: &str,
    main_repo: Option<&str>,
    repo_url: &str,
    config_path: &Path,
) -> String {
    let builds = main_repo.map_or_else(
        || "has no main_repo in its project.yaml".to_owned(),
        |r| format!("builds {r}"),
    );
    format!(
        "OSS-Fuzz project {project} {builds}, not {repo_url}, so it may not build the reported repository.\n\
         If you have checked that it builds {repo_url}, set this line in the [oss_fuzz.main_repos] section of {path}:\n\n\
         \"{project}\" = \"{repo_url}\"\n\n\
         Probative never changes your configuration itself.",
        path = config_path.display(),
    )
}

/// The refusal of a manifest's `oss_fuzz_commit` in strict mode.
pub fn oss_fuzz_commit_refused(commit: &str, config: &Config, config_path: &Path) -> String {
    let mut commits: Vec<String> = config
        .allowed_commits
        .iter()
        .map(|c| c.as_str().to_owned())
        .collect();
    commits.push(commit.to_owned());
    format!(
        "the manifest asks for OSS-Fuzz commit {commit}, and [oss_fuzz] strict only accepts the configured commit {configured} or a commit you listed.\n\
         If you have reviewed it, set this line in the [allowlist] section of {path}:\n\n\
         commits = {line}\n\n\
         Probative never changes your configuration itself.",
        configured = config.oss_fuzz.commit.as_str(),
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
        BuildError::UnknownArvoId(_)
        | BuildError::ArvoTarget { .. }
        | BuildError::RecipePolicy(_) => VerifyError::Policy(error.to_string()),
        other => VerifyError::Tool(other.into()),
    }
}

/// The kind of a refused build plan: a policy refusal, or a recipe Probative
/// does not accept (an unsupported Dockerfile, a base image outside the
/// reviewed table, an invalid project or recipe). `None` for errors of
/// Probative, Docker or the network, which stay errors.
fn plan_refusal(error: &VerifyError) -> Option<&'static str> {
    match error {
        VerifyError::Policy(_) => Some("policy"),
        VerifyError::Tool(e) => match e.downcast_ref::<BuildError>()? {
            BuildError::Dockerfile(_) => Some("unsupported Dockerfile"),
            BuildError::UnknownBaseImage(_) => Some("base image not in the reviewed table"),
            BuildError::OssFuzzProject(_) => Some("OSS-Fuzz project"),
            BuildError::RecipeInvalid(_) | BuildError::RecipeNotFound(_) => Some("recipe"),
            BuildError::FuzzTarget(_) | BuildError::CliBinary { .. } => Some("PoC target"),
            _ => None,
        },
    }
}

fn error_text(error: &VerifyError) -> String {
    match error {
        VerifyError::Policy(message) => message.clone(),
        VerifyError::Tool(e) => format!("{e:#}"),
    }
}

/// The plan, recipe information and recipe for one commit.
struct Prepared {
    plan: BuildPlan,
    manual: Option<ManualRecipe>,
    /// The project's source directory when the recipe knows it, as the ARVO
    /// table does; otherwise the build image's own record is used.
    repo_dir: Option<String>,
    /// The image's `llvm-symbolizer` for fuzz targets, when the recipe says
    /// it is not `/out/llvm-symbolizer`.
    symbolizer: Option<String>,
}

async fn prepare(
    backend: &DockerBackend,
    loaded: &LoadedManifest,
    config: &Config,
    config_path: &Path,
    commit: &GitSha,
    variant: Variant,
) -> Result<Prepared, VerifyError> {
    let manifest = &loaded.manifest;
    let operator_allowed = config.allowed_commits.contains(commit);
    match &manifest.build.recipe {
        Recipe::Arvo { id } => {
            let case = arvo::case(id).map_err(build_error)?;
            case.check_target(
                &manifest.target.repo_url,
                &manifest.target.commit,
                manifest.target.fix_commit.as_ref(),
            )
            .map_err(build_error)?;
            Ok(Prepared {
                plan: case.build_plan(variant),
                manual: None,
                repo_dir: Some(case.repo_dir.clone()),
                symbolizer: Some(case.symbolizer.clone()),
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
            let refused = |error: BuildError| match error {
                BuildError::Sandbox(SandboxError::CommitNotReachable { repo_url, commit }) => {
                    VerifyError::Policy(commit_not_reachable(
                        &repo_url,
                        &commit,
                        config,
                        config_path,
                    ))
                }
                BuildError::OssFuzzCommitRefused(commit) => {
                    VerifyError::Policy(oss_fuzz_commit_refused(&commit, config, config_path))
                }
                BuildError::OssFuzzMainRepo {
                    project,
                    main_repo,
                    repo_url,
                } => VerifyError::Policy(main_repo_mismatch(
                    &project,
                    main_repo.as_deref(),
                    &repo_url,
                    config_path,
                )),
                other => build_error(other),
            };
            let (oss_fuzz_commit, oss_fuzz_commit_reachable_only) = oss_fuzz::oss_fuzz_commit(
                oss_fuzz_commit.as_ref(),
                &config.oss_fuzz,
                &config.allowed_commits,
            )
            .map_err(refused)?;
            let build = OssFuzzBuild {
                project,
                oss_fuzz_repo: &config.oss_fuzz.repo,
                oss_fuzz_commit,
                oss_fuzz_commit_reachable_only,
                operator_main_repo: config.oss_fuzz.main_repos.get(project.as_str()),
                repo_url: &manifest.target.repo_url,
                commit,
                sanitizer: manifest.build.sanitizer,
                operator_allowed,
                fuzz_target,
            };
            let plan = oss_fuzz::plan(backend, &build, &config.limits.build)
                .await
                .map_err(refused)?;
            Ok(Prepared {
                plan,
                manual: None,
                repo_dir: None,
                symbolizer: None,
            })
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
                repo_dir: None,
                symbolizer: None,
            })
        }
    }
}

fn exec_for(
    loaded: &LoadedManifest,
    prepared: &Prepared,
    image: &RunImage,
    config: &Config,
) -> Result<ExecSpec, VerifyError> {
    let poc: &PocBundle = &loaded.poc;
    match &loaded.manifest.poc {
        PocSpec::FuzzInput { fuzz_target, .. } => Ok(fuzz_input_exec_with(
            fuzz_target,
            &image.poc_path,
            &config.limits.run,
            prepared.symbolizer.as_deref().unwrap_or(SYMBOLIZER),
        )?),
        PocSpec::Cli {
            binary,
            argv,
            stdin,
            ..
        } => {
            let recipe = prepared.manual.as_ref().ok_or_else(|| {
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
        PocSpec::Harness { .. } => Ok(probative_build::manual::harness_exec()?),
        PocSpec::Network { .. } => Err(VerifyError::Tool(anyhow::anyhow!(
            "network PoCs run as a pair, not as a single execution"
        ))),
    }
}

/// The oracle's decision on one commit, and the images behind it.
pub struct SideResult {
    /// The decision.
    pub decision: Decision,
    /// The build image, if the build succeeded.
    pub build_image_digest: Option<String>,
    /// The pinned base image of the recipe, unless the plan was refused.
    pub base_image_digest: Option<String>,
    /// The run image, if the build succeeded.
    pub run_image_digest: Option<String>,
}

/// The pinned image a plan starts from.
fn base_image_digest(plan: &BuildPlan) -> String {
    match plan {
        BuildPlan::Prebuilt { image } => image.digest().to_owned(),
        BuildPlan::Steps(steps) => steps.base.digest().to_owned(),
    }
}

/// Builds `commit`, runs the PoC three times and decides.
#[allow(clippy::too_many_arguments)]
async fn side(
    backend: &DockerBackend,
    loaded: &LoadedManifest,
    config: &Config,
    config_path: &Path,
    commit: &GitSha,
    variant: Variant,
    progress: &dyn Fn(&str),
) -> Result<SideResult, VerifyError> {
    let label = match variant {
        Variant::Vulnerable => "affected commit",
        Variant::Fixed => "fix commit",
    };
    progress(&format!("building the {label} {}", &commit.as_str()[..12]));
    let claim = &loaded.manifest.claim;
    let options = DecideOptions {
        in_process_poc: matches!(loaded.manifest.poc, PocSpec::Harness { .. }),
        poc_source_dir: matches!(loaded.manifest.poc, PocSpec::Harness { .. })
            .then_some(probative_sandbox::HARNESS_SOURCE_DIR),
    };
    // On the fix commit, a refusal is recorded instead of ending the
    // verification: the affected commit already has its decision, and the
    // fix control becomes inconclusive. Nothing is built from a refused plan
    // or an unreachable commit.
    let fix_refused = |detail: &str, why: &str| {
        tracing::warn!(detail, "the fix commit was not built: {why}");
        progress(&format!("the fix commit was not built ({detail})"));
        SideResult {
            decision: decide(
                Runs::BuildFailed {
                    detail: Some(detail),
                },
                claim,
                options,
            ),
            build_image_digest: None,
            base_image_digest: None,
            run_image_digest: None,
        }
    };
    let prepared = match prepare(backend, loaded, config, config_path, commit, variant).await {
        Ok(prepared) => prepared,
        Err(error) if variant == Variant::Fixed => match plan_refusal(&error) {
            Some(kind) => {
                return Ok(fix_refused(
                    &format!("fix_plan_refused: {kind}"),
                    &error_text(&error),
                ));
            }
            None => return Err(error),
        },
        Err(error) => return Err(error),
    };
    let base_image_digest = Some(base_image_digest(&prepared.plan));
    let built: BuiltImage = match backend
        .ensure_build_image(&prepared.plan, &config.limits.build)
        .await
    {
        Ok(image) => image,
        Err(SandboxError::BuildFailed {
            stage, timed_out, ..
        }) => {
            tracing::info!(%stage, timed_out, "the build failed");
            let detail = if timed_out {
                "build_timeout".to_owned()
            } else {
                format!("failed while {stage}")
            };
            let decision = decide(
                Runs::BuildFailed {
                    detail: Some(&detail),
                },
                claim,
                options,
            );
            return Ok(SideResult {
                decision,
                build_image_digest: None,
                base_image_digest,
                run_image_digest: None,
            });
        }
        Err(SandboxError::CommitNotReachable { repo_url, commit }) => {
            let message = commit_not_reachable(&repo_url, &commit, config, config_path);
            if variant == Variant::Fixed {
                return Ok(fix_refused("fix_commit_not_reachable", &message));
            }
            return Err(VerifyError::Policy(message));
        }
        Err(e) => return Err(e.into()),
    };
    // A harness PoC is compiled against the build, in its own container
    // without network. A compile error is the PoC's, not the project's.
    let built = match &loaded.manifest.poc {
        PocSpec::Harness { lang, .. } => {
            let recipe = prepared.manual.as_ref().ok_or_else(|| {
                VerifyError::Policy(
                    "harness PoCs need a manual recipe with a [harness] section".to_owned(),
                )
            })?;
            let plan = probative_build::manual::harness_plan(
                recipe,
                *lang,
                loaded.manifest.build.sanitizer,
                &loaded.poc,
            )
            .map_err(build_error)?;
            progress("compiling the harness PoC without network");
            match backend
                .compile_harness(&built, &plan, &config.limits.build)
                .await
            {
                Ok(image) => image,
                Err(SandboxError::BuildFailed { log_tail, .. }) => {
                    tracing::debug!(
                        log = %String::from_utf8_lossy(&log_tail),
                        "the harness did not compile"
                    );
                    let decision = decide(
                        Runs::BuildFailed {
                            detail: Some("harness_compile_failed"),
                        },
                        claim,
                        options,
                    );
                    return Ok(SideResult {
                        decision,
                        build_image_digest: None,
                        base_image_digest,
                        run_image_digest: None,
                    });
                }
                Err(e) => return Err(e.into()),
            }
        }
        _ => built,
    };
    let image = backend.make_run_image(&built, &loaded.poc).await?;
    // A network PoC runs as a peer of the project's binary (section 8.5).
    let (exec, peer) = match &loaded.manifest.poc {
        PocSpec::Network {
            role,
            lang,
            binary,
            argv,
            port,
            peer_argv,
            ..
        } => {
            let recipe = prepared.manual.as_ref().ok_or_else(|| {
                VerifyError::Policy(
                    "network PoCs need a manual recipe that declares the binary".to_owned(),
                )
            })?;
            // The report's own port when the manifest gives one; otherwise
            // a random one. The namespace is private to each run.
            let port = match port {
                Some(port) => *port,
                None => probative_build::cli::network_port().map_err(build_error)?,
            };
            let exec = probative_build::cli::network_target_exec(recipe, binary, argv, port)
                .map_err(build_error)?;
            let peer_args = probative_build::cli::network_peer_args(peer_argv, port);
            let peer = match network_peer(
                backend, loaded, config, &built, *lang, port, &peer_args, progress,
            )
            .await?
            {
                Ok(peer) => peer,
                Err(detail) => {
                    let decision = decide(
                        Runs::BuildFailed {
                            detail: Some(detail),
                        },
                        claim,
                        options,
                    );
                    return Ok(SideResult {
                        decision,
                        build_image_digest: None,
                        base_image_digest,
                        run_image_digest: None,
                    });
                }
            };
            let server = matches!(role, probative_core::NetRole::Server);
            (exec, Some(probative_sandbox::PeerSpec { server, ..peer }))
        }
        _ => (exec_for(loaded, &prepared, &image, config)?, None),
    };
    let build_info = BuildInfo {
        repo_dir: prepared.repo_dir.clone().or_else(|| built.repo_dir.clone()),
        dependency_dirs: config.dependency_dirs.clone(),
    };
    let mut analyses = Vec::with_capacity(RUNS);
    for n in 1..=RUNS {
        progress(&format!("run {n} of {RUNS} on the {label}"));
        let record = match &peer {
            Some(peer) => {
                backend
                    .run_pair(&image, &exec, peer, &config.limits.run)
                    .await?
            }
            None => backend.run(&image, &exec, &config.limits.run).await?,
        };
        tracing::debug!(
            run = n,
            stderr = %String::from_utf8_lossy(&record.stderr_tail),
            "run output (may echo the PoC)"
        );
        analyses.push(SanitizerOracle.analyze(&record, &build_info));
    }
    Ok(SideResult {
        decision: decide(Runs::Completed(&analyses), claim, options),
        build_image_digest: Some(built.digest.to_string()),
        base_image_digest,
        run_image_digest: Some(image.digest.to_string()),
    })
}

/// Prepares the peer of a network PoC: a Python script on the pinned
/// CPython image, or a C or C++ program compiled without network from the
/// build image, run with `peer_args`. `Ok(Err(detail))` is a PoC that does
/// not compile.
#[allow(clippy::too_many_arguments)]
async fn network_peer(
    backend: &DockerBackend,
    loaded: &LoadedManifest,
    config: &Config,
    built: &BuiltImage,
    lang: probative_core::PeerLang,
    port: u16,
    peer_args: &[String],
    progress: &dyn Fn(&str),
) -> Result<Result<probative_sandbox::PeerSpec, &'static str>, VerifyError> {
    let poc = &loaded.poc;
    let (peer_image, mut argv) =
        match probative_build::cli::network_peer_compile(lang, &poc.file_name, &poc.bytes) {
            None => {
                let python = config.network.python_image.clone().ok_or_else(|| {
                    VerifyError::Policy(
                        "Python network PoCs need [network] python_image in the configuration"
                            .to_owned(),
                    )
                })?;
                let image = backend
                    .ensure_build_image(
                        &BuildPlan::Prebuilt { image: python },
                        &config.limits.build,
                    )
                    .await?;
                let path = format!("{}/{}", probative_sandbox::POC_DIR, poc.file_name);
                (image, vec!["python3".to_owned(), "-I".to_owned(), path])
            }
            Some(plan) => {
                progress("compiling the network PoC without network");
                match backend
                    .compile_harness(built, &plan, &config.limits.build)
                    .await
                {
                    Ok(image) => (image, vec![probative_sandbox::HARNESS_BINARY.to_owned()]),
                    Err(SandboxError::BuildFailed { log_tail, .. }) => {
                        tracing::debug!(
                            log = %String::from_utf8_lossy(&log_tail),
                            "the network PoC did not compile"
                        );
                        return Ok(Err("peer_compile_failed"));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        };
    argv.extend_from_slice(peer_args);
    let image = backend.make_run_image(&peer_image, poc).await?;
    let exec =
        ExecSpec::new(argv, None)?.with_env(probative_sandbox::PORT_VARIABLE, &port.to_string())?;
    Ok(Ok(probative_sandbox::PeerSpec {
        image,
        exec,
        server: false,
        port,
    }))
}

fn build_facts(loaded: &LoadedManifest, config: &Config) -> Result<BuildFacts, VerifyError> {
    let mut facts = BuildFacts {
        recipe: String::new(),
        sanitizer: loaded.manifest.build.sanitizer,
        build_image_digest: None,
        base_image_digest: None,
        oss_fuzz_commit: None,
        arvo_id: None,
        manual: None,
        recipe_source: None,
        recipe_sha256: None,
    };
    match &loaded.manifest.build.recipe {
        Recipe::Arvo { id } => {
            facts.recipe = "arvo".into();
            facts.arvo_id = Some(id.clone());
        }
        Recipe::OssFuzz {
            oss_fuzz_commit, ..
        } => {
            facts.recipe = "oss_fuzz".into();
            facts.oss_fuzz_commit = Some(
                oss_fuzz_commit
                    .as_ref()
                    .unwrap_or(&config.oss_fuzz.commit)
                    .as_str()
                    .to_owned(),
            );
        }
        Recipe::Manual { name } => {
            let store = RecipeStore::load(&config.recipes_dir).map_err(build_error)?;
            let recipe = store.get(name).map_err(build_error)?;
            facts.recipe = "manual".into();
            facts.manual = Some(name.clone());
            facts.recipe_source = Some(recipe.source.as_str().to_owned());
            facts.recipe_sha256 = Some(recipe.sha256.as_str().to_owned());
        }
    }
    Ok(facts)
}

fn poc_facts(loaded: &LoadedManifest) -> PocFacts {
    let mut facts = PocFacts {
        kind: String::new(),
        sha256: loaded.poc.sha256.clone(),
        fuzz_target: None,
        binary: None,
        argv: None,
        lang: None,
        role: None,
        port: None,
        peer_argv: None,
    };
    let lang = |l: probative_core::Lang| match l {
        probative_core::Lang::C => "c",
        probative_core::Lang::Cpp => "cpp",
    };
    match &loaded.manifest.poc {
        PocSpec::FuzzInput { fuzz_target, .. } => {
            facts.kind = "fuzz_input".into();
            facts.fuzz_target = Some(fuzz_target.clone());
        }
        PocSpec::Cli { binary, argv, .. } => {
            facts.kind = "cli".into();
            facts.binary = Some(binary.clone());
            facts.argv = Some(argv.clone());
        }
        PocSpec::Harness { lang: l, .. } => {
            facts.kind = "harness".into();
            facts.lang = Some(lang(*l).into());
        }
        PocSpec::Network {
            binary,
            argv,
            lang: l,
            role,
            port,
            peer_argv,
            ..
        } => {
            facts.kind = "network".into();
            facts.binary = Some(binary.clone());
            facts.argv = Some(argv.clone());
            facts.port = *port;
            facts.peer_argv = (!peer_argv.is_empty()).then(|| peer_argv.clone());
            facts.lang = Some(
                match l {
                    probative_core::PeerLang::C => "c",
                    probative_core::PeerLang::Cpp => "cpp",
                    probative_core::PeerLang::Python => "python",
                }
                .into(),
            );
            facts.role = Some(
                match role {
                    probative_core::NetRole::Server => "server",
                    probative_core::NetRole::Client => "client",
                }
                .into(),
            );
        }
    }
    facts
}

/// What `verify` was asked to do.
#[derive(Debug, Clone)]
pub struct VerifyArgs {
    /// The manifest.
    pub manifest: PathBuf,
    /// Skip the fix commit.
    pub no_fix: bool,
}

/// Everything the oracle decided about a manifest, before signing.
pub struct Evaluation {
    /// What the verdict records besides the decisions.
    pub context: VerdictContext,
    /// The decision on the affected commit.
    pub decision: Decision,
    /// The fix commit and its control, if the fix ran.
    pub fix: Option<(GitSha, FixControl)>,
    /// Every image the evaluation built, pulled or derived, for pruning.
    pub images: Vec<String>,
}

/// Loads the manifest, applying the policy refusals.
pub fn load(
    args: &VerifyArgs,
    config: &Config,
    config_path: &Path,
) -> Result<LoadedManifest, VerifyError> {
    match load_manifest(&args.manifest, &config.load_policy()) {
        Ok(loaded) => Ok(loaded),
        Err(ManifestError::RepoNotAllowed(repo)) => Err(VerifyError::Policy(repo_not_allowed(
            &repo,
            config,
            config_path,
        ))),
        Err(ManifestError::PocTooLarge { max }) => {
            Err(VerifyError::Policy(poc_too_large(max, config_path)))
        }
        Err(e) if e.is_policy_violation() => Err(VerifyError::Policy(e.to_string())),
        Err(e) => Err(e.into()),
    }
}

/// Builds, runs and decides, on the affected commit and, if it reproduces,
/// on the fix commit. Nothing is signed or stored.
pub async fn evaluate(
    args: &VerifyArgs,
    loaded: &LoadedManifest,
    config: &Config,
    config_path: &Path,
    progress: &dyn Fn(&str),
) -> Result<Evaluation, VerifyError> {
    let mut build = build_facts(loaded, config)?;
    let backend = DockerBackend::new(&DockerHost::connect()?);
    let target = &loaded.manifest.target;
    let vulnerable = side(
        &backend,
        loaded,
        config,
        config_path,
        &target.commit,
        Variant::Vulnerable,
        progress,
    )
    .await?;
    let mut images: Vec<String> = [&vulnerable.build_image_digest, &vulnerable.run_image_digest]
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    let fix = match (
        &target.fix_commit,
        args.no_fix,
        vulnerable.decision.outcome(),
    ) {
        (Some(fix_commit), false, Outcome::Reproduced) => {
            let fixed = side(
                &backend,
                loaded,
                config,
                config_path,
                fix_commit,
                Variant::Fixed,
                progress,
            )
            .await?;
            images.extend(
                [fixed.build_image_digest, fixed.run_image_digest]
                    .into_iter()
                    .flatten(),
            );
            Some((
                fix_commit.clone(),
                fix_control(&vulnerable.decision, &fixed.decision),
            ))
        }
        _ => None,
    };
    if vulnerable.build_image_digest.is_some() {
        build.build_image_digest = vulnerable.build_image_digest.clone();
        build.base_image_digest = vulnerable.base_image_digest.clone();
    }
    let manifest_file = args.manifest.file_name().map_or_else(
        || "probative.toml".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let context = VerdictContext {
        manifest_sha256: loaded.manifest_sha256.clone(),
        manifest_file,
        repo_url: target.repo_url.clone(),
        commit: target.commit.clone(),
        fix_commit: target.fix_commit.clone(),
        build,
        poc: poc_facts(loaded),
        run_image_digest: vulnerable.run_image_digest.clone(),
    };
    Ok(Evaluation {
        context,
        decision: vulnerable.decision,
        fix,
        images,
    })
}

/// A signed and stored verdict.
pub struct Verified {
    /// The verdict.
    pub verdict: SignedVerdict,
    /// Where the store keeps it.
    pub path: PathBuf,
}

/// Runs `verify`: evaluate, look up duplicates, sign with the operator's
/// key and store. The manifest's policy checks come first, then the key, so
/// a missing key stops before any build.
pub async fn verify(
    args: &VerifyArgs,
    config: &Config,
    config_path: &Path,
    progress: &dyn Fn(&str),
) -> Result<Verified, VerifyError> {
    let loaded = load(args, config, config_path)?;
    let key = probative_verdict::read_signing_key(&probative_core::signing_key_path(config_path))?;
    let store = Store::open(&probative_core::data_dir()?)?;
    let evaluation = evaluate(args, &loaded, config, config_path, progress).await?;
    let duplicates = match evaluation.decision.signature() {
        Some(signature) => {
            store.duplicates(evaluation.context.repo_url.as_str(), signature.as_str())?
        }
        None => Vec::new(),
    };
    let verdict = UnsignedVerdict::new(
        evaluation.context,
        &evaluation.decision,
        evaluation
            .fix
            .as_ref()
            .map(|(commit, control)| (commit, control)),
        duplicates,
    )?
    .sign(&key)?;
    let path = store.save(&verdict)?;
    Ok(Verified { verdict, path })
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

    #[test]
    fn a_refused_oss_fuzz_project_gets_the_exact_line_to_add() {
        let repo = "https://github.com/gnome/libxml2";
        for main_repo in [None, Some("https://gitlab.gnome.org/GNOME/libxml2")] {
            let message =
                main_repo_mismatch("libxml2", main_repo, repo, Path::new("/cfg/config.toml"));
            let line = message
                .lines()
                .find(|l| l.starts_with("\"libxml2\" = "))
                .unwrap();
            let after = config(&format!("[oss_fuzz.main_repos]\n{line}\n"));
            assert_eq!(
                after
                    .oss_fuzz
                    .main_repos
                    .get("libxml2")
                    .map(RepoUrl::as_str),
                Some(repo)
            );
            assert!(message.contains("never changes your configuration"));
        }
    }

    #[test]
    fn a_refused_oss_fuzz_commit_gets_the_exact_line_to_add() {
        let before = config("[oss_fuzz]\nstrict = true\n");
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let message = oss_fuzz_commit_refused(commit, &before, Path::new("/cfg/config.toml"));
        let line = message
            .lines()
            .find(|l| l.starts_with("commits = "))
            .unwrap();
        let after = config(&format!("[oss_fuzz]\nstrict = true\n[allowlist]\n{line}\n"));
        let commit = GitSha::new(commit).unwrap();
        assert!(
            probative_build::oss_fuzz::oss_fuzz_commit(
                Some(&commit),
                &after.oss_fuzz,
                &after.allowed_commits
            )
            .is_ok()
        );
    }
}
