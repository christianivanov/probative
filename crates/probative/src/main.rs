//! The `probative` command-line tool.
//!
//! `verify` builds, runs and decides, and signs a verdict; `check` verifies
//! one; `keys` manages the signing key; `doctor` and `recipes list` inspect
//! the setup.

mod check;
mod doctor;
mod eval;
mod intake;
mod output;
mod verify;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

/// Verify memory-safety vulnerability reports by reproducing them in a sandbox.
#[derive(Debug, Parser)]
#[command(name = "probative", version)]
struct Cli {
    /// More log output on stderr: -v for info, -vv for debug. RUST_LOG overrides it.
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check that this machine can run Probative: configuration, host, Docker
    /// and base images. Never pulls an image or starts a container.
    Doctor,
    /// Manual build recipes.
    #[command(subcommand)]
    Recipes(RecipesCommand),
    /// Build the affected commit, run the PoC three times in the sandbox, let
    /// the oracle decide and sign the verdict. Exit code: 0 reproduced, 10 not
    /// reproduced, 20 inconclusive.
    Verify {
        /// The probative.toml manifest.
        #[arg(
            long,
            required_unless_present = "from_report",
            conflicts_with = "from_report"
        )]
        manifest: Option<PathBuf>,
        /// Draft the manifest from a report first, as `init --from-report`
        /// does, into the data directory's cases/, and verify it. Exit code
        /// 2 if the report lacks something.
        #[arg(long, value_name = "URL|ID|FILE")]
        from_report: Option<String>,
        #[command(flatten)]
        intake: IntakeOptions,
        /// Also write the verdict to this file (mode 0600).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Do not build and run the fix commit.
        #[arg(long)]
        no_fix: bool,
        /// Print the verdict as JSON instead of a summary.
        #[arg(long, conflicts_with = "markdown")]
        json: bool,
        /// Print a Markdown summary for an issue or an advisory instead. It
        /// never includes PoC bytes or report text.
        #[arg(long)]
        markdown: bool,
    },
    /// Check a verdict: its schema, its signature and whether you trust the
    /// key. Exit code: 0 valid and trusted, 4 valid but untrusted key, 5
    /// invalid.
    Check {
        /// The verdict file.
        verdict: PathBuf,
        /// Also run the manifest again and compare the outcome and signature.
        #[arg(long, requires = "manifest")]
        rerun: bool,
        /// The manifest the verdict was made from (with --rerun).
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
    /// The verdict signing key.
    #[command(subcommand)]
    Keys(KeysCommand),
    /// Run every case of an evaluation directory (a probative.toml, its PoC
    /// and an expected.toml per case) and report the results. Exits with 1 if
    /// any case is reproduced without expecting it.
    Eval {
        /// The directory of cases.
        dir: PathBuf,
        /// Write the Markdown report here; an existing file keeps everything
        /// outside its results markers.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Only cases whose directory name contains this text; repeat it to
        /// select several.
        #[arg(long)]
        filter: Vec<String>,
        /// Remove each case's images when it finishes.
        #[arg(long)]
        prune_images: bool,
        /// Save each finished case to this JSON Lines file, skip the cases
        /// already saved there, and report on every saved case.
        #[arg(long)]
        results: Option<PathBuf>,
    },
    /// Print or write a commented probative.toml template with the fields
    /// the recipe and PoC type need; or, with --from-report, draft the case
    /// from a report. Runs nothing. Exit code 2 if the report lacks something.
    Init {
        /// Draft the manifest from a HackerOne report (URL or id) or a local
        /// Markdown or text file, with deterministic rules, and write it with
        /// its PoC to the --out directory (default: ./h1-ID).
        #[arg(long, value_name = "URL|ID|FILE", conflicts_with_all = ["recipe", "poc_type"])]
        from_report: Option<String>,
        #[command(flatten)]
        intake: IntakeOptions,
        /// oss_fuzz, arvo or manual.
        #[arg(long, default_value = "oss_fuzz")]
        recipe: String,
        /// fuzz_input, cli, harness or network.
        #[arg(long = "type", default_value = "fuzz_input")]
        poc_type: String,
        /// Write the template to this new file instead of printing it; with
        /// --from-report, the new directory for the case.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

/// Options of --from-report.
#[derive(Debug, clap::Args)]
struct IntakeOptions {
    /// The directory with the attachments of a local report file.
    #[arg(long, requires = "from_report")]
    attachments: Option<PathBuf>,
    /// The PoC candidate to use, by the number --from-report listed.
    #[arg(long, requires = "from_report")]
    poc: Option<usize>,
    /// The command to use, by the number --from-report listed, when the
    /// report runs the PoC in several ways.
    #[arg(long, requires = "from_report")]
    command: Option<usize>,
    /// The affected commit (full hash), instead of the one the rules infer.
    #[arg(long, requires = "from_report")]
    commit: Option<String>,
    /// The repository, for a report whose program is not in [intake.programs].
    /// It must be in the allowlist.
    #[arg(long, requires = "from_report")]
    repo: Option<String>,
}

impl IntakeOptions {
    fn args(self, source: String) -> intake::IntakeArgs {
        intake::IntakeArgs {
            source,
            attachments: self.attachments,
            poc: self.poc,
            commit: self.commit,
            repo: self.repo,
            command: self.command,
        }
    }
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    /// Create the signing key (keys/ed25519.key next to the configuration, mode 0600).
    Init {
        /// Replace an existing key.
        #[arg(long)]
        force: bool,
    },
    /// Show the public key and its id.
    Show,
}

#[derive(Debug, Subcommand)]
enum RecipesCommand {
    /// List the recipes Probative can use, with their origin: built in, or
    /// from your local recipe directory.
    List,
}

/// Exit code for an error in Probative itself.
const EXIT_TOOL_ERROR: u8 = 1;
/// Exit code for `--from-report` when the report lacks something.
const EXIT_INTAKE_STOPPED: u8 = 2;
/// Exit code for a policy refusal.
const EXIT_POLICY: u8 = 3;
/// Exit code for `reproduced`, and for a valid, trusted verdict in `check`.
const EXIT_REPRODUCED: u8 = 0;
/// Exit code for `not_reproduced`.
const EXIT_NOT_REPRODUCED: u8 = 10;
/// Exit code for `inconclusive`.
const EXIT_INCONCLUSIVE: u8 = 20;
/// `check`: valid signature, untrusted key.
const EXIT_UNTRUSTED: u8 = 4;
/// `check`: invalid verdict or signature.
const EXIT_INVALID: u8 = 5;

fn outcome_exit_code(outcome: Option<&str>) -> ExitCode {
    ExitCode::from(match outcome {
        Some("reproduced") => EXIT_REPRODUCED,
        Some("not_reproduced") => EXIT_NOT_REPRODUCED,
        _ => EXIT_INCONCLUSIVE,
    })
}

fn init_logging(verbose: u8) {
    let level = match verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    // A second initialization can only happen in tests; ignoring it is safe.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging(cli.verbose);
    match run(cli.command).await {
        Ok(code) => code,
        Err(e) => {
            output::error(&e);
            ExitCode::from(EXIT_TOOL_ERROR)
        }
    }
}

async fn run(command: Command) -> anyhow::Result<ExitCode> {
    match command {
        Command::Verify {
            manifest,
            from_report,
            intake: intake_options,
            out,
            no_fix,
            json,
            markdown,
        } => {
            let path = probative_core::config_path()?;
            let loaded = probative_core::load_config(&path)?;
            let manifest = match (manifest, from_report) {
                (Some(manifest), _) => manifest,
                (None, Some(source)) => {
                    let args = intake_options.args(source);
                    let prepared = match intake::prepare(&args, &loaded.config)? {
                        intake::Intake::Ready(prepared) => prepared,
                        intake::Intake::Stopped(stop) => {
                            output::intake_stopped(&stop);
                            return Ok(ExitCode::from(EXIT_INTAKE_STOPPED));
                        }
                    };
                    let dir = probative_core::data_dir()?
                        .join("cases")
                        .join(&prepared.case_name);
                    let manifest = intake::write_case(&prepared, &dir, true)?;
                    output::intake_ready(&intake::summary_lines(&prepared), &manifest);
                    manifest
                }
                (None, None) => anyhow::bail!("--manifest or --from-report is required"),
            };
            let args = verify::VerifyArgs { manifest, no_fix };
            match verify::verify(&args, &loaded.config, &loaded.path, &output::progress).await {
                Ok(verified) => {
                    let value = verified.verdict.value();
                    if let Some(out) = out {
                        output::write_private_json(&out, value)?;
                    }
                    if json {
                        output::json(value)?;
                    } else if markdown {
                        output::text(&probative_verdict::markdown::summary(value));
                    } else {
                        output::verdict_summary(value, &verified.path);
                    }
                    Ok(outcome_exit_code(verified.verdict.field("outcome")))
                }
                Err(verify::VerifyError::Policy(message)) => {
                    output::refusal(&message);
                    Ok(ExitCode::from(EXIT_POLICY))
                }
                Err(verify::VerifyError::Tool(e)) => Err(e),
            }
        }
        Command::Check {
            verdict,
            rerun,
            manifest,
        } => {
            let path = probative_core::config_path()?;
            let loaded = probative_core::load_config(&path)?;
            let own = probative_verdict::read_signing_key(&probative_core::signing_key_path(&path))
                .ok()
                .map(|k| k.verifying_key());
            let trust =
                probative_verdict::TrustList::new(&loaded.config.trusted_keys, own.as_ref());
            let bytes = read_limited(&verdict, probative_verdict::check::MAX_VERDICT_BYTES)?;
            let checked = probative_verdict::check(&bytes, &trust)?;
            output::check_result(&checked);
            let code = if !checked.valid {
                EXIT_INVALID
            } else if checked.trusted {
                EXIT_REPRODUCED
            } else {
                EXIT_UNTRUSTED
            };
            if rerun && checked.valid {
                let manifest =
                    manifest.ok_or_else(|| anyhow::anyhow!("--rerun needs --manifest"))?;
                match check::rerun(&checked, &manifest, &loaded.config, &loaded.path).await {
                    Ok(true) => {}
                    Ok(false) => return Ok(ExitCode::from(EXIT_TOOL_ERROR)),
                    Err(verify::VerifyError::Policy(message)) => {
                        output::refusal(&message);
                        return Ok(ExitCode::from(EXIT_POLICY));
                    }
                    Err(verify::VerifyError::Tool(e)) => return Err(e),
                }
            }
            Ok(ExitCode::from(code))
        }
        Command::Keys(command) => {
            let path = probative_core::signing_key_path(&probative_core::config_path()?);
            let (key, created) = match command {
                KeysCommand::Init { force } => {
                    (probative_verdict::write_signing_key(&path, force)?, true)
                }
                KeysCommand::Show => (probative_verdict::read_signing_key(&path)?, false),
            };
            let public = key.verifying_key();
            output::key(
                &path,
                &probative_verdict::key_id(&public),
                &probative_verdict::public_key_base64(&public),
                &probative_verdict::trust_line(&public),
                created,
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Eval {
            dir,
            report,
            filter,
            prune_images,
            results,
        } => {
            let path = probative_core::config_path()?;
            let loaded = probative_core::load_config(&path)?;
            let results = eval::eval(
                &dir,
                &filter,
                prune_images,
                results.as_deref(),
                &loaded.config,
                &loaded.path,
                &output::progress,
            )
            .await?;
            let text = eval::report(&results);
            match report {
                Some(path) => {
                    eval::write_report(&path, &text)?;
                    output::progress(&format!("wrote {}", path.display()));
                }
                None => output::text(&text),
            }
            let false_reproduced = results.iter().filter(|r| r.false_reproduced()).count();
            Ok(if false_reproduced > 0 {
                ExitCode::from(EXIT_TOOL_ERROR)
            } else {
                ExitCode::SUCCESS
            })
        }
        Command::Init {
            from_report: Some(source),
            intake: intake_options,
            out,
            ..
        } => {
            let path = probative_core::config_path()?;
            let loaded = probative_core::load_config(&path)?;
            let args = intake_options.args(source);
            let prepared = match intake::prepare(&args, &loaded.config)? {
                intake::Intake::Ready(prepared) => prepared,
                intake::Intake::Stopped(stop) => {
                    output::intake_stopped(&stop);
                    return Ok(ExitCode::from(EXIT_INTAKE_STOPPED));
                }
            };
            let dir = out.unwrap_or_else(|| PathBuf::from(&prepared.case_name));
            let manifest = intake::write_case(&prepared, &dir, false)?;
            // The written case must load as verify will load it.
            verify::load(
                &verify::VerifyArgs {
                    manifest: manifest.clone(),
                    no_fix: false,
                },
                &loaded.config,
                &loaded.path,
            )
            .map_err(|e| match e {
                verify::VerifyError::Policy(message) => anyhow::anyhow!(message),
                verify::VerifyError::Tool(e) => e,
            })?;
            output::intake_ready(&intake::summary_lines(&prepared), &manifest);
            output::text(&format!(
                "next:   probative verify --manifest {}\n",
                manifest.display()
            ));
            Ok(ExitCode::SUCCESS)
        }
        Command::Init {
            recipe,
            poc_type,
            out,
            ..
        } => {
            let text = probative_core::template::template(&recipe, &poc_type)?;
            match out {
                Some(path) => {
                    use std::io::Write as _;
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", path.display()))?;
                    file.write_all(text.as_bytes())?;
                    output::progress(&format!("wrote {}", path.display()));
                }
                None => output::text(&text),
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Recipes(RecipesCommand::List) => {
            let path = probative_core::config_path()?;
            let loaded = probative_core::load_config(&path)?;
            match probative_build::manual::RecipeStore::load(&loaded.config.recipes_dir) {
                Ok(store) => {
                    output::recipes(store.recipes(), &loaded.config.recipes_dir);
                    Ok(ExitCode::SUCCESS)
                }
                Err(e @ probative_build::BuildError::RecipePolicy(_)) => {
                    output::error(&e.into());
                    Ok(ExitCode::from(EXIT_POLICY))
                }
                Err(e) => Err(e.into()),
            }
        }
        Command::Doctor => {
            let checks = doctor::evaluate(&doctor::observe().await);
            output::doctor_report(&checks);
            Ok(if doctor::any_failed(&checks) {
                ExitCode::from(EXIT_TOOL_ERROR)
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

/// Reads a file of at most `max` bytes.
fn read_limited(path: &std::path::Path, max: usize) -> anyhow::Result<Vec<u8>> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(max).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() <= max,
        "{} is too large to be a verdict",
        path.display()
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn verbosity_is_counted() {
        let cli = Cli::try_parse_from(["probative", "-vv", "doctor"]).unwrap();
        assert_eq!(cli.verbose, 2);
        assert!(matches!(cli.command, Command::Doctor));
        assert!(Cli::try_parse_from(["probative"]).is_err());
        let cli = Cli::try_parse_from(["probative", "recipes", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Recipes(RecipesCommand::List)
        ));
        let cli = Cli::try_parse_from([
            "probative",
            "verify",
            "--manifest",
            "p.toml",
            "--json",
            "--no-fix",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Verify {
                json: true,
                no_fix: true,
                ..
            }
        ));
        assert!(Cli::try_parse_from(["probative", "verify"]).is_err());
        assert!(
            Cli::try_parse_from([
                "probative",
                "verify",
                "--manifest",
                "p",
                "--json",
                "--markdown"
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["probative", "check", "v.json"]).is_ok());
        assert!(Cli::try_parse_from(["probative", "check", "v.json", "--rerun"]).is_err());
        assert!(
            Cli::try_parse_from([
                "probative",
                "check",
                "v.json",
                "--rerun",
                "--manifest",
                "p.toml"
            ])
            .is_ok()
        );
        let cli = Cli::try_parse_from(["probative", "keys", "init", "--force"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Keys(KeysCommand::Init { force: true })
        ));
        assert!(Cli::try_parse_from(["probative", "keys", "show"]).is_ok());
        let cli = Cli::try_parse_from(["probative", "init", "--recipe", "arvo", "--type", "cli"])
            .unwrap();
        assert!(
            matches!(cli.command, Command::Init { ref recipe, ref poc_type, out: None, from_report: None, .. } if recipe == "arvo" && poc_type == "cli")
        );
    }

    #[test]
    fn from_report_options_need_a_report() {
        let cli = Cli::try_parse_from([
            "probative",
            "init",
            "--from-report",
            "https://hackerone.com/reports/1",
            "--poc",
            "2",
        ])
        .unwrap();
        assert!(
            matches!(cli.command, Command::Init { from_report: Some(_), ref intake, .. } if intake.poc == Some(2))
        );
        assert!(Cli::try_parse_from(["probative", "init", "--poc", "2"]).is_err());
        assert!(
            Cli::try_parse_from(["probative", "init", "--from-report", "1", "--type", "cli"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["probative", "verify", "--from-report", "1"]).is_ok());
        assert!(Cli::try_parse_from(["probative", "verify"]).is_err());
        assert!(
            Cli::try_parse_from([
                "probative",
                "verify",
                "--from-report",
                "1",
                "--manifest",
                "p.toml"
            ])
            .is_err()
        );
    }
}
