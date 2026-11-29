//! The `probative` command-line tool.
//!
//! Only `doctor` exists so far; the other commands arrive with the Reproduce
//! and Verdict phases.

mod doctor;
mod output;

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
}

/// Exit code for an error in Probative itself.
const EXIT_TOOL_ERROR: u8 = 1;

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
    }
}
