//! Everything the CLI prints. This is the only module allowed to write to
//! stdout or stderr directly; the rest of Probative logs with `tracing`.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use probative_build::manual::ManualRecipe;

use crate::doctor::{Check, Status};

/// Prints the `doctor` report and a one-line summary.
pub fn doctor_report(checks: &[Check]) {
    for check in checks {
        let label = match check.status {
            Status::Ok => "ok",
            Status::Warn => "warn",
            Status::Fail => "FAIL",
        };
        println!("{label:<5} {:<10} {}", check.name, check.detail);
    }
    let failed = count(checks, Status::Fail);
    let warnings = count(checks, Status::Warn);
    println!();
    println!("{}", summary(failed, warnings));
}

fn count(checks: &[Check], status: Status) -> usize {
    checks.iter().filter(|c| c.status == status).count()
}

fn summary(failed: usize, warnings: usize) -> String {
    let warnings_text = match warnings {
        0 => String::new(),
        1 => "1 warning".to_owned(),
        n => format!("{n} warnings"),
    };
    match (failed, warnings) {
        (0, 0) => "Every check passed.".to_owned(),
        (0, _) => format!("No check failed; {warnings_text}."),
        (1, 0) => "1 check failed.".to_owned(),
        (n, 0) => format!("{n} checks failed."),
        (1, _) => format!("1 check failed, {warnings_text}."),
        (n, _) => format!("{n} checks failed, {warnings_text}."),
    }
}

/// Prints the recipes, one per line: name, origin and the start of the
/// recipe's SHA-256, plus the file of local recipes.
pub fn recipes(recipes: &[ManualRecipe], local_dir: &std::path::Path) {
    for recipe in recipes {
        let file = recipe
            .path
            .as_ref()
            .map_or(String::new(), |p| format!("  {}", p.display()));
        println!(
            "{:<24} {:<8} sha256:{}{file}",
            recipe.name,
            recipe.source.as_str(),
            &recipe.sha256.as_str()[..16]
        );
    }
    println!();
    println!("Local recipes are read from {}.", local_dir.display());
}

/// Prints a progress line on stderr, for long builds.
pub fn progress(message: &str) {
    eprintln!("probative: {message}");
}

/// Prints a policy refusal.
pub fn refusal(message: &str) {
    eprintln!("refused: {message}");
}

/// Prints a value as pretty JSON on stdout.
pub fn json(value: &impl serde::Serialize) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Writes a value as pretty JSON to a new or truncated file readable only by
/// its owner: it may hold the end of the PoC's output.
pub fn write_private_json(
    path: &std::path::Path,
    value: &impl serde::Serialize,
) -> anyhow::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(serde_json::to_string_pretty(value)?.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(())
}

/// Prints the summary of a provisional `verify`.
pub fn raw_report(report: &crate::verify::RawReport) {
    println!(
        "{} ({} recipe, {})",
        report.repo_url, report.recipe.kind, report.sanitizer
    );
    let sides = std::iter::once(("affected", &report.vulnerable))
        .chain(report.fix.as_ref().map(|fix| ("fix", fix)));
    for (label, side) in sides {
        println!();
        println!("{label} commit {}", side.commit);
        if let Some(failure) = &side.build_failed {
            let timeout = if failure.timed_out {
                " (time limit)"
            } else {
                ""
            };
            println!(
                "  build failed while {}{timeout}: {}",
                failure.stage, failure.detail
            );
            continue;
        }
        println!(
            "  build image {}",
            side.build_image_digest.as_deref().unwrap_or("-")
        );
        for (n, run) in side.runs.iter().enumerate() {
            let mut status = match run.exit_code {
                Some(code) => format!("exit {code}"),
                None => "no exit code".to_owned(),
            };
            if run.oom_killed {
                status.push_str(", killed for memory");
            }
            if run.timed_out {
                status.push_str(", time limit");
            }
            let finding = match &run.asan {
                Some(asan) => format!(
                    "{}{} at {}",
                    asan.kind,
                    asan.access.map(|a| format!(" {a}")).unwrap_or_default(),
                    asan.frames
                        .iter()
                        .find(|f| f.contains(" /src/"))
                        .map_or("?", String::as_str)
                ),
                None => "no AddressSanitizer report".to_owned(),
            };
            println!("  run {}: {status}, {} ms, {finding}", n + 1, run.wall_ms);
        }
    }
    println!();
    println!(
        "No verdict yet: this version runs the PoC but does not decide. Use --json for the raw runs."
    );
}

/// Prints a fatal error, with its chain of causes.
pub fn error(error: &anyhow::Error) {
    eprintln!("error: {error:#}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_summary_counts_failures_and_warnings() {
        assert_eq!(summary(0, 0), "Every check passed.");
        assert_eq!(summary(0, 1), "No check failed; 1 warning.");
        assert_eq!(summary(0, 3), "No check failed; 3 warnings.");
        assert_eq!(summary(1, 0), "1 check failed.");
        assert_eq!(summary(2, 1), "2 checks failed, 1 warning.");
    }
}
