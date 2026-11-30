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
