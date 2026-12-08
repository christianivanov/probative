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

/// Prints the human summary of a verdict (section 12 of the design).
pub fn verdict_summary(verdict: &serde_json::Value, path: &std::path::Path) {
    for line in verdict_lines(verdict) {
        println!("{line}");
    }
    println!("saved:   {}", path.display());
}

/// The lines of [`verdict_summary`], without the path.
pub fn verdict_lines(v: &serde_json::Value) -> Vec<String> {
    let text = |pointer: &str| v.pointer(pointer).and_then(|x| x.as_str()).unwrap_or("");
    let mut lines = Vec::new();
    let mut outcome = text("/outcome").to_owned();
    if let Some(reason) = v.get("inconclusive_reason").and_then(|x| x.as_str()) {
        outcome.push_str(&format!(" ({reason}"));
        if let Some(detail) = v.get("inconclusive_detail").and_then(|x| x.as_str()) {
            outcome.push_str(&format!(": {detail}"));
        }
        outcome.push(')');
    }
    lines.push(format!("outcome: {outcome}"));
    if v.get("inconclusive_detail").and_then(|x| x.as_str()) == Some("innermost_frame_in_poc") {
        lines.push(
            "note:    the sanitizer error is in the PoC's own code, not in the project".into(),
        );
    }
    if text("/outcome") == "not_reproduced" {
        lines.push(
            "note:    three clean runs with this build; a PoC can depend on its platform, \
             compiler or build options, so this does not prove the report false"
                .into(),
        );
    }
    lines.push(format!(
        "target:  {} @ {}",
        text("/target/repo_url"),
        &text("/target/commit")[..text("/target/commit").len().min(12)]
    ));
    if let Some(finding) = v.get("finding") {
        let access = finding
            .get("access")
            .and_then(|x| x.as_str())
            .map(|a| format!(" {a}"))
            .unwrap_or_default();
        let frames: Vec<&str> = finding
            .get("top_project_frames")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|f| f.as_str()).take(3).collect())
            .unwrap_or_default();
        let at = if frames.is_empty() {
            "no project frame".to_owned()
        } else {
            frames.join(" < ")
        };
        lines.push(format!(
            "finding: {}{access} in {at}",
            text("/finding/kind")
        ));
    }
    if text("/outcome") == "reproduced" {
        lines.push(format!("claim:   {}", text("/claim_match")));
        lines.push(format!(
            "severity hint: {} ({})",
            text("/severity_hint/value"),
            text("/severity_hint/rationale")
        ));
    }
    if let Some(fix) = v.get("fix") {
        let fixed = match fix.get("fixed_by_commit").and_then(|x| x.as_bool()) {
            Some(true) => "fixed by the commit".to_owned(),
            Some(false) => "NOT fixed: the same bug reproduces".to_owned(),
            None => fix
                .get("note")
                .and_then(|x| x.as_str())
                .unwrap_or("not judged")
                .to_owned(),
        };
        lines.push(format!(
            "fix:     {} is {}; {fixed}",
            &text("/fix/commit")[..text("/fix/commit").len().min(12)],
            text("/fix/outcome")
        ));
    }
    if let Some(duplicates) = v.get("duplicates_of").and_then(|x| x.as_array())
        && !duplicates.is_empty()
    {
        lines.push(format!(
            "duplicates: {} earlier verdict(s) with the same signature",
            duplicates.len()
        ));
    }
    lines.push(format!(
        "verdict: {} (key {})",
        text("/id"),
        text("/signature/key_id")
    ));
    lines.push(format!("repeat:  {}", text("/repro/command")));
    lines
}

/// Prints the result of `check`.
pub fn check_result(checked: &probative_verdict::Checked) {
    if checked.valid {
        let trust = if checked.trusted {
            "trusted"
        } else {
            "NOT in your trusted keys"
        };
        println!(
            "valid signature by key {} ({trust})",
            checked.key_id().unwrap_or("?")
        );
        for line in verdict_lines(&checked.verdict) {
            println!("{line}");
        }
    } else {
        println!(
            "INVALID: {}",
            checked.problem.as_deref().unwrap_or("unknown problem")
        );
    }
}

/// Prints the result of `check --rerun`.
pub fn rerun_result(same: bool, verdict: (&str, &str), rerun: (&str, &str)) {
    if same {
        println!("rerun:   same outcome and signature ({})", rerun.0);
    } else {
        println!(
            "rerun:   DIFFERENT: the verdict says {} with signature {}, the rerun gives {} with signature {}",
            verdict.0, verdict.1, rerun.0, rerun.1
        );
    }
}

/// Prints a public key and how others can trust it.
pub fn key(
    path: &std::path::Path,
    key_id: &str,
    public_key: &str,
    trust_line: &str,
    created: bool,
) {
    if created {
        println!("created a signing key at {}", path.display());
    } else {
        println!("signing key: {}", path.display());
    }
    println!("key id:      {key_id}");
    println!("public key:  {public_key}");
    println!();
    println!("To trust verdicts signed with this key, add this entry to [trust] keys:");
    println!("  \"{trust_line}\"");
}

/// Prints what `--from-report` drafted and where it wrote it.
pub fn intake_ready(lines: &[String], manifest: &std::path::Path) {
    for line in lines {
        println!("{line}");
    }
    println!("wrote:  {}", manifest.display());
}

/// Prints why `--from-report` stopped, and the PoC candidates to choose
/// from, if that was the reason.
pub fn intake_stopped(stop: &probative_extract::Stop) {
    println!("stopped: the report does not say enough to write the manifest");
    for reason in &stop.reasons {
        println!("  - {}", crate::intake::printable(reason));
    }
    if !stop.candidates.is_empty() {
        println!("candidates:");
        for (i, c) in stop.candidates.iter().enumerate() {
            println!("  {}. {}", i + 1, crate::intake::printable(c));
        }
        println!("Choose one with --poc <n>.");
    }
    if !stop.commands.is_empty() {
        println!("commands:");
        for (i, c) in stop.commands.iter().enumerate() {
            println!("  {}. {}", i + 1, crate::intake::printable(c));
        }
        println!("Choose one with --command <n>.");
    }
}

/// Prints text as it is on stdout.
pub fn text(text: &str) {
    print!("{text}");
}

/// Prints a fatal error, with its chain of causes.
pub fn error(error: &anyhow::Error) {
    eprintln!("error: {error:#}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_verdict_summary_explains_poc_crashes_and_clean_runs() {
        let in_poc = serde_json::json!({
            "outcome": "inconclusive",
            "inconclusive_reason": "crash_in_dependency",
            "inconclusive_detail": "innermost_frame_in_poc",
            "target": {"repo_url": "https://github.com/curl/curl", "commit": "84c6b1a02fccfb59287a8a3777fff2c42e09199c"}
        });
        let lines = verdict_lines(&in_poc);
        assert_eq!(
            lines[0],
            "outcome: inconclusive (crash_in_dependency: innermost_frame_in_poc)"
        );
        assert!(lines[1].contains("PoC's own code"));
        let clean = serde_json::json!({
            "outcome": "not_reproduced",
            "target": {"repo_url": "https://github.com/curl/curl", "commit": "84c6b1a02fccfb59287a8a3777fff2c42e09199c"}
        });
        assert!(verdict_lines(&clean)[1].contains("does not prove the report false"));
    }

    #[test]
    fn the_summary_counts_failures_and_warnings() {
        assert_eq!(summary(0, 0), "Every check passed.");
        assert_eq!(summary(0, 1), "No check failed; 1 warning.");
        assert_eq!(summary(0, 3), "No check failed; 3 warnings.");
        assert_eq!(summary(1, 0), "1 check failed.");
        assert_eq!(summary(2, 1), "2 checks failed, 1 warning.");
    }
}
