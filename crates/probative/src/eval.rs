//! `probative eval`: run every case of an evaluation directory and report
//! how the verdicts compare with what each case expects (section 18 of the
//! design).
//!
//! A case is a directory with a `probative.toml`, its PoC and an
//! `expected.toml`. Cases run one at a time; nothing is signed or stored.
//! The run fails (exit code 1) if any case is `reproduced` without expecting
//! it: that is the number the project promises to keep at zero.
//!
//! With a results file (`--results`), every finished case is saved as one
//! JSON line, and a later run skips the cases already there whose
//! `expected.toml` has not changed. A long evaluation can then run in batches
//! and resume after an interruption, and the report covers every saved case.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use probative_core::config::Config;
use probative_oracle::Outcome;
use probative_sandbox::docker::DockerHost;
use probative_sandbox::{DockerBackend, ImageDigest, SandboxBackend};
use serde::{Deserialize, Serialize};

use crate::verify::{self, VerifyArgs, VerifyError};

/// Markers around the generated part of an existing report file.
pub const RESULTS_START: &str = "<!-- probative eval: results start -->";
/// See [`RESULTS_START`].
pub const RESULTS_END: &str = "<!-- probative eval: results end -->";
/// z for a 95 % confidence interval.
const Z95: f64 = 1.959_964;

/// What a case expects (`expected.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    /// `reproduced`, `not_reproduced` or `inconclusive`.
    pub outcome: String,
    /// If not empty, the expected claim match.
    #[serde(default)]
    pub claim_match: String,
    /// If not empty, the expected reason of an inconclusive result.
    #[serde(default)]
    pub inconclusive_reason: String,
    /// If set, whether the fix commit must fix the bug.
    #[serde(default)]
    pub fixed_by_commit: Option<bool>,
    /// The evaluation group, for the report.
    #[serde(default)]
    pub group: String,
    /// Free notes.
    #[serde(default)]
    pub notes: String,
}

/// The result of one case, also one line of a results file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CaseResult {
    /// The case's directory name.
    pub id: String,
    /// What it expects.
    pub expected: Expected,
    /// The outcome, if the case ran.
    pub outcome: Option<String>,
    /// The inconclusive reason, if any.
    pub reason: Option<String>,
    /// The detail of the inconclusive reason, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The claim match.
    pub claim_match: Option<String>,
    /// The fix control's result, if the fix ran.
    pub fixed_by_commit: Option<bool>,
    /// The bug kind found, if any.
    pub kind: Option<String>,
    /// The PoC type.
    pub poc_type: String,
    /// The base image digest.
    pub base_image: Option<String>,
    /// Why the case did not run.
    pub error: Option<String>,
    /// Wall-clock time.
    pub seconds: f64,
}

impl CaseResult {
    /// Whether everything the case expects happened.
    pub fn passed(&self) -> bool {
        let Some(outcome) = &self.outcome else {
            return false;
        };
        let e = &self.expected;
        *outcome == e.outcome
            && (e.claim_match.is_empty() || self.claim_match.as_deref() == Some(&e.claim_match))
            && (e.inconclusive_reason.is_empty()
                || self.reason.as_deref() == Some(&e.inconclusive_reason))
            && (e.fixed_by_commit.is_none() || self.fixed_by_commit == e.fixed_by_commit)
    }

    /// `reproduced` where the case does not expect it.
    pub fn false_reproduced(&self) -> bool {
        self.outcome.as_deref() == Some("reproduced") && self.expected.outcome != "reproduced"
    }
}

fn outcome_name(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Reproduced => "reproduced",
        Outcome::NotReproduced => "not_reproduced",
        Outcome::Inconclusive => "inconclusive",
    }
}

/// The case directories under `dir` that contain an `expected.toml` and
/// whose name contains one of `filters` (any name if there are none),
/// sorted.
pub fn cases(dir: &Path, filters: &[String]) -> anyhow::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in
        std::fs::read_dir(dir).map_err(|e| anyhow::anyhow!("cannot read {}: {e}", dir.display()))?
    {
        let path = entry?.path();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if path.join("expected.toml").is_file()
            && (filters.is_empty() || filters.iter().any(|f| name.contains(f.as_str())))
        {
            found.push(path);
        }
    }
    found.sort();
    Ok(found)
}

/// Runs one case.
async fn run_case(
    case: &Path,
    config: &Config,
    config_path: &Path,
    progress: &dyn Fn(&str),
) -> (CaseResult, Vec<String>) {
    let mut images = Vec::new();
    let id = case
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut result = CaseResult {
        id: id.clone(),
        ..CaseResult::default()
    };
    match read_expected(case) {
        Ok(expected) => result.expected = expected,
        Err(e) => {
            result.error = Some(format!("expected.toml: {e}"));
            return (result, images);
        }
    }
    let args = VerifyArgs {
        manifest: case.join("probative.toml"),
        no_fix: false,
    };
    let started = Instant::now();
    progress(&format!("case {id}"));
    let evaluation = match verify::load(&args, config, config_path) {
        Ok(loaded) => verify::evaluate(&args, &loaded, config, config_path, progress).await,
        Err(e) => Err(e),
    };
    result.seconds = started.elapsed().as_secs_f64();
    match evaluation {
        Ok(evaluation) => {
            let decision = &evaluation.decision;
            result.outcome = Some(outcome_name(decision.outcome()).to_owned());
            result.reason = decision.reason().map(|r| r.as_str().to_owned());
            result.detail = decision.detail().map(str::to_owned);
            result.claim_match = serde_json::to_value(decision.claim_match())
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned));
            result.kind = decision.finding().map(|f| f.kind.as_str().to_owned());
            result.fixed_by_commit = evaluation
                .fix
                .as_ref()
                .and_then(|(_, c)| c.fixed_by_commit());
            result.poc_type = evaluation.context.poc.kind.clone();
            result.base_image = evaluation.context.build.base_image_digest.clone();
            images = evaluation.images;
        }
        Err(VerifyError::Policy(message)) => {
            result.error = Some(format!("refused: {}", first_line(&message)));
        }
        Err(VerifyError::Tool(e)) => result.error = Some(format!("{e:#}")),
    }
    (result, images)
}

/// Removes images, logging what cannot be removed.
async fn remove_images(backend: &DockerBackend, images: &[String]) {
    for image in images {
        if let Ok(digest) = ImageDigest::new(image.clone())
            && let Err(e) = backend.remove_image(&digest).await
        {
            tracing::warn!(error = %e, "could not remove an image after a case");
        }
    }
}

fn read_expected(case: &Path) -> anyhow::Result<Expected> {
    let text = std::fs::read_to_string(case.join("expected.toml"))?;
    Ok(toml::from_str(&text)?)
}

fn case_id(case: &Path) -> String {
    case.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The results saved in a results file; an absent file holds none.
pub fn read_results(path: &Path) -> anyhow::Result<Vec<CaseResult>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => anyhow::bail!("cannot read {}: {e}", path.display()),
    };
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .enumerate()
        .map(|(n, line)| {
            serde_json::from_str(line)
                .map_err(|e| anyhow::anyhow!("{} line {}: {e}", path.display(), n + 1))
        })
        .collect()
}

/// Replaces a results file with `results`, one JSON line each, through a
/// temporary file so an interruption never leaves half a file.
fn write_results(path: &Path, results: &[CaseResult]) -> anyhow::Result<()> {
    let mut text = String::new();
    for result in results {
        text.push_str(&serde_json::to_string(result)?);
        text.push('\n');
    }
    let tmp = path.with_extension("jsonl.tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Whether a saved result can stand for this case: it ran, and the case
/// still expects the same.
fn reusable(saved: &CaseResult, case: &Path) -> bool {
    saved.outcome.is_some() && read_expected(case).is_ok_and(|expected| expected == saved.expected)
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or(text)
}

/// Runs every case. Errors in a case are recorded and the next case runs.
///
/// With `results_file`, cases saved there with the same expectations are not
/// run again, each finished case is saved at once, and the returned results
/// are every case of `dir` that has one, whatever `filters` select.
///
/// With `prune`, a case's images are removed once the next case that runs
/// does not use them, so consecutive cases on the same ARVO image (such as a
/// case and its `-different-claim` variant) pull it once; whatever is left is
/// removed at the end.
pub async fn eval(
    dir: &Path,
    filters: &[String],
    prune: bool,
    results_file: Option<&Path>,
    config: &Config,
    config_path: &Path,
    progress: &dyn Fn(&str),
) -> anyhow::Result<Vec<CaseResult>> {
    let backend = DockerBackend::new(&DockerHost::connect()?);
    let mut saved = match results_file {
        Some(path) => read_results(path)?,
        None => Vec::new(),
    };
    let mut results = Vec::new();
    let mut pending: Vec<String> = Vec::new();
    for case in cases(dir, filters)? {
        let id = case_id(&case);
        if let Some(done) = saved.iter().find(|r| r.id == id)
            && reusable(done, &case)
        {
            progress(&format!("{id}: already in the results file"));
            continue;
        }
        let (result, images) = run_case(&case, config, config_path, progress).await;
        if prune {
            let unused: Vec<String> = pending
                .drain(..)
                .filter(|image| !images.contains(image))
                .collect();
            remove_images(&backend, &unused).await;
            pending = images;
        }
        progress(&format!(
            "{}: {} ({})",
            result.id,
            result.outcome.as_deref().unwrap_or("error"),
            if result.passed() {
                "as expected"
            } else {
                "NOT as expected"
            }
        ));
        if let Some(path) = results_file {
            saved.retain(|r| r.id != result.id);
            saved.push(result.clone());
            saved.sort_by(|a, b| a.id.cmp(&b.id));
            write_results(path, &saved)?;
        }
        results.push(result);
    }
    remove_images(&backend, &pending).await;
    if results_file.is_none() {
        return Ok(results);
    }
    // The report covers every case of the directory with a usable result.
    let mut all = Vec::new();
    for case in cases(dir, &[])? {
        let id = case_id(&case);
        if let Some(result) = saved.iter().find(|r| r.id == id) {
            all.push(result.clone());
        }
    }
    Ok(all)
}

/// The 95 % Wilson score interval of `k` successes in `n` trials.
pub fn wilson(k: usize, n: usize) -> Option<(f64, f64)> {
    if n == 0 {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let (k, n) = (k as f64, n as f64);
    let p = k / n;
    let z2 = Z95 * Z95;
    let denominator = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denominator;
    let half = Z95 * (p * (1.0 - p) / n + z2 / (4.0 * n * n)).sqrt() / denominator;
    Some(((center - half).max(0.0), (center + half).min(1.0)))
}

fn rate(k: usize, n: usize) -> String {
    match wilson(k, n) {
        None => "no cases".to_owned(),
        Some((low, high)) => {
            #[allow(clippy::cast_precision_loss)]
            let p = 100.0 * k as f64 / n as f64;
            format!(
                "{k} of {n} ({p:.1} %; 95 % CI {:.1} to {:.1} %)",
                100.0 * low,
                100.0 * high
            )
        }
    }
}

/// The Markdown results section.
pub fn report(results: &[CaseResult]) -> String {
    let mut out = String::new();
    let ran: Vec<&CaseResult> = results.iter().filter(|r| r.outcome.is_some()).collect();
    let false_reproduced = results.iter().filter(|r| r.false_reproduced()).count();
    let not_positive = ran
        .iter()
        .filter(|r| r.expected.outcome != "reproduced")
        .count();
    let positives: Vec<&&CaseResult> = ran
        .iter()
        .filter(|r| r.expected.outcome == "reproduced")
        .collect();
    let reproduced = positives
        .iter()
        .filter(|r| r.outcome.as_deref() == Some("reproduced"))
        .count();
    let fixes: Vec<&&CaseResult> = ran
        .iter()
        .filter(|r| r.expected.fixed_by_commit == Some(true))
        .collect();
    let fixed = fixes
        .iter()
        .filter(|r| r.fixed_by_commit == Some(true))
        .count();
    let passed = results.iter().filter(|r| r.passed()).count();

    let _ = writeln!(out, "## Results\n");
    let _ = writeln!(
        out,
        "Generated by `probative eval` with Probative {} on {}.\n",
        env!("CARGO_PKG_VERSION"),
        time::OffsetDateTime::now_utc().date()
    );
    let _ = writeln!(out, "| Metric | Result |\n| --- | --- |");
    let _ = writeln!(
        out,
        "| Cases | {} ({} ran, {} as expected) |",
        results.len(),
        ran.len(),
        passed
    );
    let bound = wilson(false_reproduced, not_positive)
        .map_or("-".to_owned(), |(_, high)| format!("{:.1} %", 100.0 * high));
    let _ = writeln!(
        out,
        "| False `reproduced` | **{false_reproduced}** of {not_positive} cases that do not expect it (95 % upper bound on the rate: {bound}) |"
    );
    let _ = writeln!(
        out,
        "| Reproduction rate | {} |",
        rate(reproduced, positives.len())
    );
    let _ = writeln!(
        out,
        "| Fix confirmed by the fix commit | {} |",
        rate(fixed, fixes.len())
    );
    #[allow(clippy::cast_precision_loss)]
    let mean = if ran.is_empty() {
        0.0
    } else {
        ran.iter().map(|r| r.seconds).sum::<f64>() / ran.len() as f64
    };
    let _ = writeln!(out, "| Mean time per case | {mean:.0} s |");
    let _ = writeln!(out, "| Cache hit rate | not measured yet |\n");

    let mut groups: Vec<&str> = results.iter().map(|r| r.expected.group.as_str()).collect();
    groups.sort_unstable();
    groups.dedup();
    let _ = writeln!(
        out,
        "### By group\n\n| Group | As expected |\n| --- | --- |"
    );
    for group in groups {
        let in_group: Vec<_> = results
            .iter()
            .filter(|r| r.expected.group == group)
            .collect();
        let ok = in_group.iter().filter(|r| r.passed()).count();
        let name = if group.is_empty() { "(none)" } else { group };
        let _ = writeln!(out, "| {name} | {ok} of {} |", in_group.len());
    }

    let mut reasons: Vec<&str> = ran.iter().filter_map(|r| r.reason.as_deref()).collect();
    reasons.sort_unstable();
    if !reasons.is_empty() {
        let _ = writeln!(
            out,
            "\n### Inconclusive results by reason\n\n| Reason | Cases |\n| --- | --- |"
        );
        let mut unique = reasons.clone();
        unique.dedup();
        for reason in unique {
            let n = reasons.iter().filter(|r| **r == reason).count();
            let _ = writeln!(out, "| `{reason}` | {n} |");
        }
    }

    let _ = writeln!(
        out,
        "\n### Cases\n\n| Case | Group | PoC | Expected | Result | Claim | Fix | Time | | Notes |\n| --- | --- | --- | --- | --- | --- | --- | --: | --- | --- |"
    );
    for r in results {
        let result = match (&r.outcome, &r.reason, &r.error) {
            (Some(o), Some(reason), _) => match &r.detail {
                Some(detail) => format!("{o} (`{reason}`: `{detail}`)"),
                None => format!("{o} (`{reason}`)"),
            },
            (Some(o), None, _) => o.clone(),
            (None, _, Some(e)) => format!(
                "error: {}",
                e.replace('|', "/").chars().take(120).collect::<String>()
            ),
            (None, _, None) => "-".to_owned(),
        };
        let fix = match r.fixed_by_commit {
            Some(true) => "fixed",
            Some(false) => "not fixed",
            None => "-",
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {fix} | {:.0} s | {} | {} |",
            r.id,
            r.expected.group,
            if r.poc_type.is_empty() {
                "-"
            } else {
                &r.poc_type
            },
            r.expected.outcome,
            result,
            r.claim_match.as_deref().unwrap_or("-"),
            r.seconds,
            if r.false_reproduced() {
                "**FALSE REPRODUCED**"
            } else if r.passed() {
                "ok"
            } else {
                "differs"
            },
            r.expected.notes.replace('|', "/")
        );
    }
    let mut images: Vec<(&str, &str)> = results
        .iter()
        .filter_map(|r| r.base_image.as_deref().map(|d| (r.id.as_str(), d)))
        .collect();
    images.sort_unstable();
    if !images.is_empty() {
        let _ = writeln!(out, "\n### Base images\n\n| Case | Digest |\n| --- | --- |");
        for (id, digest) in images {
            let _ = writeln!(out, "| {id} | `{digest}` |");
        }
    }
    out
}

/// Writes the results into `path`: between the markers if the file has
/// them, otherwise as the whole file.
pub fn write_report(path: &Path, results: &str) -> anyhow::Result<()> {
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let text = match (existing.find(RESULTS_START), existing.find(RESULTS_END)) {
        (Some(start), Some(end)) if start < end => format!(
            "{}{RESULTS_START}\n\n{results}\n{}",
            &existing[..start],
            &existing[end..]
        ),
        _ => results.to_owned(),
    };
    std::fs::write(path, text)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(outcome: Option<&str>, expected: &str) -> CaseResult {
        CaseResult {
            id: "c".into(),
            expected: Expected {
                outcome: expected.into(),
                group: "g".into(),
                ..Expected::default()
            },
            outcome: outcome.map(str::to_owned),
            ..CaseResult::default()
        }
    }

    #[test]
    fn wilson_intervals_match_known_values() {
        let (low, high) = wilson(0, 300).unwrap();
        assert!(low < 1e-9 && (high - 0.0126).abs() < 0.001, "{low} {high}");
        let (low, high) = wilson(18, 20).unwrap();
        assert!(
            (low - 0.699).abs() < 0.002 && (high - 0.972).abs() < 0.002,
            "{low} {high}"
        );
        assert_eq!(wilson(1, 0), None);
    }

    #[test]
    fn cases_pass_only_when_every_expectation_holds() {
        assert!(case(Some("reproduced"), "reproduced").passed());
        assert!(!case(Some("inconclusive"), "reproduced").passed());
        assert!(!case(None, "reproduced").passed());
        let mut c = case(Some("reproduced"), "reproduced");
        c.expected.claim_match = "matches".into();
        c.claim_match = Some("different".into());
        assert!(!c.passed());
        c.claim_match = Some("matches".into());
        c.expected.fixed_by_commit = Some(true);
        assert!(!c.passed());
        c.fixed_by_commit = Some(true);
        assert!(c.passed());
        assert!(case(Some("reproduced"), "not_reproduced").false_reproduced());
        assert!(!case(Some("reproduced"), "reproduced").false_reproduced());
        assert!(!case(Some("inconclusive"), "not_reproduced").false_reproduced());
    }

    #[test]
    fn the_report_counts_false_reproduced_and_rates() {
        let results = [
            case(Some("reproduced"), "reproduced"),
            case(Some("inconclusive"), "reproduced"),
            case(Some("reproduced"), "not_reproduced"),
            case(None, "not_reproduced"),
        ];
        let text = report(&results);
        assert!(
            text.contains("| False `reproduced` | **1** of 1 cases"),
            "{text}"
        );
        assert!(
            text.contains("| Reproduction rate | 1 of 2 (50.0 %"),
            "{text}"
        );
        assert!(text.contains("**FALSE REPRODUCED**"), "{text}");
        assert!(text.contains("| g | 1 of 4 |"), "{text}");
    }

    #[test]
    fn results_files_round_trip_and_tolerate_absence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("results.jsonl");
        assert!(read_results(&path).unwrap().is_empty());
        let results = vec![
            case(Some("reproduced"), "reproduced"),
            case(None, "not_reproduced"),
        ];
        write_results(&path, &results).unwrap();
        let read = read_results(&path).unwrap();
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].outcome.as_deref(), Some("reproduced"));
        assert_eq!(read[1].expected.outcome, "not_reproduced");
        std::fs::write(&path, "not json\n").unwrap();
        assert!(read_results(&path).is_err());
    }

    #[test]
    fn saved_results_are_reused_only_with_the_same_expectations() {
        let dir = tempfile::tempdir().unwrap();
        let case_dir = dir.path().join("arvo-1");
        std::fs::create_dir(&case_dir).unwrap();
        std::fs::write(
            case_dir.join("expected.toml"),
            "outcome = \"reproduced\"\ngroup = \"g\"\n",
        )
        .unwrap();
        let saved = case(Some("reproduced"), "reproduced");
        assert!(reusable(&saved, &case_dir));
        // A case that did not run is run again.
        assert!(!reusable(&case(None, "reproduced"), &case_dir));
        // So is a case whose expectations changed.
        std::fs::write(
            case_dir.join("expected.toml"),
            "outcome = \"inconclusive\"\n",
        )
        .unwrap();
        assert!(!reusable(&saved, &case_dir));
    }

    #[test]
    fn reports_replace_only_the_marked_section() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("BENCHMARK.md");
        std::fs::write(
            &path,
            format!("# Title\n\nmethod\n\n{RESULTS_START}\nold\n{RESULTS_END}\n\nfooter\n"),
        )
        .unwrap();
        write_report(&path, "new results\n").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.starts_with("# Title\n\nmethod\n\n")
                && text.contains("new results")
                && text.ends_with("footer\n"),
            "{text}"
        );
        assert!(!text.contains("old"));
        let plain = dir.path().join("report.md");
        write_report(&plain, "only\n").unwrap();
        assert_eq!(std::fs::read_to_string(&plain).unwrap(), "only\n");
    }
}
