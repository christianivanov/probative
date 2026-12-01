//! The Markdown summary of a verdict (`verify --markdown`, section 12 of the
//! design): ready to paste into an issue or a security advisory.
//!
//! It is built only from the verdict's own fields, so it never contains PoC
//! bytes, sanitizer output or report text, and it always says that it is
//! confidential until disclosure.

use serde_json::Value;

/// Characters of a commit shown in the summary.
const SHORT_COMMIT: usize = 12;

fn text<'a>(v: &'a Value, pointer: &str) -> &'a str {
    v.pointer(pointer).and_then(Value::as_str).unwrap_or("")
}

fn short(commit: &str) -> &str {
    let end = commit
        .char_indices()
        .nth(SHORT_COMMIT)
        .map_or(commit.len(), |(i, _)| i);
    &commit[..end]
}

/// A value in backticks, safe inside a Markdown table cell: no control
/// characters (so no new rows), no backticks and no pipes.
fn code(value: &str) -> String {
    let clean: String = value
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if c == '`' || c == '|' { '\'' } else { c })
        .collect();
    format!("`{clean}`")
}

/// Plain text, safe inside a Markdown table cell.
fn plain(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if c == '|' { '/' } else { c })
        .collect()
}

/// The Markdown summary of a signed verdict.
pub fn summary(v: &Value) -> String {
    let outcome = plain(text(v, "/outcome"));
    let mut rows: Vec<(String, String)> = Vec::new();
    let mut result = code(&outcome);
    if let Some(reason) = v.get("inconclusive_reason").and_then(Value::as_str) {
        result.push_str(&format!(": {}", code(reason)));
        if let Some(detail) = v.get("inconclusive_detail").and_then(Value::as_str) {
            result.push_str(&format!(" ({})", code(detail)));
        }
    }
    rows.push(("Result".into(), result));
    rows.push((
        "Target".into(),
        format!(
            "{} at {}",
            code(text(v, "/target/repo_url")),
            code(short(text(v, "/target/commit")))
        ),
    ));
    if let Some(finding) = v.get("finding") {
        let access = finding
            .get("access")
            .and_then(Value::as_str)
            .map(|a| format!(" ({})", plain(a)))
            .unwrap_or_default();
        let frames: Vec<String> = finding
            .get("top_project_frames")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .take(3)
                    .map(code)
                    .collect()
            })
            .unwrap_or_default();
        let place = if frames.is_empty() {
            "outside the project's code".to_owned()
        } else {
            format!("in {}", frames.join(" ← "))
        };
        rows.push((
            "Finding".into(),
            format!(
                "{}{access} {place} ({})",
                code(text(finding, "/kind")),
                match text(finding, "/sanitizer") {
                    "address" => "AddressSanitizer".to_owned(),
                    "undefined" => "UndefinedBehaviorSanitizer".to_owned(),
                    other => plain(other),
                }
            ),
        ));
    }
    let runs = v.get("runs").and_then(Value::as_array);
    match (runs, v.get("dedup_signature").and_then(Value::as_str)) {
        (Some(runs), _) if runs.is_empty() => {
            rows.push(("Runs".into(), "none: the build failed".into()));
        }
        (Some(runs), Some(signature)) => {
            let agreeing = runs.iter().filter(|r| r["signature"] == signature).count();
            rows.push((
                "Runs".into(),
                format!("{agreeing} of {} with the same signature", runs.len()),
            ));
        }
        (Some(runs), None) => rows.push(("Runs".into(), runs.len().to_string())),
        (None, _) => {}
    }
    if outcome == "reproduced" {
        rows.push(("Report claim".into(), plain(text(v, "/claim_match"))));
        rows.push((
            "Severity hint".into(),
            format!("{} (heuristic)", plain(text(v, "/severity_hint/value"))),
        ));
    }
    if let Some(fix) = v.get("fix") {
        let commit = code(short(text(fix, "/commit")));
        let verdict = match fix.get("fixed_by_commit").and_then(Value::as_bool) {
            Some(true) => "removes the crash".to_owned(),
            Some(false) => "does **not** remove the crash".to_owned(),
            None => format!(
                "not judged: {}",
                plain(fix.get("note").and_then(Value::as_str).unwrap_or("no note"))
            ),
        };
        rows.push((format!("Fix {commit}"), verdict));
    }
    if let Some(duplicates) = v.get("duplicates_of").and_then(Value::as_array)
        && !duplicates.is_empty()
    {
        rows.push((
            "Duplicates".into(),
            format!(
                "{} earlier verdict(s) with the same signature",
                duplicates.len()
            ),
        ));
    }
    rows.push((
        "Verdict".into(),
        format!(
            "{}, signed by key {}",
            code(text(v, "/id")),
            code(text(v, "/signature/key_id"))
        ),
    ));

    let mut out = format!("**Probative verdict: {outcome}**\n\n| | |\n| --- | --- |\n");
    for (name, value) in rows {
        out.push_str(&format!("| {name} | {value} |\n"));
    }
    out.push_str(&format!(
        "\nRe-run with {}, or check the signed verdict with `probative check`. \
         Confidential until disclosure: do not post it publicly while the report is under embargo.\n",
        code(text(v, "/repro/command"))
    ));
    out
}
