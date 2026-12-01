//! `probative check --rerun`: run a verdict's manifest again and compare.

use std::path::Path;

use probative_core::config::Config;
use probative_verdict::Checked;

use crate::output;
use crate::verify::{self, VerifyArgs, VerifyError};

/// Runs the manifest again and compares the outcome and dedup signature with
/// the checked verdict (never the timestamps). Returns whether they match.
/// The manifest must be the one the verdict was made from, and a manual
/// recipe must still have the hash the verdict recorded.
pub async fn rerun(
    checked: &Checked,
    manifest: &Path,
    config: &Config,
    config_path: &Path,
) -> Result<bool, VerifyError> {
    let args = VerifyArgs {
        manifest: manifest.to_path_buf(),
        no_fix: true,
    };
    let loaded = verify::load(&args, config, config_path)?;
    let recorded = checked.field("manifest_sha256").unwrap_or_default();
    if loaded.manifest_sha256.as_str() != recorded {
        return Err(VerifyError::Tool(anyhow::anyhow!(
            "{} is not the manifest of this verdict: its SHA-256 is {}, the verdict records {recorded}",
            manifest.display(),
            loaded.manifest_sha256
        )));
    }
    let evaluation =
        verify::evaluate(&args, &loaded, config, config_path, &output::progress).await?;
    let recorded_recipe = checked
        .verdict
        .pointer("/build/recipe_sha256")
        .and_then(|v| v.as_str());
    if let Some(recorded_recipe) = recorded_recipe
        && evaluation.context.build.recipe_sha256.as_deref() != Some(recorded_recipe)
    {
        return Err(VerifyError::Tool(anyhow::anyhow!(
            "the manual recipe changed since the verdict: its SHA-256 is {}, the verdict records {recorded_recipe}",
            evaluation
                .context
                .build
                .recipe_sha256
                .as_deref()
                .unwrap_or("missing")
        )));
    }
    let outcome = serde_json::to_value(evaluation.decision.outcome())
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let signature = evaluation
        .decision
        .signature()
        .map_or("null".to_owned(), |s| s.as_str().to_owned());
    let recorded_outcome = checked.field("outcome").unwrap_or_default();
    let recorded_signature = checked.field("dedup_signature").unwrap_or("null");
    let same = outcome == recorded_outcome && signature == recorded_signature;
    output::rerun_result(
        same,
        (recorded_outcome, recorded_signature),
        (&outcome, &signature),
    );
    Ok(same)
}
