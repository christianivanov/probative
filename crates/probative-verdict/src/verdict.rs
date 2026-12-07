//! Building and signing a verdict.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer as _, SigningKey};
use probative_core::{GitSha, RepoUrl, Sanitizer, Sha256};
use probative_oracle::{
    ClaimMatch, Decision, FixControl, FrameClass, InconclusiveReason, Outcome, RunSummary, Severity,
};
use serde::Serialize;
use serde_json::Value;

use crate::keys::{key_id, public_key_base64};

/// The newest verdict format version. Version 0.2 adds `poc.port` and
/// `poc.peer_argv`; a verdict without them is still written as 0.1, so
/// earlier releases keep reading it.
pub const SCHEMA_VERSION: &str = "0.2";
/// Every verdict format version this release reads.
pub const SCHEMA_VERSIONS: [&str; 2] = ["0.1", "0.2"];
/// Project frames listed in a verdict's finding.
const TOP_PROJECT_FRAMES: usize = 5;
/// Longest function name in `top_project_frames`, as in the schema.
const MAX_FRAME_CHARS: usize = 512;

/// Why a verdict could not be built or signed.
#[derive(Debug, thiserror::Error)]
pub enum VerdictError {
    /// Serialization failed.
    #[error("serializing the verdict: {0}")]
    Json(#[from] serde_json::Error),
    /// The clock could not be formatted.
    #[error("formatting the time: {0}")]
    Time(#[from] time::error::Format),
}

/// How the target was built, as the verdict's `build` object records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BuildFacts {
    /// `oss_fuzz`, `arvo` or `manual`.
    pub recipe: String,
    /// The sanitizer.
    pub sanitizer: Sanitizer,
    /// The build image, when the build succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_image_digest: Option<String>,
    /// The pinned base image, when the build succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_image_digest: Option<String>,
    /// The OSS-Fuzz commit, for `oss_fuzz`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oss_fuzz_commit: Option<String>,
    /// The ARVO id, for `arvo`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arvo_id: Option<String>,
    /// The recipe name, for `manual`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manual: Option<String>,
    /// `builtin` or `local`, for `manual`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipe_source: Option<String>,
    /// SHA-256 of the recipe file, for `manual`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipe_sha256: Option<String>,
}

/// The PoC, as the verdict's `poc` object records it. Never its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PocFacts {
    /// `fuzz_input`, `cli`, `harness` or `network`.
    #[serde(rename = "type")]
    pub kind: String,
    /// SHA-256 of the PoC.
    pub sha256: Sha256,
    /// The fuzz target, for `fuzz_input`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fuzz_target: Option<String>,
    /// The binary, for `cli` and `network`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    /// The arguments, with `{poc}` or `{port}` unreplaced.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    /// The language, for `harness` and `network`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    /// `server` or `client`, for `network`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// The port the manifest gave, for `network` (version 0.2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The PoC's own arguments, with `{port}` unreplaced, for `network`
    /// (version 0.2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_argv: Option<Vec<String>>,
}

impl PocFacts {
    /// The oldest format version that can record these facts.
    fn schema_version(&self) -> &'static str {
        if self.port.is_some() || self.peer_argv.is_some() {
            "0.2"
        } else {
            "0.1"
        }
    }
}

/// Everything about a verification that does not come from the oracle.
#[derive(Debug, Clone)]
pub struct VerdictContext {
    /// SHA-256 of the manifest file.
    pub manifest_sha256: Sha256,
    /// The manifest's file name, for the `repro` command.
    pub manifest_file: String,
    /// The repository.
    pub repo_url: RepoUrl,
    /// The affected commit.
    pub commit: GitSha,
    /// The fix commit from the manifest.
    pub fix_commit: Option<GitSha>,
    /// The build.
    pub build: BuildFacts,
    /// The PoC.
    pub poc: PocFacts,
    /// The run image, when the build succeeded.
    pub run_image_digest: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct TargetJson {
    repo_url: String,
    commit: String,
    fix_commit: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct FindingJson {
    sanitizer: Sanitizer,
    kind: probative_core::BugKind,
    access: Option<probative_core::Access>,
    top_project_frames: Vec<String>,
    summary_line: String,
}

#[derive(Debug, Clone, Serialize)]
struct SeverityJson {
    value: Severity,
    rationale: String,
    source: &'static str,
}

#[derive(Debug, Clone, Serialize)]
struct FixJson {
    commit: String,
    outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    fixed_by_commit: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ReproJson {
    manifest_sha256: String,
    command: String,
}

/// A verdict before it is signed. Only [`UnsignedVerdict::new`] creates one,
/// and only from the oracle's [`Decision`]; it has no `Deserialize`.
#[derive(Debug, Clone, Serialize)]
pub struct UnsignedVerdict {
    schema_version: &'static str,
    id: String,
    created_at: String,
    tool_version: String,
    manifest_sha256: String,
    target: TargetJson,
    build: BuildFacts,
    poc: PocFacts,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_image_digest: Option<String>,
    runs: Vec<RunSummary>,
    outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    inconclusive_reason: Option<InconclusiveReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inconclusive_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    finding: Option<FindingJson>,
    claim_match: ClaimMatch,
    #[serde(skip_serializing_if = "Option::is_none")]
    severity_hint: Option<SeverityJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fix: Option<FixJson>,
    dedup_signature: Option<Sha256>,
    duplicates_of: Vec<String>,
    repro: ReproJson,
}

impl UnsignedVerdict {
    /// Builds a verdict from the oracle's decision on the affected commit,
    /// the fix control (with the fix commit) if the fix was run, and the ids
    /// of stored verdicts with the same signature.
    pub fn new(
        context: VerdictContext,
        decision: &Decision,
        fix: Option<(&GitSha, &FixControl)>,
        duplicates_of: Vec<String>,
    ) -> Result<Self, VerdictError> {
        let created_at = time::OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .unwrap_or_else(|_| time::OffsetDateTime::now_utc())
            .format(&time::format_description::well_known::Rfc3339)?;
        let build_failed = decision.reason() == Some(InconclusiveReason::BuildFailed);
        let finding = decision.finding().map(|f| FindingJson {
            sanitizer: f.sanitizer,
            kind: f.kind.clone(),
            access: f.access,
            top_project_frames: f
                .frames
                .iter()
                .filter(|frame| frame.class == FrameClass::Project)
                .take(TOP_PROJECT_FRAMES)
                .map(|frame| frame.function.chars().take(MAX_FRAME_CHARS).collect())
                .collect(),
            summary_line: f.summary_line.clone(),
        });
        let command = format!("probative verify --manifest {}", context.manifest_file);
        Ok(Self {
            schema_version: context.poc.schema_version(),
            id: uuid::Uuid::now_v7().to_string(),
            created_at,
            tool_version: format!("probative {}", env!("CARGO_PKG_VERSION")),
            manifest_sha256: context.manifest_sha256.as_str().to_owned(),
            target: TargetJson {
                repo_url: context.repo_url.as_str().to_owned(),
                commit: context.commit.as_str().to_owned(),
                fix_commit: context.fix_commit.as_ref().map(|c| c.as_str().to_owned()),
            },
            build: context.build,
            poc: context.poc,
            run_image_digest: if build_failed {
                None
            } else {
                context.run_image_digest
            },
            runs: decision.runs().to_vec(),
            outcome: decision.outcome(),
            inconclusive_reason: decision.reason(),
            inconclusive_detail: decision.detail().map(str::to_owned),
            finding: if build_failed { None } else { finding },
            claim_match: decision.claim_match(),
            severity_hint: decision.severity().map(|s| SeverityJson {
                value: s.value,
                rationale: s.rationale.clone(),
                source: "heuristic",
            }),
            fix: fix.map(|(commit, control)| FixJson {
                commit: commit.as_str().to_owned(),
                outcome: control.outcome(),
                fixed_by_commit: control.fixed_by_commit(),
                note: control.note().map(str::to_owned),
            }),
            dedup_signature: decision.signature().cloned(),
            duplicates_of,
            repro: ReproJson {
                manifest_sha256: context.manifest_sha256.as_str().to_owned(),
                command,
            },
        })
    }

    /// The verdict id (UUID v7).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The canonical bytes that are signed: the JCS serialization of this
    /// verdict, which has no `signature` field.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, VerdictError> {
        Ok(serde_jcs::to_vec(self)?)
    }

    /// Signs the verdict.
    pub fn sign(self, key: &SigningKey) -> Result<SignedVerdict, VerdictError> {
        let bytes = self.signed_bytes()?;
        let signature = key.sign(&bytes);
        let public = key.verifying_key();
        let mut value = serde_json::to_value(&self)?;
        if let Value::Object(map) = &mut value {
            map.insert(
                "signature".to_owned(),
                serde_json::json!({
                    "alg": "ed25519",
                    "key_id": key_id(&public),
                    "public_key": public_key_base64(&public),
                    "value": STANDARD.encode(signature.to_bytes()),
                }),
            );
        }
        Ok(SignedVerdict { value })
    }
}

/// A signed verdict, ready to be written. Created only by
/// [`UnsignedVerdict::sign`].
#[derive(Debug, Clone, PartialEq)]
pub struct SignedVerdict {
    value: Value,
}

impl SignedVerdict {
    /// The verdict as JSON.
    pub fn value(&self) -> &Value {
        &self.value
    }

    /// A string field at the top level, such as `id` or `outcome`.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.value.get(name).and_then(Value::as_str)
    }

    /// The verdict as pretty-printed JSON, with a final newline.
    pub fn to_pretty_json(&self) -> Result<String, VerdictError> {
        Ok(format!("{}\n", serde_json::to_string_pretty(&self.value)?))
    }
}
