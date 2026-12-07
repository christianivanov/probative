//! Checking a verdict file: schema, signature and trust (section 11).
//!
//! The check needs nothing but the file: the public key is in the verdict.
//! Whether that key is trusted is a separate question, answered by the
//! operator's `[trust] keys` (and their own key).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

use crate::VERDICT_SCHEMA;
use crate::keys::key_id;
use crate::verdict::SCHEMA_VERSIONS;

/// Largest verdict file accepted.
pub const MAX_VERDICT_BYTES: usize = 8 * 1024 * 1024;

/// Why a file could not be checked at all.
#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    /// The file is larger than [`MAX_VERDICT_BYTES`].
    #[error("the file is larger than {} MiB, so it is not a verdict", MAX_VERDICT_BYTES / (1024 * 1024))]
    TooLarge,
    /// The file is not JSON.
    #[error("the file is not JSON: {0}")]
    NotJson(serde_json::Error),
    /// The schema compiled into Probative does not compile (a bug).
    #[error("the verdict schema does not compile: {0}")]
    Schema(String),
}

/// Top-level fields every verdict has (`docs/verdict.schema.json`).
const REQUIRED_FIELDS: [&str; 15] = [
    "schema_version",
    "id",
    "created_at",
    "tool_version",
    "manifest_sha256",
    "target",
    "build",
    "poc",
    "runs",
    "outcome",
    "claim_match",
    "dedup_signature",
    "duplicates_of",
    "repro",
    "signature",
];

/// Whether the value has the shape of a verdict this version reads, before
/// the full schema, so the most common problems get a clear message.
fn shape_problem(verdict: &Value) -> Option<String> {
    let Some(map) = verdict.as_object() else {
        return Some("it is not a JSON object".to_owned());
    };
    if let Some(missing) = REQUIRED_FIELDS.iter().find(|f| !map.contains_key(**f)) {
        return Some(format!(
            "it is not a verdict: the field {missing:?} is missing"
        ));
    }
    if !map
        .get("schema_version")
        .and_then(Value::as_str)
        .is_some_and(|v| SCHEMA_VERSIONS.contains(&v))
    {
        return Some(format!(
            "its schema_version is not one this version reads: {}",
            SCHEMA_VERSIONS.join(", ")
        ));
    }
    let known = ["reproduced", "not_reproduced", "inconclusive"];
    if !map
        .get("outcome")
        .and_then(Value::as_str)
        .is_some_and(|o| known.contains(&o))
    {
        return Some("its outcome is not reproduced, not_reproduced or inconclusive".to_owned());
    }
    None
}

/// Public keys the operator trusts.
#[derive(Debug, Clone, Default)]
pub struct TrustList {
    keys: Vec<(String, Vec<u8>)>,
}

impl TrustList {
    /// From `[trust] keys` entries (`<key_id>=<base64 public key>`) and,
    /// optionally, the operator's own public key. Entries whose id does not
    /// match their key are ignored.
    pub fn new(entries: &[String], own: Option<&VerifyingKey>) -> Self {
        let mut keys: Vec<(String, Vec<u8>)> = entries
            .iter()
            .filter_map(|entry| {
                let (id, b64) = entry.split_once('=')?;
                let bytes = STANDARD.decode(b64.trim()).ok()?;
                let array: [u8; 32] = bytes.clone().try_into().ok()?;
                let key = VerifyingKey::from_bytes(&array).ok()?;
                (key_id(&key) == id.trim()).then_some((id.trim().to_owned(), bytes))
            })
            .collect();
        if let Some(own) = own {
            keys.push((key_id(own), own.as_bytes().to_vec()));
        }
        Self { keys }
    }

    fn trusts(&self, id: &str, public: &[u8]) -> bool {
        self.keys
            .iter()
            .any(|(k, bytes)| k == id && bytes == public)
    }
}

/// The result of checking a verdict.
#[derive(Debug, Clone)]
pub struct Checked {
    /// Whether the verdict matches the schema and its signature verifies.
    pub valid: bool,
    /// Why it is not valid.
    pub problem: Option<String>,
    /// Whether the signing key is trusted (only meaningful when valid).
    pub trusted: bool,
    /// The verdict, as read.
    pub verdict: Value,
}

impl Checked {
    /// A string field at the top level, such as `outcome`.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.verdict.get(name).and_then(Value::as_str)
    }

    /// The signing key id, if present.
    pub fn key_id(&self) -> Option<&str> {
        self.verdict
            .get("signature")
            .and_then(|s| s.get("key_id"))
            .and_then(Value::as_str)
    }
}

/// Checks a verdict file's bytes.
pub fn check(bytes: &[u8], trust: &TrustList) -> Result<Checked, CheckError> {
    if bytes.len() > MAX_VERDICT_BYTES {
        return Err(CheckError::TooLarge);
    }
    let verdict: Value = serde_json::from_slice(bytes).map_err(CheckError::NotJson)?;
    let invalid = |verdict: Value, problem: String| Checked {
        valid: false,
        problem: Some(problem),
        trusted: false,
        verdict,
    };

    if let Some(problem) = shape_problem(&verdict) {
        return Ok(invalid(verdict, problem));
    }
    let schema: Value =
        serde_json::from_str(VERDICT_SCHEMA).map_err(|e| CheckError::Schema(e.to_string()))?;
    let validator = jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&schema)
        .map_err(|e| CheckError::Schema(e.to_string()))?;
    let schema_problem = validator.iter_errors(&verdict).next().map(|error| {
        format!(
            "it does not match the verdict schema at {}: {error}",
            error.instance_path()
        )
    });
    if let Some(problem) = schema_problem {
        return Ok(invalid(verdict, problem));
    }

    let signature = verdict.get("signature").cloned().unwrap_or(Value::Null);
    let text = |name: &str| signature.get(name).and_then(Value::as_str).unwrap_or("");
    let public: Option<[u8; 32]> = STANDARD
        .decode(text("public_key"))
        .ok()
        .and_then(|b| b.try_into().ok());
    let signature_bytes: Option<[u8; 64]> = STANDARD
        .decode(text("value"))
        .ok()
        .and_then(|b| b.try_into().ok());
    let (Some(public), Some(signature_bytes)) = (public, signature_bytes) else {
        return Ok(invalid(
            verdict,
            "the signature or public key is malformed".to_owned(),
        ));
    };
    let Ok(key) = VerifyingKey::from_bytes(&public) else {
        return Ok(invalid(
            verdict,
            "the public key is not a valid Ed25519 key".to_owned(),
        ));
    };
    if text("alg") != "ed25519" {
        return Ok(invalid(
            verdict,
            "the signature algorithm is not ed25519".to_owned(),
        ));
    }
    let id = text("key_id").to_owned();
    if key_id(&key) != id {
        return Ok(invalid(
            verdict,
            "the key id does not match the public key".to_owned(),
        ));
    }
    let mut unsigned = verdict.clone();
    if let Value::Object(map) = &mut unsigned {
        map.remove("signature");
    }
    let message = match serde_jcs::to_vec(&unsigned) {
        Ok(message) => message,
        Err(e) => return Ok(invalid(verdict, format!("it cannot be canonicalized: {e}"))),
    };
    if key
        .verify_strict(&message, &Signature::from_bytes(&signature_bytes))
        .is_err()
    {
        return Ok(invalid(
            verdict,
            "the signature does not match the verdict: it was changed after signing, or signed by another key".to_owned(),
        ));
    }
    let trusted = trust.trusts(&id, &public);
    Ok(Checked {
        valid: true,
        problem: None,
        trusted,
        verdict,
    })
}
