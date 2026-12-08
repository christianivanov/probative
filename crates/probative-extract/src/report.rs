//! A report as the extractor reads it: its text, when it was sent, and its
//! attachments.
//!
//! Everything here is untrusted data. Nothing is executed, and the text is
//! never logged above `debug`.

use serde::Deserialize;

use crate::ExtractError;

/// The largest report text the extractor reads, in bytes.
pub const MAX_TEXT_BYTES: usize = 1 << 20;
/// The largest attachment the extractor keeps, in bytes.
pub const MAX_ATTACHMENT_BYTES: u64 = 16 << 20;
/// The most attachments the extractor looks at.
pub const MAX_ATTACHMENTS: usize = 32;

/// Where a report came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportSource {
    /// A disclosed HackerOne report, by id.
    HackerOne {
        /// The report id.
        id: String,
    },
    /// A local file.
    File {
        /// The file name, as the user gave it.
        name: String,
    },
}

/// A report: its text and its attachments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeReport {
    /// Where it came from.
    pub source: ReportSource,
    /// The bug bounty program it was sent to (HackerOne's team handle), if
    /// known.
    pub program: Option<String>,
    /// The title.
    pub title: String,
    /// The body, as Markdown.
    pub text: String,
    /// When it was sent (RFC 3339), if known.
    pub submitted_at: Option<String>,
    /// The attachments that were downloaded or found next to the file.
    pub attachments: Vec<Attachment>,
}

/// One attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    /// The name the reporter gave it.
    pub name: String,
    /// Its bytes.
    pub bytes: Vec<u8>,
}

/// An attachment of a HackerOne report that has not been downloaded yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentRef {
    /// The name the reporter gave it.
    pub name: String,
    /// Where HackerOne serves it (a short-lived URL).
    pub url: String,
    /// Its size, as HackerOne states it.
    pub size: u64,
}

#[derive(Deserialize)]
struct RawHackerOne {
    id: serde_json::Value,
    title: Option<String>,
    vulnerability_information: Option<String>,
    submitted_at: Option<String>,
    created_at: Option<String>,
    team: Option<RawTeam>,
    #[serde(default)]
    attachments: Vec<RawAttachment>,
}

#[derive(Deserialize)]
struct RawTeam {
    handle: Option<String>,
}

#[derive(Deserialize)]
struct RawAttachment {
    file_name: Option<String>,
    expiring_url: Option<String>,
    file_size: Option<u64>,
}

/// Reads the JSON HackerOne serves for a disclosed report
/// (`https://hackerone.com/reports/<id>.json`). The attachments are listed,
/// not downloaded: the caller decides which ones to fetch.
pub fn parse_hackerone(json: &[u8]) -> Result<(IntakeReport, Vec<AttachmentRef>), ExtractError> {
    let raw: RawHackerOne = serde_json::from_slice(json)
        .map_err(|e| ExtractError::Report(format!("not a HackerOne report: {e}")))?;
    let id = match raw.id {
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) if s.bytes().all(|b| b.is_ascii_digit()) => s,
        _ => return Err(ExtractError::Report("the report has no numeric id".into())),
    };
    let text = raw.vulnerability_information.unwrap_or_default();
    if text.len() > MAX_TEXT_BYTES {
        return Err(ExtractError::Report("the report text is too large".into()));
    }
    let attachments = raw
        .attachments
        .into_iter()
        .filter_map(|a| {
            Some(AttachmentRef {
                name: a.file_name?,
                url: a.expiring_url?,
                size: a.file_size.unwrap_or(0),
            })
        })
        .take(MAX_ATTACHMENTS)
        .collect();
    let report = IntakeReport {
        source: ReportSource::HackerOne { id },
        program: raw.team.and_then(|t| t.handle),
        title: raw.title.unwrap_or_default(),
        text,
        submitted_at: raw.submitted_at.or(raw.created_at),
        attachments: Vec::new(),
    };
    Ok((report, attachments))
}

/// A file name safe to write under the case directory: ASCII letters,
/// digits, `.`, `_` and `-`, not starting with a dot, at most 100 bytes.
/// Other characters become `_`, and leading dots are dropped (`.netrc`
/// becomes `netrc`). The bytes of the file never change.
pub fn safe_file_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_start_matches('.');
    let mut out: String = trimmed.chars().take(100).collect();
    if out.is_empty() {
        out = "poc".to_owned();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_hackerone_report() {
        let json = br#"{"id": 123, "title": "UAF in parse", "vulnerability_information": "body",
            "submitted_at": "2026-01-02T03:04:05.000Z", "team": {"handle": "example"},
            "attachments": [{"file_name": "poc.c", "expiring_url": "https://x.invalid/a", "file_size": 10},
                            {"file_name": "no-url.txt"}]}"#;
        let (report, attachments) = parse_hackerone(json).unwrap();
        assert_eq!(report.source, ReportSource::HackerOne { id: "123".into() });
        assert_eq!(report.program.as_deref(), Some("example"));
        assert_eq!(report.text, "body");
        assert_eq!(
            report.submitted_at.as_deref(),
            Some("2026-01-02T03:04:05.000Z")
        );
        assert_eq!(attachments.len(), 1);
        assert_eq!(attachments[0].name, "poc.c");
    }

    #[test]
    fn refuses_what_is_not_a_report() {
        assert!(parse_hackerone(b"<html>").is_err());
        assert!(parse_hackerone(br#"{"id": "../x"}"#).is_err());
    }

    #[test]
    fn file_names_are_made_safe() {
        assert_eq!(safe_file_name(".netrc"), "netrc");
        assert_eq!(safe_file_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_file_name("my poc (1).c"), "my_poc__1_.c");
        assert_eq!(safe_file_name("..."), "poc");
    }
}
