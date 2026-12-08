//! A draft as `probative.toml` text.
//!
//! The manifest records where every field came from in
//! `[extensions.intake]`, and where the PoC bytes came from in
//! `[extensions.source]`, in the form `eval/fetch.sh` reads. `verify`
//! ignores both.

use std::collections::BTreeMap;

use probative_core::manifest::SCHEMA_VERSION;
use probative_core::{GitSha, Sanitizer, Sha256};
use serde::Serialize;

use crate::ExtractError;
use crate::code::Origin;
use crate::draft::{Confidence, Draft, DraftPoc, RecipeChoice};
use crate::report::{IntakeReport, ReportSource};

/// The directory of the case where the PoC is written.
pub const POC_DIR: &str = "poc";

#[derive(Serialize)]
struct Out<'a> {
    schema_version: &'a str,
    target: OutTarget<'a>,
    build: OutBuild<'a>,
    poc: OutPoc<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    claim: Option<OutClaim<'a>>,
    extensions: OutExtensions<'a>,
}

#[derive(Serialize)]
struct OutTarget<'a> {
    repo_url: &'a str,
    commit: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    fix_commit: Option<&'a str>,
}

#[derive(Serialize)]
struct OutBuild<'a> {
    recipe: &'a str,
    sanitizer: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    manual: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oss_fuzz_project: Option<&'a str>,
}

#[derive(Serialize)]
struct OutPoc<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<&'a str>,
    file: String,
    sha256: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    lang: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    binary: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    argv: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_argv: Option<&'a [String]>,
}

#[derive(Serialize)]
struct OutClaim<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    function: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<&'a str>,
}

#[derive(Serialize)]
struct OutExtensions<'a> {
    source: BTreeMap<&'static str, String>,
    intake: OutIntake<'a>,
}

#[derive(Serialize)]
struct OutIntake<'a> {
    tool: &'a str,
    fields: BTreeMap<String, String>,
}

/// The path of the PoC, relative to the manifest.
pub fn poc_path(draft: &Draft) -> String {
    format!("{POC_DIR}/{}", draft.candidate.file_name)
}

/// The manifest for `draft`, with `commit` resolved by the rule
/// `commit_rule`.
pub fn manifest_toml(
    draft: &Draft,
    report: &IntakeReport,
    commit: &GitSha,
    commit_rule: &str,
    tool_version: &str,
) -> Result<String, ExtractError> {
    let sha256 = Sha256::of(&draft.candidate.bytes);
    let (recipe, manual, oss_fuzz_project) = match &draft.recipe {
        RecipeChoice::Manual(name) => ("manual", Some(name.as_str()), None),
        RecipeChoice::OssFuzz(name) => ("oss_fuzz", None, Some(name.as_str())),
    };
    let mut poc = OutPoc {
        kind: crate::draft::poc_type(&draft.poc),
        role: None,
        file: poc_path(draft),
        sha256: sha256.as_str(),
        lang: None,
        binary: None,
        argv: None,
        port: None,
        peer_argv: None,
    };
    match &draft.poc {
        DraftPoc::Harness { cpp } => poc.lang = Some(if *cpp { "cpp" } else { "c" }),
        DraftPoc::Cli { binary, argv } => {
            poc.binary = Some(binary);
            poc.argv = Some(argv);
        }
        DraftPoc::NetworkServer {
            binary,
            argv,
            port,
            peer_argv,
        } => {
            poc.role = Some("server");
            poc.lang = Some("python");
            poc.binary = Some(binary);
            poc.argv = Some(argv);
            poc.port = *port;
            poc.peer_argv = (!peer_argv.is_empty()).then_some(peer_argv.as_slice());
        }
    }
    let c = &draft.claim;
    let access = c.access.map(|a| match a {
        probative_core::Access::Read => "read",
        probative_core::Access::Write => "write",
    });
    let claim =
        (c.kind.is_some() || c.access.is_some() || c.function.is_some() || c.file.is_some()).then(
            || OutClaim {
                kind: c.kind.as_ref().map(|k| k.as_str()),
                access,
                function: c.function.as_deref(),
                file: c.file.as_deref(),
            },
        );

    let mut source = BTreeMap::new();
    match &report.source {
        ReportSource::HackerOne { id } => source.insert("hackerone_report", id.clone()),
        ReportSource::File { name } => source.insert("report_file", name.clone()),
    };
    match &draft.candidate.origin {
        Origin::Attachment(name) => source.insert("attachment", name.clone()),
        Origin::CodeBlock(i) => source.insert("code_block", i.to_string()),
        Origin::TextLines(a, b) => source.insert("text_lines", format!("{a}-{b}")),
    };
    source.insert("sha256", sha256.as_str().to_owned());

    let mut fields: BTreeMap<String, String> = draft
        .notes
        .iter()
        .map(|n| {
            let confidence = match n.confidence {
                Confidence::Stated => "",
                Confidence::Inferred => " (inferred: check it)",
            };
            (n.field.to_owned(), format!("{}{confidence}", n.rule))
        })
        .collect();
    fields.insert("target.commit".to_owned(), commit_rule.to_owned());

    let out = Out {
        schema_version: SCHEMA_VERSION,
        target: OutTarget {
            repo_url: draft.repo_url.as_str(),
            commit: commit.as_str(),
            fix_commit: draft.fix_commit.as_deref(),
        },
        build: OutBuild {
            recipe,
            sanitizer: match draft.sanitizer {
                Sanitizer::Address => "address",
                Sanitizer::Undefined => "undefined",
            },
            manual,
            oss_fuzz_project,
        },
        poc,
        claim,
        extensions: OutExtensions {
            source,
            intake: OutIntake {
                tool: tool_version,
                fields,
            },
        },
    };
    let body = toml::to_string(&out)
        .map_err(|e| ExtractError::Report(format!("cannot write the manifest: {e}")))?;
    Ok(format!(
        "# Drafted from a report by `probative init --from-report`. Review it:\n\
         # [extensions.intake] says where every field came from.\n{body}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::draft::{Choices, IntakeRules, RecipeFacts, RepoRule, draft};
    use crate::report::Attachment;
    use probative_core::RepoUrl;
    use probative_core::manifest::Manifest;

    #[test]
    fn renders_a_manifest_verify_accepts() {
        let curl = RepoUrl::new("https://github.com/curl/curl").unwrap();
        let rules = IntakeRules {
            programs: BTreeMap::from([("curl".to_owned(), curl.clone())]),
            repos: BTreeMap::from([(
                curl.clone(),
                RepoRule {
                    recipe: RecipeChoice::Manual("curl".into()),
                    tag: None,
                },
            )]),
            allowlist: vec![curl],
        };
        let report = IntakeReport {
            source: ReportSource::HackerOne { id: "7".into() },
            program: Some("curl".into()),
            title: "x".into(),
            text: "    ==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x1\n    READ of size 1 at 0x1 thread T0\n    #0 0x1 in parsenetrc /h/curl/lib/netrc.c:80:5\n\n`curl --netrc-file \".netrc\" test.local`\n".into(),
            submitted_at: Some("2022-10-03T16:14:04.196Z".into()),
            attachments: vec![Attachment {
                name: ".netrc".into(),
                bytes: b"aaaa".to_vec(),
            }],
        };
        let facts = |_: &RecipeChoice| {
            Some(RecipeFacts {
                binaries: vec!["curl".into()],
                harness: true,
            })
        };
        let d = draft(&report, &rules, facts, &Choices::default()).unwrap();
        let commit = GitSha::new("84c6b1a02fccfb59287a8a3777fff2c42e09199c").unwrap();
        let text =
            manifest_toml(&d, &report, &commit, "the report's date", "probative test").unwrap();
        let m = Manifest::from_toml_str(&text).unwrap();
        assert_eq!(m.target.commit, commit);
        assert_eq!(m.claim.function.as_deref(), Some("parsenetrc"));
        assert_eq!(m.claim.file.as_deref(), Some("lib/netrc.c"));
        assert!(
            text.contains("argv = [\"--netrc-file\", \"{poc}\", \"test.local\"]"),
            "{text}"
        );
        assert!(text.contains("attachment = \".netrc\""));
    }
}
