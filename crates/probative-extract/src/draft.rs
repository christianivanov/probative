//! The rules that turn a report into a manifest draft, field by field
//! (`docs/INTAKE.md`). Every rule is deterministic and runs nothing: the
//! report can propose what to run, never how to build it.
//!
//! The draft leaves the commit as a hint ([`CommitHint`]): resolving a
//! version or a date to a commit needs the repository, which the caller
//! reads with `git`.

use std::collections::BTreeMap;

use probative_core::manifest::ClaimedBug;
use probative_core::{BugKind, RepoUrl, Sanitizer};

use crate::claim::{self, ClaimSource, ExtractedClaim};
use crate::code::{self, Candidate, CodeLang, Origin, ScriptPort};
use crate::command::{self, Invocation};
use crate::report::IntakeReport;

/// How a repository is built, chosen by the operator's configuration or
/// Probative's defaults, never by a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipeChoice {
    /// A reviewed or local manual recipe, by name.
    Manual(String),
    /// An OSS-Fuzz project, by name.
    OssFuzz(String),
}

/// What the extractor knows about a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoRule {
    /// How it is built.
    pub recipe: RecipeChoice,
    /// The tag of a release, with `{version}` (such as `v{version}`) or
    /// `{version_}` (dots as underscores, such as `curl-{version_}`).
    pub tag: Option<String>,
}

/// The binaries and harness support of the chosen recipe, as the caller
/// read them from the recipe itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecipeFacts {
    /// The binaries the recipe declares.
    pub binaries: Vec<String>,
    /// Whether the recipe builds harness PoCs.
    pub harness: bool,
}

/// The extractor's part of the configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntakeRules {
    /// Bug bounty program (HackerOne team handle) to repository.
    pub programs: BTreeMap<String, RepoUrl>,
    /// Repository to how it is built.
    pub repos: BTreeMap<RepoUrl, RepoRule>,
    /// The operator's allowlist.
    pub allowlist: Vec<RepoUrl>,
}

/// Choices the user made on the command line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Choices {
    /// The PoC candidate to use, by its number in the list the extractor
    /// printed.
    pub poc: Option<usize>,
    /// The repository, for a report that names none the tables know. It
    /// must still be in the allowlist.
    pub repo: Option<RepoUrl>,
    /// The affected commit, as a full hash.
    pub commit: Option<String>,
    /// The command to use when the report runs the PoC in several ways, by
    /// its number in the list the extractor printed.
    pub command: Option<usize>,
}

/// How sure a field is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    /// Read from the report or the configuration as it is.
    Stated,
    /// Inferred by a rule that can be wrong: check it.
    Inferred,
}

/// One field of the draft, with where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldNote {
    /// The manifest field.
    pub field: &'static str,
    /// Its value, for display.
    pub value: String,
    /// The rule that set it.
    pub rule: String,
    /// How sure it is.
    pub confidence: Confidence,
}

/// The affected commit, before the caller resolves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitHint {
    /// A full commit hash in the report.
    Hash(String),
    /// A release the report names, and its tag.
    Tag {
        /// The version, as written.
        version: String,
        /// The tag it maps to.
        tag: String,
    },
    /// The default branch as it was when the report was sent (RFC 3339).
    Date(String),
}

/// The PoC part of a draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DraftPoc {
    /// A C or C++ program linked against the library.
    Harness {
        /// C++ rather than C.
        cpp: bool,
    },
    /// A file passed to a recipe binary.
    Cli {
        /// The binary.
        binary: String,
        /// Its arguments, with `{poc}`.
        argv: Vec<String>,
    },
    /// A Python server for a recipe binary.
    NetworkServer {
        /// The binary.
        binary: String,
        /// Its arguments, with `{port}`.
        argv: Vec<String>,
        /// The fixed port of the script, if it has one.
        port: Option<u16>,
        /// The script's arguments, with `{port}`.
        peer_argv: Vec<String>,
    },
}

/// A manifest draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    /// The repository.
    pub repo_url: RepoUrl,
    /// How to build it.
    pub recipe: RecipeChoice,
    /// The sanitizer.
    pub sanitizer: Sanitizer,
    /// The affected commit, to resolve.
    pub commit: CommitHint,
    /// The fix commit, if the report gives one.
    pub fix_commit: Option<String>,
    /// The PoC candidate chosen.
    pub candidate: Candidate,
    /// What kind of PoC it is.
    pub poc: DraftPoc,
    /// The claim; empty if the report names no bug kind.
    pub claim: ClaimedBug,
    /// Every field, with where it came from.
    pub notes: Vec<FieldNote>,
}

/// Why the extractor stopped, and what the user can do about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stop {
    /// What is missing or ambiguous, one item each.
    pub reasons: Vec<String>,
    /// The PoC candidates, numbered from 1, when the choice was ambiguous.
    pub candidates: Vec<String>,
    /// The commands, numbered from 1, when the report runs the PoC in
    /// several ways.
    pub commands: Vec<String>,
}

impl Stop {
    fn one(reason: impl Into<String>) -> Self {
        Self {
            reasons: vec![reason.into()],
            candidates: Vec::new(),
            commands: Vec::new(),
        }
    }
}

/// Bug kinds only UndefinedBehaviorSanitizer reports.
const UBSAN_KINDS: [&str; 5] = [
    "signed-integer-overflow",
    "shift",
    "division-by-zero",
    "out-of-bounds-index",
    "misaligned-access",
];

/// Drafts a manifest for `report`, or says exactly why it cannot.
pub fn draft(
    report: &IntakeReport,
    rules: &IntakeRules,
    recipe_facts: impl Fn(&RecipeChoice) -> Option<RecipeFacts>,
    choices: &Choices,
) -> Result<Draft, Stop> {
    let mut notes = Vec::new();

    // Repository: the program table, then an allowlisted URL in the text.
    let repo_url = repository(report, rules, choices.repo.as_ref(), &mut notes)?;
    let rule = rules.repos.get(&repo_url).ok_or_else(|| {
        Stop::one(format!(
            "there is no recipe for {repo_url}: add it to [intake.repos] with a reviewed recipe"
        ))
    })?;
    let recipe = rule.recipe.clone();
    notes.push(FieldNote {
        field: "build.recipe",
        value: recipe_label(&recipe),
        rule: "the configuration's recipe for this repository".into(),
        confidence: Confidence::Stated,
    });
    let facts = recipe_facts(&recipe).ok_or_else(|| {
        Stop::one(format!(
            "the recipe {} is not available",
            recipe_label(&recipe)
        ))
    })?;

    // PoC: every usable candidate, then one of them.
    let candidates = code::candidates(report);
    let binaries: Vec<&str> = facts.binaries.iter().map(String::as_str).collect();
    let commands = commands(report, &candidates, &binaries);
    let mut usable = Vec::new();
    let mut skipped = Vec::new();
    let mut command_list = Vec::new();
    let has_server = candidates.iter().any(|c| c.python_server);
    for c in &candidates {
        match usable_poc(c, &facts, &commands, choices.command, has_server) {
            Ok(Some((poc, rule))) => usable.push((c, poc, rule)),
            Ok(None) => {}
            Err(Unusable::Reason(reason)) => {
                skipped.push(format!("{}: {reason}", origin_label(&c.origin)));
            }
            Err(Unusable::Commands(list)) => {
                skipped.push(format!(
                    "{}: the report runs it with several commands; choose one with --command <n>",
                    origin_label(&c.origin)
                ));
                if command_list.is_empty() {
                    command_list = list;
                }
            }
        }
    }
    dedup_by_bytes(&mut usable);
    drop_excerpts(&mut usable);
    let (candidate, poc, poc_rule) = match (usable.len(), choices.poc) {
        (_, Some(n)) if n >= 1 && n <= usable.len() => usable.swap_remove(n - 1),
        (_, Some(n)) => {
            return Err(Stop {
                reasons: vec![format!("there is no PoC candidate {n}")],
                candidates: list(&usable),
                commands: Vec::new(),
            });
        }
        (1, None) => usable.swap_remove(0),
        (0, None) => {
            let mut reasons = vec!["the report has no usable PoC".to_owned()];
            reasons.extend(skipped);
            return Err(Stop {
                reasons,
                candidates: Vec::new(),
                commands: command_list,
            });
        }
        (_, None) => {
            return Err(Stop {
                reasons: vec![
                    "the report has several possible PoCs: choose one with --poc <n>".to_owned(),
                ],
                candidates: list(&usable),
                commands: Vec::new(),
            });
        }
    };
    notes.push(FieldNote {
        field: "poc.file",
        value: candidate.file_name.clone(),
        rule: origin_label(&candidate.origin),
        confidence: Confidence::Stated,
    });
    notes.push(FieldNote {
        field: "poc.type",
        value: poc_type(&poc).into(),
        rule: poc_rule,
        confidence: Confidence::Stated,
    });
    let hosts = match &poc {
        DraftPoc::Harness { .. } => internet_hosts(&String::from_utf8_lossy(&candidate.bytes)),
        DraftPoc::Cli { argv, .. } | DraftPoc::NetworkServer { argv, .. } => {
            internet_hosts(&argv.iter().map(|a| format!("\"{a}\" ")).collect::<String>())
        }
    };
    if !hosts.is_empty() {
        notes.push(FieldNote {
            field: "network",
            value: hosts.join(", "),
            rule: "the PoC names a host on the internet; runs have no network, so it may not reproduce".into(),
            confidence: Confidence::Inferred,
        });
    }

    // Commit.
    let (commit, fix_commit) = match &choices.commit {
        Some(hash) => {
            notes.push(FieldNote {
                field: "target.commit",
                value: hash.clone(),
                rule: "--commit on the command line".into(),
                confidence: Confidence::Stated,
            });
            (CommitHint::Hash(hash.clone()), None)
        }
        None => commit_hint(report, rule, &binaries, &repo_url, &mut notes)?,
    };

    // Claim and sanitizer.
    let extracted = claim::extract(&report.title, &report.text);
    let claim = extracted
        .as_ref()
        .map(|c| c.claim.clone())
        .unwrap_or_default();
    let sanitizer = sanitizer_of(extracted.as_ref());
    if extracted.as_ref().is_none_or(|c| c.claim.kind.is_none()) {
        notes.push(FieldNote {
            field: "claim",
            value: "none".into(),
            rule: "the report names no memory-safety bug: verify can only confirm what a sanitizer reports".into(),
            confidence: Confidence::Inferred,
        });
    }
    if let Some(c) = &extracted {
        notes.push(FieldNote {
            field: "claim",
            value: claim_label(&c.claim),
            rule: match c.source {
                ClaimSource::SanitizerTrace => "the sanitizer report quoted in the text".into(),
                ClaimSource::Words => "a bug kind named in the title or the summary".into(),
            },
            confidence: match c.source {
                ClaimSource::SanitizerTrace => Confidence::Stated,
                ClaimSource::Words => Confidence::Inferred,
            },
        });
    }
    notes.push(FieldNote {
        field: "build.sanitizer",
        value: match sanitizer {
            Sanitizer::Address => "address".into(),
            Sanitizer::Undefined => "undefined".into(),
        },
        rule: if sanitizer == Sanitizer::Undefined {
            "the claim is an UndefinedBehaviorSanitizer bug".into()
        } else {
            "AddressSanitizer unless the claim is an UndefinedBehaviorSanitizer bug".into()
        },
        confidence: Confidence::Stated,
    });

    Ok(Draft {
        repo_url,
        recipe,
        sanitizer,
        commit,
        fix_commit,
        candidate: candidate.clone(),
        poc,
        claim,
        notes,
    })
}

fn repository(
    report: &IntakeReport,
    rules: &IntakeRules,
    chosen: Option<&RepoUrl>,
    notes: &mut Vec<FieldNote>,
) -> Result<RepoUrl, Stop> {
    let (repo, rule) = if let Some(repo) = chosen {
        (repo.clone(), "--repo on the command line".to_owned())
    } else if let Some(repo) = report.program.as_ref().and_then(|p| rules.programs.get(p)) {
        let program = report.program.clone().unwrap_or_default();
        (repo.clone(), format!("the program table: {program}"))
    } else {
        // URLs of allowlisted repositories in the text. More than one is
        // ambiguous.
        let mut found: Vec<&RepoUrl> = rules
            .allowlist
            .iter()
            .filter(|repo| mentions_repo(&report.text, repo))
            .collect();
        found.dedup();
        match found.as_slice() {
            [one] => ((*one).clone(), "a repository URL in the text".to_owned()),
            [] => {
                let program = report
                    .program
                    .as_deref()
                    .map(|p| format!(" (program {p:?})"))
                    .unwrap_or_default();
                return Err(Stop::one(format!(
                    "cannot tell the repository{program}: add the program to [intake.programs], or the repository to [allowlist] repos"
                )));
            }
            many => {
                return Err(Stop::one(format!(
                    "the text names several allowlisted repositories: {}",
                    many.iter()
                        .map(|r| r.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        }
    };
    if !rules.allowlist.contains(&repo) {
        return Err(Stop::one(format!(
            "{repo} is not in [allowlist] repos of the configuration"
        )));
    }
    notes.push(FieldNote {
        field: "target.repo_url",
        value: repo.to_string(),
        rule,
        confidence: Confidence::Stated,
    });
    Ok(repo)
}

fn mentions_repo(text: &str, repo: &RepoUrl) -> bool {
    let url = repo.as_str();
    text.match_indices(url).any(|(i, _)| {
        // The URL must end there: `curl/curl-fuzzer` is not `curl/curl`.
        !text[i + url.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

/// Commands of recipe binaries in the text, then in shell attachments and
/// shell code blocks.
fn commands(report: &IntakeReport, candidates: &[Candidate], binaries: &[&str]) -> Vec<Invocation> {
    let mut found = command::invocations(&report.text, binaries);
    if !found.is_empty() {
        return found;
    }
    for c in candidates.iter().filter(|c| c.lang == CodeLang::Shell) {
        for i in command::invocations(&String::from_utf8_lossy(&c.bytes), binaries) {
            if !found.contains(&i) {
                found.push(i);
            }
        }
    }
    found
}

/// What a candidate can be: `Ok(None)` if it is not a PoC at all (an image,
/// a shell script), `Err` with the reason if it is one Probative cannot run.
/// Why a candidate cannot be used as it is.
enum Unusable {
    /// It is a PoC Probative cannot run.
    Reason(String),
    /// The report runs it with several commands; these, for `--command`.
    Commands(Vec<String>),
}

impl From<String> for Unusable {
    fn from(reason: String) -> Self {
        Self::Reason(reason)
    }
}

impl From<&str> for Unusable {
    fn from(reason: &str) -> Self {
        Self::Reason(reason.to_owned())
    }
}

fn usable_poc(
    c: &Candidate,
    facts: &RecipeFacts,
    commands: &[Invocation],
    command: Option<usize>,
    has_server: bool,
) -> Result<Option<(DraftPoc, String)>, Unusable> {
    match c.lang {
        CodeLang::C | CodeLang::Cpp if c.has_main => {
            if !facts.harness {
                return Err("a C program, but the recipe builds no harness PoCs".into());
            }
            let text = String::from_utf8_lossy(&c.bytes);
            if c.includes.iter().any(|i| is_internal_header(i)) || calls_internal(&text) {
                return Err(
                    "uses the project's internal API, which harness PoCs cannot use".into(),
                );
            }
            if c.includes.is_empty() {
                return Err(
                    "a code fragment without its #include lines, which does not compile as it is"
                        .into(),
                );
            }
            if reads_arguments(&text) {
                return Err(
                    "reads its command-line arguments, which a harness PoC does not get".into(),
                );
            }
            if talks_to_loopback(&text) {
                return Err(if has_server {
                    "a harness that talks to a server in the report: a harness with a network peer is not supported"
                } else {
                    "a harness that needs a server on localhost, which the report does not include as a usable PoC"
                }
                .into());
            }
            Ok(Some((
                DraftPoc::Harness {
                    cpp: c.lang == CodeLang::Cpp,
                },
                "a C or C++ program with main that uses the library's public API".into(),
            )))
        }
        CodeLang::C | CodeLang::Cpp => Ok(None),
        CodeLang::Python2 if c.python_server => {
            Err("a Python 2 server; Probative runs Python 3 PoCs only".into())
        }
        CodeLang::Python if c.python_server => network_poc(c, commands, command).map(Some),
        CodeLang::Python | CodeLang::Python2 | CodeLang::Shell => Ok(None),
        CodeLang::Other => match c.origin {
            Origin::Attachment(_) => cli_poc(c, commands, command),
            _ => Ok(None),
        },
    }
}

/// `"..."` includes are the reporter's own files or the project's internal
/// headers, which a single-file harness cannot use; so are the internal
/// headers of the projects with default rules, which a report may include
/// with angle brackets after adding `-Ilib`.
fn is_internal_header(include: &str) -> bool {
    include.starts_with('"') || INTERNAL_HEADERS.contains(&include)
}

/// Prefixes of internal functions of the projects with default rules.
const INTERNAL_PREFIXES: [&str; 1] = ["Curl_"];

/// Whether `text` calls an internal function, such as `Curl_inet_ntop(`.
fn calls_internal(text: &str) -> bool {
    INTERNAL_PREFIXES.iter().any(|prefix| {
        text.match_indices(prefix).any(|(i, _)| {
            let before = text[..i].chars().last();
            let name: String = text[i..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                && name.len() > prefix.len()
                && text[i + name.len()..].trim_start().starts_with('(')
        })
    })
}

/// Whether a C program reads `argv[1]` or a later argument.
fn reads_arguments(text: &str) -> bool {
    text.match_indices("argv[").any(|(i, _)| {
        text[i + "argv[".len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() && c != '0')
    })
}

/// Hosts other than loopback that a program names in a URL string, such as
/// `"ftp://ftp.example.org/x"` or the literal given to `CURLOPT_URL`.
pub fn internet_hosts(text: &str) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    for (i, _) in text.match_indices('"') {
        let rest = &text[i + 1..];
        let Some(end) = rest.find('"') else { continue };
        let literal = &rest[..end];
        let before = text[..i].trim_end();
        let url_option = before.ends_with("CURLOPT_URL,");
        let host_part = match literal.split_once("://") {
            Some((scheme, rest))
                if !scheme.is_empty() && scheme.bytes().all(|b| b.is_ascii_alphanumeric()) =>
            {
                rest
            }
            None if url_option => literal,
            _ => continue,
        };
        let host = host_part
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default()
            .rsplit('@')
            .next()
            .unwrap_or_default();
        let host = if host.starts_with('[') {
            host.split(']')
                .next()
                .map(|h| format!("{h}]"))
                .unwrap_or_default()
        } else {
            host.split(':').next().unwrap_or_default().to_owned()
        };
        let loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
        let plausible = host.contains('.')
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b));
        if !loopback && plausible && !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}

/// Whether `text` names a loopback address with a port.
fn talks_to_loopback(text: &str) -> bool {
    ["127.0.0.1:", "localhost:", "[::1]:"].iter().any(|h| {
        text.match_indices(h).any(|(i, _)| {
            text[i + h.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit())
        })
    })
}

/// Internal headers of the projects with default rules.
const INTERNAL_HEADERS: [&str; 6] = [
    "urldata.h",
    "curl_setup.h",
    "sendf.h",
    "transfer.h",
    "connect.h",
    "multiif.h",
];

/// Options after which a file is written, not read: an attachment named
/// there is the PoC's output, not its input.
const OUTPUT_OPTIONS: [&str; 10] = [
    "-o",
    "--output",
    "-c",
    "--cookie-jar",
    "-D",
    "--dump-header",
    "--trace",
    "--trace-ascii",
    "--stderr",
    "--libcurl",
];

/// Options whose value is a file the binary reads. A command that reads a
/// file other than the PoC needs several files, which a manifest cannot
/// carry.
const INPUT_OPTIONS: [&str; 12] = [
    "-T",
    "--upload-file",
    "-K",
    "--config",
    "--netrc-file",
    "--cacert",
    "-E",
    "--cert",
    "--key",
    "--data-binary",
    "--json",
    "--variable",
];

/// A file the command reads besides `{poc}`, if any.
fn other_input(argv: &[String]) -> Option<String> {
    argv.iter().enumerate().find_map(|(n, a)| {
        let value = if n > 0 && INPUT_OPTIONS.contains(&argv[n - 1].as_str()) {
            a.strip_prefix('@').unwrap_or(a)
        } else {
            // `-d @file`, `-F name=@file`.
            a.strip_prefix('@')
                .or_else(|| a.split_once("=@").map(|(_, f)| f))?
        };
        let value = value.split(';').next().unwrap_or(value);
        (!value.is_empty()
            && value != "-"
            && !value.contains(probative_core::manifest::POC_PLACEHOLDER))
        .then(|| value.to_owned())
    })
}

fn cli_poc(
    c: &Candidate,
    commands: &[Invocation],
    command: Option<usize>,
) -> Result<Option<(DraftPoc, String)>, Unusable> {
    let Origin::Attachment(name) = &c.origin else {
        return Ok(None);
    };
    let names = [name.as_str(), c.file_name.as_str()];
    let mut found: Vec<(String, Vec<String>)> = Vec::new();
    for i in commands {
        let argv: Vec<String> = i
            .args
            .iter()
            .enumerate()
            .map(|(n, a)| {
                let base = a.rsplit('/').next().unwrap_or(a);
                let written = n > 0 && OUTPUT_OPTIONS.contains(&i.args[n - 1].as_str());
                if names.contains(&base) && !written {
                    probative_core::manifest::POC_PLACEHOLDER.to_owned()
                } else {
                    a.clone()
                }
            })
            .collect();
        if argv
            .iter()
            .any(|a| a == probative_core::manifest::POC_PLACEHOLDER)
            && !found.contains(&(i.binary.clone(), argv.clone()))
        {
            found.push((i.binary.clone(), argv));
        }
    }
    let (binary, argv) = match pick(found, command, |(b, a)| shell_line(b, a))? {
        Some(one) => one,
        None => return Ok(None),
    };
    if let Some(file) = other_input(&argv) {
        return Err(format!(
            "the {binary} command also reads {file:?}, a second file: several files are not supported"
        )
        .into());
    }
    let rule = format!("the {binary} command in the report that reads this attachment");
    Ok(Some((DraftPoc::Cli { binary, argv }, rule)))
}

/// The one element of `found`, or the one `choice` names; the list of all
/// of them, for `--command`, if there are several and no choice.
fn pick<T>(
    mut found: Vec<T>,
    choice: Option<usize>,
    label: impl Fn(&T) -> String,
) -> Result<Option<T>, Unusable> {
    match (found.len(), choice) {
        (0, _) => Ok(None),
        (1, _) => Ok(found.pop()),
        (n, Some(c)) if c >= 1 && c <= n => Ok(Some(found.swap_remove(c - 1))),
        _ => Err(Unusable::Commands(found.iter().map(label).collect())),
    }
}

/// A command as one shell line, for people.
fn shell_line(binary: &str, args: &[String]) -> String {
    let mut line = binary.to_owned();
    for a in args {
        line.push(' ');
        if !a.is_empty()
            && a.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_./:=@,+%{}".contains(&b))
        {
            line.push_str(a);
        } else {
            line.push('\'');
            line.push_str(&a.replace('\'', "'\\''"));
            line.push('\'');
        }
    }
    line
}

fn network_poc(
    c: &Candidate,
    commands: &[Invocation],
    command: Option<usize>,
) -> Result<(DraftPoc, String), Unusable> {
    let mut found: Vec<(String, Vec<String>, u16)> = Vec::new();
    for i in commands {
        let Some((argv, port)) = loopback_argv(&i.args)? else {
            continue;
        };
        if !found.iter().any(|(b, a, _)| *b == i.binary && *a == argv) {
            found.push((i.binary.clone(), argv, port));
        }
    }
    let Some((binary, argv, port)) = pick(found, command, |(b, a, _)| shell_line(b, a))? else {
        return Err(
            "a server, but no command in the report runs a recipe binary against localhost".into(),
        );
    };
    if let Some(file) = other_input(&argv) {
        return Err(format!(
            "the {binary} command also reads {file:?}, a second file: several files are not supported"
        )
        .into());
    }
    let (port, peer_argv) = match &c.port {
        Some(ScriptPort::Fixed(p)) if *p == port => (Some(port), Vec::new()),
        Some(ScriptPort::Fixed(p)) => {
            return Err(format!(
                "the server listens on port {p}, but the command connects to {port}"
            )
            .into());
        }
        Some(ScriptPort::Arguments(args)) => (None, args.clone()),
        None => return Err("cannot tell which port the server listens on".into()),
    };
    Ok((
        DraftPoc::NetworkServer {
            binary: binary.clone(),
            argv,
            port,
            peer_argv,
        },
        format!("a Python server and a {binary} command that connects to it on localhost"),
    ))
}

/// The arguments with the loopback port replaced by `{port}`, and that port.
/// `Ok(None)` if they name no loopback address; `Err` if they name more
/// than one port.
fn loopback_argv(args: &[String]) -> Result<Option<(Vec<String>, u16)>, String> {
    let mut port = None;
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        let mut new = String::new();
        let mut rest = arg.as_str();
        while let Some((i, host)) = ["127.0.0.1:", "localhost:", "[::1]:"]
            .iter()
            .filter_map(|h| rest.find(h).map(|i| (i, *h)))
            .min_by_key(|(i, _)| *i)
        {
            let after = &rest[i + host.len()..];
            let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
            new.push_str(&rest[..i + host.len()]);
            if let Ok(p) = digits.parse::<u16>() {
                if port.is_some_and(|q| q != p) {
                    return Err("a command connects to more than one local port".into());
                }
                port = Some(p);
                new.push_str(probative_core::manifest::PORT_PLACEHOLDER);
                rest = &after[digits.len()..];
            } else {
                rest = after;
            }
        }
        new.push_str(rest);
        out.push(new);
    }
    Ok(port.map(|p| (out, p)))
}

fn dedup_by_bytes(usable: &mut Vec<(&Candidate, DraftPoc, String)>) {
    let mut seen: Vec<Vec<u8>> = Vec::new();
    usable.retain(|(c, _, _)| {
        if seen.contains(&c.bytes) {
            false
        } else {
            seen.push(c.bytes.clone());
            true
        }
    });
}

/// Drops text candidates that only quote an attachment of the same kind:
/// every line of theirs is a line of the attachment.
fn drop_excerpts(usable: &mut Vec<(&Candidate, DraftPoc, String)>) {
    let lines = |c: &Candidate| -> Vec<String> {
        String::from_utf8_lossy(&c.bytes)
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect()
    };
    let attachments: Vec<(&'static str, Vec<String>)> = usable
        .iter()
        .filter(|(c, _, _)| matches!(c.origin, Origin::Attachment(_)))
        .map(|(c, poc, _)| (poc_type(poc), lines(c)))
        .collect();
    usable.retain(|(c, poc, _)| {
        if matches!(c.origin, Origin::Attachment(_)) {
            return true;
        }
        let own = lines(c);
        !attachments
            .iter()
            .any(|(kind, all)| *kind == poc_type(poc) && own.iter().all(|l| all.contains(l)))
    });
}

fn list(usable: &[(&Candidate, DraftPoc, String)]) -> Vec<String> {
    usable
        .iter()
        .map(|(c, poc, _)| {
            format!(
                "{}, {} ({} bytes)",
                origin_label(&c.origin),
                poc_type(poc),
                c.bytes.len()
            )
        })
        .collect()
}

fn commit_hint(
    report: &IntakeReport,
    rule: &RepoRule,
    binaries: &[&str],
    repo: &RepoUrl,
    notes: &mut Vec<FieldNote>,
) -> Result<(CommitHint, Option<String>), Stop> {
    let hashes = full_hashes(&report.text);
    let fix: Vec<&(String, bool)> = hashes.iter().filter(|(_, fix)| *fix).collect();
    let fix_commit = match fix.as_slice() {
        [(hash, _)] => Some(hash.clone()),
        _ => None,
    };
    if let Some(fix) = &fix_commit {
        notes.push(FieldNote {
            field: "target.fix_commit",
            value: fix.clone(),
            rule: "a commit the text says fixes the bug".into(),
            confidence: Confidence::Stated,
        });
    }
    let affected: Vec<&String> = hashes
        .iter()
        .filter(|(_, fix)| !fix)
        .map(|(h, _)| h)
        .collect();
    if let [hash] = affected.as_slice() {
        notes.push(FieldNote {
            field: "target.commit",
            value: (*hash).clone(),
            rule: "the commit hash in the text".into(),
            confidence: Confidence::Stated,
        });
        return Ok((CommitHint::Hash((*hash).clone()), fix_commit));
    }
    let project = repo.as_str().rsplit('/').next().unwrap_or_default();
    let mut names: Vec<&str> = binaries.to_vec();
    names.push(project);
    let versions = versions(&report.text, &names);
    if let (Some(pattern), [version]) = (&rule.tag, versions.as_slice()) {
        let tag = pattern
            .replace("{version_}", &version.replace('.', "_"))
            .replace("{version}", version);
        notes.push(FieldNote {
            field: "target.commit",
            value: tag.clone(),
            rule: format!("the release the text names ({version})"),
            confidence: Confidence::Inferred,
        });
        return Ok((
            CommitHint::Tag {
                version: version.clone(),
                tag,
            },
            fix_commit,
        ));
    }
    let Some(date) = &report.submitted_at else {
        return Err(Stop::one(
            "cannot tell the affected commit: the report names no commit or release and has no date; pass --commit",
        ));
    };
    notes.push(FieldNote {
        field: "target.commit",
        value: date.clone(),
        rule: "the default branch when the report was sent".into(),
        confidence: Confidence::Inferred,
    });
    Ok((CommitHint::Date(date.clone()), fix_commit))
}

/// Words that make a 40-character hash on the same line a commit, and not
/// the SHA-1 of a file.
const COMMIT_WORDS: [&str; 6] = ["commit", "git ", "head", "checkout", "revision", "/tree/"];

/// Full commit hashes in `text`, each with whether its line says it fixes
/// the bug. A hash counts only on a line that calls it a commit.
fn full_hashes(text: &str) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = Vec::new();
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if !COMMIT_WORDS.iter().any(|w| lower.contains(w)) {
            continue;
        }
        let fix = lower.contains("fix") || lower.contains("patch");
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_hexdigit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
                let end = bytes[i..]
                    .iter()
                    .position(|b| !b.is_ascii_hexdigit())
                    .map_or(bytes.len(), |n| i + n);
                let word_end = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
                if end - i == 40 && word_end {
                    let hash = line[i..end].to_ascii_lowercase();
                    if !out.iter().any(|(h, _)| *h == hash) {
                        out.push((hash, fix));
                    }
                }
                i = end.max(i + 1);
            } else {
                i += 1;
            }
        }
    }
    out
}

/// Releases named as `<name> X.Y.Z` (or `<name>/X.Y.Z`, `<name>-X.Y.Z`),
/// where `<name>` is a binary or the project. Development versions
/// (`8.19.0-DEV`) are not releases and are left out.
fn versions(text: &str, names: &[&str]) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut out: Vec<String> = Vec::new();
    for name in names.iter().filter(|n| !n.is_empty()) {
        let name = name.to_ascii_lowercase();
        for (i, _) in lower.match_indices(&name) {
            if i > 0 && lower.as_bytes()[i - 1].is_ascii_alphanumeric() {
                continue;
            }
            let after = &lower[i + name.len()..];
            let Some(after) = after
                .strip_prefix(' ')
                .or_else(|| after.strip_prefix('/'))
                .or_else(|| after.strip_prefix('-'))
            else {
                continue;
            };
            let after = after.strip_prefix('v').unwrap_or(after);
            let version: String = after
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            let version = version.trim_end_matches('.');
            let parts: Vec<&str> = version.split('.').collect();
            if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
                continue;
            }
            let next = &after[version.len()..];
            if next.starts_with('-') || next.starts_with('_') || next.starts_with('+') {
                continue;
            }
            if !out.iter().any(|v| v == version) {
                out.push(version.to_owned());
            }
        }
    }
    out
}

fn sanitizer_of(claim: Option<&ExtractedClaim>) -> Sanitizer {
    match claim {
        Some(ExtractedClaim {
            sanitizer: Some(s), ..
        }) => *s,
        Some(c) => match &c.claim.kind {
            Some(kind) if UBSAN_KINDS.contains(&kind.as_str()) => Sanitizer::Undefined,
            _ => Sanitizer::Address,
        },
        None => Sanitizer::Address,
    }
}

/// `manual:curl` or `oss_fuzz:libxml2`.
pub fn recipe_label(recipe: &RecipeChoice) -> String {
    match recipe {
        RecipeChoice::Manual(name) => format!("manual:{name}"),
        RecipeChoice::OssFuzz(name) => format!("oss_fuzz:{name}"),
    }
}

/// Where a candidate came from, for people.
pub fn origin_label(origin: &Origin) -> String {
    match origin {
        Origin::Attachment(name) => format!("attachment {name:?}"),
        Origin::CodeBlock(i) => format!("code block {} of the text", i + 1),
        Origin::TextLines(a, b) => format!("lines {a}-{b} of the text (code without a fence)"),
    }
}

/// The manifest's `poc.type`.
pub fn poc_type(poc: &DraftPoc) -> &'static str {
    match poc {
        DraftPoc::Harness { .. } => "harness",
        DraftPoc::Cli { .. } => "cli",
        DraftPoc::NetworkServer { .. } => "network",
    }
}

fn claim_label(claim: &ClaimedBug) -> String {
    let mut parts = Vec::new();
    if let Some(kind) = &claim.kind {
        parts.push(kind.as_str().to_owned());
    }
    if let Some(access) = claim.access {
        parts.push(format!("{access:?}").to_ascii_lowercase());
    }
    if let Some(function) = &claim.function {
        parts.push(format!("in {function}"));
    }
    if let Some(file) = &claim.file {
        parts.push(format!("({file})"));
    }
    parts.join(" ")
}

/// Whether `kind` is one only UndefinedBehaviorSanitizer reports.
pub fn is_ubsan_kind(kind: &BugKind) -> bool {
    UBSAN_KINDS.contains(&kind.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Attachment, ReportSource};

    fn curl() -> RepoUrl {
        RepoUrl::new("https://github.com/curl/curl").unwrap()
    }

    fn rules() -> IntakeRules {
        IntakeRules {
            programs: BTreeMap::from([("curl".to_owned(), curl())]),
            repos: BTreeMap::from([(
                curl(),
                RepoRule {
                    recipe: RecipeChoice::Manual("curl".into()),
                    tag: Some("curl-{version_}".into()),
                },
            )]),
            allowlist: vec![curl()],
        }
    }

    fn facts(_: &RecipeChoice) -> Option<RecipeFacts> {
        Some(RecipeFacts {
            binaries: vec!["curl".into()],
            harness: true,
        })
    }

    fn report(text: &str, attachments: Vec<Attachment>) -> IntakeReport {
        IntakeReport {
            source: ReportSource::HackerOne { id: "1".into() },
            program: Some("curl".into()),
            title: "Stack buffer overflow in a parser".into(),
            text: text.into(),
            submitted_at: Some("2026-01-02T03:04:05.000Z".into()),
            attachments,
        }
    }

    #[test]
    fn drafts_a_cli_poc_from_an_attachment_and_a_command() {
        let r = report(
            "Run:\n\n  `curl --netrc-file .netrc test.local`\n\nwith curl 8.15.0.",
            vec![Attachment {
                name: ".netrc".into(),
                bytes: vec![b'a'; 16],
            }],
        );
        let d = draft(&r, &rules(), facts, &Choices::default()).unwrap();
        assert_eq!(
            d.poc,
            DraftPoc::Cli {
                binary: "curl".into(),
                argv: vec!["--netrc-file".into(), "{poc}".into(), "test.local".into()],
            }
        );
        assert_eq!(
            d.commit,
            CommitHint::Tag {
                version: "8.15.0".into(),
                tag: "curl-8_15_0".into()
            }
        );
        assert_eq!(d.claim.kind, Some(BugKind::StackBufferOverflow));
    }

    #[test]
    fn drafts_a_network_poc_with_the_script_port() {
        let server = b"import socket, sys\nport = int(sys.argv[1])\ns = socket.socket()\ns.bind(('127.0.0.1', port))\n".to_vec();
        let r = report(
            "curl 8.19.0-DEV\n\n    python3 srv.py 5445\n    ./src/curl -u a:b \"smb://127.0.0.1:5445/x\" -o /dev/null\n",
            vec![Attachment {
                name: "srv.py".into(),
                bytes: server,
            }],
        );
        let d = draft(&r, &rules(), facts, &Choices::default()).unwrap();
        assert_eq!(
            d.poc,
            DraftPoc::NetworkServer {
                binary: "curl".into(),
                argv: vec![
                    "-u".into(),
                    "a:b".into(),
                    "smb://127.0.0.1:{port}/x".into(),
                    "-o".into(),
                    "/dev/null".into()
                ],
                port: None,
                peer_argv: vec!["{port}".into()],
            }
        );
        // A development version is not a release: the report date is used.
        assert_eq!(
            d.commit,
            CommitHint::Date("2026-01-02T03:04:05.000Z".into())
        );
    }

    #[test]
    fn stops_instead_of_guessing() {
        let two = "```c\n#include <curl/curl.h>\nint main(void) { return 1; }\n```\n\n```c\n#include <curl/curl.h>\nint main(void) { return 2; }\n```\n";
        let stop = draft(&report(two, vec![]), &rules(), facts, &Choices::default()).unwrap_err();
        assert_eq!(stop.candidates.len(), 2);
        let chosen = draft(
            &report(two, vec![]),
            &rules(),
            facts,
            &Choices {
                poc: Some(2),
                ..Choices::default()
            },
        )
        .unwrap();
        assert_eq!(chosen.candidate.origin, Origin::CodeBlock(1));

        // Several commands run the same server: stop, then use the chosen one.
        let server = b"import socketserver\nPORT = 8000\nsocketserver.TCPServer(('', PORT), H).serve_forever()\n".to_vec();
        let text = "    curl -c c.txt http://localhost:8000/a\n    curl -c c.txt http://localhost:8000/b\n";
        let attachment = Attachment {
            name: "srv.py".into(),
            bytes: server,
        };
        let r = report(text, vec![attachment.clone()]);
        let stop = draft(&r, &rules(), facts, &Choices::default()).unwrap_err();
        assert_eq!(
            stop.commands,
            vec![
                "curl -c c.txt http://localhost:{port}/a".to_owned(),
                "curl -c c.txt http://localhost:{port}/b".to_owned()
            ]
        );
        let chosen = draft(
            &r,
            &rules(),
            facts,
            &Choices {
                command: Some(2),
                ..Choices::default()
            },
        )
        .unwrap();
        assert!(
            matches!(chosen.poc, DraftPoc::NetworkServer { port: Some(8000), ref argv, .. } if argv[2].ends_with("/b"))
        );

        // A command that uploads another file needs several files.
        let server = b"import socket, sys\nport = int(sys.argv[1])\ns = socket.socket()\ns.bind(('', port))\n".to_vec();
        let r = report(
            "    curl -T As.bin http://127.0.0.1:9000/\n",
            vec![Attachment {
                name: "srv.py".into(),
                bytes: server,
            }],
        );
        let stop = draft(&r, &rules(), facts, &Choices::default()).unwrap_err();
        assert!(
            stop.reasons.iter().any(|r| r.contains("several files")),
            "{stop:?}"
        );

        // Fragments, arguments and servers the report does not include.
        for (code, why) in [
            (
                "int main(int argc, char **argv) { return argc; }",
                "#include",
            ),
            (
                "#include <curl/curl.h>\nint main(int argc, char **argv) { puts(argv[1]); }",
                "arguments",
            ),
            (
                "#include <curl/curl.h>\nint main(void) { u(\"http://127.0.0.1:1234/\"); }",
                "server on localhost",
            ),
        ] {
            let r = report(&format!("```c\n{code}\n```\n"), vec![]);
            let stop = draft(&r, &rules(), facts, &Choices::default()).unwrap_err();
            assert!(
                stop.reasons.iter().any(|r| r.contains(why)),
                "{why}: {stop:?}"
            );
        }
        // A host on the internet is noted, not refused.
        let r = report(
            "```c\n#include <curl/curl.h>\nint main(void) { curl_easy_setopt(c, CURLOPT_URL, \"ftp.funet.fi/rfc/*\"); }\n```\n",
            vec![],
        );
        let d = draft(&r, &rules(), facts, &Choices::default()).unwrap();
        assert!(
            d.notes
                .iter()
                .any(|n| n.field == "network" && n.value == "ftp.funet.fi")
        );
        assert_eq!(
            internet_hosts(
                "x(\"https://user@example.org:8443/a\"); y(\"http://localhost:1/\"); z(\"v1.2\");"
            ),
            vec!["example.org".to_owned()]
        );

        // An attachment the command writes is not its input.
        let r = report(
            "    curl -o out.bin http://example.com/\n",
            vec![Attachment {
                name: "out.bin".into(),
                bytes: vec![0; 4],
            }],
        );
        let stop = draft(&r, &rules(), facts, &Choices::default()).unwrap_err();
        assert!(stop.reasons[0].contains("no usable PoC"));

        let internal = "```c\n#include \"urldata.h\"\nint main(void) { return 0; }\n```\n";
        let stop = draft(
            &report(internal, vec![]),
            &rules(),
            facts,
            &Choices::default(),
        )
        .unwrap_err();
        assert!(stop.reasons.iter().any(|r| r.contains("internal API")));
        let internal_call = "```c\n#include <curl/curl.h>\nint main(void) { char b[64]; Curl_inet_ntop(2, 0, b, 64); return 0; }\n```\n";
        let stop = draft(
            &report(internal_call, vec![]),
            &rules(),
            facts,
            &Choices::default(),
        )
        .unwrap_err();
        assert!(stop.reasons.iter().any(|r| r.contains("internal API")));

        let mut other = report("no code", vec![]);
        other.program = Some("someone-else".into());
        let stop = draft(&other, &rules(), facts, &Choices::default()).unwrap_err();
        assert!(stop.reasons[0].contains("cannot tell the repository"));
    }

    #[test]
    fn finds_hashes_and_versions() {
        let h = "a".repeat(40);
        let f = "b".repeat(40);
        let hashes = full_hashes(&format!(
            "at commit {h}\nfixed by commit {f}.\nnot commit {}\nsha1sum curl.tar.gz # {}",
            "c".repeat(41),
            "d".repeat(40)
        ));
        assert_eq!(hashes, vec![(h, false), (f, true)]);
        assert_eq!(
            versions(
                "Tested on curl 8.15.0 and libcurl/8.15.0; curl 8.19.0-DEV",
                &["curl"]
            ),
            vec!["8.15.0".to_owned()]
        );
    }
}
