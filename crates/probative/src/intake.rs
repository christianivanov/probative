//! `--from-report`: read a report, draft a manifest with the deterministic
//! rules of `probative-extract`, resolve the commit and write the case.
//!
//! The report is downloaded with the system `curl` (HTTPS only, size
//! limits) and the commit is resolved with the system `git` against the
//! allowlisted repository. Nothing from the report is executed here: the
//! PoC only runs later, inside the sandbox, through `verify`.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context as _, anyhow, bail};
use probative_core::{Config, GitSha, RepoUrl, Sha256};
use probative_extract::report::{
    MAX_ATTACHMENT_BYTES, MAX_ATTACHMENTS, MAX_TEXT_BYTES, safe_file_name,
};
use probative_extract::{
    Attachment, Choices, CommitHint, Draft, IntakeReport, IntakeRules, RecipeChoice, RecipeFacts,
    RepoRule, ReportSource, Stop,
};

/// The largest HackerOne JSON document read, in bytes.
const MAX_JSON_BYTES: usize = 4 << 20;
/// Where HackerOne serves attachments. An attachment URL on another host is
/// not downloaded.
const ATTACHMENT_HOSTS: [&str; 1] =
    ["hackerone-us-west-2-production-attachments.s3.us-west-2.amazonaws.com"];
/// Attachments that are never a PoC: recordings, pictures and documents.
const MEDIA: [&str; 13] = [
    "mp4", "mov", "webm", "avi", "mkv", "png", "jpg", "jpeg", "gif", "bmp", "webp", "pdf", "svg",
];

/// The `--from-report` options shared by `init` and `verify`.
#[derive(Debug, Clone, Default)]
pub struct IntakeArgs {
    /// A HackerOne report URL or id, or a local Markdown or text file.
    pub source: String,
    /// A directory with the attachments of a local report.
    pub attachments: Option<PathBuf>,
    /// The PoC candidate to use, by number.
    pub poc: Option<usize>,
    /// The affected commit, as a full hash.
    pub commit: Option<String>,
    /// The repository, for a report that names none the tables know.
    pub repo: Option<String>,
    /// The command to use, by number, when the report has several.
    pub command: Option<usize>,
}

/// A report turned into a manifest, ready to write.
pub struct Prepared {
    /// The report.
    pub report: IntakeReport,
    /// The draft.
    pub draft: Draft,
    /// The affected commit.
    pub commit: GitSha,
    /// How the commit was resolved, for people.
    pub commit_rule: String,
    /// The manifest text.
    pub manifest: String,
    /// A directory name for the case.
    pub case_name: String,
    /// Attachments that were not read, and why.
    pub skipped: Vec<String>,
}

/// What `--from-report` produced.
pub enum Intake {
    /// A manifest.
    Ready(Box<Prepared>),
    /// The rules stopped; nothing was written.
    Stopped(Stop),
}

/// Reads the report and drafts the manifest. Writes nothing.
pub fn prepare(args: &IntakeArgs, config: &Config) -> anyhow::Result<Intake> {
    let (report, skipped) = read_source(args)?;
    let rules = rules(config)?;
    let store = probative_build::manual::RecipeStore::load(&config.recipes_dir)?;
    let facts = |recipe: &RecipeChoice| match recipe {
        RecipeChoice::Manual(name) => store.get(name).ok().map(|r| RecipeFacts {
            binaries: r.binaries.keys().cloned().collect(),
            harness: r.harness.is_some(),
        }),
        RecipeChoice::OssFuzz(_) => Some(RecipeFacts::default()),
    };
    let choices = Choices {
        poc: args.poc,
        repo: args
            .repo
            .as_deref()
            .map(RepoUrl::new)
            .transpose()
            .context("--repo")?,
        commit: args
            .commit
            .as_deref()
            .map(|c| GitSha::new(c).map(|c| c.as_str().to_owned()))
            .transpose()
            .context("--commit")?,
        command: args.command,
    };
    let draft = match probative_extract::draft(&report, &rules, facts, &choices) {
        Ok(draft) => draft,
        Err(mut stop) => {
            stop.reasons.extend(skipped);
            return Ok(Intake::Stopped(stop));
        }
    };
    let (commit, commit_rule) = match resolve_commit(&draft, &report)? {
        Ok(found) => found,
        Err(stop) => return Ok(Intake::Stopped(stop)),
    };
    let manifest = probative_extract::render::manifest_toml(
        &draft,
        &report,
        &commit,
        &commit_rule,
        concat!("probative ", env!("CARGO_PKG_VERSION")),
    )?;
    let case_name = match &report.source {
        ReportSource::HackerOne { id } => format!("h1-{id}"),
        ReportSource::File { name } => {
            let stem = name.rsplit_once('.').map_or(name.as_str(), |(s, _)| s);
            safe_file_name(stem)
        }
    };
    Ok(Intake::Ready(Box::new(Prepared {
        report,
        draft,
        commit,
        commit_rule,
        manifest,
        case_name,
        skipped,
    })))
}

/// The extractor's tables from the configuration.
fn rules(config: &Config) -> anyhow::Result<IntakeRules> {
    let mut repos = BTreeMap::new();
    for (repo, entry) in &config.intake.repos {
        let recipe = match entry.recipe.split_once(':') {
            Some(("manual", name)) => RecipeChoice::Manual(name.to_owned()),
            Some(("oss_fuzz", name)) => RecipeChoice::OssFuzz(name.to_owned()),
            _ => bail!("intake.repos: invalid recipe {:?}", entry.recipe),
        };
        repos.insert(
            repo.clone(),
            RepoRule {
                recipe,
                tag: entry.tag.clone(),
            },
        );
    }
    Ok(IntakeRules {
        programs: config.intake.programs.clone(),
        repos,
        allowlist: config.allowlist.clone(),
    })
}

/// A HackerOne report id, from an id or a report URL.
fn hackerone_id(source: &str) -> Option<String> {
    let id = if source.bytes().all(|b| b.is_ascii_digit()) {
        source
    } else {
        let rest = source
            .strip_prefix("https://hackerone.com/reports/")
            .or_else(|| source.strip_prefix("https://www.hackerone.com/reports/"))?;
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let (id, tail) = rest.split_at(end);
        if !(tail.is_empty() || tail == ".json" || tail.starts_with('/') || tail.starts_with('?')) {
            return None;
        }
        id
    };
    (!id.is_empty() && id.len() <= 12).then(|| id.to_owned())
}

fn read_source(args: &IntakeArgs) -> anyhow::Result<(IntakeReport, Vec<String>)> {
    if let Some(id) = hackerone_id(&args.source) {
        if args.attachments.is_some() {
            bail!("--attachments is for local report files; HackerOne attachments are downloaded");
        }
        return read_hackerone(&id);
    }
    let path = Path::new(&args.source);
    if !path.is_file() {
        bail!(
            "{:?} is neither a HackerOne report (URL or id) nor a report file",
            args.source.chars().take(200).collect::<String>()
        );
    }
    read_file(path, args.attachments.as_deref())
}

fn read_hackerone(id: &str) -> anyhow::Result<(IntakeReport, Vec<String>)> {
    let url = format!("https://hackerone.com/reports/{id}.json");
    tracing::info!(%url, "downloading the report");
    let json = download(&url, MAX_JSON_BYTES, true)
        .with_context(|| format!("cannot download HackerOne report {id}"))?;
    let (mut report, refs) = probative_extract::parse_hackerone(&json)?;
    if report.source != (ReportSource::HackerOne { id: id.to_owned() }) {
        bail!("HackerOne returned a different report than {id}");
    }
    let mut skipped = Vec::new();
    for r in refs {
        let ext = r
            .name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        if MEDIA.contains(&ext.as_str()) {
            continue;
        }
        if r.size > MAX_ATTACHMENT_BYTES {
            skipped.push(format!("attachment {:?} is too large", printable(&r.name)));
            continue;
        }
        let host = r
            .url
            .strip_prefix("https://")
            .and_then(|rest| rest.split(['/', '?']).next())
            .unwrap_or_default();
        if !ATTACHMENT_HOSTS.contains(&host) {
            skipped.push(format!(
                "attachment {:?} is not served from HackerOne's attachment host",
                printable(&r.name)
            ));
            continue;
        }
        tracing::debug!(name = %printable(&r.name), "downloading an attachment");
        match download(&r.url, usize::try_from(MAX_ATTACHMENT_BYTES)?, false) {
            Ok(bytes) => report.attachments.push(Attachment {
                name: r.name,
                bytes,
            }),
            Err(e) => skipped.push(format!(
                "attachment {:?} could not be downloaded: {e:#}",
                printable(&r.name)
            )),
        }
    }
    Ok((report, skipped))
}

/// Downloads `url` with the system curl: HTTPS only, no redirects, at most
/// `max` bytes, one minute at most.
fn download(url: &str, max: usize, json: bool) -> anyhow::Result<Vec<u8>> {
    let mut command = Command::new("curl");
    command
        .args([
            "--proto",
            "=https",
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "60",
            "--max-filesize",
        ])
        .arg(max.to_string())
        .args([
            "--user-agent",
            concat!("probative/", env!("CARGO_PKG_VERSION")),
        ]);
    if json {
        command.args(["--header", "Accept: application/json"]);
    }
    let mut child = command
        .arg("--")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot run curl; install it, or save the report and pass the file")?;
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("no output from curl"))?
        .take(u64::try_from(max)? + 1)
        .read_to_end(&mut bytes)?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("{}", printable(stderr.trim()));
    }
    if bytes.len() > max {
        bail!("larger than {max} bytes");
    }
    Ok(bytes)
}

fn read_file(
    path: &Path,
    attachments: Option<&Path>,
) -> anyhow::Result<(IntakeReport, Vec<String>)> {
    let text = read_capped(path, MAX_TEXT_BYTES)?;
    let text =
        String::from_utf8(text).map_err(|_| anyhow!("{} is not UTF-8 text", path.display()))?;
    let title = text
        .lines()
        .find_map(|l| l.strip_prefix("# "))
        .unwrap_or_default()
        .trim()
        .to_owned();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "report".to_owned());
    let mut report = IntakeReport {
        source: ReportSource::File { name },
        program: None,
        title,
        text,
        submitted_at: None,
        attachments: Vec::new(),
    };
    let mut skipped = Vec::new();
    if let Some(dir) = attachments {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .with_context(|| format!("cannot read {}", dir.display()))?
            .collect::<Result<_, _>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            // Regular files only: no links, no directories.
            if !entry.file_type()?.is_file() {
                continue;
            }
            if report.attachments.len() >= MAX_ATTACHMENTS {
                skipped.push(format!("more than {MAX_ATTACHMENTS} attachments"));
                break;
            }
            match read_capped(&entry.path(), usize::try_from(MAX_ATTACHMENT_BYTES)?) {
                Ok(bytes) => report.attachments.push(Attachment { name, bytes }),
                Err(e) => skipped.push(format!("attachment {:?}: {e:#}", printable(&name))),
            }
        }
    }
    Ok((report, skipped))
}

fn read_capped(path: &Path, max: usize) -> anyhow::Result<Vec<u8>> {
    let file =
        std::fs::File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(max)? + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        bail!("{} is larger than {max} bytes", path.display());
    }
    Ok(bytes)
}

/// The affected commit: a hash as it is, a release tag looked up with `git
/// ls-remote`, or the default branch at the report's date, from a cached
/// treeless clone. A tag that does not exist falls back to the date.
fn resolve_commit(
    draft: &Draft,
    report: &IntakeReport,
) -> anyhow::Result<Result<(GitSha, String), Stop>> {
    let repo = &draft.repo_url;
    let date = match &draft.commit {
        CommitHint::Hash(hash) => {
            return Ok(Ok((
                GitSha::new(hash.as_str())?,
                "a full commit hash (verify checks that it is on a branch or tag)".to_owned(),
            )));
        }
        CommitHint::Tag { version, tag } => {
            if let Some(sha) = tag_commit(repo, tag)? {
                return Ok(Ok((
                    sha,
                    format!("tag {tag} of release {version} (inferred: check it)"),
                )));
            }
            match &report.submitted_at {
                Some(date) => date.clone(),
                None => {
                    return Ok(Err(stop(format!(
                        "the report names release {version}, but {repo} has no tag {tag}; pass --commit"
                    ))));
                }
            }
        }
        CommitHint::Date(date) => date.clone(),
    };
    let sha = commit_at(repo, &date)?;
    Ok(Ok((
        sha,
        format!("the default branch on {date} (inferred: check it)"),
    )))
}

fn stop(reason: String) -> Stop {
    Stop {
        reasons: vec![reason],
        candidates: Vec::new(),
        commands: Vec::new(),
    }
}

/// `git` with only HTTPS allowed and no prompts.
fn git() -> Command {
    let mut command = Command::new("git");
    command
        .args([
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null());
    command
}

fn run_git(command: &mut Command) -> anyhow::Result<String> {
    let output = command
        .output()
        .context("cannot run git; install it, or pass --commit")?;
    if !output.status.success() {
        bail!(
            "git failed: {}",
            printable(String::from_utf8_lossy(&output.stderr).trim())
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn tag_commit(repo: &RepoUrl, tag: &str) -> anyhow::Result<Option<GitSha>> {
    let tag_ref = format!("refs/tags/{tag}");
    let peeled = format!("{tag_ref}^{{}}");
    let out = run_git(
        git()
            .args(["ls-remote", "--tags", "--", repo.as_str()])
            .args([&tag_ref, &peeled]),
    )?;
    let mut direct = None;
    for line in out.lines() {
        let Some((sha, name)) = line.split_once('\t') else {
            continue;
        };
        if name == peeled {
            return Ok(Some(GitSha::new(sha)?));
        }
        if name == tag_ref {
            direct = Some(GitSha::new(sha)?);
        }
    }
    Ok(direct)
}

/// The last commit of the default branch's first-parent history before
/// `date` (RFC 3339), from a treeless bare clone cached in the data
/// directory.
fn commit_at(repo: &RepoUrl, date: &str) -> anyhow::Result<GitSha> {
    let when = time::OffsetDateTime::parse(date, &time::format_description::well_known::Rfc3339)
        .with_context(|| format!("the report date {date:?} is not RFC 3339"))?;
    let dir = probative_core::data_dir()?
        .join("intake")
        .join("git")
        .join(format!(
            "{}.git",
            &Sha256::of(repo.as_str().as_bytes()).as_str()[..16]
        ));
    if dir.join("HEAD").is_file() {
        tracing::info!(repo = %repo, "updating the cached clone");
        run_git(
            git()
                .arg("--git-dir")
                .arg(&dir)
                .args(["fetch", "--quiet", "origin"]),
        )?;
    } else {
        tracing::info!(repo = %repo, "cloning the commit history (no files)");
        std::fs::create_dir_all(dir.parent().unwrap_or(&dir))?;
        run_git(
            git()
                .args([
                    "clone",
                    "--quiet",
                    "--bare",
                    "--filter=tree:0",
                    "--single-branch",
                    "--",
                ])
                .arg(repo.as_str())
                .arg(&dir),
        )?;
    }
    let out = run_git(
        git()
            .arg("--git-dir")
            .arg(&dir)
            .args(["rev-list", "-1", "--first-parent"])
            .arg(format!("--before={}", when.unix_timestamp()))
            .arg("HEAD"),
    )?;
    GitSha::new(out.trim()).map_err(|_| anyhow!("{repo} has no commit before {date}"))
}

/// Writes the case: `probative.toml` and `poc/<file>` in `dir`, which must
/// not exist or be empty, unless `replace` allows replacing a case that
/// `--from-report` wrote before.
pub fn write_case(prepared: &Prepared, dir: &Path, replace: bool) -> anyhow::Result<PathBuf> {
    let manifest_path = dir.join("probative.toml");
    if dir.exists() {
        let empty = std::fs::read_dir(dir)?.next().is_none();
        let ours = std::fs::read_to_string(&manifest_path)
            .is_ok_and(|t| t.contains("[extensions.intake]"));
        if !empty && !(replace && ours) {
            bail!("{} already exists and is not empty", dir.display());
        }
        if !empty {
            std::fs::remove_file(&manifest_path)?;
            let poc_dir = dir.join(probative_extract::render::POC_DIR);
            if poc_dir.is_dir() {
                std::fs::remove_dir_all(&poc_dir)?;
            }
        }
    }
    let poc_path = dir.join(probative_extract::render::poc_path(&prepared.draft));
    let poc_dir = poc_path.parent().unwrap_or(dir);
    std::fs::create_dir_all(poc_dir)
        .with_context(|| format!("cannot create {}", poc_dir.display()))?;
    create_new(&poc_path, &prepared.draft.candidate.bytes)?;
    create_new(&manifest_path, prepared.manifest.as_bytes())?;
    Ok(manifest_path)
}

fn create_new(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(bytes)?;
    Ok(())
}

/// Text from a report made safe for a terminal: control characters are
/// escaped, and long values are cut.
pub fn printable(text: &str) -> String {
    let mut out: String = text
        .chars()
        .take(200)
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect();
    if text.chars().count() > 200 {
        out.push('…');
    }
    out
}

/// The lines `--from-report` prints about a draft: every field, its value
/// and where it came from.
pub fn summary_lines(p: &Prepared) -> Vec<String> {
    let source = match &p.report.source {
        ReportSource::HackerOne { id } => format!("HackerOne report {id}"),
        ReportSource::File { name } => format!("report file {}", printable(name)),
    };
    let program = p
        .report
        .program
        .as_deref()
        .map(|p| format!(" (program {})", printable(p)))
        .unwrap_or_default();
    let mut lines = vec![format!("report: {source}{program}")];
    for note in &p.draft.notes {
        let value = if note.field == "target.commit" {
            p.commit.as_str().to_owned()
        } else {
            printable(&note.value)
        };
        let rule = if note.field == "target.commit" {
            p.commit_rule.clone()
        } else {
            let inferred = match note.confidence {
                probative_extract::Confidence::Stated => "",
                probative_extract::Confidence::Inferred => " (inferred: check it)",
            };
            format!("{}{inferred}", printable(&note.rule))
        };
        lines.push(format!("  {:<18} {value}", note.field));
        lines.push(format!("  {:<18} from {rule}", ""));
    }
    for s in &p.skipped {
        lines.push(format!("  note: {s}"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_hackerone_sources() {
        assert_eq!(hackerone_id("3591944").as_deref(), Some("3591944"));
        assert_eq!(
            hackerone_id("https://hackerone.com/reports/3591944").as_deref(),
            Some("3591944")
        );
        assert_eq!(
            hackerone_id("https://hackerone.com/reports/3591944.json").as_deref(),
            Some("3591944")
        );
        assert_eq!(hackerone_id("http://hackerone.com/reports/1"), None);
        assert_eq!(hackerone_id("https://hackerone.com/reports/1@evil"), None);
        assert_eq!(hackerone_id("report.md"), None);
    }

    #[test]
    fn report_text_is_made_printable() {
        assert_eq!(printable("a\u{1b}[31mb"), "a\\u{1b}[31mb");
        assert_eq!(printable(&"x".repeat(300)).chars().count(), 201);
    }
}
