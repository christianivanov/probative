# From a report to a verdict

`--from-report` turns a vulnerability report into a verification case without anyone writing TOML:

```sh
probative verify --from-report https://hackerone.com/reports/3591944
```

It downloads the report and its attachments, drafts `probative.toml` with deterministic rules, shows every field and where it came from, and verifies. If the report does not say enough, it stops and says exactly what is missing. No language model is involved.

To review the case before anything runs, draft it only:

```sh
probative init --from-report https://hackerone.com/reports/3591944 --out h1-3591944/
probative verify --manifest h1-3591944/probative.toml
```

**Contents:** [Sources](#sources) · [What a report can and cannot decide](#what-a-report-can-and-cannot-decide) · [The rules, field by field](#the-rules-field-by-field) · [When it stops](#when-it-stops) · [Configuration](#configuration) · [Not supported yet](#not-supported-yet) · [How well it works](#how-well-it-works)

## Sources

| Source | Example | What is read |
| --- | --- | --- |
| A disclosed HackerOne report | `https://hackerone.com/reports/1721098`, or just `1721098` | The report's JSON and its attachments, from HackerOne's attachment host only. Recordings, pictures and PDFs are skipped. |
| A local file | `report.md --attachments files/` | The Markdown or text file, and the regular files of the attachments directory. Nothing leaves the machine. |

A local file is the way for reports under embargo. It has no program and no date, so it usually needs `--repo`, and `--commit` unless it names a commit or a release.

Downloads use the system `curl`, over HTTPS only and without following redirects, with size limits: 1 MiB of report text, 16 MiB per attachment, 32 attachments.

## What a report can and cannot decide

The report is untrusted. It can propose what to run, never how to build it.

- **The recipe never comes from the report.** It comes from the repository, through the configuration: `[intake.repos]` maps each repository to a reviewed manual recipe or an OSS-Fuzz project. A repository without an entry stops the draft.
- **The repository must be in the allowlist.** A report cannot lead Probative to build a fork, and the program table maps a bug bounty program to its repository.
- **The commit must be on a branch or tag of that repository**, as for every manifest: `verify` checks it before building.
- **`argv` only runs binaries the recipe declares**, and only inside the sandbox.
- **Drafting runs nothing.** It downloads, reads and writes files. The PoC first runs in the sandbox, during `verify`.
- **Every field records where it came from**, in `[extensions.intake]` of the manifest, and the claim is fixed before the first run.

Report text is never logged above `debug`, and every value taken from a report is printed with control characters escaped.

## The rules, field by field

| Field | Rule, in order | If nothing applies |
| --- | --- | --- |
| `target.repo_url` | `--repo`; the program table (`[intake.programs]`, HackerOne's team handle); the one allowlisted repository URL in the text | Stops |
| `build.recipe` | `[intake.repos]` for the repository | Stops |
| PoC | Candidates: attachments, then fenced code blocks, then C code pasted without a fence (from `#include` to the end of `main`). A code block that only quotes an attachment is the attachment | Stops: no usable PoC |
| `poc.type` | A C or C++ program with `main` that uses the library's public API: `harness`. A Python 3 server and a command that connects to it on localhost: `network`, role `server`. A file that a command of the report reads: `cli` | Stops |
| `poc.argv` | The command in the report that runs a recipe binary, as a shell would split it, without expanding anything: the PoC file becomes `{poc}` and the local port `{port}`. Commands in the text come first; shell attachments are read only if the text has none | Stops |
| `poc.port`, `poc.peer_argv` | The server's fixed port (`PORT = 8000`, `port=8080`, `bind(("", 8000))`), or its port argument (`int(sys.argv[1])`) | Stops |
| `target.commit` | `--commit`; a 40-character hash on a line that calls it a commit; the release the text names (`curl 8.15.0`), through the repository's tag pattern; the default branch when the report was sent | Stops (a local file without any of them) |
| `target.fix_commit` | A commit hash on a line that says it fixes the bug | Left out: no fix control |
| `claim` | The sanitizer report quoted in the text, read with the oracle's own parser (kind, access, innermost function with a source file, or the summary line when the trace was edited); else a bug kind named in the title or the summary, marked as inferred | Left out, with a note: `verify` can only confirm what a sanitizer reports |
| `build.sanitizer` | UndefinedBehaviorSanitizer when the claim is one of its bugs (an integer overflow counts as signed), AddressSanitizer otherwise | AddressSanitizer |

A release and a date are inferences: the summary marks them **inferred: check it**. A development version (`8.19.0-DEV`) is not a release.

## When it stops

`--from-report` never chooses silently. It exits with code 2, writes nothing, and prints what is missing:

```text
stopped: the report does not say enough to write the manifest
  - the report has no usable PoC
  - attachment "poc_cookie_overflow.py": the report runs it with several commands; choose one with --command <n>
commands:
  1. curl -c cookies.txt http://localhost:{port}/exploit1
  2. curl -c cookies.txt http://localhost:{port}/exploit2
Choose one with --command <n>.
```

| Option | Use |
| --- | --- |
| `--poc <n>` | Several candidates can be the PoC: use the n-th one listed |
| `--command <n>` | The report runs the PoC with several commands: use the n-th one listed |
| `--commit <sha>` | The affected commit, instead of the inferred one |
| `--repo <url>` | The repository, for a report whose program is not in the table; it must be in the allowlist |
| `--attachments <dir>` | The attachments of a local report file |

Reasons a candidate is not usable, in the words the output uses: it includes the project's internal headers or calls its internal functions; it is a harness that talks to a server of the report (a harness with a network peer) or to a server on localhost that the report does not include; it is a fragment without its `#include` lines; it reads its command-line arguments, which a harness does not get; it is a Python 2 server; its command also reads a second file (several files); no command of the report connects to the server.

`init --from-report` writes the case to `--out` (by default `./h1-<id>`), which must not exist or be empty. `verify --from-report` writes it under `cases/` in the data directory, replacing a case it wrote there before, and prints its path so the run can be repeated with `--manifest`.

## Configuration

Two tables of the configuration file, with built-in defaults that an entry adds to or replaces:

```toml
[intake.programs]
# HackerOne team handle = repository
curl = "https://github.com/curl/curl"

[intake.repos."https://github.com/curl/curl"]
# manual:<recipe> or oss_fuzz:<project>
recipe = "manual:curl"
# The tag of a release: {version}, or {version_} with dots as underscores.
tag = "curl-{version_}"
```

Built in: the program `curl`, and the repositories `https://github.com/curl/curl` (`manual:curl`, tags `curl-{version_}`) and `https://github.com/Exiv2/exiv2` (`manual:exiv2-cli`, tags `v{version}`). The repository must still be in `[allowlist] repos`; nothing here allowlists it.

To resolve a release or a date, `--from-report` runs the system `git` against the allowlisted repository, over HTTPS only and without prompts: `git ls-remote` for a tag, and for a date a clone of the commit history without any file (`--bare --filter=tree:0`), cached under `intake/git/` in the data directory. Nothing from the repository is checked out or run.

## Not supported yet

- Fuzzer inputs for the `oss_fuzz` recipe: a repository mapped to an OSS-Fuzz project stops with no usable PoC.
- C and C++ network peers, and Python clients: only Python servers are recognized.
- PoCs made of several files.
- GitHub issues, GitHub security advisories and e-mail as sources.

## How well it works

Measured on 2026-12-08 against the [curl group](BENCHMARK.md#real-reports-curl) of the benchmark, whose 19 manifests were written by hand before `--from-report` existed, and against the 40 curl reports that were left out of that group.

**The 19 cases.** The repository, recipe, sanitizer, PoC type, PoC bytes, `argv`, port and `peer_argv` are the same as in the hand-written manifest in all 19: in 16 without any option, and in 3 after one choice the extractor asked for (`--poc 1` once, `--command 1` twice). The affected commit differs by design: the hand-written manifests of the 6 CVEs use the parent of the fix commit from curl's advisory, which a report does not contain, and `--from-report` uses the release the report names or the default branch on the report's date; it never invents a fix commit.

**The 6 CVEs, verified again from the drafted manifests.** The same outcomes as from the hand-written ones: the same 4 `reproduced` and the same 2 `not_reproduced`. One claim differs: the trace in report 3751697 says the use after free in `priority_remove_child` is a read, and Probative's build sees a write on the same line, so the claim is `different`, as the report states it. Without a fix commit the drafts get no fix control.

**20 reports it had never seen.** Every curl CVE about memory safety whose HackerOne report is public and was not already in the group, run on 2026-12-08 with the rules as they were. 14 stopped, all for a correct reason: no PoC, a command that needs `$(hostname)`, two servers with certificates, a harness with a Perl server. 6 gave a manifest. Two of them are right as published, one needs a library the recipe does not build (GNU SASL), which the rules cannot see, and three should have stopped: a fragment without its `#include` lines that also reads `argv[1]`, a harness that needs a server on localhost that the report does not include, and a harness that needs a host on the internet. One claim took a frame of GCC's sanitizer runtime as the function.

Those findings changed the rules afterwards: a harness without `#include` lines, one that reads its arguments or one that talks to localhost without a usable server now stops; a host on the internet is noted in the summary (runs have no network), not refused; sanitizer runtime sources are skipped when reading a claim. With them, the 19 cases and the 40 reports left out (below) give the same results as before, and 4 of the 20 give a manifest, each internet host noted. These numbers are no longer out of sample.

**The 40 reports left out.** 36 stop and 4 give a manifest; none names a wrong repository or recipe.

- Of the 30 left out for having no PoC, or for not being about memory safety, 27 stop (one of them asks to choose between two PoCs). The other 3 report a denial of service, a logic flaw and a path traversal: their PoC runs, and the summary notes that they name no memory-safety bug.
- Of the 10 left out because their PoC cannot run as published, 7 stop for the reason the benchmark gave (internal API, a harness with a network peer, Python 2, several files). One stops with no usable PoC (it attacks a server of curl's test suite, which the recipe does not build), one asks to choose between three PoCs (it changes curl's test suite), and one gives a manifest: a self-contained simulation of the kind the benchmark kept among its false reports. The extractor cannot see that two of the CVEs need GnuTLS; both stop anyway, because their command uploads a second file.
