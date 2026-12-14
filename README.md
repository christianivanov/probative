<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img alt="Probative" src="docs/assets/logo-light.svg" width="360">
  </picture>
</p>

<h3 align="center">Reproduce memory-safety vulnerability reports.<br>Get a signed verdict that anyone can re-run.</h3>

<p align="center">
  <a href="https://github.com/christianivanov/probative/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/christianivanov/probative/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0-only" src="https://img.shields.io/badge/license-AGPL--3.0--only-blue"></a>
  <img alt="Status: pre-release" src="https://img.shields.io/badge/status-pre--release-orange">
  <a href="docs/BENCHMARK.md"><img alt="Benchmark: 0 false reproduced in 331 negative cases" src="https://img.shields.io/badge/benchmark-0%20false%20reproduced%20%C2%B7%20298%2F299%20real%20bugs-2ea44f"></a>
</p>

<p align="center">
  <a href="#why">Why</a> ·
  <a href="#benchmark">Benchmark</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#a-case-in-one-file">Manifest</a> ·
  <a href="#verdicts">Verdicts</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#faq">FAQ</a>
</p>

<p align="center">
  <img alt="A real run of probative verify on curl (ARVO case 42539533): it builds the affected commit, runs the PoC three times, builds the fix commit and runs it three times, and reports reproduced: a heap-buffer-overflow write in strcpy_url, the claim matches, severity hint high, fixed by the commit, verdict signed" src="docs/assets/verify-demo.svg" width="860">
</p>

Probative is a self-hosted tool for people who receive vulnerability reports about C and C++ code: maintainers, product security teams and bug bounty triagers.

You give it a report with a proof of concept (PoC). It builds the affected commit with AddressSanitizer or UndefinedBehaviorSanitizer, runs the PoC three times in a locked-down container, and a fixed decision table, not a person or a language model, decides whether the sanitizer saw a real memory error in the project's code. The result is a signed verdict that anyone can check and re-run.

The terminal above is a real run on one of the benchmark's cases. Probative is pre-release: signed binaries are published from version tags ([docs/RELEASES.md](docs/RELEASES.md)), but commands and formats may still change.

## Why

Reading a report takes minutes. Reproducing it can take hours: building the right version with the right flags, running an untrusted PoC safely, and working out what crashed and where. Reports are arriving faster than that. On HackerOne, submissions in March 2026 were 76 % higher than a year earlier, and about three in four were still not confirmed exploitable ([HackerOne](https://www.hackerone.com/press-release/hackerone-introduces-h1-validation-help-enterprises-manage-surge-ai-discovered)). The largest AI and cloud companies are now [funding OpenSSF and Alpha-Omega](https://openssf.org/blog/2026/03/17/leading-tech-coalition-invests-12-5-million-through-openssf-and-alpha-omega-to-strengthen-open-source-security/) partly to help maintainers triage AI-generated security reports.

<table>
<tr>
<td width="50%" valign="top">

### 🔬 Evidence, not opinion

A report is `reproduced` only when a sanitizer reports the same memory error in the project's own code in at least two of three runs.

</td>
<td width="50%" valign="top">

### ⚖️ Honest about doubt

Crashes in dependencies, flaky results, timeouts and unsymbolized stacks are `inconclusive`, with a machine-readable reason.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🔁 Re-runnable by anyone

Every verdict pins the commit, the build and run image digests, the PoC hash and the command that reproduces it.

</td>
<td width="50%" valign="top">

### ✍️ Verifiable by third parties

Verdicts are canonical JSON signed with Ed25519, and anyone can check them offline with [independent tools](docs/VERIFYING.md).

</td>
</tr>
</table>

## Benchmark

299 historical bugs from the [ARVO](https://github.com/n132/arvo) dataset, from 159 C and C++ projects (curl, libxml2, FreeRDP, OpenSSL, harfbuzz, PHP and others), each with its fix commit, plus 33 plausible false reports. One binary ran every case on one machine.

| | Result |
| --- | --- |
| False `reproduced` | **0** in 331 negative cases: 0 of 33 false reports (95 % upper bound 10.4 %) and 0 of 298 fixed builds (1.3 %) |
| Real bugs reproduced | 298 of 299 (95 % CI 98.1 to 99.9 %), each with the claimed finding |
| Fixes confirmed | 298 of 298 |
| Not as expected | 1 `inconclusive` (`flaky`), caused by the test machine's address-space randomization; it reproduces with the setting OSS-Fuzz uses |
| Time | 213 s per case on average, build and three runs included |

Every ARVO case is a fuzzer input with a known build, which is the easy case for reproduction. Two more groups take reports as maintainers receive them, each PoC run exactly as its reporter published it:

| Real reports | Result |
| --- | --- |
| [curl's bug bounty](docs/BENCHMARK.md#real-reports-curl): 6 CVE reports and 13 reports curl judged invalid | 4 of 6 CVEs reproduced, each fix confirmed; 0 of 13 invalid reports `reproduced`, including 4 whose PoC crashed in its own code |
| [njs](docs/BENCHMARK.md#real-reports-njs), NGINX's JavaScript engine: 40 CVEs reported as GitHub issues | 32 of 40 reproduced and 29 fixes confirmed; for one CVE the PoC still crashes the fix commit, as a bypass reported later confirms |

[docs/BENCHMARK.md](docs/BENCHMARK.md) has every case, every miss explained, the limits and the command that reruns it all; [docs/EVAL_PLAN.md](docs/EVAL_PLAN.md) explains how the cases were chosen. Adversarial cases against the sandbox are the next group.

## Quickstart

You need Linux x86_64 or an Intel Mac, and Docker (on macOS, Colima or Docker Desktop). Apple Silicon is not supported yet: emulated x86_64 can change results. On Linux, download the signed binary from the [releases page](https://github.com/christianivanov/probative/releases) and verify it as [docs/RELEASES.md](docs/RELEASES.md) shows; on an Intel Mac, or if you prefer, build it:

```sh
cargo install --locked --git https://github.com/christianivanov/probative probative
```

Then:

```sh
probative doctor                                                  # checks Docker, the sandbox settings and your configuration
probative keys init                                               # creates your signing key
probative verify --from-report https://hackerone.com/reports/<id> # draft the case from a report, then verify it
probative init --recipe arvo --type fuzz_input > probative.toml   # or write a manifest yourself, from a template
probative verify --manifest probative.toml --markdown             # build, run three times, decide, sign
probative check ~/.local/share/probative/verdicts/<id>.json       # check a verdict's signature
```

Repositories must be on the allowlist of your [configuration](docs/examples/config.toml) before Probative builds them; `verify` prints the line to add. `--from-report` reads a disclosed HackerOne report or a local report file and writes the manifest with fixed rules, no language model: the recipe always comes from your configuration, never from the report, and when the report does not say enough it stops and says what is missing ([docs/INTAKE.md](docs/INTAKE.md)). `probative check verdict.json --rerun --manifest probative.toml` reproduces a verdict from scratch.

To try it without installing anything, fork [probative-curl-demo](https://github.com/christianivanov/probative-curl-demo) and run its workflow: GitHub builds curl, runs a real report's PoC and hands you the signed verdict in three to four minutes. To verify your own cases in GitHub Actions, see the [GitHub Action](docs/ACTION.md).

Probative talks to Docker only through a local Unix socket (`/var/run/docker.sock`, or the `unix://` path in `DOCKER_HOST`; with Colima, `export DOCKER_HOST=unix://$HOME/.colima/default/docker.sock`). On Linux, [rootless Docker](https://docs.docker.com/engine/security/rootless/) is recommended. Builds download code and packages, so do not run Probative next to internal services or a cloud metadata endpoint.

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/how-it-works-dark.svg">
    <img alt="The control plane reads the manifest and never runs the PoC. A build container with no secrets compiles the commit with a sanitizer. A run container with no network and a read-only filesystem runs the PoC three times. Only the sanitizer output returns to the oracle, which decides, and the verdict is signed." src="docs/assets/how-it-works-light.svg" width="860">
  </picture>
</p>

1. **Describe the case.** A `probative.toml` manifest names the repository, the affected commit, the PoC and, optionally, what the report claims.
2. **Build.** A trusted recipe compiles the commit with a sanitizer: an [OSS-Fuzz](https://github.com/google/oss-fuzz) project, an ARVO image, or a manual recipe reviewed in this repository or written by you. Recipes never come from the report, and only commits on a branch or tag of the repository are built, so code pushed only to a fork never runs.
3. **Run.** The PoC runs three times as an unprivileged user, with no network, no secrets, no capabilities, a read-only filesystem and CPU, memory, process and time limits.
4. **Decide.** The oracle parses the sanitizer output, separates the project's frames from runtime and dependency frames, computes a deduplication signature and applies the decision table.
5. **Sign.** The verdict is canonical JSON ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) signed with Ed25519. If you give a fix commit, Probative also checks that the fix makes the crash go away.

| Outcome | When | Exit code |
| --- | --- | :-: |
| ![reproduced](https://img.shields.io/badge/reproduced-2ea44f?style=flat-square) | The same sanitizer finding, in the project's own code, in at least 2 of 3 runs | `0` |
| ![not_reproduced](https://img.shields.io/badge/not__reproduced-6e7781?style=flat-square) | Three clean runs | `10` |
| ![inconclusive](https://img.shields.io/badge/inconclusive-d29922?style=flat-square) | Anything else, with a reason: `build_failed`, `crash_in_dependency`, `unsymbolized`, `flaky`, `timeout`, `resource_limit` or `no_sanitizer_report` | `20` |

Exit code `3` means the case was refused by policy, for example a repository that is not on the allowlist or a commit that is not on any branch or tag.

## A case in one file

The manifest is a tool-independent description of a reproducible vulnerability report, defined by a [JSON Schema](docs/manifest.schema.json) with [examples](docs/examples/).

```toml
schema_version = "0.1"

[target]
repo_url   = "https://github.com/example/libexample"
commit     = "0123456789abcdef0123456789abcdef01234567"
fix_commit = "89abcdef0123456789abcdef0123456789abcdef"  # optional

[build]
recipe           = "oss_fuzz"     # "oss_fuzz", "arvo" or "manual"
sanitizer        = "address"      # "address" or "undefined"
oss_fuzz_project = "libexample"

[poc]
type        = "fuzz_input"        # "fuzz_input", "cli", "harness" or "network"
file        = "poc/crash-1a2b3c"
fuzz_target = "parse_fuzzer"

[claim]                           # what the report says; all optional
kind     = "heap-buffer-overflow"
access   = "write"
function = "parse_chunk"
file     = "parser.c"
```

A PoC can be an input for a fuzz target, an invocation of a project binary (`xmllint --noout {poc}`), a C or C++ program that links the library, or a server or client that talks to a project binary over loopback inside the sandbox.

## Verdicts

The verdict format is defined by a [JSON Schema](docs/verdict.schema.json) and changes only through an [architecture decision record](docs/adr/). Anyone can check a verdict with Probative or with [independent tools](docs/VERIFYING.md).

<details>
<summary><b>The signed verdict of the curl run above</b> (excerpt)</summary>

```json
{
  "schema_version": "0.1",
  "outcome": "reproduced",
  "target": {
    "repo_url": "https://github.com/curl/curl",
    "commit": "ba67f7d65a42e63eccfe0bcc87f82682d6e4cc9e",
    "fix_commit": "732d093835b165e7534e09fad7ef09e0e6098566"
  },
  "build": { "recipe": "arvo", "arvo_id": "42539533", "sanitizer": "address", "build_image_digest": "sha256:9b5babc7…" },
  "finding": {
    "sanitizer": "address",
    "kind": "heap-buffer-overflow",
    "access": "write",
    "summary_line": "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/curl/lib/transfer.c:1540:9 in strcpy_url",
    "top_project_frames": ["strcpy_url", "concat_url", "Curl_follow", "multi_runsingle", "curl_multi_perform"]
  },
  "claim_match": "matches",
  "severity_hint": { "value": "high", "source": "heuristic", "rationale": "heap-buffer-overflow write: out-of-bounds write" },
  "fix": { "commit": "732d093835b165e7534e09fad7ef09e0e6098566", "outcome": "not_reproduced", "fixed_by_commit": true },
  "dedup_signature": "51fdc67e750a93339afd7b7a15f6badeba39c25e04464be7e9a4474550e9d782",
  "repro": { "command": "probative verify --manifest probative.toml", "manifest_sha256": "e9baa0fd…" },
  "signature": { "alg": "ed25519", "key_id": "16087292688e67eb", "value": "IYZCjW/qIxVJukuer0eP…" }
}
```

</details>

<details>
<summary><b>The same verdict as a Markdown summary</b> (<code>verify --markdown</code>)</summary>

<br>

> **Probative verdict: reproduced**
>
> | | |
> | --- | --- |
> | Result | `reproduced` |
> | Target | `https://github.com/curl/curl` at `ba67f7d65a42` |
> | Finding | `heap-buffer-overflow` (write) in `strcpy_url` ← `concat_url` ← `Curl_follow` (AddressSanitizer) |
> | Runs | 3 of 3 with the same signature |
> | Report claim | matches |
> | Severity hint | high (heuristic) |
> | Fix `732d093835b1` | removes the crash |
> | Duplicates | 1 earlier verdict(s) with the same signature |
> | Verdict | `01a25067-b8b2-752e-9c98-d69c48109faf`, signed by key `16087292688e67eb` |
>
> Re-run with `probative verify --manifest probative.toml`, or check the signed verdict with `probative check`. Confidential until disclosure: do not post it publicly while the report is under embargo.

This was the second run of the case; it found the first verdict by its signature, hence the `Duplicates` line.

</details>

## Design principles

- **Reports and PoCs are hostile.** Only the sanitizer output leaves the sandbox. The [threat model](docs/THREAT_MODEL.md) lists every threat, its controls and what remains open.
- **No language model decides.** `verify` never calls one, and `--from-report` drafts manifests with fixed rules. A planned, off-by-default helper may draft a manifest for a human to review; only the oracle can produce a decision.
- **When in doubt, `inconclusive`.** A false `reproduced` is the worst outcome, and the decision table is built to avoid it.
- **Self-hosted.** Reports from any channel stay on your infrastructure; embargoed reports never need to leave your machine.
- **Defensive only.** Probative runs the PoC that comes with a report. It never writes or extends exploits.

## Scope

| Supported | Not yet |
| --- | --- |
| C and C++ projects that build with clang | Other languages |
| AddressSanitizer and UndefinedBehaviorSanitizer findings | Logic bugs, web applications |
| Fuzzer inputs, CLI invocations, C/C++ harnesses, loopback network PoCs in C, C++ or Python | PoCs that need the internet or external services |
| Linux x86_64 containers (Docker, rootless Docker, Colima) | arm64 hosts, Apple Silicon included |

## Roadmap

| | Phase | What it delivers |
| :-: | --- | --- |
| ✅ | **Design** | [Threat model](docs/THREAT_MODEL.md), [architecture decision records](docs/adr/), manifest and verdict schemas, [evaluation plan](docs/EVAL_PLAN.md) |
| ✅ | **Reproduce** | Hardened Docker sandbox; OSS-Fuzz, ARVO, manual and local recipes |
| 🚧 | **Verdict** | Done: oracle, deduplication, signing and `check`; harness and network PoCs; [VERIFYING.md](docs/VERIFYING.md); the ARVO benchmark and real reports from curl and njs; Markdown summaries; `init` and `--from-report`; signed pre-releases; a [GitHub Action](docs/ACTION.md). To come: adversarial cases against the sandbox |
| ⬜ | **Assist** | Optional LLM-assisted manifest drafting; an [MCP](https://modelcontextprotocol.io) server |
| ⬜ | **Harden** | A Firecracker microVM backend, required before running third-party PoCs anywhere other than the operator's own machine; GitHub Security Advisories integration |
| ⬜ | **Beyond C and C++** | Other ecosystems through the same oracle interface ([ADR-008](docs/adr/008-extensibility.md)) |

## FAQ

<details>
<summary><b>What does a verdict not prove?</b></summary>

<br>

`reproduced` proves that the PoC triggers a specific sanitizer finding in the project's code at a given commit. It does not prove exploitability, and the severity is only a heuristic hint. `not_reproduced` means the PoC did not trigger a finding under these conditions, not that the bug does not exist.

</details>

<details>
<summary><b>Is it safe to run untrusted PoCs on my machine?</b></summary>

<br>

PoCs run only in a container with no network, no secrets, no capabilities, a read-only filesystem, an unprivileged user and resource limits; Probative never mounts the Docker socket or uses privileged mode. Containers share the host kernel, so a microVM backend is planned before Probative runs third-party PoCs anywhere other than the operator's own machine.

</details>

<details>
<summary><b>Why three runs?</b></summary>

<br>

One crash can be noise. Requiring the same deduplication signature in at least two of three runs separates deterministic memory errors from flaky behaviour; anything in between is `inconclusive` with the reason `flaky`.

</details>

<details>
<summary><b>Where does the name come from?</b></summary>

<br>

In law, *probative* evidence is evidence that tends to prove something. A verdict is meant to be that: evidence anyone can weigh and re-run, not an opinion.

</details>

## Contributing

If you maintain a C or C++ project, or triage memory-safety reports on a security or bug bounty team, try Probative on the reports you receive and tell me how it went: what it got right, what came out `inconclusive` and why, and what your reports need that it cannot do yet. Write to [ivanov.christian@gmail.com](mailto:ivanov.christian@gmail.com), or [open an issue](https://github.com/christianivanov/probative/issues) for anything that can be public. For embargoed reports, the outcome is enough; the bug never needs to leave your machine.

Code contributions are not accepted yet; [CONTRIBUTING.md](CONTRIBUTING.md) explains how that will work.

## Security

To report a vulnerability in Probative itself, see [SECURITY.md](SECURITY.md). Probative is not a reporting channel for vulnerabilities in other projects.

## Acknowledgements

Probative builds on the [LLVM sanitizers](https://clang.llvm.org/docs/AddressSanitizer.html), [libFuzzer](https://llvm.org/docs/LibFuzzer.html), [OSS-Fuzz](https://github.com/google/oss-fuzz) and the [ARVO](https://github.com/n132/arvo) dataset of reproducible vulnerabilities.

## License

[GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`).
