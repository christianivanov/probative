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
  <a href="#why-probative">Why</a> ·
  <a href="#benchmark">Benchmark</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#a-case-in-one-file">Manifest</a> ·
  <a href="#verdicts">Verdicts</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#faq">FAQ</a>
</p>

<br>

<p align="center">
  <img alt="A real run of probative verify on curl (ARVO case 42539533): it builds the affected commit, runs the PoC three times, builds the fix commit and runs it three times, and reports reproduced: a heap-buffer-overflow write in strcpy_url, the claim matches, severity hint high, fixed by the commit, verdict signed" src="docs/assets/verify-demo.svg" width="860">
</p>

**Probative is a self-hosted verifier for the people who receive vulnerability reports:** maintainers of C and C++ projects, and the product security teams and bug bounty triagers who decide what a report is worth.

Give it a report about a memory-safety bug. Probative builds the affected commit with a sanitizer, runs the proof of concept in a locked-down sandbox, and lets the sanitizer decide whether the bug is real. **No person and no language model makes that call.** You get a signed verdict to attach to an issue, send back to the reporter, or hand to anyone who wants to check it for themselves.

> [!NOTE]
> **It works end to end today.** On [299 real bugs from 159 open-source projects](docs/BENCHMARK.md), Probative built each affected commit, ran its PoC three times and reproduced 298 of them with the finding the case claimed, then confirmed all 298 fixes. In 331 cases where `reproduced` would have been wrong, 33 convincing false reports and 298 fixed builds, it never said `reproduced`. The one miss is `inconclusive`, with its cause found.

> [!IMPORTANT]
> **Probative is pre-release.** Signed pre-release binaries are built from version tags ([docs/RELEASES.md](docs/RELEASES.md)), but commands, file formats and outputs may still change. The terminal above is a real run on one of the benchmark's cases, a heap-buffer-overflow in curl (ARVO 42539533). Watch the repository to follow along, and see the [roadmap](#roadmap) for progress.

## Why Probative

Credible vulnerability reports are arriving faster than maintainers can reproduce them. Many are found with automated tools or AI assistance, and they look convincing. On HackerOne, submissions in March 2026 were 76 % higher than a year earlier, and about three in four were still not confirmed exploitable ([HackerOne](https://www.hackerone.com/press-release/hackerone-introduces-h1-validation-help-enterprises-manage-surge-ai-discovered)). The largest AI and cloud companies are now [funding OpenSSF and Alpha-Omega](https://openssf.org/blog/2026/03/17/leading-tech-coalition-invests-12-5-million-through-openssf-and-alpha-omega-to-strengthen-open-source-security/) partly to help maintainers triage AI-generated security reports. Reading a report takes minutes. Reproducing it can take hours: building the right version with the right flags, running an untrusted PoC safely, and working out what actually crashed and where.

|  | By hand | With Probative |
| --- | --- | --- |
| **Build** | Find the commit, the flags and the dependencies that make it compile | A pinned recipe builds it with ASan or UBSan, cached by input hash |
| **Run** | Run a stranger's PoC on your workstation | Three runs in a container with no network, no secrets and a read-only filesystem |
| **Decide** | Read stack traces and make a judgement call | A deterministic oracle applies a fixed, published decision table |
| **Share** | Paste logs into a thread and hope they're enough | A signed verdict that anyone can check offline and re-run from scratch |

<table>
<tr>
<td width="50%" valign="top">

### 🔬 Evidence, not opinion

A report is `reproduced` only when a sanitizer reports the same memory error in the project's own code in at least two of three runs.

</td>
<td width="50%" valign="top">

### ⚖️ Honest about doubt

Crashes in dependencies, flaky results, timeouts and unsymbolized stacks are `inconclusive`, with a machine-readable reason. A false `reproduced` is the one result Probative is built never to give.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🔁 Re-runnable by anyone

Every verdict pins the commit, the build and run image digests, the PoC hash and the exact command that reproduces it.

</td>
<td width="50%" valign="top">

### ✍️ Verifiable by third parties

Verdicts are canonical JSON ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) signed with Ed25519. Anyone can check them offline, with independent tools, without trusting whoever produced them.

</td>
</tr>
</table>

## Benchmark

Probative is measured in public on real, reproducible vulnerabilities: 299 historical bugs from the [ARVO](https://github.com/n132/arvo) dataset, from 159 C and C++ projects (curl, libxml2, FreeRDP, OpenSSL, harfbuzz, PHP and many more), each with its fix commit, plus 33 plausible false reports. One binary ran every case on one machine.

| | Result |
| --- | --- |
| **False `reproduced`** | **0** in 331 negative cases: 0 of 33 false reports (95 % upper bound 10.4 %) and 0 of 298 fixed builds (1.3 %) |
| **Real bugs reproduced** | 298 of 299 (99.7 %, 95 % CI 98.1 to 99.9 %), every one with the claimed finding |
| **Fixes confirmed** | 298 of 298 |
| **Not as expected** | 1 `inconclusive` (`flaky`), caused by the test machine's address-space randomization and reproduced once that was set as on OSS-Fuzz's hosts |
| **Time** | 213 s per case on average, build and three runs included |

The cases cover heap, stack and global buffer overflows, use-after-free, double free, stack use-after-return, null dereferences, wild accesses and UBSan out-of-bounds indexes, with ASan and UBSan, in C and C++, including 32-bit builds. Every case is a fuzzer input; the other PoC types are tested with synthetic bugs for now. [docs/BENCHMARK.md](docs/BENCHMARK.md) has every case, the method, the limits and the command that reproduces it all; [docs/EVAL_PLAN.md](docs/EVAL_PLAN.md) explains how the cases were chosen.

## Quickstart

You need Linux x86_64 or an Intel Mac, and Docker (on macOS, Colima or Docker Desktop). Download a signed pre-release binary from the [releases page](https://github.com/christianivanov/probative/releases) and verify it as [docs/RELEASES.md](docs/RELEASES.md) shows, or build it from source:

```sh
cargo install --locked --git https://github.com/christianivanov/probative probative-cli
```

Then:

```sh
probative doctor                                                  # checks Docker, the sandbox settings and your configuration
probative keys init                                               # creates your signing key
probative init --recipe arvo --type fuzz_input > probative.toml   # a commented manifest to fill in
probative verify --manifest probative.toml --markdown             # build, run three times, decide, sign
probative check ~/.local/share/probative/verdicts/<id>.json       # verify a verdict's signature
```

`verify` exits with 0 for `reproduced`, 10 for `not_reproduced` and 20 for `inconclusive`, and `--markdown` prints a summary to paste into an issue or advisory. `probative check verdict.json --rerun --manifest probative.toml` reproduces a verdict from scratch, and `probative eval eval/` runs a directory of evaluation cases, as the benchmark does. Repositories must be on the allowlist of your [configuration](docs/examples/config.toml) before Probative builds them; `verify` prints the exact line to add.

Probative only talks to Docker through a local Unix socket: `/var/run/docker.sock`, or the `unix://` path in `DOCKER_HOST`. With Colima, run `export DOCKER_HOST=unix://$HOME/.colima/default/docker.sock` first. On Linux, [rootless Docker](https://docs.docker.com/engine/security/rootless/) is recommended. Builds download code and packages, so run Probative on a network you are comfortable exposing to the build scripts of the projects you verify, not next to internal services or a cloud metadata endpoint.

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/how-it-works-dark.svg">
    <img alt="The control plane reads the manifest and never runs the PoC. A build container with no secrets compiles the commit with a sanitizer. A run container with no network and a read-only filesystem runs the PoC three times. Only the sanitizer output returns to the oracle, which decides, and the verdict is signed." src="docs/assets/how-it-works-light.svg" width="860">
  </picture>
</p>

1. **Describe the case.** A `probative.toml` manifest names the repository, the affected commit, the PoC and, optionally, what the report claims.
2. **Build.** Probative compiles the commit with AddressSanitizer or UndefinedBehaviorSanitizer using a trusted recipe: an [OSS-Fuzz](https://github.com/google/oss-fuzz) project, an [ARVO](https://github.com/n132/arvo) image for historical cases, or a manual recipe, either reviewed in this repository or written by you for your own project. Recipes never come from the report, and only commits on the branches or tags of the repository (and of OSS-Fuzz, for its recipes) are built, so code pushed only to a fork or a pull request never runs.
3. **Run.** The PoC runs three times as an unprivileged user, with no network, no secrets, no capabilities, a read-only filesystem and strict CPU, memory, process and time limits.
4. **Decide.** A deterministic oracle parses the sanitizer output, separates the project's frames from runtime and dependency frames, computes a stable deduplication signature and applies a fixed decision table.
5. **Sign.** The verdict is canonicalized and signed. If you give a fix commit, Probative also checks that the fix makes the crash go away.

### Three possible outcomes

| Outcome | When | Exit code |
| --- | --- | :-: |
| ![reproduced](https://img.shields.io/badge/reproduced-2ea44f?style=flat-square) | The same sanitizer finding, with frames in the project's own code, in at least 2 of 3 runs | `0` |
| ![not_reproduced](https://img.shields.io/badge/not__reproduced-6e7781?style=flat-square) | Three clean runs | `10` |
| ![inconclusive](https://img.shields.io/badge/inconclusive-d29922?style=flat-square) | Anything else, with a reason: `build_failed`, `crash_in_dependency`, `unsymbolized`, `flaky`, `timeout`, `resource_limit` or `no_sanitizer_report` | `20` |

Exit code `3` means the case was refused by policy (for example, a repository that is not on the allow list, a commit that is not on any branch or tag of that repository, or a PoC that is too large).

## A case in one file

The manifest is the input to Probative and an open, tool-independent description of a **reproducible vulnerability report**. Anyone can write one by hand: a [JSON Schema](docs/manifest.schema.json) and [examples](docs/examples/) describe every field.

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

| PoC type | What it is | Example |
| --- | --- | --- |
| `fuzz_input` | An input for a fuzz target | A crash file for an OSS-Fuzz fuzzer |
| `cli` | An invocation of a project binary | `xmllint --noout {poc}` |
| `harness` | A C or C++ program that links the library | `poc.c` |
| `network` | A server or client that talks to a project binary over loopback, inside the sandbox | A server that sends a malformed response to `curl` |

## Verdicts

Every `verify` run produces a signed JSON verdict with the outcome, the evidence and everything needed to reproduce it. Its format is defined by a [JSON Schema](docs/verdict.schema.json) and is the project's central contract: it does not change without an [architecture decision record](docs/adr/).

<details>
<summary><b>Excerpt of a signed verdict</b> (the curl run above)</summary>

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
<summary><b>Summary ready to paste into an issue or advisory</b> (<code>verify --markdown</code>, the same case)</summary>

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

The second run of the same case found the first verdict by its signature: that is the `Duplicates` line.

</details>

Anyone can check a verdict, with Probative or with [independent tools](docs/VERIFYING.md), and optionally reproduce it from scratch:

```console
$ probative check verdict.json --rerun --manifest probative.toml
```

## Design principles

- **Untrusted in, evidence out.** Reports and PoCs are always treated as hostile. The only thing that leaves the sandbox is the sanitizer output.
- **No LLM in the verdict path.** `verify` never calls a language model. An optional, off-by-default helper can draft a manifest from a free-text report, a human reviews it, and the type system makes it impossible for anything but the oracle to produce a decision.
- **When in doubt, `inconclusive`.** A false `reproduced` is the worst possible outcome, and the decision table is built to avoid it.
- **Self-hosted and neutral.** Probative works with reports from any channel and runs on your own infrastructure. Embargoed reports never need to leave your machine.
- **Defensive only.** Probative runs the PoC that comes with a report. It never generates or extends exploits.

## Scope

| Planned for the first release | Not yet |
| --- | --- |
| C and C++ projects that build with clang | Other languages (the oracle interface is designed for them) |
| AddressSanitizer and UndefinedBehaviorSanitizer findings | Logic bugs, web applications |
| Fuzzer inputs, CLI invocations, C/C++ harnesses and loopback network PoCs in C, C++ or Python | PoCs that need the internet or external services |
| Linux x86_64 containers (Docker, Docker rootless, Colima) | arm64 hosts, Apple Silicon included |
| A single binary for Linux and macOS, with signed releases | |

## Roadmap

| | Phase | What it delivers |
| :-: | --- | --- |
| ✅ | **Design** | [Threat model](docs/THREAT_MODEL.md), [architecture decision records](docs/adr/), [manifest](docs/manifest.schema.json) and [verdict](docs/verdict.schema.json) schemas, core types, [evaluation plan](docs/EVAL_PLAN.md) |
| ✅ | **Reproduce** | Hardened Docker sandbox; a first end-to-end reproduction with ARVO images; sanitizer builds from OSS-Fuzz, manual and operator-local recipes |
| 🚧 | **Verdict** | Done: sanitizer parser, deterministic oracle, deduplication, Ed25519 signing and `check`; harness and network PoCs; a guide to verifying verdicts without trusting their producer; [a public benchmark](docs/BENCHMARK.md) on 299 real bugs; Markdown summaries; `probative init`; signed pre-releases (static Linux binary, macOS Intel). Still to come: a GitHub Action, and benchmark groups with real curl reports, adversarial cases and network PoCs |
| ⬜ | **Assist** | Optional LLM-assisted manifest drafting and an [MCP](https://modelcontextprotocol.io) server |
| ⬜ | **Harden** | A Firecracker microVM backend, required before running untrusted third-party PoCs anywhere other than the operator's own machine; GitHub Security Advisories integration |
| ⬜ | **Beyond C and C++** | New ecosystems through the same oracle interface ([ADR-008](docs/adr/008-extensibility.md)) |

## FAQ

<details>
<summary><b>Is this an AI triage tool?</b></summary>

<br>

No. The verdict comes from a sanitizer and a deterministic decision table, and `verify` never calls a language model. A later, optional helper can draft a manifest from a free-text report. It is off by default, a human reviews what it drafts, and nothing it produces can become a decision.

</details>

<details>
<summary><b>Is it safe to run untrusted PoCs on my machine?</b></summary>

<br>

PoCs only run inside a container with no network, no secrets, no capabilities, a read-only filesystem, an unprivileged user and strict limits, and Probative never mounts the Docker socket or uses privileged mode. Containers share the host kernel, so a microVM backend is planned before Probative runs untrusted third-party PoCs anywhere other than the operator's own machine. The [threat model](docs/THREAT_MODEL.md) lists every threat, the controls against it and what remains open.

</details>

<details>
<summary><b>Does my report leave my machine?</b></summary>

<br>

Not with `verify`. Probative is self-hosted: builds fetch source code and images, but report text and PoC bytes stay on your infrastructure and are never logged above debug level. The only component that could send a report anywhere is the optional drafting helper, which is off by default and talks only to an endpoint you configure.

</details>

<details>
<summary><b>What does a verdict not prove?</b></summary>

<br>

A `reproduced` verdict proves that the PoC triggers a specific sanitizer finding in the project's code at a given commit. It does not prove exploitability, and its severity is only a heuristic hint. A `not_reproduced` verdict means the PoC did not trigger a finding under these conditions, not that the bug does not exist.

</details>

<details>
<summary><b>Why three runs?</b></summary>

<br>

One crash can be noise. Requiring the same deduplication signature in at least two of three runs separates real, deterministic memory errors from flaky behaviour, and anything in between is reported as `inconclusive` with the reason `flaky`.

</details>

<details>
<summary><b>Can I try it yet?</b></summary>

<br>

Yes: see the [Quickstart](#quickstart). It handles fuzzer inputs, CLI invocations, C/C++ harnesses and loopback network PoCs, with OSS-Fuzz projects, ARVO images or a manual recipe. `probative recipes list` shows the build recipes you can use, and `probative doctor` checks the host, the Docker daemon (Linux x86_64 containers, seccomp, rootless mode, CPUs and memory), the network the builds will use and the base images, without pulling an image or starting a container. Apple Silicon Macs are not supported yet: emulated x86_64 can change results.

</details>

<details>
<summary><b>Where does the name come from?</b></summary>

<br>

In law, *probative* evidence is evidence that tends to prove something. A verdict is meant to be exactly that: evidence that anyone can weigh and re-run, not an opinion.

</details>

## Contributing

**Try it on the reports you receive.** If you maintain a C or C++ project, or work on a product security or bug bounty team that triages memory-safety reports, Probative is ready to be tried on real ones, and how it does on them is what will shape it next: what it got right, what came out `inconclusive` and why, and what your reports need that it cannot do yet. Write to [ivanov.christian@gmail.com](mailto:ivanov.christian@gmail.com), or [open an issue](https://github.com/christianivanov/probative/issues) for anything that can be public. Embargoed reports never need to leave your machine: tell us about the outcome, not the bug.

We are not accepting code contributions yet. See [CONTRIBUTING.md](CONTRIBUTING.md) for how that will work.

## Security

Probative is designed on the assumption that every report and every PoC is hostile. The [threat model](docs/THREAT_MODEL.md) lists the threats, the controls against each one and the questions still open.

To report a vulnerability **in Probative itself**, see [SECURITY.md](SECURITY.md). Probative is not a reporting channel for vulnerabilities in other projects.

## Acknowledgements

Probative stands on the shoulders of the [LLVM sanitizers](https://clang.llvm.org/docs/AddressSanitizer.html), [libFuzzer](https://llvm.org/docs/LibFuzzer.html), [OSS-Fuzz](https://github.com/google/oss-fuzz) and the [ARVO](https://github.com/n132/arvo) dataset of reproducible vulnerabilities.

## License

Probative is free software, licensed under the [GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`).
