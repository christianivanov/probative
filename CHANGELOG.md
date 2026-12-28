# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project will adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it is released.

## [Unreleased]

### Added

- A test of the decision table over every ordered combination of three runs, drawn from 35 representative run shapes, with and without an in-process PoC: `reproduced` exactly when two runs with a project crash share a signature, `not_reproduced` exactly when all three are clean, and an outcome, reason and signature independent of the order of the runs.

### Changed

- With a harness PoC, a crash inside a sanitizer interceptor without a source file (`strlen`, `memcpy`, `free`...) now belongs to the code that called it: `reproduced` when that is the project, where it was `inconclusive` before, and still `inconclusive` when it is the PoC. The interceptors are a closed list, and any other frame that cannot be placed still stops the search. This changes the decision table for harness PoCs only ([ADR-009](docs/adr/009-interceptors-belong-to-the-runtime.md)). Threat model C22.
- The README summarises the real-report groups of the benchmark (curl and njs), links the public curl demo, and lists `--from-report` among what is done.
- The README gives the measured run time of the curl demo on GitHub's runners: three to four minutes.

## [0.1.0-alpha.4] - 2026-12-10

0.1.0-alpha.3 was tagged but never published: its macOS build waited for a runner that never came, so the tag has no release. This release holds everything listed under 0.1.0-alpha.3 as well.

### Added

- A reviewed `njs` manual recipe: NGINX's JavaScript interpreter from source with clang and AddressSanitizer, for `cli` PoCs, with njs's memory pool left on as users build it. The same steps build commits from 2019 to today. Threat model C8.
- An njs issue group in `eval/` (`njs-gh-*`): the 40 memory-safety CVEs of njs whose issue holds a PoC, with the PoCs used as the reporters published them. `eval/fetch.sh` downloads each PoC from its public GitHub issue (a code block, decoded when the reporter published it in base64, or the line typed at the interpreter prompt) and checks the SHA-256 the manifest pins; PoCs are never committed.
- The benchmark has a third group, [real reports: njs](docs/BENCHMARK.md#real-reports-njs): 32 of 40 CVE PoCs reproduced as published, 29 fixes confirmed, one fix shown to be incomplete (CVE-2022-25139, later bypassed as CVE-2022-27007), each miss explained, and a second run with the memory pool off.
- The evaluation plan amends the rule for the affected commit of the LibreDWG and GPAC groups before they run: the commit the issue names when it is an ancestor of the fix, with the fix's parent checked as a separate case, and a recipe review for allocators that hide overflows.

### Changed

- Releases ship only the static Linux binary, which the GitHub Action and servers use. There is no macOS binary any more: on an Intel Mac, build Probative from source ([docs/RELEASES.md](docs/RELEASES.md)).

### Fixed

- `--from-report` no longer takes a frame in glibc's per-architecture sources or assembly (`sysdeps/`, `.S`) as the claim: a `memcpy` reached through the sanitizer's interceptor now gives the project function that called it.

## [0.1.0-alpha.3] - 2026-12-09

### Added

- A GitHub Action ([docs/ACTION.md](docs/ACTION.md)): it downloads a Probative release, checks its Sigstore signature and checksum, runs `verify` on a manifest and publishes only the signed verdict and its summary. A workflow runs it on an ARVO case after each release. Threat model C20.
- Network PoCs from a report run as they are. Manifest version 0.2 adds `poc.port`, the port the report's script uses, and `poc.peer_argv`, the script's own arguments with `{port}` replaced. A server PoC is ready when it prints `PROBATIVE-READY` or when a probe finds it listening on the port, over TCP or UDP. The probe reads the namespace's socket tables from a separate hardened container and never connects. Verdicts record both fields; only those verdicts are version 0.2, and every other verdict stays 0.1. Threat model C19.

- A reviewed `curl` manual recipe: curl from source with OpenSSL, nghttp2 and SMB, for `cli` and `network` PoCs against the curl tool and `harness` PoCs against libcurl's public headers. The same steps build commits from 2019 to today. Threat model C23.
- A curl report group in `eval/` (`curl-h1-*`): CVE reports and false reports sent to curl's bug bounty, with their PoCs used as the reporters published them. `eval/fetch.sh` downloads each PoC from the public report (an attachment, a code block or a range of lines of the report text) and checks the SHA-256 the manifest pins; PoCs are never committed.

- The benchmark has a second group, [real reports: curl](docs/BENCHMARK.md#real-reports-curl): 4 of 6 public CVE PoCs reproduced as published, with the fix confirmed, and 0 of 13 false reports `reproduced`, with the full funnel, the two misses explained and the limits of a small sample.

- The `oss_fuzz` recipe reproduced its first real bug: ARVO 435781342, a use after free in libxml2's `xmlIsID`, built from source at the affected and fix commits with the default OSS-Fuzz commit (`eval/oss-fuzz-libxml2-435781342`). `eval/fetch.sh` copies the ARVO testcase of such cases out of the pinned image.

- `--from-report` for `init` and `verify` ([docs/INTAKE.md](docs/INTAKE.md)): a disclosed HackerOne report (URL or id) or a local report file with its attachments becomes a manifest and its PoC, with deterministic rules in `probative-extract` and no language model. The recipe comes from the repository through the configuration (`[intake.programs]`, `[intake.repos]`, with curl and Exiv2 built in), never from the report; the repository must be allowlisted; `argv` only runs recipe binaries; the claim is read from the quoted sanitizer report with the oracle's parser; the commit is a hash, the tag of a named release or the default branch on the report's date; and every field records where it came from in `[extensions.intake]`. When a rule cannot decide, it stops with exit code 2 and lists the choices (`--poc`, `--command`, `--commit`, `--repo`). On the curl group, all 19 hand-written manifests come out the same (16 without options, 3 after one choice), and 36 of the 40 reports left out of the group stop. On 20 curl CVE reports it had never seen, 14 stopped correctly and 3 of the 6 manifests should have stopped; the rules that let them through were fixed afterwards (docs/INTAKE.md). Threat model T18 and C24.

- When a harness PoC crashes in its own code, directly or by passing a bad pointer to a C library function such as `strlen`, the verdict says so: the result stays `inconclusive` (`crash_in_dependency`), and `inconclusive_detail` is `innermost_frame_in_poc`. No new outcome or reason, so the verdict format does not change. `verify` adds a line explaining it, and another after a `not_reproduced` saying that a PoC can depend on its platform, compiler or build options. `eval` records the detail. Threat model C22.

- A test that a sanitizer output format the parser does not know never decides a case: each of the 28 real reports among the oracle's fixtures, with its header lines or its stack frame lines rewritten, comes out `inconclusive`, never `reproduced` or `not_reproduced`. Threat model C22.

- The evaluation plan declares three groups of real GitHub issues before any of them runs ([njs, LibreDWG and GPAC](docs/EVAL_PLAN.md#real-github-issues-njs-libredwg-and-gpac)): every memory-safety CVE of njs with an issue, every one of LibreDWG since 2023, and 15 of GPAC's since 2023 drawn with a fixed seed, with the rule for each case and the funnel to report.

### Changed

- serde, serde_core and serde_derive 1.0.229, yanked from crates.io, are replaced by 1.0.230.

- The command-line crate is now `probative`, in `crates/probative` (it was `probative-cli`); the binary keeps its name.
- The crates are ready for crates.io but not published: `probative` and the six libraries it needs set `publish = true`, pin each other's exact version and carry their own README and `LICENSE`. The reviewed manual recipes moved to `crates/probative-build/recipes/`, and `probative-verdict` compiles in a copy of the verdict schema; tests keep every copy identical.
- The README is shorter.
- ADR-005 (license: AGPL-3.0-only with a CLA) is accepted.

## [0.1.0-alpha.2] - 2026-12-07

### Security

- `arvo` recipe: the reviewed table now records the repository and commits each ARVO image was built from, and `verify` refuses a manifest that names other ones. Threat model C8.
- `oss_fuzz` recipe: an `oss_fuzz_commit` from a manifest must be on a branch or tag of OSS-Fuzz unless the operator configured or listed it (`[oss_fuzz] strict` accepts only those), and the OSS-Fuzz project must build the manifest's repository (`main_repo`, or the operator's entry in `[oss_fuzz.main_repos]`). Threat model T13, C8 and C21.
- `serde_json` 1.0.157, for RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (Probative does not use the affected `raw_value` feature).

### Fixed

- A fix commit that cannot be built (not on a branch or tag, or a refused build plan) no longer ends the verification: the fix control is `inconclusive` (`build_failed`) and the verdict omits `fixed_by_commit`.
- An ASan out-of-memory report is no longer a finding; such runs count as `resource_limit`, so a harmless input that asks for a huge buffer cannot be `reproduced`. Threat model C11 and T12.
- ASan runs with `allocator_may_return_null=1` and `detect_stack_use_after_return=1`, and UBSan with `silence_unsigned_overflow=1`, as OSS-Fuzz runs them. Three ARVO cases now reproduce, and an unsigned wraparound at startup can no longer be a finding. Threat model C5.
- The parser no longer reads UBSan's `unsigned integer overflow` as a signed one.

### Changed

- Opt-in Docker tests fail without their variable instead of passing without running; `cargo test-docker` runs the others, as CI does.
- The threat model and VERIFYING.md state the trust boundary of a verdict: it is only as trustworthy as the inputs of the build.

### Added

- The benchmark's results ([docs/BENCHMARK.md](docs/BENCHMARK.md)): 299 real ARVO bugs from 159 projects and 33 plausible false reports. No false `reproduced` in 331 negative cases, 298 of 299 bugs reproduced and all 298 fixes confirmed.
- The wide evaluation sample: 301 reviewed ARVO images and 332 cases in `eval/`, each real case with its fix commit.

## [0.1.0-alpha.1] - 2026-12-03

First pre-release.

### Added

- `probative verify`: builds the affected commit with ASan or UBSan, runs the PoC three times in the sandbox, decides with the oracle, checks the fix commit if there is one, and signs and stores the verdict. Exit codes 0, 10 and 20 for `reproduced`, `not_reproduced` and `inconclusive`; 3 for a policy refusal, which prints the configuration line to add.
- `verify --markdown`, a summary to paste into an issue or advisory, built only from the verdict's fields.
- `probative check`, which validates a verdict's schema and signature and, with `--rerun`, reproduces it; `probative keys` for the Ed25519 signing key.
- `probative init`, a commented manifest template for each recipe and PoC type.
- `probative doctor`, which checks the host, the Docker daemon, the network builds will use and the base images without starting a container.
- `probative eval`, which runs a directory of evaluation cases and writes a Markdown report with Wilson intervals; `eval/run.sh` runs it one ARVO image at a time.
- Three build recipes: `oss_fuzz` (OSS-Fuzz projects at a pinned commit, without `helper.py`), `arvo` (prebuilt ARVO images from a reviewed table of digests) and `manual` (reviewed or operator-local recipes).
- Four PoC types: fuzzer inputs, CLI invocations of a declared binary, C and C++ harnesses compiled without network, and network PoCs in C, C++ or Python that share only loopback with the target.
- The Docker sandbox: no network, read-only root filesystem, no capabilities, unprivileged user, default seccomp, CPU, memory, process and time limits, and a hardened build zone. Containment tests run in CI.
- Commits must be on a branch or tag of their repository, so code pushed only to a fork never runs (threat model C21).
- The oracle: a sanitizer parser, frame classification, deduplication signatures and a decision table with a test per row. Only the oracle can create a decision. Each run's report counts only with a secret exit code, so a PoC cannot fake one (C22).
- Signed verdicts: canonical JSON (RFC 8785) signed with Ed25519, a local store with deduplication, and [docs/VERIFYING.md](docs/VERIFYING.md) with an independent Python verifier.
- Signed releases: a static Linux binary and a macOS Intel binary, signed with Sigstore with provenance attestations ([docs/RELEASES.md](docs/RELEASES.md)).
- Design documents: the [threat model](docs/THREAT_MODEL.md), architecture decision records ADR-001 to ADR-008, JSON Schemas for the manifest and the verdict with examples, and the [evaluation plan](docs/EVAL_PLAN.md).
- Project setup: a Cargo workspace with strict lints, cargo-deny, CI with pinned actions, a contributing guide, a Contributor License Agreement and a security policy.
