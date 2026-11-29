# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project will adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it is released.

## [Unreleased]

### Added

- Commits must be reachable from a branch or tag of their repository, so a commit pushed only to a fork cannot be built through the upstream URL; `[allowlist] commits` in the operator configuration lists reviewed exceptions, such as an embargoed fix. Recorded as threat model control C21 (Q2 decided) and in ADR-006; the configuration already reads the exceptions, and the check itself comes with the OSS-Fuzz and manual recipes.
- `probative doctor`: checks the configuration, the host architecture, the Docker daemon (Linux x86_64 containers, seccomp enabled and confined, rootless mode on Linux, CPUs and memory against the build limits) and the configured base images, without pulling images or starting containers. Exits with 1 if any check fails.
- The operator configuration (`config.toml`) in `probative-core`: every setting of the spec with its default, unknown keys refused, zero limits refused (Docker reads 0 as unlimited), images pinned by digest (`PinnedImage`), `PROBATIVE_CONFIG` to override the path, and a commented example in `docs/examples/config.toml` checked against the defaults.
- Docker connection in `probative-sandbox` through a local Unix socket only; a `DOCKER_HOST` that is not `unix://` is refused (threat model C17).
- Evaluation plan (`docs/EVAL_PLAN.md`): 30 cases over 23 ARVO vulnerabilities for the Reproduce phase (20 historical positives, 6 of them in C++; 3 rebuilt with the OSS-Fuzz recipe; 5 negatives with the fix; 2 with a different claim), pinned by digest, with ARVO PoCs fetched rather than committed. A hand-classified scope estimate over 130 real memory-safety reports from curl, Exiv2 and ImageMagick, with its biases, and a proposal to widen the scope because more than half of the sample falls outside it.
- Manifest parser support for `network` PoCs (`role`, `lang`, `binary`, `argv` with `{port}`), with tests for every rule.
- Domain types and manifest parsing in `probative-core`: validated values (`GitSha`, `Sha256`, `RepoUrl`, `RelPath`), the typed manifest, one test per validation rule, and `load_manifest`, which checks the allowlist, resolves symlinks, enforces the PoC size limit and hash, and reads the PoC exactly once. Oracle data types and `RunRecord` with the schema's serialization names. Every example manifest is cross-checked against the parser.
- `network` PoC type in the manifest and verdict schemas (`role`, `lang`, `binary` and an `argv` with `{port}`), with examples; network PoCs are compiled C or C++ for now. `docs/BENCHMARK.md` describes how the public benchmark is measured and run. Decisions recorded: Sigstore-signed releases with provenance attestations, the GitHub Action only publishes the verdict and summary by default, and Firecracker is required for any use beyond the operator's own machine.
- Spec v0.3, second part: network PoCs that talk to the project over loopback only (proposed design, threat model T16 and C19); verdicts as a public contract with a third-party verification guide planned; single-binary distribution with signed releases (T17 and C20); a backend-neutral sandbox trait with Firecracker required before running untrusted PoCs at scale (ADR-001); a public benchmark on hundreds of ARVO cases; and ADR-008 on extending Probative to other languages and oracles.
- Operator-local manual recipes: same isolated build container, only the origin changes; never from a manifest or a report. Verdicts record `recipe_source` and `recipe_sha256` (schema, examples, ADR-006 and threat model C8 updated).
- Roadmap: first end-to-end reproduction with ARVO images; Markdown summaries and `probative init` in the Verdict phase.
- JSON Schemas for the manifest (`docs/manifest.schema.json`) and the verdict (`docs/verdict.schema.json`), with 10 valid and 49 invalid examples in `docs/examples/`. A test checks each invalid example is rejected at the expected location.
- Architecture decision records ADR-001 to ADR-007 in `docs/adr/`: sandbox backend, deterministic oracle, verdict format, LLM outside the verdict path, license, recipes as trusted configuration and PoC injection through a derived image.
- Threat model (`docs/THREAT_MODEL.md`): trust zones, assets, adversaries, 15 threats each linked to its controls, 18 controls with where they are enforced and how they are tested, and three open questions.
- Cargo workspace (edition 2024, resolver 3) with the crates `probative-cli`, `probative-core`, `probative-build`, `probative-sandbox`, `probative-oracle`, `probative-verdict`, `probative-extract` and `probative-mcp`, all empty for now.
- Workspace lints: `unsafe` code forbidden; `unwrap()`, `expect()`, `dbg!` and printing denied outside tests; public items must be documented.
- `deny.toml` for cargo-deny: license allow list, security advisories, banned sources and duplicate versions.
- GitHub Actions CI (format, clippy, tests, docs, release build and cargo-deny) with actions pinned by commit SHA, plus Dependabot for those actions.
- Project documents: README, contributing guide, Contributor License Agreement, security policy, pull request template and `CLAUDE.md` for AI coding agents. Code contributions are not accepted yet.

### Changed

- Scope decisions recorded in `docs/EVAL_PLAN.md`: several ports per network peer deferred to the network PoC task, MemorySanitizer deferred until the benchmark is published, 32-bit builds not planned. ADR-006 states that ARVO PoCs are fetched from the pinned images and never committed, because their license is not stated.
- Network PoCs accept Python peers (`lang = "python"`, standard library only, on a pinned CPython image) from their first iteration, because every public network PoC in the evaluation sample is a Python script. Harness PoCs stay C or C++: the manifest and verdict schemas, the parser, the examples and threat model C19 enforce and describe both rules.
- README redesigned as the project's front page: an illustrative `verify` terminal capture, a trust-zone diagram for light and dark themes (both SVG in `docs/assets/`), a by-hand versus Probative comparison, the three outcomes with their exit codes, the four PoC types, a sample issue summary, a roadmap table and an FAQ.
