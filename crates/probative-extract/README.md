# probative-extract

Drafts Probative manifests from vulnerability reports, with deterministic rules.

This crate is part of [Probative](https://github.com/christianivanov/probative), which reproduces memory-safety vulnerability reports for C and C++ and produces signed verdicts that anyone can re-run. It is published so that the `probative` command-line tool can be installed from crates.io; its API is internal to Probative and may change in any release.

To use Probative, install the `probative` crate and read the [project's README](https://github.com/christianivanov/probative#readme). The rules this crate applies are described in [docs/INTAKE.md](https://github.com/christianivanov/probative/blob/main/docs/INTAKE.md).

License: [AGPL-3.0-only](https://github.com/christianivanov/probative/blob/main/LICENSE).
