# ADR-006: Build recipes are trusted configuration

- **Status:** Proposed
- **Date:** 2026-11-27 (operator-local recipes added the same day)

## Context

To reproduce a report, Probative must build the affected commit with a sanitizer. How to build a project is code: it runs commands with network access. If a report could describe its own build, a reporter could run anything in the build zone. Builds of old commits also tend to fail because dependencies drift over time, so historical cases need prebuilt images.

## Decision

A **recipe** describes how to produce a build image with instrumented binaries in `/out`, `llvm-symbolizer` on the `PATH` and a `/out/probative-build.json` file recording the recipe, commit, sanitizer, flags, source directory and digests. Recipes are trusted configuration. They come from Probative's own `crates/probative-build/recipes/` directory or from the operator's local recipe directory, and **never from a manifest or a report**. There are three kinds:

- **`oss_fuzz`** for projects integrated in [OSS-Fuzz](https://github.com/google/oss-fuzz). Probative checks out a pinned OSS-Fuzz commit, builds the project image from `projects/<name>/Dockerfile`, checks out the target commit inside the build container and runs `compile` with `SANITIZER`, `FUZZING_ENGINE=libfuzzer` and `ARCHITECTURE=x86_64`. It does **not** use `infra/helper.py`, because its `docker_run` function starts every container with `--privileged` (`infra/helper.py`, line 662 at OSS-Fuzz commit [`13df93cc`](https://github.com/google/oss-fuzz/blob/13df93cc67be7b3e0208a65cd82e1d9a875aee44/infra/helper.py#L662)). Base images are published under `gcr.io/oss-fuzz-base` (for example `base-builder`), and Probative records their digest in every verdict. As implemented:
  - The pinned OSS-Fuzz commit has a reviewed default, [`13df93cc`](https://github.com/google/oss-fuzz/tree/13df93cc67be7b3e0208a65cd82e1d9a875aee44) (2026-11-27), which a manifest can override with `oss_fuzz_commit`. On 2026-11-30, `helper.py` on OSS-Fuzz's master still started containers with `--privileged` (now line 664).
  - `projects/<name>/` is read at that commit with a sparse, blobless git checkout in a build container, and cached.
  - No Docker builder runs the Dockerfile. A strict parser accepts only `FROM`, `ARG`, `ENV`, `RUN`, `WORKDIR` and `COPY` of the project's own files, and each `RUN` runs in Probative's hardened build container, which is then committed. The `FROM` tag is replaced by the digest of a reviewed table (`crates/probative-build/oss-fuzz-base-images.toml`), so the base image cannot change under the same inputs.
  - The source to check out is not always the Dockerfile's `WORKDIR` (for curl, the working directory is the separate `curl-fuzzer` repository), so Probative looks under `/src` for the checkout whose `origin` is the manifest's repository, as OSS-Fuzz's own tooling does. A manifest whose repository the project does not clone is refused.
  - `compile` runs with the environment `helper.py` sets: `FUZZING_ENGINE=libfuzzer`, `SANITIZER`, `ARCHITECTURE=x86_64`, `PROJECT_NAME`, `HELPER=True` and `FUZZING_LANGUAGE` from `project.yaml`. Only C and C++ projects are built.
- **`arvo`** for historical cases and evaluation. [ARVO](https://github.com/n132/arvo) publishes images with each vulnerability already built, in a vulnerable (`<id>-vul`) and a fixed (`<id>-fix`) version. Probative uses them as build images, pinned by digest, but always runs the PoC in its own sandbox rather than with ARVO's `arvo` command. The digests come from a reviewed table compiled into Probative (`crates/probative-build/arvo-images.toml`): an `arvo_id` that is not in the table is refused, and nothing is looked up on Docker Hub when a case runs. Adding a case is a reviewed commit, like any other pinned image. Inside an ARVO image (inspected on a container that was never started):
  - the libFuzzer targets are in `/out`, usually next to `llvm-symbolizer`, as in any OSS-Fuzz build (older images only have `/usr/local/bin/llvm-symbolizer`, which the table records for their cases), so a `fuzz_input` PoC runs exactly as with the `oss_fuzz` recipe: `/out/<fuzz_target> -runs=1 -timeout=<s> -rss_limit_mb=<mb> /poc/<file>`;
  - the case's testcase is `/tmp/poc`. Probative injects the manifest's PoC under `/poc` instead, and the run container's `/tmp` is an empty tmpfs that hides the image's own;
  - the image's command is `sleep infinity`, and `/usr/bin/arvo` is a script that runs `/out/<target> /tmp/poc` with ARVO's own sanitizer options and libFuzzer flags. Probative never runs it: the fuzz target replaces the entrypoint and Probative sets its own options;
  - the project's source is `/src/<project>`, or the `repo_dir` that the table gives for the case, which the oracle uses to tell project frames from dependency frames. It is not the image's working directory: that is `/src/curl_fuzzer` in curl's images and `/src` in libredwg's;
  - the image declares OSS-Fuzz build variables in its environment (`SANITIZER`, `CFLAGS`, its own `UBSAN_OPTIONS` and others). Docker keeps them in the run container, and Probative's sanitizer variables override the ones with the same name.
- **`manual`** for CLI PoCs and projects outside OSS-Fuzz. A reviewed TOML file in Probative's `crates/probative-build/recipes/` directory declares a base image by digest, packages, environment, build steps and the binaries a PoC may invoke. Probative adds the sanitizer flags itself; recipes do not define them. As implemented:
  - The base image must use apt. Probative installs git, ca-certificates and llvm (for `llvm-symbolizer`) before the recipe's packages, clones the manifest's repository into `repo_dir` (`/src/<name>`), and checks the commit as for OSS-Fuzz.
  - Each step runs in its own shell in `repo_dir`, with `CFLAGS`, `CXXFLAGS` and `LDFLAGS` set to the sanitizer flags. The declared binaries are copied to `/out/bin/<name>` and `llvm-symbolizer` to `/out/llvm-symbolizer`.
  - The build tree is removed from the build image, so binaries must not need files from it at run time: link them statically, as the `exiv2-cli` recipe does.
  - The recipes of `crates/probative-build/recipes/` are compiled into the binary; a test checks that every file there is.
- **Operator-local recipes.** A manual recipe can also live in the operator's local recipe directory (`[recipes] local_dir`), so maintainers can describe their own project without waiting for a review here. Only the origin changes: local recipes run in exactly the same isolated build container, with the same limits. The manifest can only name a recipe, never give a path or its contents. A name that exists both here and locally is a policy error, the directory must not be writable by other users, and the verdict records `recipe_source` and the recipe's SHA-256 so that a re-run can detect a missing or different recipe.

In every case, the build container has network access but no secrets, no Docker socket and no host mounts, and never runs the PoC. Builds are cached under a hash of all their inputs.

## Alternatives considered

- **Use `infra/helper.py`.** Simplest, but runs privileged containers. Rejected.
- **Let the manifest describe the build.** Flexible, but lets a reporter run arbitrary build commands. Rejected.
- **Only recipes from this repository.** Easiest to review, but manual recipes would only scale with our review capacity. Operator-local recipes keep the same isolation while letting each maintainer write the recipe for their own project once.
- **Only OSS-Fuzz.** Covers many projects, but not historical commits whose dependencies no longer build, nor CLI tools outside OSS-Fuzz.
- **Build old commits from source with pinned snapshots.** Possible in theory, but ARVO already solved it for thousands of cases.

## Consequences

- Adding a project outside OSS-Fuzz requires a recipe: a reviewed one in this repository, or a local one written by the operator. A useful local recipe can be proposed here.
- Every change to a recipe or to the build container updates the [threat model](../THREAT_MODEL.md) ([T2](../THREAT_MODEL.md#threats), [C7](../THREAT_MODEL.md#c7-isolated-build-zone), [C8](../THREAT_MODEL.md#c8-recipes-are-trusted-configuration)).
- The allowlist alone does not guarantee that a commit was accepted upstream, so `oss_fuzz` and `manual` builds first check that the commit is reachable from a branch or tag of the repository, or listed by the operator in `[allowlist] commits` ([C21](../THREAT_MODEL.md#c21-commits-must-be-reachable-from-upstream-branches-or-tags)).
- Build scripts still run with network access, recorded as [Q3](../THREAT_MODEL.md#q3-network-access-during-builds) and decided for now as a separate build network plus documentation.
- Running Dockerfile steps without a Docker builder means OSS-Fuzz projects that use other instructions (`ADD`, several stages, `COPY` of directories) are refused until the parser supports them safely. Build containers keep three capabilities (`CHOWN`, `DAC_OVERRIDE` and `FOWNER`), the minimum with which package managers work as root.
- ARVO images are third-party content, pinned by digest. ARVO's code and metadata are under the BSD 2-Clause license, but no license is stated for the testcases inside the images, so ARVO PoCs are never committed to this repository: `eval/fetch.sh` copies them out of the pinned images.
