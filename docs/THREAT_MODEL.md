# Threat model

Probative exists to run code that strangers send in. This document lists what we protect, who we protect it from, how each threat is mitigated, and which risks remain open.

**Status:** Reproduce phase. Most controls below describe the intended design. Implemented so far: the run container settings of C1 to C5 (in `probative-sandbox`, with their containment tests), C6 (in `probative-core`), C7 and C21 (in `probative-sandbox`), C8 and C9 (in `probative-build`), the decision table and unforgeable decisions of C11 and the secret exit code of C22 (in `probative-oracle` and `probative-sandbox`), signed verdicts, the store permissions and key protection of C12 and C13 (in `probative-verdict`), the Docker socket rule and `probative doctor` checks of C17, and the deterministic intake of C24 (in `probative-extract` and `probative`). Each control says where it will be enforced and how it will be tested, and this document is updated in the same change as any modification to the sandbox, a build recipe, the oracle or the verdict format.

**Contents:** [System overview](#system-overview) · [Assets](#assets) · [Adversaries](#adversaries) · [Threats](#threats) · [Controls](#controls) · [Open questions](#open-questions) · [Out of scope](#out-of-scope)

## System overview

Probative is split into four trust zones. Untrusted input crosses into the build and run zones as data only, and the only thing that comes back from the run zone is the sanitizer output.

```mermaid
flowchart LR
    IN["Report, manifest, PoC<br/>(untrusted)"] --> CTRL

    subgraph CTRL["Control zone · trusted"]
        CLI["probative CLI<br/>config · signing key · oracle"]
    end

    subgraph BUILD["Build zone · network, no secrets"]
        B["Sanitizer build<br/>of the target commit"]
    end

    subgraph RUN["Run zone · no network, no secrets, read-only"]
        R["PoC runs ×3"]
    end

    subgraph LLM["LLM provider · external, optional"]
        P["Manifest drafting only"]
    end

    CLI -- "trusted recipe" --> B
    B -- "build image" --> R
    R -- "sanitizer output, exit status" --> CLI
    CLI -. "report text, through a gateway,<br/>off by default, never during verify" .-> P
```

| Zone | Runs | Holds | Network |
| --- | --- | --- | --- |
| **Control** | The `probative` process. Never runs the PoC or build scripts. | Configuration, signing key, verdict store, reports and PoCs at rest | Only to reach Docker, the report and repository hosts for `--from-report` ([C24](#c24-reports-are-drafted-into-manifests-by-fixed-rules)), and, if enabled, the LLM gateway |
| **Build** | Recipe steps and the project's build scripts, in a container | Source code and build outputs. No secrets, no Docker socket | Yes, to fetch source code and dependencies |
| **Run** | The project's instrumented binary with the PoC as input, in a container | The build image plus the PoC. No secrets | None |
| **LLM provider** | Manifest drafting from report text (`probative extract`) | Whatever it is sent | External; reached only through a gateway that holds the credentials |

**Trust boundary of a verdict.** A verdict is only as trustworthy as the inputs of the build: the allowlisted repository at a reachable commit, the pinned OSS-Fuzz commit or ARVO image, and whatever the build fetches. Probative pins and records the first two; what build scripts download while they run (packages, dependencies, submodules) is trusted the way the project itself trusts it, and is not recorded. A build that is compromised controls the binary, so the controls of the run zone, the secret exit code of [C22](#c22-sanitizer-reports-are-bound-to-a-secret-exit-code) included, cannot protect a verdict against it; [C6](#c6-repository-allowlist-and-pinned-commits), [C8](#c8-recipes-are-trusted-configuration) and [C21](#c21-commits-must-be-reachable-from-upstream-branches-or-tags) keep the reporter out of the build's inputs.

## Assets

| ID | Asset | Why it matters |
| --- | --- | --- |
| A1 | **The host** running Probative and its network | Compromise gives an attacker a foothold in the maintainer's or security team's infrastructure. |
| A2 | **The signing key** | Whoever holds it can issue verdicts that verify as genuine. |
| A3 | **Verdict integrity** | A false `reproduced` wastes maintainer time and damages trust in every other verdict. A false `not_reproduced` can bury a real vulnerability. |
| A4 | **Confidentiality of reports, PoCs and verdicts** | Reports are usually under embargo. A leak can expose users before a fix is available. |
| A5 | **LLM provider credentials** | Probative never holds them. They live in the gateway configured as `[llm] endpoint`. |

## Adversaries

- **Malicious reporter.** Controls the report text, the PoC and every field of the manifest. May point the manifest at a commit they authored. This is the main adversary.
- **Malicious or compromised upstream.** Build scripts, dependencies or third-party images (OSS-Fuzz base images, ARVO images) that behave maliciously during a build or a run.
- **Verdict forger.** Anyone who handles a verdict after it is issued and wants it to say something else.
- **Prompt injector.** A reporter who writes instructions into the report hoping an LLM follows them.
- **Local attacker.** Someone with an unprivileged account on the host, or access to the Docker daemon.

## Threats

Each threat links to the [controls](#controls) that mitigate it. Threats with a gap that still needs a design decision also link to an [open question](#open-questions).

| ID | Threat | Vector | Assets | Mitigated by |
| --- | --- | --- | --- | --- |
| T1 | **Sandbox escape** | A PoC that exploits the kernel or the container runtime | A1, A2, A4 | [C1](#c1-no-network-in-the-run-zone), [C2](#c2-least-privilege-containers), [C3](#c3-read-only-run-filesystem), [C4](#c4-resource-limits-for-runs), [C17](#c17-hardened-deployment), [C23](#c23-harness-pocs-compile-in-isolation) |
| T2 | **Malicious build scripts** | A repository, commit or dependency controlled by the reporter | A1, A4 | [C6](#c6-repository-allowlist-and-pinned-commits), [C7](#c7-isolated-build-zone), [C8](#c8-recipes-are-trusted-configuration), [C21](#c21-commits-must-be-reachable-from-upstream-branches-or-tags); see [Q3](#q3-network-access-during-builds) |
| T3 | **Exfiltration from the PoC** | The PoC opens network connections or writes data somewhere it can be collected | A4, A1 | [C1](#c1-no-network-in-the-run-zone), [C3](#c3-read-only-run-filesystem), [C5](#c5-clean-execution-environment), [C7](#c7-isolated-build-zone), [C23](#c23-harness-pocs-compile-in-isolation) |
| T4 | **Prompt injection** | Instructions hidden in the report text | A3, A4 | [C15](#c15-llm-outside-the-verdict-path), [C11](#c11-deterministic-oracle-and-unforgeable-decisions) |
| T5 | **Verdict forgery** | Editing a verdict JSON, or presenting it as signed by someone else | A3 | [C12](#c12-signed-canonical-verdicts), [C13](#c13-signing-key-protection) |
| T6 | **Build cache poisoning** | A tampered build image reused for a later case | A3 | [C9](#c9-content-addressed-build-cache), [C8](#c8-recipes-are-trusted-configuration) |
| T7 | **Path traversal** | `..`, absolute paths or symlinks in `poc.file` or in MCP tool arguments, or swapping the file after validation | A1, A4 | [C10](#c10-strict-manifest-and-poc-validation), [C16](#c16-confined-mcp-server) |
| T8 | **Host resource exhaustion** | Huge PoCs, endless output, fork bombs, memory bombs or never-ending builds | A1 | [C4](#c4-resource-limits-for-runs), [C7](#c7-isolated-build-zone), [C10](#c10-strict-manifest-and-poc-validation) |
| T9 | **Leak of embargoed material** | Logs, the LLM provider, files on disk or shared verdicts | A4 | [C14](#c14-confidentiality-of-reports-pocs-and-verdicts), [C5](#c5-clean-execution-environment), [C15](#c15-llm-outside-the-verdict-path) |
| T10 | **Signing key theft** | Local access to the host, or a container that can read the key | A2 | [C13](#c13-signing-key-protection), [C2](#c2-least-privilege-containers) |
| T11 | **Docker daemon takeover** | The Docker socket reachable from a container, or a privileged container | A1 | [C2](#c2-least-privilege-containers), [C7](#c7-isolated-build-zone), [C17](#c17-hardened-deployment) |
| T12 | **Oracle spoofing** | The PoC makes the target print text that looks like a sanitizer report (for example, an input echoed in an error message), a harness prints a fake report, a tampered image fakes one, or a harmless input only makes the target ask for more memory than the sanitizer can give | A3 | [C22](#c22-sanitizer-reports-are-bound-to-a-secret-exit-code), [C11](#c11-deterministic-oracle-and-unforgeable-decisions), [C8](#c8-recipes-are-trusted-configuration); see [Q1](#q1-fake-sanitizer-reports-decided) |
| T13 | **Unreviewed code in an allowlisted repository or in OSS-Fuzz** | A commit pushed to a fork, which hosts like GitHub serve from the upstream repository URL, named as the target commit or as the OSS-Fuzz commit | A1, A3 | [C21](#c21-commits-must-be-reachable-from-upstream-branches-or-tags), [C6](#c6-repository-allowlist-and-pinned-commits), [C7](#c7-isolated-build-zone) |
| T14 | **Network abuse from the build zone** | Build scripts that scan the local network or query cloud metadata endpoints | A1, A5 | [C7](#c7-isolated-build-zone), [C17](#c17-hardened-deployment); see [Q3](#q3-network-access-during-builds) |
| T15 | **Supply chain of Probative itself** | A compromised dependency or CI action | A1, A2, A3 | [C18](#c18-supply-chain-of-probative) |
| T16 | **Abuse from a network PoC** | A PoC that acts as a server or client tries to reach the internet, attack the target process, or fake its sanitizer output | A1, A3, A4 | [C19](#c19-network-pocs-share-only-loopback), [C1](#c1-no-network-in-the-run-zone), [C2](#c2-least-privilege-containers), [C22](#c22-sanitizer-reports-are-bound-to-a-secret-exit-code) |
| T17 | **Tampered release binaries** | A modified `probative` binary distributed as an official release | A1, A2, A3 | [C20](#c20-signed-releases), [C18](#c18-supply-chain-of-probative) |
| T18 | **A report that steers its own draft** | A report written so that `--from-report` builds another repository, a fork or another recipe, runs an undeclared binary, silently picks a PoC or a commit the reader would not, or writes control characters to the terminal or files outside the case | A1, A3 | [C24](#c24-reports-are-drafted-into-manifests-by-fixed-rules), [C6](#c6-repository-allowlist-and-pinned-commits), [C8](#c8-recipes-are-trusted-configuration), [C10](#c10-strict-manifest-and-poc-validation), [C21](#c21-commits-must-be-reachable-from-upstream-branches-or-tags) |

## Controls

Each control names where it will be enforced and how it will be tested.

### C1: No network in the run zone

- The run container uses `network_mode = none` and `network_disabled`. The derived image that adds the PoC is made from a container that has no network and is never started.
- The build container never runs the PoC, so the PoC never shares a container with network access.
- Network PoCs keep this guarantee: the target and the PoC share only a loopback interface, with no route out ([C19](#c19-network-pocs-share-only-loopback)).
- **Enforced in:** `probative-sandbox`. **Tested by:** a containment test in which a program tries to connect to `1.1.1.1:443` and to resolve a name: both fail, and the container has only the loopback interface and no routes, so no packet can leave it.

### C2: Least-privilege containers

- Run containers drop all capabilities (`cap_drop = ALL`), set `no-new-privileges`, keep Docker's default seccomp profile (never `unconfined`) and run as `65534:65534` (nobody).
- No container, build or run, is ever `privileged`, gets devices, bind mounts, published ports or the Docker socket.
- Containers are created for `linux/amd64` only, so an image for another architecture is refused instead of emulated.
- **Enforced in:** `probative-sandbox` (`DockerBackend`). These settings are constants, not configuration. **Tested by:** a unit test on the generated container configuration, Docker tests that check the user, the read-only PoC, the read-only root filesystem and a loopback-only network, and the containment tests.

### C3: Read-only run filesystem

- The root filesystem is read-only. The only writable path is a `tmpfs` at `/tmp` mounted `rw,nosuid,nodev,size=64m`.
- The PoC is baked into a derived image at `/poc` with mode `0444`, owned by root: it is copied into a container that is never started, which is then committed as the run image ([ADR-007](adr/007-poc-injection-derived-image.md)). Nothing is copied into a running container.
- A `cli` PoC with `stdin = true` also reaches the program on its standard input: Probative writes the same bytes and closes it. That is the only input stream attached; without `stdin = true` the program has no standard input. The bytes are written while the run's output is read, so a program that never reads them still stops at the time limit.
- **Enforced in:** `probative-sandbox`. **Tested by:** a containment test that writes to `/`, `/etc` and the PoC, all of which fail, and checks that `/tmp` is a 64 MiB tmpfs that cannot grow beyond it; a Docker test that passes 300 KB on the standard input, checks that the input is empty otherwise, and that a program that never reads it is still stopped.

### C4: Resource limits for runs

- Memory is capped with swap disabled (`memory = memory_swap`), CPU is limited to one core, processes to 256, and `ulimits` set `core = 0`, `nofile = 1024` and `cpu` to the configured CPU seconds.
- Every run has a wall-clock timeout. When it expires the container is killed with `SIGKILL` and the run is marked `timed_out`.
- Only the last `output_bytes` of stderr are kept (the sanitizer report is at the end) and stdout is only counted. Container logging is disabled, so output never accumulates on the host disk.
- Limit violations lead to `inconclusive` (`timeout` or `resource_limit`), never to a tool crash.
- **Enforced in:** `probative-sandbox`. **Tested by:** containment tests with a fork loop (stopped at the time limit), 400 processes (capped at 256), an infinite loop (killed at the wall-clock limit), a busy loop under a 2-second CPU limit (killed by the CPU limit), 10 GB written to stderr (truncated to `output_bytes`, with Probative staying at about 6 MiB of memory) and 16 reads of 1 GiB under a 256 MiB limit (killed with `OOMKilled`). After each case the Docker daemon must still answer and no container may be left. They run in CI with a pinned busybox image.

### C5: Clean execution environment

- The command is an argv in exec form that replaces the image's entrypoint, never a shell. For a `cli` PoC it is a binary the recipe declares, copied to `/out/bin/`, never a path from the manifest.
- Probative sets only `ASAN_OPTIONS`, `UBSAN_OPTIONS` (each with the run's secret exit code, [C22](#c22-sanitizer-reports-are-bound-to-a-secret-exit-code)) and `ASAN_SYMBOLIZER_PATH`. `ASAN_OPTIONS` includes `detect_stack_use_after_return=1:max_uar_stack_size_log=16`, as OSS-Fuzz sets them: OSS-Fuzz builds compile use-after-return detection in its runtime mode, so without the option stack-use-after-return is never reported, and bugs that only show when locals live on ASan's fake stack do not reproduce. The option changes where locals live, not what counts as a report: every report it adds is a real memory error of the program. `ASAN_OPTIONS` also includes `allocator_may_return_null=1`, as OSS-Fuzz sets it: an allocation the allocator cannot satisfy returns null instead of ending the run with an out-of-memory report, so an input that makes the program ask for a huge buffer can still reach the memory error it was reported for (a c-blosc2 case of the wide sample stopped at a 2.8 GB allocation before its heap-use-after-free). C++ `operator new` cannot return null and still reports; [C11](#c11-deterministic-oracle-and-unforgeable-decisions) keeps that report from counting as a finding. `UBSAN_OPTIONS` includes `silence_unsigned_overflow=1`, as OSS-Fuzz sets it: unsigned wraparound is defined behavior, and a recoverable report of it, which some projects emit at startup whatever the input, would otherwise be a run's first report and make a harmless PoC look like a reproduction. Nothing is inherited from the host. Docker keeps the environment declared by the build image itself, which is trusted configuration pinned by digest ([C8](#c8-recipes-are-trusted-configuration)); Probative's three variables override any value the image sets for them. ARVO images, for example, declare build variables such as `SANITIZER` and `CFLAGS`, and their own `UBSAN_OPTIONS`, which Probative's replaces.
- Containers are removed after each run, whether it succeeded, failed or timed out.
- **Enforced in:** `probative-sandbox`. **Tested by:** unit tests on the generated container configuration, and Docker tests that check the environment and that no container is left behind.

### C6: Repository allowlist and pinned commits

- Probative only builds repositories listed in the local configuration. URLs must be `https` and are normalized before comparison. A repository outside the list is a policy error (exit code 3), never a build.
- When `verify` refuses a repository, a commit ([C21](#c21-commits-must-be-reachable-from-upstream-branches-or-tags)) or an oversized PoC, it prints the exact line to set in the configuration, keeping the entries already there, and never edits the configuration itself: trusting a repository or a commit stays a deliberate act of the operator.
- Commits must be full 40-character SHA-1 hashes. Short hashes, branches and tags are rejected, so the code built cannot change under the same manifest.
- **Enforced in:** `probative-core` and `probative`. **Tested by:** one unit test per validation rule; unit tests that the suggested lines, once added, allow exactly what was refused and keep the previous entries; tests of the `probative` binary in which a refused repository and an oversized PoC exit with code 3, print the line and leave the configuration file unchanged.

### C7: Isolated build zone

- Build scripts only run inside build containers. They have network access to fetch sources and packages, but no secrets, no Docker socket, no host mounts and no access to the signing key.
- Build containers run on Probative's own bridge network (`probative-build`), with communication between containers disabled, so a build cannot reach other containers on the host ([Q3](#q3-network-access-during-builds)).
- They run as root, as package managers require, but with every capability dropped except `CHOWN`, `DAC_OVERRIDE` and `FOWNER`: no `SETUID`, `SETGID`, `NET_RAW`, `MKNOD` or `SYS_*`. `no-new-privileges` and Docker's default seccomp profile stay on. Probative adds one line of apt configuration to every project image (`APT::Sandbox::User "root"`) so that apt works without switching users.
- No Docker builder (BuildKit or the classic one) is used. An OSS-Fuzz Dockerfile is read by a strict parser that accepts only `FROM`, `ARG`, `ENV`, `RUN`, `WORKDIR` and `COPY` of files from the project directory, and each `RUN` executes in a fresh build container with these settings, which is then committed. `ADD`, several stages, `USER`, `SHELL` and instruction flags such as `--mount` are refused.
- Builds have their own limits (45 minutes, 8 GB of memory, 4 CPUs and 4096 processes by default), which cover the whole build, every step included. Exceeding them leads to `inconclusive` (`build_failed`), and every build container is removed.
- The build container never runs the PoC.
- **Enforced in:** `probative-sandbox` and `probative-build`. **Tested by:** a unit test on the build container configuration, unit tests of the Dockerfile parser, a Docker test of a build that runs out of time (it fails as `build_failed` and leaves no container behind) and an opt-in Docker test that builds three OSS-Fuzz projects.

### C8: Recipes are trusted configuration

- Build recipes come only from Probative's own reviewed `crates/probative-build/recipes/` directory, the operator's local recipe directory, a pinned OSS-Fuzz commit or ARVO images pinned by digest. A manifest or a report can never supply or modify a recipe: the manifest only names one.
- ARVO images come from a reviewed table of digests compiled into Probative (`crates/probative-build/arvo-images.toml`). An `arvo_id` that is not in the table is refused; nothing is resolved on Docker Hub when a case runs. The image is pulled by digest, which Docker checks against its content, and refused unless it is a `linux/amd64` image. Nothing in it runs while it is pulled, and ARVO's own `arvo` script never runs: the fuzz target is started directly in the run container. The project's source directory, which tells the oracle which frames are project code, and the path of the image's `llvm-symbolizer` (one of two known paths) also come from that table (`/src/<project>` unless a case says otherwise), never from the image: the working directory of some ARVO images is a fuzzer repository (`/src/curl_fuzzer`) or `/src`, and an image cannot widen what counts as project code.
- The same table records, for each ARVO case, the repository and the commits its `-vul` and `-fix` images were built from, read from the git checkout inside each image. A manifest that names an ARVO case must claim that repository and that affected commit, and its fix commit, if it gives one, must be the `-fix` image's; otherwise `verify` refuses it as a policy error (exit code 3) before pulling anything. A signed verdict therefore never attributes an image's result to a repository or commit the image was not built from.
- Operator-local recipes run in the same isolated build zone as any other recipe ([C7](#c7-isolated-build-zone)); only their origin changes. A name defined both in `crates/probative-build/recipes/` and locally is a policy error; the local directory and every recipe must belong to the user running Probative, must not be writable by group or others, and must not be symbolic links; and the verdict records the recipe's origin and SHA-256.
- A manual recipe cannot set the sanitizer flags (`CFLAGS`, `CXXFLAGS`, `LDFLAGS`), the sanitizer options, `ASAN_SYMBOLIZER_PATH`, `LD_PRELOAD` or `LD_LIBRARY_PATH`. Package names, paths and binary names are checked before anything runs. Probative itself installs git and llvm, clones the manifest's repository, checks the commit ([C21](#c21-commits-must-be-reachable-from-upstream-branches-or-tags)), runs the recipe's steps and copies the declared binaries and `llvm-symbolizer` to `/out`.
- A reviewed recipe builds the project as its users build it. A project's own allocator or memory pool can hide an overflow from AddressSanitizer; turning it off is a review decision written in the recipe, because it changes which reports reproduce, in both directions. The `njs` recipe leaves njs's memory pool on and says why ([BENCHMARK.md](BENCHMARK.md#a-second-run-with-the-memory-pool-off)).
- OSS-Fuzz projects are built without `infra/helper.py`, which runs privileged containers.
- Base images are referenced by digest, and Probative adds the sanitizer flags itself. The `FROM` tag of an OSS-Fuzz Dockerfile is replaced by the digest of a reviewed table (`crates/probative-build/oss-fuzz-base-images.toml`); a base image that is not in the table is refused. The OSS-Fuzz commit itself is pinned in the configuration, with a reviewed default. A manifest may name another one (`oss_fuzz_commit`), which must then be on a branch or tag of OSS-Fuzz unless the operator listed it ([C21](#c21-commits-must-be-reachable-from-upstream-branches-or-tags)); in strict mode (`[oss_fuzz] strict`) only the configured commit or a listed one is used.
- The OSS-Fuzz project a manifest names must build the manifest's repository: the `main_repo` of its `project.yaml`, with the host lowercased and a trailing slash or `.git` removed, must be the manifest's `repo_url`. A project without `main_repo`, or with another one, is a policy error, and `verify` prints the line that lets the operator vouch for it in `[oss_fuzz.main_repos]`; the operator's entry replaces `main_repo`. A manifest therefore cannot pick another OSS-Fuzz project, with another build script, that happens to clone the allowlisted repository.
- **Enforced in:** `probative-build`. **Tested by:** unit tests that reject unknown recipes, images without a digest, reserved variables, unsafe paths and names, duplicated recipe names, local recipe directories and files writable by others and symbolic links, and that check every file in `crates/probative-build/recipes/` is compiled in; a unit test that a changed recipe changes the cache key; an opt-in Docker test in which a reviewed and a local recipe both reproduce an Exiv2 advisory; and, for OSS-Fuzz, unit tests of which OSS-Fuzz commit is used and whether it is checked (strict mode included) and of the `main_repo` rule (`.git`, trailing slash, host case, other repositories, other schemes, a missing `main_repo`, the operator's entry). The re-run check of the recipe hash comes with `check --rerun`. For ARVO: unit tests that refuse unknown ids and invalid tables keep the table identical to the [evaluation plan](EVAL_PLAN.md#appendix-b-image-digests) and accept only a source directory directly under `/src` and a known symbolizer path, a unit test that refuses a manifest with another repository, affected commit or fix commit than the table's, a test that every ARVO case of the evaluation matches the table, and an opt-in Docker test that runs five ARVO cases end to end.

### C9: Content-addressed build cache

- Build images are tagged with a hash of every build input: recipe, repository, commit, sanitizer, base image digest, OSS-Fuzz commit and the contents of the OSS-Fuzz project directory, or ARVO id, and Probative version. A different input can never reuse a cached image, and build images carry a layout label, so an image cached by a version of Probative that organized it differently is built again rather than reused. The project image (the base image plus the Dockerfile steps) does not depend on the target commit and is cached under its own hash.
- Every verdict records the build and run image digests, so a reviewer can tell exactly what ran. `probative cache prune` removes old images.
- **Enforced in:** `probative-build`. **Tested by:** unit tests showing that changing any input changes the cache key.

### C10: Strict manifest and PoC validation

- Unknown manifest keys are rejected (except under `[extensions]`, which `verify` ignores). Fields that do not apply to the chosen recipe or PoC type are forbidden.
- `poc.file` must be relative, contain no `..` or absolute components, and stay inside the manifest directory after resolving symlinks.
- The PoC is read once, hashed and size-checked (10 MiB by default). The same bytes are used for the run image, so swapping the file after validation has no effect. If the manifest declares a `sha256`, it must match.
- `argv` is limited to 64 elements of at most 4096 bytes each, with no NUL bytes. `binary` must be a name declared by the recipe, never a path.
- **Enforced in:** `probative-core`. **Tested by:** one unit test per rule, including symlink and `..` traversal.

### C11: Deterministic oracle and unforgeable decisions

- Only deterministic code interprets sanitizer output. `reproduced` requires the same signature in at least two of three runs, with at least one frame in the project's own code. Anything less certain is `inconclusive` with a reason.
- An AddressSanitizer report that the program ran out of memory (`out-of-memory`, `allocation-size-too-big`, `rss-limit-exceeded`) is about resources, not a memory error: it is never a finding, and the run counts like one stopped by the memory limit, so the case is `inconclusive` with `resource_limit` (detail `sanitizer_out_of_memory`) unless two other runs agree on a memory error. Otherwise any input that asks for a huge buffer, in a C++ program whose `operator new` cannot return null, would reproduce.
- A `Decision` can only be created by the oracle: its fields are private and it does not implement `Deserialize`. The verdict builder only accepts a `Decision`, so no other code, and no LLM output, can produce a verdict.
- **Enforced in:** `probative-oracle` and `probative-verdict`. **Tested by:** a `compile_fail` doctest that tries to build a `Decision` outside the oracle, one test per row of the decision table, a synthetic C++ fixture whose `operator new` asks for more than ASan supports (`resource_limit`, never `reproduced`), and an evaluation set whose acceptance criterion is zero false `reproduced` verdicts.

### C12: Signed canonical verdicts

- Verdicts are serialized as canonical JSON (RFC 8785) and signed with Ed25519. The signature covers every field except the signature itself.
- Only the oracle's `Decision` can become a verdict, and only a verdict built from one can be signed: a verdict read back from a file can be checked, never signed again.
- `probative check` validates the verdict against the schema compiled into Probative, verifies the signature, checks that the key id matches the public key, and reports whether the key is the operator's own or in `[trust] keys`. `check --rerun` reproduces the case from its manifest (which must have the hash the verdict records, and a manual recipe the recorded hash) and compares the outcome and dedup signature.
- **Enforced in:** `probative-verdict`. **Tested by:** tests where any edited field invalidates the signature, schema checks of verdicts for every outcome, a CLI test in which a verdict signed with one configuration and key is checked with another (untrusted, then trusted, then edited), signed example verdicts checked with `probative check` and with an independent Python verifier ([VERIFYING.md](VERIFYING.md)), and an opt-in Docker test that checks and reruns a real ARVO verdict.

### C13: Signing key protection

- The private key is stored at `<config>/keys/ed25519.key` with mode `0600`, in a directory of mode `0700`, and never enters a container, a log line or a verdict. It is generated from the operating system's secure random generator and written through a temporary file, and Probative refuses to read a key that other users can read.
- `probative keys init` refuses to overwrite an existing key without `--force`, which is also how keys are rotated. Trusted public keys are listed explicitly in the configuration.
- **Enforced in:** `probative-verdict` and `probative`. **Tested by:** unit tests on file permissions and overwrite protection.

### C14: Confidentiality of reports, PoCs and verdicts

- Report text and PoC bytes are never logged above the `debug` level.
- The verdict store is created with mode `0700` and key files with mode `0600`. The raw report that `verify --out` writes, which holds the end of each run's output and may echo the PoC, is created with mode `0600`.
- Verdicts describe the bug (type, functions, files), so they are as sensitive as the report until the issue is disclosed. Documentation will say so wherever verdicts are shared.
- **Enforced in:** every crate, through review and the logging conventions. **Tested by:** unit tests on store permissions; the end-to-end `verify` test checks the mode of the raw report.

### C15: LLM outside the verdict path

- `probative verify` never calls a language model. The optional `probative extract` command only writes a draft manifest that a human reviews before running `verify`.
- The LLM integration is disabled by default. Enabling it is an explicit choice, and the CLI warns that the report leaves the machine unless the endpoint is local. Calls go through a gateway that holds the provider credentials, so Probative never stores them.
- The prompt is fixed in code and the report is passed as delimited data. The answer must be JSON matching a schema, with length limits. Invalid fields, and repositories outside the allowlist, are left empty in the draft for a human to fill in. The LLM never supplies PoC bytes.
- **Enforced in:** `probative-extract`. **Tested by:** an evaluation group of reports containing injected instructions, which must not add fields or change any outcome.

### C16: Confined MCP server

- The MCP server only accepts paths inside a configured workspace, checked after resolving symlinks.
- No tool exposes a shell, Docker or the signing key.
- **Enforced in:** `probative-mcp`. **Tested by:** unit tests with paths outside the workspace and with symlinks.

### C17: Hardened deployment

- Linux hosts should run Docker in rootless mode, so a container escape lands in an unprivileged account. On macOS, Docker Desktop and Colima already run containers inside a virtual machine.
- Probative refuses to run on non-x86_64 hosts instead of emulating them.
- Probative only talks to a local Docker daemon over a Unix socket: the default `/var/run/docker.sock` or a `unix://` path in `DOCKER_HOST`. Any other `DOCKER_HOST` (TCP, HTTP, SSH) is refused, never replaced by the default socket, so Probative cannot end up talking to a different daemon than the operator expects.
- `probative doctor` fails when the daemon does not run Linux x86_64 containers or has seccomp disabled or unconfined, warns when a Linux daemon is not rootless, when Docker has fewer CPUs or less memory than the build limits, when the configuration file is writable by other users (who could add repositories or trusted keys), and when the host's firmware names a cloud provider, whose metadata endpoint build scripts could reach ([Q3](#q3-network-access-during-builds)).
- Builds have network access, so Probative should run on a network segment the operator is comfortable exposing to the build scripts of the projects it verifies: not next to internal services or a cloud metadata endpoint.
- Membership in the `docker` group is equivalent to root. Hosts running Probative should be dedicated to it, or at least keep that group restricted.
- A microVM backend (Firecracker) gives each run its own kernel. It is required before any use at scale with untrusted third-party PoCs, meaning any use outside the operator's own machine: a service, or an installation for another organization. Until then, Probative is meant for operators verifying reports on their own machine.
- **Enforced in:** documentation, `probative-sandbox` (the socket rule) and `probative doctor`. **Tested by:** unit tests of the socket rule and of every `doctor` check against recorded daemon facts, and an ignored test against a real daemon.

### C18: Supply chain of Probative

- Dependencies are checked by `cargo-deny` on every change (security advisories, allowed licenses, crates.io as the only source) and builds use the committed `Cargo.lock`.
- CI actions are pinned by commit SHA and run with a read-only token.
- **Enforced in:** CI. **Tested by:** CI itself.

### C19: Network PoCs share only loopback

PoCs of type `network` run next to the project's binary instead of inside it:

- Two run containers share one network namespace and nothing else. The one that starts first owns it and is created with no network, so the namespace has only a loopback interface and no route out; the other joins it (`network_mode = container:<owner>`). A server PoC starts first, and the target joins once the PoC is ready (within 30 seconds, or the run counts as timed out); with a client PoC the target starts first and the PoC joins it. The two share `127.0.0.1` and nothing else.
- A server PoC is ready when it prints `PROBATIVE-READY` or when a readiness probe finds a TCP socket listening on the port or a UDP socket bound to it, so a report's script runs as it is, without edits. The probe is a third run container, from the target's image and with every setting of [C2](#c2-least-privilege-containers) to [C5](#c5-clean-execution-environment), that joins the namespace for at most 10 seconds and only prints the kernel's socket tables (`/proc/net/tcp`, `tcp6`, `udp`, `udp6`), which Probative parses. It never connects, so a server that serves a single client still gets the target first, and it never runs the PoC's code or reads its output. Readiness only decides when the target starts: a PoC that fakes it gains nothing it could not get by printing the line, and its worst effect is a target that starts before the server listens. That run is judged like any other, on the target's own output only. Probes are started one at a time, every 250 ms, and each is removed before the next.
- Both containers have every setting of [C2](#c2-least-privilege-containers) to [C5](#c5-clean-execution-environment), and separate process and filesystem namespaces: the PoC cannot see, signal or modify the target process.
- A C or C++ PoC is compiled like a harness ([C23](#c23-harness-pocs-compile-in-isolation)), in a container without network and separate from the project build, because it is untrusted code; it gets no sanitizer and no project flags.
- A Python PoC runs on a CPython 3 image pinned by digest (the configuration's `[network] python_image`, by default `python:3.13-slim` pinned in Probative), with only the standard library. Nothing is installed, since the run has no network. The script is added through a derived image ([ADR-007](adr/007-poc-injection-derived-image.md)) and run with `python3 -I`, and the peer container keeps every setting above. An interpreter gives the PoC no capability that a compiled PoC lacks. Harness PoCs cannot be Python.
- Probative chooses a random loopback port for each case, puts it in `{port}` of the target's arguments and in `PROBATIVE_PORT` of the PoC; `PROBATIVE_*` variables are the only ones Probative adds to a run. A version 0.2 manifest may give the port the report's script uses (`poc.port`) and arguments for the PoC (`poc.peer_argv`, where `{port}` is replaced too); the namespace is private to each run, so a fixed port collides with nothing. Both are recorded in the verdict's `poc` object. They change nothing else: the PoC is the same untrusted program in the same container.
- Only the target container's output is analyzed. The PoC's output is never read, except for a server's readiness line, so it cannot fake a sanitizer report.
- **Enforced in:** `probative-sandbox` (`run_pair`) and `probative`. **Tested by:** containment tests in which a client PoC in Python and one in C, and a server PoC in Python, try to reach `1.1.1.1:443` and resolve a name, list the processes they can see, `kill(-1, SIGKILL)` and print fake sanitizer reports: the network fails, each sees only its own process, the target finishes normally and no fake report reaches the analyzed output; a server that is never ready gives a timed-out run; a server with no readiness line, its port as an argument and a single client, over TCP and over UDP, gets the target once it listens, and the probe parser has unit tests for listening, connected, bound and malformed rows. An opt-in Docker test reproduces a synthetic client bug with a server PoC in C and one in Python.

### C20: Signed releases

- Release binaries are built only by the release workflow in CI, never on a developer machine, and are published with a `SHA256SUMS` file. They are signed with Sigstore keyless signing from GitHub Actions, with build provenance attestations.
- Installation instructions and Probative's own GitHub Action verify the checksum and the signature before running the binary.
- The GitHub Action publishes only the verdict and its Markdown summary by default, never PoC output or sandbox logs. Its documentation warns not to use it with embargoed reports in public repositories, whose logs and artifacts are public.
- **Enforced in:** `.github/workflows/release.yml`, which runs only on a version tag, checks that the tag matches the crate version, runs the static Linux binary in an empty image with no network, and signs `SHA256SUMS` with cosign; and `action.yml`, which refuses a version that is not a release tag, verifies the signature (issued to the release workflow, for that tag) and the archive's checksum before installing the binary, passes inputs to its scripts only through environment variables, and removes the signing key after `verify`. **Tested by:** the same workflow verifies the signature and every checksum with the commands of `docs/RELEASES.md` before it publishes the release; CI builds the static binary on every push; `.github/workflows/action.yml` runs the action on an ARVO case of the evaluation after each release and expects `reproduced`.

### C21: Commits must be reachable from upstream branches or tags

Hosts such as GitHub and GitLab share storage between a repository and its forks, so a commit pushed only to a fork can often be fetched by its SHA through the upstream URL. Being on the allowlist therefore says nothing about whether a commit was accepted upstream.

- `commit` and `fix_commit` must be reachable from a branch (`refs/heads/*`) or a tag (`refs/tags/*`) of the allowlisted repository. No other reference counts: in particular `refs/pull/*`, which GitHub publishes and which holds code from forks.
- The only exception is a commit the operator lists in `[allowlist] commits` in the local configuration, for a commit they have reviewed that is not on a branch yet, such as an embargoed fix in a private security-advisory fork. A manifest or a report can never add to that list.
- The check runs in the build container before any script of the target repository, with git commands that Probative issues itself, never a shell: it finds the checkout under `/src` whose `origin` is the manifest's repository, fetches every branch and tag into a namespace of its own (`refs/probative/`) with their history but without file contents, and lists every commit they contain. Only commits already fetched are walked, so the check never downloads the requested commit itself. No code from the target repository has run at that point, so the result can be trusted.
- Only after the check passes is the commit checked out. A commit listed in `[allowlist] commits` is fetched by its hash.
- An affected commit that fails the check is a policy error (exit code 3), never a build, and `verify` prints the exact `commits = [...]` line that would allow it. A fix commit that fails it is not built either, but the affected commit already has its decision: the fix control is `inconclusive` (`build_failed`, detail `fix_commit_not_reachable`), the verdict leaves `fixed_by_commit` out with a note, and the line is logged.
- The same rule covers the OSS-Fuzz commit when a manifest names one (`oss_fuzz_commit`) that is neither the configured commit nor listed in `[allowlist] commits`: it must be on a branch or tag of the configured OSS-Fuzz repository. The check runs in the container that reads the OSS-Fuzz project, before the project is checked out, in a separate repository that holds only the commits of every branch and tag (no trees or files). The configured commit and listed commits are not checked: the operator chose them. With `[oss_fuzz] strict`, any other commit is refused without a check. A tree read without the check is cached apart, so it never serves a request that needs it.
- It does not apply to the `arvo` recipe, whose images are pinned by digest and whose commits come from OSS-Fuzz, not from the report.
- **Enforced in:** `probative-sandbox`, for every build from source (the `oss_fuzz` recipe, and the `manual` recipe when it comes). **Tested by:** a Docker test with a test repository: an ancestor of the main branch, the tip of a nested branch and a commit only on an annotated tag build; a commit only under `refs/pull/*` and an unreferenced commit are refused, and build once listed in `[allowlist] commits`. A manifest whose repository the recipe does not clone is refused too. For OSS-Fuzz, an opt-in Docker test (`PROBATIVE_OSS_FUZZ=1`) against the real OSS-Fuzz repository: the pinned commit passes the check and a commit on no branch or tag is refused as not reachable.

### C22: Sanitizer reports are bound to a secret exit code

A program can print text that looks exactly like a sanitizer report, for example by echoing its input in an error message. Only the sanitizer runtime knows the exit code Probative chose for the run, so the exit status separates a real report from an imitation. The control protects against the PoC, not against a compromised build, which controls the binary and its runtime (see the [trust boundary of a verdict](#system-overview)).

- Before each run, Probative draws an exit code uniformly from 80 to 125 with the operating system's secure random generator, and passes it to the sanitizer runtime as `exitcode=<N>` in `ASAN_OPTIONS` and `UBSAN_OPTIONS`, with `abort_on_error=0` so the runtime exits with it instead of aborting. The range stays clear of the conventional codes (`sysexits.h`, libFuzzer's 70 and 77), the shell's 126 and 127 and the signal codes from 128. The PoC is fixed before the code is drawn, and each run of a case gets its own.
- The oracle counts a sanitizer report only if the process exited with exactly that code, the run neither timed out nor ran out of memory, and the output holds exactly one report: the runtime exits right after its report, so a second header means the program printed the other one itself (for example, an echoed report before a real crash). A run that shows a report that does not count, or exits with the secret code without a report, is not clean: it can never count towards `reproduced`, nor towards `not_reproduced`; the case is `inconclusive` with `no_sanitizer_report` (detail `report_exit_code_mismatch`, `several_reports` or `sanitizer_exit_without_report`) unless other runs decide it.
- An imitation that guesses the code has a 1 in 46 chance per run; `reproduced` needs at least two matching runs out of three, so a blind guess succeeds about 0.14 % of the time, and only if the program's exit status is under the PoC's control at all.
- **Limits.** Code that runs inside the process can read its own environment and learn the code. A `harness` PoC is such code, so it has weaker guarantees: the oracle also requires the innermost frame outside the sanitizer runtime to be in project code, and the verdict records the PoC type. The runtime includes its interceptors: a frame without a source file whose function is on a closed list (`strlen`, `memcpy`, `free`...) is skipped, and the code that called it decides ([ADR-009](adr/009-interceptors-belong-to-the-runtime.md)); any other frame without a source file stops the search, because it could be the PoC's. A PoC can give a function of its own one of those names, as it could already use a runtime prefix such as `__asan_`; and it can break an API's contract so that the project's code makes the bad access. The rule says where the error happened, not who is to blame. When the innermost frame with a source file, outside that runtime, is in the PoC's own source (compiled from `/probative-harness`), as when the PoC passes a bad pointer to an interceptor such as `strlen`, the case stays `inconclusive` (`crash_in_dependency`) and its detail says `innermost_frame_in_poc`; the detail only names where the crash is and never changes an outcome. A tampered build image is out of reach of this control; images are pinned by digest ([C8](#c8-recipes-are-trusted-configuration)). Network peers never matter, because only the target's output is read ([C19](#c19-network-pocs-share-only-loopback)).
- **Enforced in:** `probative-sandbox` (drawing the code and setting the options) and `probative-oracle` (the exit-code rule). **Tested by:** unit tests of the range and of the environment; opt-in Docker tests in which five ARVO cases, the Exiv2 `cli` case and every synthetic fixture with a bug exit with their run's code after their report; and oracle tests in which a real report quoted by a program without bugs, a real report with another secret code, and an echoed report followed by a real one never reproduce. An oracle test checks that a crash in the PoC's own source gets the `innermost_frame_in_poc` detail, also with project frames further out or behind an interceptor without a source file, and that an interceptor called by project code or a path outside that directory does not. Others check, with stacks as clang 18 prints them, that a crash in an interceptor is `reproduced` when project code called it and `inconclusive` when the PoC did, also with project frames further out, and that a function with an interceptor's name and a source file, or one without a source file that is not on the list, never makes a case `reproduced`. Every real report among the oracle's fixtures, rewritten with header lines or stack frame lines in a format the parser does not know, as a new compiler release could print them, gives `inconclusive` (`no_sanitizer_report` with `sanitizer_exit_without_report`, or `unsymbolized`), never `reproduced` or `not_reproduced`.

### C23: Harness PoCs compile in isolation

A `harness` PoC is reporter-written C or C++ source, so compiling it is running untrusted input through the compiler, and the result runs inside the target process.

- The harness is compiled in its own container, created from the project's build image after the build: no network (`network_mode = none`), every capability dropped, `no-new-privileges`, the default seccomp profile, the build limits, and no Docker socket or mounts. It never shares a container with the project build, which has network access.
- Probative builds the compiler command itself: `clang` or `clang++`, the sanitizer flags, the recipe's `[harness]` flags and the harness file. A recipe may only give `-I<path>`, `-D<NAME>[=<value>]`, `-std=<standard>`, library paths, `-L<path>` and `-l<name>`: no plugins, linker options or arbitrary flags. Headers and libraries under `/src` are copied to `/out/harness` at the end of the trusted build, since build images keep only `/out`. A reviewed recipe offers only the project's public headers (the `curl` recipe gives `-I/src/curl/include` and the static libcurl, never `lib/` or `src/`): a harness that needs internal headers or functions does not compile and is `inconclusive`, so a report cannot reach code that no user of the library can call and present the result as a bug in the library's API.
- A compile error is reported as `inconclusive`, `build_failed` with the detail `harness_compile_failed`, never as a tool error.
- The compiled harness runs in the normal run container ([C1](#c1-no-network-in-the-run-zone) to [C5](#c5-clean-execution-environment)) and, because it runs inside the target process, under the stricter oracle rule of [C22](#c22-sanitizer-reports-are-bound-to-a-secret-exit-code).
- **Enforced in:** `probative-sandbox` (`compile_harness`) and `probative-build` (`[harness]` validation and the compile command). **Tested by:** unit tests of the allowed flags, the compile command and the copied paths, and an opt-in Docker test in which a C and a C++ harness against a synthetic library reproduce and a harness that does not compile is a build failure.

### C24: Reports are drafted into manifests by fixed rules

`init --from-report` and `verify --from-report` ([INTAKE.md](INTAKE.md)) read a report and write a manifest. The report is untrusted data: it may propose what to run, never how to build it.

- **No model, nothing executed.** The rules in `probative-extract` are deterministic. Drafting downloads, reads and writes files; the PoC first runs in the sandbox, through `verify`.
- **The recipe comes from the configuration, by repository** (`[intake.repos]`, with reviewed built-in entries). The repository comes from `--repo`, from the operator's program table, or from the only allowlisted repository URL in the text, and must be in `[allowlist] repos` ([C6](#c6-repository-allowlist-and-pinned-commits)). A report cannot name a recipe, a flag, a patch or a sanitizer option ([C8](#c8-recipes-are-trusted-configuration)).
- **`argv` only runs binaries the recipe declares.** The report's command is split as a POSIX shell would split it, without expanding anything: a command with `$` or a backtick is not used. A command that reads a second file is refused.
- **The commit** is a hash, a release tag or the default branch at the report's date, and `verify` checks it like any other ([C21](#c21-commits-must-be-reachable-from-upstream-branches-or-tags)). To resolve a tag or a date, the system `git` runs on the host against the allowlisted repository only, over HTTPS only, without prompts; a date reads a bare clone without files (`--filter=tree:0`), so nothing from the repository is checked out or run.
- **Downloads** use the system `curl` with HTTPS only, no redirects, one minute at most, attachments only from HackerOne's attachment host, and size limits (report text 1 MiB, attachments 16 MiB each, 32 attachments). Local attachments are regular files only, never links. Attachment names become file names of letters, digits, `.`, `_` and `-`, without directories; the bytes are kept as they are.
- **Ambiguity stops.** Several PoC candidates, several commands or a port that cannot be read stop the draft with exit code 2 and a list to choose from; nothing is written.
- **The manifest records where every field came from** (`[extensions.intake]`), is written through the TOML serializer, and is loaded with the same validation as any manifest ([C10](#c10-strict-manifest-and-poc-validation)). The claim is fixed before the first run. `init` only writes into a new or empty directory; `verify` replaces only a case it wrote itself.
- **Terminal output** escapes control characters in every value taken from a report, and report text is never logged above `debug` ([C14](#c14-confidentiality-of-reports-pocs-and-verdicts)).
- **Enforced in:** `probative-extract` (rules) and `probative` (downloads, `git`, writing the case). **Tested by:** unit tests of the shell splitting (quotes, expansions, redirections), of PoC candidates, ports and Python 2, of internal headers and calls, second files, output files and network peers, of commit hashes that are file checksums, of stopping on several candidates and commands and of the choices, of the configuration tables, of HackerOne sources and safe file names, of terminal escaping, and that a drafted manifest loads; and a measurement on the curl group of the benchmark and the 40 reports left out of it ([INTAKE.md](INTAKE.md#how-well-it-works)).

## Open questions

These gaps need a design decision before the related phase is implemented. Until then, the mitigations listed are only partial.

### Q1: Fake sanitizer reports (decided)

The oracle reads sanitizer reports from the process's stderr, where text that looks like a report can also arrive without any memory error: a CLI binary that echoes part of its input in an error message, a `harness` PoC that prints anything it likes, or a tampered third-party image.

Decided on 2026-12-01: every run gets a secret exit code for the sanitizer runtime, and a report only counts if the process exits with it. See [C22](#c22-sanitizer-reports-are-bound-to-a-secret-exit-code). The alternatives considered were reading reports from a dedicated file (ASan's `log_path`), which the read-only run container cannot keep after it stops without adding a writable mount of unbounded size; a rule on the exit status alone, which cannot tell a sanitizer exit from a program that rejects its input with code 1; and re-symbolizing program counters against the build image, which is left as a possible later improvement.

### Q2: Commits that only exist in a fork (decided)

Decided on 2026-11-29: commits must be reachable from a branch or tag of the upstream repository, unless the operator lists them in `[allowlist] commits`. See [C21](#c21-commits-must-be-reachable-from-upstream-branches-or-tags).

### Q3: Network access during builds (decided)

Build scripts have network access, so a malicious build could scan the host's local network or query cloud metadata endpoints. Options: route builds through an egress proxy that only allows source and package hosts, block private and link-local address ranges, or document that Probative must run on an isolated network segment.

Decided on 2026-11-30, for now: builds run on Probative's own bridge network, where containers cannot reach each other ([C7](#c7-isolated-build-zone)); the documentation asks operators to run Probative on a network segment they are comfortable exposing to build scripts, and `probative doctor` warns on cloud hosts ([C17](#c17-hardened-deployment)). Docker cannot filter one container's outgoing traffic without changing the host's firewall, which Probative does not touch. An egress proxy that only allows source and package hosts remains the planned improvement; until then, the risk is limited by building only allowlisted repositories at commits on their branches or tags ([C21](#c21-commits-must-be-reachable-from-upstream-branches-or-tags)).

## Out of scope

- Vulnerabilities in the projects being verified. Probative reports them; it does not protect them.
- A local attacker who already has root or Docker daemon access on the host.
- Denial of service against a Probative deployment beyond the per-case limits above.
- Reporters who submit a real bug under a misleading description. The oracle reports what actually happened, and the claim match records any difference. A claimed function may leave out leading namespaces or classes (`Reader::OnSymbol` for `wabt::Reader::OnSymbol`), only as whole `::` components; the claim match never changes the outcome.

To report a vulnerability in Probative, see [SECURITY.md](../SECURITY.md).
