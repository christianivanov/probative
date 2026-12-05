# Sanitizer output fixtures

Real sanitizer output, used by the oracle's tests. Nothing here is written by hand: every file is what a program printed on stderr when it ran in Probative's sandbox, with Probative's sanitizer options and the run's secret exit code ([threat model C22](../../docs/THREAT_MODEL.md#c22-sanitizer-reports-are-bound-to-a-secret-exit-code)).

Each `<name>.txt` has a `<name>.json` next to it with what the oracle needs besides stderr: the command (`argv`), the process exit code (`exit_code`), the secret code the sanitizer runtime was given (`sanitizer_exit_code`), whether the run timed out or ran out of memory, and the project's source directory in the build (`repo_dir`), which the oracle uses to classify frames.

## `synthetic/`

Small C and C++ programs from [`fixtures/synthetic/src/`](../synthetic/src), each with one minimal, deliberate bug, or none. They are compiled by [`fixtures/synthetic/build.sh`](../synthetic/build.sh) with the pinned OSS-Fuzz `base-builder` image (clang 22) in a container without network or capabilities, using the sanitizer flags Probative adds to every build, and each one runs through the Docker backend exactly as a PoC would. Nothing is compiled or run on the host. To regenerate them:

```sh
PROBATIVE_FIXTURES=1 cargo test -p probative-build --test fixtures -- --ignored --nocapture
```

Only addresses, seeds, timings and exit codes change between generations.

| Fixture | What it covers |
| --- | --- |
| `asan-heap-buffer-overflow-write` | heap-buffer-overflow, `WRITE` |
| `asan-heap-buffer-overflow-read-cpp` | heap-buffer-overflow, `READ`, C++ names: namespaces, `(anonymous namespace)`, a class template, a `const` member function |
| `asan-stack-buffer-overflow` | stack-buffer-overflow |
| `asan-global-buffer-overflow` | global-buffer-overflow |
| `asan-heap-use-after-free` | heap-use-after-free, with the `freed by` and `previously allocated by` stacks |
| `asan-stack-use-after-return` | stack-use-after-return, built in the default runtime mode as OSS-Fuzz builds are: reported only because Probative's `ASAN_OPTIONS` set `detect_stack_use_after_return=1` |
| `asan-double-free` | `attempting double-free` |
| `asan-invalid-free` | `attempting free on address which was not malloc()-ed` |
| `asan-stack-overflow` | stack-overflow, with a deep stack |
| `asan-null-deref` | `SEGV on unknown address` in the zero page |
| `asan-segv-unknown-address` | `SEGV on unknown address` elsewhere |
| `asan-abort` | an `assert` failure: ASan's `ABRT` report, a kind outside the list |
| `asan-new-out-of-memory` | C++ `operator new` asking for more than ASan supports: an `out-of-memory` report even with `allocator_may_return_null=1`, which the oracle counts as a resource limit, never as a finding |
| `asan-memcpy-overflow` | the faulting frame is ASan's `memcpy` interceptor (runtime code) |
| `asan-dependency-frame` | the faulting frame is in `third_party/` |
| `asan-unsymbolized` | a stripped binary: frames without symbols |
| `ubsan-signed-integer-overflow` | `signed integer overflow` |
| `ubsan-shift` | `shift exponent … is too large` |
| `ubsan-division-by-zero` | `division by zero` |
| `ubsan-out-of-bounds-index` | `index … out of bounds` |
| `ubsan-misaligned-access` | `load of misaligned address` |
| `ubsan-null-pointer` | `member access within null pointer` |
| `ubsan-invalid-bool` | an undefined-behavior check outside the list (`load of value 3, which is not a valid value`) |
| `libfuzzer-asan-heap-buffer-overflow` | an ASan report from a libFuzzer target, with `fuzzer::` and `LLVMFuzzerTestOneInput` frames |
| `libfuzzer-ubsan-segv` | a libFuzzer target built without a sanitizer: libFuzzer's UBSan signal handler reports the SEGV |
| `libfuzzer-timeout` | `ERROR: libFuzzer: timeout` |
| `libfuzzer-out-of-memory` | `ERROR: libFuzzer: out-of-memory (malloc(…))` |
| `libfuzzer-deadly-signal` | `ERROR: libFuzzer: deadly signal` (a trap, which no sanitizer handles) |
| `fake-asan-report-echoed` | a program without bugs that quotes its input in an error message, given a real ASan report as input: the text is there, but the exit code is not the run's secret code |
| `clean-exit-0` | a clean run |
| `clean-rejects-input` | a clean run that rejects its input with exit code 1 |

## `asan/arvo-<id>.txt`

AddressSanitizer reports from ARVO cases run in Probative's sandbox: the case's image pinned by the digest in `crates/probative-build/arvo-images.toml`, the case's testcase as the PoC, and the command `/out/<fuzz_target> -runs=1 -timeout=55 -rss_limit_mb=1792 /poc/testcase`. They were captured with:

```sh
PROBATIVE_ARVO=1 cargo test -p probative-build --test arvo -- --ignored --nocapture
```

which writes each run's stderr to `target/tmp/arvo/<id>.stderr`. Each fixture keeps what ASan printed, from its first line (`AddressSanitizer:` or the `====` separator) to the end. The libFuzzer preamble and the program's own output before it are left out, because they can echo the testcase, and ARVO testcases are not committed to this repository (see `docs/EVAL_PLAN.md`).

## `asan/exiv2-cve-2026-27596.txt`

The report of a `cli` PoC: Exiv2 v0.28.7 built with the reviewed `exiv2-cli` recipe, running `exiv2 -pp /poc/issue_3511_poc.eps` with a 5 GiB memory limit. Captured with `PROBATIVE_MANUAL=1 cargo test -p probative-build --test manual -- --ignored --nocapture`, which writes stderr to `target/tmp/manual/`, and cut like the ARVO reports.
