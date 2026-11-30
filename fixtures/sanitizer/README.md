# Sanitizer output fixtures

Real sanitizer output, used by the oracle's tests. Nothing here is written by hand.

## `asan/arvo-<id>.txt`

AddressSanitizer reports from ARVO cases run in Probative's sandbox, with Probative's sanitizer options: the case's image pinned by the digest in `crates/probative-build/arvo-images.toml`, the case's testcase as the PoC, and the command `/out/<fuzz_target> -runs=1 -timeout=55 -rss_limit_mb=1792 /poc/testcase`. They were captured with:

```sh
PROBATIVE_ARVO=1 cargo test -p probative-build --test arvo -- --ignored --nocapture
```

which writes each run's stderr to `target/tmp/arvo/<id>.stderr`. Each fixture keeps what ASan printed, from its first line (`AddressSanitizer:` or the `====` separator) to the end. The libFuzzer preamble and the program's own output before it are left out, because they can echo the testcase, and ARVO testcases are not committed to this repository (see `docs/EVAL_PLAN.md`).
