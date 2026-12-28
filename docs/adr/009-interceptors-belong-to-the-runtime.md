# ADR-009: Sanitizer interceptors belong to the runtime

- **Status:** Rejected
- **Date:** 2026-12-28

## Context

The code of a `harness` PoC runs inside the target process, so the oracle asks more of its findings: the innermost frame outside the sanitizer runtime must be project code ([C22](../THREAT_MODEL.md#c22-sanitizer-reports-are-bound-to-a-secret-exit-code)). Otherwise a PoC with a bug of its own could pass it off as the project's.

AddressSanitizer checks calls such as `strlen` or `free` in interceptors, which it links into the target without debug information. Older versions of clang named them `__interceptor_strlen`, which the oracle recognizes as runtime. clang 18 prints `strlen`, with no source file, and the oracle takes it for unknown code. A project function that passes a bad pointer to `strlen`, or frees memory twice, therefore comes out `inconclusive` (`crash_in_dependency`) with a harness PoC, and `reproduced` with any other PoC.

The proposal was to skip these frames, from a closed list of names, so that the code that called the interceptor decides.

## Decision

Rejected. The change was on `main` for a few hours, in no release, and was reverted.

A harness can break an API's contract, for example by passing an unterminated string that the project hands to `strlen`. The stack is then the same as for a bug of the project, and nothing in the sanitizer's report tells them apart. The change would have turned both into `reproduced`. A false `reproduced` costs more than a missed bug ([ADR-002](002-deterministic-oracle.md)), so both stay `inconclusive`.

## Consequences

- A real project bug that surfaces in an interceptor stays `inconclusive` with a harness PoC. No case of the benchmark is known to be affected: the 13 harness cases of the curl group ran with the change, and it altered none of their results.
- The same doubt already exists where no interceptor is involved: if the project reads the bad string in its own code, or through a `memcpy` that clang turns into `__asan_memcpy`, the result is `reproduced`. Rejecting this change does not solve that. Whether a harness PoC should need more evidence, such as the crash going away on the fix commit, is still to be decided.
