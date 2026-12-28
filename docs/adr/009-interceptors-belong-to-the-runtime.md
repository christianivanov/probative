# ADR-009: Sanitizer interceptors belong to the runtime

- **Status:** Accepted
- **Date:** 2026-12-28
- **Amends:** [ADR-002](002-deterministic-oracle.md)

## Context

The code of a `harness` PoC runs inside the target process, so the oracle asks more of its findings: the innermost frame outside the sanitizer runtime must be project code ([C22](../THREAT_MODEL.md#c22-sanitizer-reports-are-bound-to-a-secret-exit-code)). Otherwise a PoC with a bug of its own could pass it off as the project's.

AddressSanitizer checks calls such as `strlen` or `free` in interceptors, which it links into the target without debug information. Older versions of clang named them `__interceptor_strlen`, which the oracle recognizes as runtime. clang 18 prints `strlen`, with no source file, and the oracle classified it as unknown code. A project function that passed a bad pointer to `strlen`, or freed memory twice, therefore came out `inconclusive` (`crash_in_dependency`) with a harness PoC, and `reproduced` with any other PoC.

## Decision

With an in-process PoC, the search for the innermost frame also skips a frame when all of this holds: it is classified as unknown, it has no source file, and its function is on a closed list of interceptors and their helpers in `probative-oracle`. The frame that called the interceptor decides: project code can be `reproduced`; the PoC's code, or anything else, stays `inconclusive`.

The names on the list come from reports of clang 18 on minimal programs, plus the names the same interceptors have with an older glibc. Functions that call back into the program, such as `qsort`, are left out. Nothing else changes: not the frame classes, the signatures, the other rows of the decision table or the verdict format.

## Alternatives considered

- **Skip every frame without a source file.** Simpler, but a PoC's function compiled without debug information looks the same, and so does any library without symbols.
- **Classify these frames as runtime.** Closer to what they are, but classification runs before the oracle knows the PoC type, so the change would reach every kind of case to fix a rule that only harness PoCs have. Keeping it inside that rule makes its effect easy to check.
- **Leave it.** It never gives a false `reproduced`, but it hides real bugs of a very common kind.

## Consequences

- Harness PoCs of bugs that surface in a C library call can be `reproduced`. Verdicts issued before this change stay valid as records of what the oracle decided then; running those cases again can turn `inconclusive` into `reproduced`.
- A harness that breaks an API's contract, for example by passing an unterminated string that the project hands to `strlen`, can now be `reproduced`, as it already was when the project read the string in its own loop. The oracle says where the memory error happened, not whether the caller was allowed to do that; a maintainer still has to judge it.
- A PoC can give one of these names to a function of its own without debug information. That adds no new power: it could already use a runtime prefix such as `__asan_`, and code inside the process can forge a whole report. Harness verdicts keep their weaker guarantee, and record the PoC type.
- An interceptor missing from the list, or named differently by a future compiler, gives `inconclusive`, never a false `reproduced`. The same happens when a C library header puts an inline function between the project and the interceptor, as glibc does with `atoi`.
