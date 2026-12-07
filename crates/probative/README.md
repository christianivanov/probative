# probative

Reproduce memory-safety vulnerability reports for C and C++, and get a signed verdict that anyone can re-run.

Give Probative a report about a memory-safety bug. It builds the affected commit with a sanitizer (ASan or UBSan), runs the proof of concept three times in a locked-down container, and lets a deterministic oracle decide whether the bug is real: no person and no language model makes that call. The result is a signed, canonical JSON verdict that you can attach to an issue, send back to the reporter, or hand to anyone who wants to check it.

On a benchmark of 299 real bugs from 159 open-source projects and 33 convincing false reports, Probative reproduced 298 of the bugs, confirmed all 298 fixes, and never said `reproduced` where that would have been wrong ([results](https://github.com/christianivanov/probative/blob/main/docs/BENCHMARK.md)).

**Probative is pre-release:** commands, file formats and outputs may still change. It needs Docker on a Linux x86_64 or Intel macOS host; Apple Silicon is not supported yet.

```sh
cargo install --locked probative
probative doctor
```

Signed binaries, the Quickstart, the manifest format and the threat model are in the [project's README](https://github.com/christianivanov/probative#readme).

License: [AGPL-3.0-only](https://github.com/christianivanov/probative/blob/main/LICENSE).
