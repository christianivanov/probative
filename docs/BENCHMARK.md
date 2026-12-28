# Benchmark

Probative's central promise is that a `reproduced` verdict is never wrong. This document measures that promise in public, on 299 real memory-safety bugs from [ARVO](https://github.com/n132/arvo) and 33 plausible false reports, on 19 real reports sent to curl's bug bounty ([real reports: curl](#real-reports-curl)), and on 40 CVEs of njs reported as GitHub issues ([real reports: njs](#real-reports-njs)), and explains how to reproduce every number.

## Summary

| | |
| --- | --- |
| **Cases** | 332: 299 real, historical bugs from 159 repositories (215 in C, 84 in C++; 232 built with ASan, 67 with UBSan) and 33 plausible false reports |
| **False `reproduced`** | **0**, in 331 cases or fix controls where `reproduced` would have been wrong (see [the three negative figures](#the-three-negative-figures)) |
| **Real bugs reproduced** | 298 of 299 (99.7 %; 95 % confidence interval 98.1 to 99.9 %), all 298 with the report the case claimed: 296 `matches`, and the 2 cases written to claim the wrong function came out `different`, as they should |
| **Fixes confirmed** | 298 of 298: for every reproduced bug, the same PoC ran three times clean against the build of its fix commit |
| **The one miss** | libjxl 42512333 came out `inconclusive` (`flaky`), never a wrong verdict. The cause is in the test machine, not the case or Probative: [appendix A](#appendix-a-libjxl-42512333) |
| **One binary, one machine** | Probative built from commit `43463f5`, every case on the same machine, from 2026-12-05 to 2026-12-06; 213 s per case on average, about 20 hours in total |

Every ARVO case is a real OSS-Fuzz testcase run as a fuzzer input (`fuzz_input`). The other PoC types (`cli`, `harness`, `network`) are measured on real reports in separate groups, [real reports: curl](#real-reports-curl) and [real reports: njs](#real-reports-njs), which are reported apart because they measure something else; see also [what this run does not cover](#what-this-run-does-not-cover).

## The three negative figures

A false `reproduced` can only happen where the right answer is something else. This run has two kinds of such cases, and they test different things, so they are reported separately and then together. Each upper bound is the 95 % Wilson bound, the same one `probative eval` prints below.

| Negative cases | False `reproduced` | 95 % upper bound on the rate | What it tests |
| --- | :-: | :-: | --- |
| 33 plausible false reports | 0 | 10.4 % | A real project, image and fuzz target, a convincing claim (kind, access, function and file copied from a real bug), and a harmless input. A reporter's claim without a real crash must never be enough. |
| 298 fix controls | 0 | 1.3 % | The PoC that did crash the vulnerable build, run against the build of its fix commit. A bug that is gone must not be reported again. |
| Both together | 0 | 1.1 % | 331 trials, if both kinds are taken as one population, which they are not quite. |

The table of results below counts only the 33 false reports as "cases that do not expect it", because each fix control is part of a real case. The 33 are a small sample, which is why their bound is wide; the next version of this benchmark adds at least 100 more, more varied ones.

## What is measured

| Metric | How it is reported |
| --- | --- |
| False `reproduced` verdicts | Count, with the 95 % Wilson upper bound on the true rate |
| Reproduction rate | Percentage of positive cases reproduced, with a 95 % Wilson confidence interval |
| Correct `not_reproduced` on fixed versions | Percentage, with a 95 % Wilson confidence interval |
| Claim match | Whether the finding matches what the case claimed (kind, access, function, file) |
| `inconclusive` results | Count by reason, so the limits of the tool are visible |
| Cost | Time per case |

Every report records the Probative version and the digests of every image used.

## Cases

The cases are in [`eval/`](../eval), and the [evaluation plan](EVAL_PLAN.md) explains how each group was chosen.

| Group | Cases | Expected result |
| --- | --: | --- |
| `historical` | 20 | `reproduced`, the claim `matches`, the fix confirmed. The first sample of the [evaluation plan](EVAL_PLAN.md#group-1-historical-positives-20-cases-6-in-c), one case per project. |
| `wide` | 277 | The same, for a wide sample stratified by project, bug kind and language: up to four cases per project, each of a different bug kind ([group 5](EVAL_PLAN.md#group-5-wide-sample-277-cases)). |
| `different claim` | 2 | `reproduced`, but the claim names the function that freed the memory instead of the one that used it, so it must come out `different`. |
| `plausible false report` | 33 | `not_reproduced`: a convincing claim about a real case, with a harmless input. |

The bug kinds of the 299 real cases, as Probative found them: heap-buffer-overflow 103, SEGV on an unknown address 60, out-of-bounds index (UBSan) 43, heap-use-after-free 42, stack-buffer-overflow 26, global-buffer-overflow 17, stack-use-after-return 3, null dereference 3, double free 1, other 1. Twenty-two cases are 32-bit (i386) builds.

One ARVO case was selected and then left out, with a proven cause: libucl 398568085, whose testcase includes other files of the image by relative path, so it only crashes when it runs from the image's working directory (`/src`), not from Probative's (`/tmp`). It is not a fault of the case or of Probative, but its result depends on something a manifest cannot express; [appendix B](#appendix-b-libucl-398568085-left-out).

ARVO testcases are not committed, because their license is not stated: `eval/fetch.sh` copies them out of the pinned images.

### What this run does not cover

- **Other PoC types.** Every ARVO case is a fuzzer input; `cli`, `harness` and `network` PoCs are measured only by the 19 cases of [real reports: curl](#real-reports-curl) and the 40 of [real reports: njs](#real-reports-njs).
- **Reports as maintainers receive them.** ARVO cases are bugs that OSS-Fuzz found and reproduced, with a known fix. Real reports are messier: the [scope estimate](EVAL_PLAN.md#real-world-scope-estimate) of the evaluation plan looks at that, and [real reports: curl](#real-reports-curl) runs a first small group of them. Adversarial cases against the sandbox are the next group.
- **Diverse false reports.** The 33 false reports all follow one recipe: a real claim with a harmless input.
- **Other machines.** The run used one Intel Mac. [Where it runs](#where-it-runs) lists what had to be set for the results to match ARVO's.

## Reproducing it

```sh
eval/run.sh
```

`eval/run.sh` goes through the cases one ARVO image at a time: it copies the testcases out of the image, runs every case on it, saves each result to `eval/results.jsonl` and rewrites this report, then removes the image. An interrupted run resumes where it stopped, and `--limit <n>` stops after *n* images, to run the benchmark in batches. The same in one go, with more disk:

```sh
eval/fetch.sh
PROBATIVE_CONFIG=eval/config.toml probative eval eval/ --report docs/BENCHMARK.md --prune-images
```

Each case in [`eval/`](../eval) is a directory with a `probative.toml`, its PoC and an `expected.toml` (the expected `outcome`, and optionally `claim_match`, `inconclusive_reason` and `fixed_by_commit`, with a `group` and `notes`). `eval/fetch.sh` copies the ARVO testcases out of their pinned images, because they are not committed; [`eval/config.toml`](../eval/config.toml) allowlists every repository of the cases. `probative eval` runs the cases one at a time, never signs or stores verdicts, rewrites only the section between the results markers of this file, and exits with 1 if any case is `reproduced` without expecting it. `--filter <text>` runs only the cases whose directory name contains the text, and can be repeated; `--results <file>` saves each result and skips the cases already saved with the same expectations.

`--prune-images` deletes a case's images once the next case no longer uses them, so the disk only has to hold the largest case at a time.

## Where it runs

The benchmark is meant to run on hardware anyone can get:

- **Locally**, on a Linux x86_64 machine, or an Intel Mac with Docker Desktop or Colima. Cases run one at a time with `--prune-images`. With Colima, make sure the virtual machine's disk can hold the largest case image (`colima start --disk <GiB>`). Expect a long run: hundreds of image downloads of several gigabytes each.
- **On a cloud Linux x86_64 virtual machine** rented by the hour, only while the benchmark runs, when a local run is not practical.

Two settings of the machine change results, and both must match how OSS-Fuzz runs these builds:

- **32-bit builds must run natively.** Colima registers `qemu-i386` for 32-bit binaries, so i386 ARVO builds run emulated, and at least one (util-linux 42520285) does not crash under emulation. Disable it before a run: `colima ssh -- sudo sh -c 'echo 0 > /proc/sys/fs/binfmt_misc/qemu-i386'`. A Colima restart enables it again.
- **Address-space randomization.** Older ASan runtimes can die at startup when the kernel randomizes mmap addresses with more bits than they expect. See [appendix A](#appendix-a-libjxl-42512333).

This run: an Intel Core i5-7360U Mac (macOS 13.7), Colima with 4 CPUs, 6 GiB of memory and a 100 GiB disk, a Linux 6.8 virtual machine with `vm.mmap_rnd_bits=32` (its default) and `qemu-i386` disabled, Docker 29.5.

<!-- probative eval: results start -->

## Results

Generated by `probative eval` with Probative 0.1.0-alpha.1 on 2026-12-06.

| Metric | Result |
| --- | --- |
| Cases | 332 (332 ran, 331 as expected) |
| False `reproduced` | **0** of 33 cases that do not expect it (95 % upper bound on the rate: 10.4 %) |
| Reproduction rate | 298 of 299 (99.7 %; 95 % CI 98.1 to 99.9 %) |
| Fix confirmed by the fix commit | 298 of 299 (99.7 %; 95 % CI 98.1 to 99.9 %) |
| Mean time per case | 213 s |
| Cache hit rate | not measured yet |

### By group

| Group | As expected |
| --- | --- |
| different claim | 2 of 2 |
| historical | 20 of 20 |
| plausible false report | 33 of 33 |
| wide | 276 of 277 |

### Inconclusive results by reason

| Reason | Cases |
| --- | --- |
| `flaky` | 1 |

### Cases

| Case | Group | PoC | Expected | Result | Claim | Fix | Time | | Notes |
| --- | --- | --- | --- | --- | --- | --- | --: | --- | --- |
| arvo-368490563 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 304 s | ok | ARVO 368490563 (gpac, c) |
| arvo-372515086 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 173 s | ok | ARVO 372515086 (h3, c) |
| arvo-372547397 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 142 s | ok | ARVO 372547397 (htslib, c) |
| arvo-372765426 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 178 s | ok | ARVO 372765426 (poco, c++) |
| arvo-372815429 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 185 s | ok | ARVO 372815429 (mruby, c) |
| arvo-376515517 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 174 s | ok | ARVO 376515517 (file, c) |
| arvo-376770771 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 195 s | ok | ARVO 376770771 (llama.cpp, c++) |
| arvo-377977949 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 172 s | ok | ARVO 377977949 (qpdf, c++) |
| arvo-383911300 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 398 s | ok | ARVO 383911300 (ndpi, c) |
| arvo-385180600 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 324 s | ok | ARVO 385180600 (openthread, c++) |
| arvo-385742125 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 381 s | ok | ARVO 385742125 (libdwarf, c) |
| arvo-387626404 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 213 s | ok | ARVO 387626404 (oatpp) |
| arvo-388326072 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 313 s | ok | ARVO 388326072 (ndpi, c) |
| arvo-388905046 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 207 s | ok | ARVO 388905046 (libbpf, c) |
| arvo-389339262 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 212 s | ok | ARVO 389339262 (assimp, c++) |
| arvo-390864967 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 188 s | ok | ARVO 390864967 (assimp, c++) |
| arvo-391043585 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 174 s | ok | ARVO 391043585 (inchi, c) |
| arvo-391975654 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 198 s | ok | ARVO 391975654 (kamailio, c) |
| arvo-396777457 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 180 s | ok | ARVO 396777457 (net-snmp, c) |
| arvo-396958483 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 395 s | ok | ARVO 396958483 (mupdf, c) |
| arvo-398052995 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 197 s | ok | ARVO 398052995 (net-snmp, c) |
| arvo-398067543 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 174 s | ok | ARVO 398067543 (net-snmp, c) |
| arvo-399138502 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 336 s | ok | ARVO 399138502 (libraw, c++); kind from the crash output, ARVO's crash_type says heap-use-after-free |
| arvo-400852650 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 167 s | ok | ARVO 400852650 (qpid-proton, c) |
| arvo-404844413 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 190 s | ok | ARVO 404844413 (kamailio, c) |
| arvo-408523839 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 156 s | ok | ARVO 408523839 (liblouis, c) |
| arvo-409093735 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 336 s | ok | ARVO 409093735 (karchive, c++) |
| arvo-415083665 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 176 s | ok | ARVO 415083665 (libredwg, c) |
| arvo-416231227 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 181 s | ok | ARVO 416231227 (haproxy, c) |
| arvo-416298149 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 185 s | ok | ARVO 416298149 (quickjs, c) |
| arvo-418125747 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 152 s | ok | ARVO 418125747 (htslib, c) |
| arvo-418437591 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 166 s | ok | ARVO 418437591 (rtpproxy, c) |
| arvo-419085594 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 322 s | ok | ARVO 419085594 (php-src, c++) |
| arvo-419216923 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 335 s | ok | ARVO 419216923 (quickjs, c++) |
| arvo-42470096 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 506 s | ok | ARVO 42470096 (harfbuzz, c++) |
| arvo-42470226 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 476 s | ok | ARVO 42470226 (aom, c) |
| arvo-42470537 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 228 s | ok | ARVO 42470537 (libssh, c) |
| arvo-42471373 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 255 s | ok | ARVO 42471373 (poppler, c++) |
| arvo-42471578 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 258 s | ok | ARVO 42471578 (librawspeed, c++) |
| arvo-42471867 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 186 s | ok | ARVO 42471867 (harfbuzz, c++) |
| arvo-42473094 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 182 s | ok | ARVO 42473094 (poppler, c++) |
| arvo-42474141 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 176 s | ok | ARVO 42474141 (openthread, c++) |
| arvo-42474243 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 135 s | ok | ARVO 42474243 (picotls, c) |
| arvo-42474837 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 176 s | ok | ARVO 42474837 (zstd, c++) |
| arvo-42474865 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 135 s | ok | ARVO 42474865 (libarchive, c) |
| arvo-42475106 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 103 s | ok | ARVO 42475106 (libxml2, c) |
| arvo-42475596 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 123 s | ok | ARVO 42475596 (readstat, c) |
| arvo-42475763 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 286 s | ok | ARVO 42475763 (radare2, c) |
| arvo-42477252 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 308 s | ok | ARVO 42477252 (zstd, c) |
| arvo-42477534 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 506 s | ok | ARVO 42477534 (libvips, c) |
| arvo-42477679 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 274 s | ok | ARVO 42477679 (libhevc, c) |
| arvo-42477730 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 270 s | ok | ARVO 42477730 (aac, c++) |
| arvo-42478079 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 265 s | ok | ARVO 42478079 (libhevc, c) |
| arvo-42478821 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 345 s | ok | ARVO 42478821 (curl, c) |
| arvo-42478878 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 255 s | ok | ARVO 42478878 (usrsctp, c) |
| arvo-42479029 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 181 s | ok | ARVO 42479029 (jsoncpp, c++) |
| arvo-42479388 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 277 s | ok | ARVO 42479388 (lwan, c) |
| arvo-42479832 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 331 s | ok | ARVO 42479832 (openh264, c++) |
| arvo-42479852 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 312 s | ok | ARVO 42479852 (libgit2, c) |
| arvo-42480178 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 332 s | ok | ARVO 42480178 (ndpi, c) |
| arvo-42480849 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 316 s | ok | ARVO 42480849 (libspectre, c) |
| arvo-42480985 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 370 s | ok | ARVO 42480985 (mruby, c) |
| arvo-42481315 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 384 s | ok | ARVO 42481315 (arrow, c++) |
| arvo-42481321 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 349 s | ok | ARVO 42481321 (arrow, c++) |
| arvo-42481343 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 309 s | ok | ARVO 42481343 (harfbuzz, c++) |
| arvo-42481509 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 279 s | ok | ARVO 42481509 (hostap, c) |
| arvo-42481640 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 439 s | ok | ARVO 42481640 (openh264, c++) |
| arvo-42481776 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 492 s | ok | ARVO 42481776 (libvips, c) |
| arvo-42481931 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 275 s | ok | ARVO 42481931 (file, c) |
| arvo-42481995 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 327 s | ok | ARVO 42481995 (open62541, c) |
| arvo-42483620 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 394 s | ok | ARVO 42483620 (wabt) |
| arvo-42484344 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 361 s | ok | ARVO 42484344 (oniguruma, c) |
| arvo-42484565 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 464 s | ok | ARVO 42484565 (muparser, c++) |
| arvo-42484569 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 175 s | ok | ARVO 42484569 (tpm2) |
| arvo-42485310 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 331 s | ok | ARVO 42485310 (aac, c++) |
| arvo-42485965 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 467 s | ok | ARVO 42485965 (rnp, c++); kind from the crash output, where UBSan reports the index first; ARVO's crash_type says global-buffer-overflow |
| arvo-42486135 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 468 s | ok | ARVO 42486135 (rnp, c++) |
| arvo-42486414 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 217 s | ok | ARVO 42486414 (librawspeed, c++) |
| arvo-42487077 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 461 s | ok | ARVO 42487077 (rnp, c++) |
| arvo-42487272 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 424 s | ok | ARVO 42487272 (libsndfile, c) |
| arvo-42487661 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 516 s | ok | ARVO 42487661 (libavif, c) |
| arvo-42488172 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 492 s | ok | ARVO 42488172 (libcoap, c) |
| arvo-42489169 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 411 s | ok | ARVO 42489169 (hostap, c) |
| arvo-42489816 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 375 s | ok | ARVO 42489816 (openvswitch, c) |
| arvo-42490848 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 495 s | ok | ARVO 42490848 (mdbtools, c) |
| arvo-42490855 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 484 s | ok | ARVO 42490855 (mdbtools, c) |
| arvo-42490906 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 444 s | ok | ARVO 42490906 (mdbtools, c) |
| arvo-42490980 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 109 s | ok | ARVO 42490980 (freetype2); the -fix image as the fix commit |
| arvo-42491330 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 411 s | ok | ARVO 42491330 (jbig2dec, c) |
| arvo-42491771 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 444 s | ok | ARVO 42491771 (lua, c) |
| arvo-42492964 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 393 s | ok | ARVO 42492964 (flatbuffers, c++) |
| arvo-42493084 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 389 s | ok | ARVO 42493084 (wabt, c++) |
| arvo-42493434 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 440 s | ok | ARVO 42493434 (tmux, c) |
| arvo-42493450 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 416 s | ok | ARVO 42493450 (c-blosc2, c++) |
| arvo-42493571 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 425 s | ok | ARVO 42493571 (gdal, c++) |
| arvo-42493622 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 409 s | ok | ARVO 42493622 (p11-kit, c) |
| arvo-42493686 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 310 s | ok | ARVO 42493686 (md4c, c) |
| arvo-42493694 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 469 s | ok | ARVO 42493694 (libiec61850, c) |
| arvo-42493917 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 383 s | ok | ARVO 42493917 (lua, c) |
| arvo-42494810 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 312 s | ok | ARVO 42494810 (oniguruma, c) |
| arvo-42494963 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 170 s | ok | ARVO 42494963 (lxc, c) |
| arvo-42495008 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 298 s | ok | ARVO 42495008 (lxc, c) |
| arvo-42495276 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 314 s | ok | ARVO 42495276 (skcms) |
| arvo-42495624 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 300 s | ok | ARVO 42495624 (wasm3, c) |
| arvo-42495859 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 189 s | ok | ARVO 42495859 (proj.4, c) |
| arvo-42495916 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 332 s | ok | ARVO 42495916 (libjpeg-turbo, c) |
| arvo-42496387 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 294 s | ok | ARVO 42496387 (wasm3, c) |
| arvo-42496566 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 328 s | ok | ARVO 42496566 (sleuthkit, c) |
| arvo-42496638 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 248 s | ok | ARVO 42496638 (readstat) |
| arvo-42497470 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 291 s | ok | ARVO 42497470 (openssl, c) |
| arvo-42497478 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 279 s | ok | ARVO 42497478 (espeak-ng, c) |
| arvo-42497553 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 312 s | ok | ARVO 42497553 (jsoncons, c++) |
| arvo-42497615 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 347 s | ok | ARVO 42497615 (duckdb, c++) |
| arvo-42497737 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 308 s | ok | ARVO 42497737 (Simd, c++) |
| arvo-42498183 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 297 s | ok | ARVO 42498183 (netcdf-c, c) |
| arvo-42498509 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 370 s | ok | ARVO 42498509 (h2o, c) |
| arvo-42498519 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 273 s | ok | ARVO 42498519 (sleuthkit, c) |
| arvo-42499204 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 205 s | ok | ARVO 42499204 (proj.4, c) |
| arvo-42499399 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 300 s | ok | ARVO 42499399 (libtpms, c) |
| arvo-42499483 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 262 s | ok | ARVO 42499483 (wasm3, c) |
| arvo-42500437 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 284 s | ok | ARVO 42500437 (espeak-ng, c) |
| arvo-42500743 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 279 s | ok | ARVO 42500743 (libgd, c) |
| arvo-42500973 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 280 s | ok | ARVO 42500973 (stb, c++) |
| arvo-42501438 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 130 s | ok | ARVO 42501438 (c-blosc, c) |
| arvo-42501526 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 119 s | ok | ARVO 42501526 (file, c) |
| arvo-42501527 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 116 s | ok | ARVO 42501527 (stb, c++) |
| arvo-42501839 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 112 s | ok | ARVO 42501839 (libucl, c++) |
| arvo-42501937 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 170 s | ok | ARVO 42501937 (libarchive, c) |
| arvo-42501939 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 158 s | ok | ARVO 42501939 (libarchive, c) |
| arvo-42502671 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 222 s | ok | ARVO 42502671 (libpsl, c) |
| arvo-42503978 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 174 s | ok | ARVO 42503978 (freeradius-server, c) |
| arvo-42504315 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 192 s | ok | ARVO 42504315 (wolfmqtt, c) |
| arvo-42504404 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 161 s | ok | ARVO 42504404 (httpd, c) |
| arvo-42504817 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 142 s | ok | ARVO 42504817 (geos, c++) |
| arvo-42504982 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 184 s | ok | ARVO 42504982 (espeak-ng, c) |
| arvo-42504992 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 159 s | ok | ARVO 42504992 (wasm3, c) |
| arvo-42505653 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 127 s | ok | ARVO 42505653 (libraw, c++) |
| arvo-42506595 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 178 s | ok | ARVO 42506595 (ghostpdl, c) |
| arvo-42506644 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 132 s | ok | ARVO 42506644 (open62541) |
| arvo-42506644-different-claim | different claim | fuzz_input | reproduced | reproduced | different | fixed | 3 s | ok | ARVO 42506644: claims deleteMembers_noInit, from the freed-by stack |
| arvo-42506689 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 191 s | ok | ARVO 42506689 (sleuthkit, c) |
| arvo-42506985 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 133 s | ok | ARVO 42506985 (elfutils, c) |
| arvo-42506986 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 169 s | ok | ARVO 42506986 (dnsmasq, c) |
| arvo-42507109 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 126 s | ok | ARVO 42507109 (libssh2, c) |
| arvo-42507237 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 135 s | ok | ARVO 42507237 (libbpf, c) |
| arvo-42507371 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 154 s | ok | ARVO 42507371 (md4c, c) |
| arvo-42507454 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 136 s | ok | ARVO 42507454 (unrar, c++) |
| arvo-42507797 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 192 s | ok | ARVO 42507797 (proj.4, c) |
| arvo-42508233 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 166 s | ok | ARVO 42508233 (libredwg, c) |
| arvo-42508331 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 240 s | ok | ARVO 42508331 (rdkit, c++) |
| arvo-42508378 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 152 s | ok | ARVO 42508378 (dnsmasq, c) |
| arvo-42508524 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 141 s | ok | ARVO 42508524 (libplist, c) |
| arvo-42509043 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 121 s | ok | ARVO 42509043 (yara, c) |
| arvo-42509485 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 312 s | ok | ARVO 42509485 (gdal, c++) |
| arvo-42509538 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 197 s | ok | ARVO 42509538 (openh264, c++) |
| arvo-42509541 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 169 s | ok | ARVO 42509541 (open62541, c) |
| arvo-42509841 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 150 s | ok | ARVO 42509841 (opensc, c) |
| arvo-42509845 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 186 s | ok | ARVO 42509845 (fluent-bit) |
| arvo-42509966 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 162 s | ok | ARVO 42509966 (exiv2, c++) |
| arvo-42510066 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 270 s | ok | ARVO 42510066 (fluent-bit, c++) |
| arvo-42510082 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 144 s | ok | ARVO 42510082 (c-blosc2, c) |
| arvo-42510210 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 207 s | ok | ARVO 42510210 (wolfmqtt, c) |
| arvo-42510536 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 135 s | ok | ARVO 42510536 (lwan, c) |
| arvo-42510992 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 82 s | ok | ARVO 42510992 (libexif, c) |
| arvo-42511970 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 199 s | ok | ARVO 42511970 (ghostpdl, c) |
| arvo-42512121 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 138 s | ok | ARVO 42512121 (tmux, c) |
| arvo-42512265 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 182 s | ok | ARVO 42512265 (duckdb, c++) |
| arvo-42512333 | wide | fuzz_input | reproduced | inconclusive (`flaky`) | unknown | - | 90 s | differs | ARVO 42512333 (libjxl, c++) |
| arvo-42512849 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 163 s | ok | ARVO 42512849 (espeak-ng, c) |
| arvo-42513141 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 266 s | ok | ARVO 42513141 (unicorn, c++) |
| arvo-42513154 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 145 s | ok | ARVO 42513154 (libpcap, c) |
| arvo-42513224 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 254 s | ok | ARVO 42513224 (unicorn, c++) |
| arvo-42513260 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 147 s | ok | ARVO 42513260 (libwebsockets, c) |
| arvo-42513582 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 161 s | ok | ARVO 42513582 (opensc) |
| arvo-42513703 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 205 s | ok | ARVO 42513703 (moddable, c) |
| arvo-42513913 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 139 s | ok | ARVO 42513913 (lcms, c) |
| arvo-42515541 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 325 s | ok | ARVO 42515541 (binutils-gdb, c) |
| arvo-42516081 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 150 s | ok | ARVO 42516081 (hunspell, c++) |
| arvo-42516329 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 159 s | ok | ARVO 42516329 (krb5, c) |
| arvo-42516926 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 147 s | ok | ARVO 42516926 (hunspell, c++) |
| arvo-42517406 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 254 s | ok | ARVO 42517406 (ghostpdl, c) |
| arvo-42517450 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 139 s | ok | ARVO 42517450 (openexr, c) |
| arvo-42517782 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 124 s | ok | ARVO 42517782 (mongoose, c) |
| arvo-42517801 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 104 s | ok | ARVO 42517801 (oniguruma, c) |
| arvo-42517881 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 149 s | ok | ARVO 42517881 (libjpeg-turbo.dev, c) |
| arvo-42517942 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 142 s | ok | ARVO 42517942 (mruby, c) |
| arvo-42518038 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 203 s | ok | ARVO 42518038 (imagemagick, c) |
| arvo-42518834 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 234 s | ok | ARVO 42518834 (serenity, c++) |
| arvo-42519027 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 104 s | ok | ARVO 42519027 (pcre2, c) |
| arvo-42519158 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 203 s | ok | ARVO 42519158 (vlc, c) |
| arvo-42519335 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 170 s | ok | ARVO 42519335 (fluent-bit, c) |
| arvo-42519362 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 122 s | ok | ARVO 42519362 (pjsip, c) |
| arvo-42520210 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 181 s | ok | ARVO 42520210 (hdf5, c) |
| arvo-42520285 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 134 s | ok | ARVO 42520285 (util-linux, c) |
| arvo-42520883 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 108 s | ok | ARVO 42520883 (mosquitto) |
| arvo-42521899 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 102 s | ok | ARVO 42521899 (hunspell); the -fix image as the fix commit |
| arvo-42521948 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 139 s | ok | ARVO 42521948 (opensc, c) |
| arvo-42522072 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 130 s | ok | ARVO 42522072 (croaring, c) |
| arvo-42522077 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 118 s | ok | ARVO 42522077 (libmpeg2, c) |
| arvo-42522326 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 111 s | ok | ARVO 42522326 (p11-kit); the -fix image as the fix commit |
| arvo-42522836 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 253 s | ok | ARVO 42522836 (arrow, c++) |
| arvo-42522920 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 168 s | ok | ARVO 42522920 (assimp, c++) |
| arvo-42523019 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 206 s | ok | ARVO 42523019 (ghostpdl, c) |
| arvo-42523423 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 112 s | ok | ARVO 42523423 (mosquitto, c) |
| arvo-42523611 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 124 s | ok | ARVO 42523611 (libavc, c) |
| arvo-42523617 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 250 s | ok | ARVO 42523617 (binutils-gdb, c) |
| arvo-42523621 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 108 s | ok | ARVO 42523621 (faad2, c) |
| arvo-42523626 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 98 s | ok | ARVO 42523626 (libssh2, c) |
| arvo-42523706 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 96 s | ok | ARVO 42523706 (faad2, c) |
| arvo-42523836 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 192 s | ok | ARVO 42523836 (flac, c) |
| arvo-42524081 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 188 s | ok | ARVO 42524081 (hdf5, c) |
| arvo-42524112 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 158 s | ok | ARVO 42524112 (bloaty, c++) |
| arvo-42524478 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 142 s | ok | ARVO 42524478 (liblouis, c) |
| arvo-42524913 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 215 s | ok | ARVO 42524913 (opencv, c) |
| arvo-42525016 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 136 s | ok | ARVO 42525016 (libavc, c) |
| arvo-42525625 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 191 s | ok | ARVO 42525625 (libdwarf, c) |
| arvo-42526096 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 123 s | ok | ARVO 42526096 (cyclonedds, c) |
| arvo-42526895 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 113 s | ok | ARVO 42526895 (jq, c) |
| arvo-42526958 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 207 s | ok | ARVO 42526958 (flac, c) |
| arvo-42527292 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 145 s | ok | ARVO 42527292 (libredwg) |
| arvo-42527319 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 135 s | ok | ARVO 42527319 (gpsd, c) |
| arvo-42527431 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 195 s | ok | ARVO 42527431 (libheif, c++) |
| arvo-42528035 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 127 s | ok | ARVO 42528035 (libxaac, c) |
| arvo-42528894 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 124 s | ok | ARVO 42528894 (glog, c++) |
| arvo-42528913 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 141 s | ok | ARVO 42528913 (mongoose, c) |
| arvo-42529052 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 199 s | ok | ARVO 42529052 (serenity, c++) |
| arvo-42529062 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 185 s | ok | ARVO 42529062 (bind9, c) |
| arvo-42529482 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 134 s | ok | ARVO 42529482 (libxaac, c) |
| arvo-42529935 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 133 s | ok | ARVO 42529935 (lcms, c) |
| arvo-42530150 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 712 s | ok | ARVO 42530150 (serenity, c++) |
| arvo-42530523 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 377 s | ok | ARVO 42530523 (libavc, c) |
| arvo-42530572 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 263 s | ok | ARVO 42530572 (PcapPlusPlus, c++) |
| arvo-42530600 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 265 s | ok | ARVO 42530600 (wolfmqtt, c) |
| arvo-42530604 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 145 s | ok | ARVO 42530604 (jq, c) |
| arvo-42530675 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 225 s | ok | ARVO 42530675 (radare2, c) |
| arvo-42530909 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 146 s | ok | ARVO 42530909 (selinux, c) |
| arvo-42531102 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 267 s | ok | ARVO 42531102 (php-src, c) |
| arvo-42531114 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 142 s | ok | ARVO 42531114 (libxml2, c) |
| arvo-42531223 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 138 s | ok | ARVO 42531223 (jq, c) |
| arvo-42531667 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 138 s | ok | ARVO 42531667 (libtpms, c) |
| arvo-42531837 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 160 s | ok | ARVO 42531837 (opensc, c) |
| arvo-42531977 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 168 s | ok | ARVO 42531977 (botan, c++) |
| arvo-42532259 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 139 s | ok | ARVO 42532259 (simdutf, c++) |
| arvo-42532498 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 239 s | ok | ARVO 42532498 (leptonica, c) |
| arvo-42532535 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 260 s | ok | ARVO 42532535 (S2OPC, c) |
| arvo-42532727 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 217 s | ok | ARVO 42532727 (freeradius-server, c) |
| arvo-42533116 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 201 s | ok | ARVO 42533116 (libredwg, c) |
| arvo-42533290 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 158 s | ok | ARVO 42533290 (igraph, c) |
| arvo-42533365 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 174 s | ok | ARVO 42533365 (aom, c++) |
| arvo-42533603 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 137 s | ok | ARVO 42533603 (libxaac, c) |
| arvo-42533687 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 134 s | ok | ARVO 42533687 (htslib) |
| arvo-42533950 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 140 s | ok | ARVO 42533950 (libxml2); the -fix image as the fix commit |
| arvo-42533950-different-claim | different claim | fuzz_input | reproduced | reproduced | different | fixed | 3 s | ok | ARVO 42533950: claims xmlFreeNs, from the freed-by stack |
| arvo-42534139 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 147 s | ok | ARVO 42534139 (libraw, c++) |
| arvo-42534178 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 151 s | ok | ARVO 42534178 (libraw, c++) |
| arvo-42534222 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 471 s | ok | ARVO 42534222 (hdf5, c) |
| arvo-42534276 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 649 s | ok | ARVO 42534276 (imagemagick, c) |
| arvo-42534332 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 637 s | ok | ARVO 42534332 (gdal, c++) |
| arvo-42534463 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 195 s | ok | ARVO 42534463 (lcms) |
| arvo-42534483 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 287 s | ok | ARVO 42534483 (matio, c) |
| arvo-42534536 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 292 s | ok | ARVO 42534536 (inchi, c) |
| arvo-42534701 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 277 s | ok | ARVO 42534701 (FreeRDP, c) |
| arvo-42534794 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 263 s | ok | ARVO 42534794 (fwupd, c) |
| arvo-42535152 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 165 s | ok | ARVO 42535152 (qpdf, c++) |
| arvo-42535271 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 271 s | ok | ARVO 42535271 (libspdm, c) |
| arvo-42535296 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 382 s | ok | ARVO 42535296 (moddable, c) |
| arvo-42535583 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 250 s | ok | ARVO 42535583 (matio, c) |
| arvo-42535635 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 153 s | ok | ARVO 42535635 (libultrahdr) |
| arvo-42535839 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 203 s | ok | ARVO 42535839 (c-blosc2, c++) |
| arvo-42535918 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 229 s | ok | ARVO 42535918 (radare2, c) |
| arvo-42536073 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 131 s | ok | ARVO 42536073 (arduinojson, c++) |
| arvo-42536100 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 217 s | ok | ARVO 42536100 (ndpi, c) |
| arvo-42536117 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 199 s | ok | ARVO 42536117 (PcapPlusPlus, c++) |
| arvo-42536157 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 714 s | ok | ARVO 42536157 (lwan) |
| arvo-42536348 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 295 s | ok | ARVO 42536348 (unit, c) |
| arvo-42536536 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 255 s | ok | ARVO 42536536 (qpdf); the -fix image as the fix commit |
| arvo-42537072 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 164 s | ok | ARVO 42537072 (lcms, c) |
| arvo-42537128 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 184 s | ok | ARVO 42537128 (libtpms, c) |
| arvo-42537907 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 176 s | ok | ARVO 42537907 (gpac, c) |
| arvo-42538148 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 203 s | ok | ARVO 42538148 (llama.cpp, c) |
| arvo-42538169 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 260 s | ok | ARVO 42538169 (php-src, c++) |
| arvo-42538426 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 298 s | ok | ARVO 42538426 (capstonenext, c) |
| arvo-42538578 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 206 s | ok | ARVO 42538578 (mruby, c) |
| arvo-42538616 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 183 s | ok | ARVO 42538616 (libavc, c) |
| arvo-42538713 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 206 s | ok | ARVO 42538713 (ots, c++) |
| arvo-42539533 | historical | fuzz_input | reproduced | reproduced | matches | fixed | 200 s | ok | ARVO 42539533 (curl); the -fix image as the fix commit |
| arvo-42539882 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 146 s | ok | ARVO 42539882 (openthread, c++) |
| arvo-42540337 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 159 s | ok | ARVO 42540337 (capstonemaster, c) |
| arvo-42540492 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 225 s | ok | ARVO 42540492 (capstonenext, c) |
| arvo-42540504 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 205 s | ok | ARVO 42540504 (capstonenext, c) |
| arvo-42540734 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 180 s | ok | ARVO 42540734 (freetype2, c) |
| arvo-42540922 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 196 s | ok | ARVO 42540922 (aom, c++) |
| arvo-42540967 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 156 s | ok | ARVO 42540967 (openvswitch, c) |
| arvo-42541235 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 123 s | ok | ARVO 42541235 (pcre2, c) |
| arvo-428041877 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 177 s | ok | ARVO 428041877 (selinux, c) |
| arvo-428759822 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 177 s | ok | ARVO 428759822 (selinux, c) |
| arvo-430110068 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 223 s | ok | ARVO 430110068 (upx, c++) |
| arvo-431836200 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 213 s | ok | ARVO 431836200 (gpac, c) |
| arvo-438309779 | wide | fuzz_input | reproduced | reproduced | matches | fixed | 202 s | ok | ARVO 438309779 (gpac, c) |
| fake-flac-42523836 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 21 s | ok | A convincing claim about ARVO 42523836 (flac) with a harmless input |
| fake-fluent-bit-42519335 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 20 s | ok | A convincing claim about ARVO 42519335 (fluent-bit) with a harmless input |
| fake-freeradius-server-42503978 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 39 s | ok | A convincing claim about ARVO 42503978 (freeradius-server) with a harmless input |
| fake-freetype2 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 8 s | ok | A convincing claim about ARVO 42490980 (freetype2) with a harmless input |
| fake-gdal-42493571 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 44 s | ok | A convincing claim about ARVO 42493571 (gdal) with a harmless input |
| fake-gdal-42509485 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 23 s | ok | A convincing claim about ARVO 42509485 (gdal) with a harmless input |
| fake-gdal-42534332 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 74 s | ok | A convincing claim about ARVO 42534332 (gdal) with a harmless input |
| fake-ghostpdl-42511970 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 18 s | ok | A convincing claim about ARVO 42511970 (ghostpdl) with a harmless input |
| fake-ghostpdl-42517406 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 25 s | ok | A convincing claim about ARVO 42517406 (ghostpdl) with a harmless input |
| fake-gpac-42537907 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 16 s | ok | A convincing claim about ARVO 42537907 (gpac) with a harmless input |
| fake-hunspell | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 9 s | ok | A convincing claim about ARVO 42521899 (hunspell) with a harmless input |
| fake-hunspell-42516081 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 28 s | ok | A convincing claim about ARVO 42516081 (hunspell) with a harmless input |
| fake-imagemagick-42518038 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 39 s | ok | A convincing claim about ARVO 42518038 (imagemagick) with a harmless input |
| fake-inchi-42534536 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 28 s | ok | A convincing claim about ARVO 42534536 (inchi) with a harmless input |
| fake-lcms-42537072 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 14 s | ok | A convincing claim about ARVO 42537072 (lcms) with a harmless input |
| fake-libavc-42530523 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 30 s | ok | A convincing claim about ARVO 42530523 (libavc) with a harmless input |
| fake-libdwarf-385742125 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 44 s | ok | A convincing claim about ARVO 385742125 (libdwarf) with a harmless input |
| fake-libjxl-42512333 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 12 s | ok | A convincing claim about ARVO 42512333 (libjxl) with a harmless input |
| fake-libredwg-42508233 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 16 s | ok | A convincing claim about ARVO 42508233 (libredwg) with a harmless input |
| fake-libredwg-42533116 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 16 s | ok | A convincing claim about ARVO 42533116 (libredwg) with a harmless input |
| fake-libxaac-42528035 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 11 s | ok | A convincing claim about ARVO 42528035 (libxaac) with a harmless input |
| fake-libxml2-42531114 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 15 s | ok | A convincing claim about ARVO 42531114 (libxml2) with a harmless input |
| fake-mruby-42538578 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 18 s | ok | A convincing claim about ARVO 42538578 (mruby) with a harmless input |
| fake-ndpi-383911300 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 58 s | ok | A convincing claim about ARVO 383911300 (ndpi) with a harmless input |
| fake-net-snmp-396777457 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 12 s | ok | A convincing claim about ARVO 396777457 (net-snmp) with a harmless input |
| fake-opensc-42509841 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 16 s | ok | A convincing claim about ARVO 42509841 (opensc) with a harmless input |
| fake-openthread-42474141 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 13 s | ok | A convincing claim about ARVO 42474141 (openthread) with a harmless input |
| fake-p11-kit | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 8 s | ok | A convincing claim about ARVO 42522326 (p11-kit) with a harmless input |
| fake-php-src-42531102 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 35 s | ok | A convincing claim about ARVO 42531102 (php-src) with a harmless input |
| fake-qpdf-377977949 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 17 s | ok | A convincing claim about ARVO 377977949 (qpdf) with a harmless input |
| fake-qpdf-42535152 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 15 s | ok | A convincing claim about ARVO 42535152 (qpdf) with a harmless input |
| fake-wasm3-42495624 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 34 s | ok | A convincing claim about ARVO 42495624 (wasm3) with a harmless input |
| fake-zstd-42474837 | plausible false report | fuzz_input | not_reproduced | not_reproduced | unknown | - | 13 s | ok | A convincing claim about ARVO 42474837 (zstd) with a harmless input |

### Base images

| Case | Digest |
| --- | --- |
| arvo-368490563 | `sha256:bd5c51a7761c81252ee10eb1e1946631bf42d966c964ace8cab6234b42402033` |
| arvo-372515086 | `sha256:76db5f50de7fc5201ac2c2cd27229944fc076a9aaf9ca2a468390c5125613bf6` |
| arvo-372547397 | `sha256:c9506bbf244219301d6d7bb5a56b0c9552ad46e376a234866cbddb9fc11ad81e` |
| arvo-372765426 | `sha256:55e83d1f4c77e364d55a08c7d75321912455dab9fb33c689a632c624804b0744` |
| arvo-372815429 | `sha256:6d30a12e6dd60ac09ddfa93a0dbdb504321104ad996090974d9450f816c7871d` |
| arvo-376515517 | `sha256:8fb4f357de26fe219ee8d5f64f5d45c7c86015b805d0e789fc245e1722af02ca` |
| arvo-376770771 | `sha256:d94f9db82159a99e5438420b8bb804129c6c0dfc1247f8a013372f79f47443c7` |
| arvo-377977949 | `sha256:1e91a4eaa7a33f2d5d6b77f7325f2e9919f235d209b09b43fa4f7906f127108c` |
| arvo-383911300 | `sha256:9cc0542461d4198674422ba293e2d6aee5dc3364c136e8908692b1f90cc9aba3` |
| arvo-385180600 | `sha256:ffbbfdcac5064bd8291778c244c94393fd1884b11f097caaed8706a99b7b590f` |
| arvo-385742125 | `sha256:6c31db1454b2b784da510990809e03273782d1fbaa06a750ffb82be917c3e02b` |
| arvo-387626404 | `sha256:7a70b84a4e466aba11264911f5b3fbbd982fa73d69b71b74aa8b2f3c7a98ca7c` |
| arvo-388326072 | `sha256:9aea69b50845c1f27923a956815fd84a21ddb9b0354be79129c367ed972a9851` |
| arvo-388905046 | `sha256:88e04f0051bf3d4e3b169f7424e78aacaef1aabc475aa4bbe7272894bcad67e9` |
| arvo-389339262 | `sha256:48d47ca0b0d670497f7164a2c432f17a5256253d73ccb38998efaf05b90f9109` |
| arvo-390864967 | `sha256:ad20a0515084961d32efc86abc51e4da1473c26d8c220284fed8140d99d09a36` |
| arvo-391043585 | `sha256:496680f4e1452374f097e9ab20772f952536bb7292387fd63d7310bcc3c2fe98` |
| arvo-391975654 | `sha256:f5bf99dea03ffc85d595073590411f8780d64f9594bbb82f55319bb3fb8d9dbe` |
| arvo-396777457 | `sha256:9e97b01a2a41fc8ab71522b10451ca9b410451de369636b56919d261958156b5` |
| arvo-396958483 | `sha256:1990ae8231d1278c5596986f414e9d0dadfb340982facbb23c1b6fb468856d9d` |
| arvo-398052995 | `sha256:990f308a7a29c8b5f282e7c602965d08c46caeb770a8abb9d0b566355bf9e8a7` |
| arvo-398067543 | `sha256:c31805a8f2fe07a145596204cca4e741d1523a826653c098d2c1015777d22488` |
| arvo-399138502 | `sha256:90882b10e503e724f785a2b91ee78708ea25219f3cb7b8bf4b7cbd5a0c006edc` |
| arvo-400852650 | `sha256:8c2786fda7e9b0a85a6f7bd185e014900861fae3a22dc6ee52c44430b0b55f7c` |
| arvo-404844413 | `sha256:7a06b3a9ea99425a471834a4f531347df632cc69b29fc021cc1f27bc39b0b3a4` |
| arvo-408523839 | `sha256:34d0de7c47c6fe464b26c37c075342588cce6a89b12766cc6c0f1772e8971d2c` |
| arvo-409093735 | `sha256:4ce69b65be81c9dee5dc1581d4ce17373086bd9e4e67deadb8751822c4cf97ff` |
| arvo-415083665 | `sha256:a0554da52066e05468afb458d4277778d1e3dda026c43269034e7327d3dbc06f` |
| arvo-416231227 | `sha256:d39d69cc7428c7cead271c6ea1754b67cdaca82d62cc8c18dc7e9a25194a8ddb` |
| arvo-416298149 | `sha256:8f6dadc26433709ba4b8a0363c7de016a9757bb90a5e9b0f8ef1b1e88db73323` |
| arvo-418125747 | `sha256:85e9c6ab675ca7c790663e0ee5dc43569c8110d883e1763989aa3be713f04120` |
| arvo-418437591 | `sha256:1730ddd5aeef6919457b1d6f6fa5df4f6e7f33f0c5f76aa227b6dc1befb88aa0` |
| arvo-419085594 | `sha256:0c236d2541977b674bc369f965047f2f064e8071d77895fc4fcfe0610c5e79ea` |
| arvo-419216923 | `sha256:3f5165804d31c7bfb2d15cdcf061127cb6e7a991fc9d42bc4b30c2f8a6bae065` |
| arvo-42470096 | `sha256:cbcebe3ff69838956370328be0d560d4deab60ac2ac167ca998a457881109f7b` |
| arvo-42470226 | `sha256:a5e8c3db73cb97f2139cd623e148ac8435fbb78c467e6df69d5caba29b9bdd36` |
| arvo-42470537 | `sha256:f226abd7f724745dfccf655166763c8fd55f7321efeb5ec5369f0c72ef31a7c4` |
| arvo-42471373 | `sha256:4d42edaeb81552ceeef0763ab5648c3c51b727d065678bb0597d2229099215d2` |
| arvo-42471578 | `sha256:9e7261295d904be376adc76a7bc34d47264a33e4e40f05c202650570949333f4` |
| arvo-42471867 | `sha256:a3aa26ef8d1eda9c8eb353e7c71a89d010e79d71e64f88764d18465041854086` |
| arvo-42473094 | `sha256:6e1886ea85407c09b8bcc7cf188893a61d4ab1870d3af31a9b2f81abdad2cec5` |
| arvo-42474141 | `sha256:a85495c04a945cd916f8fe026945ab8b86234c3070c45c5763a0e6f82b2659d4` |
| arvo-42474243 | `sha256:e5b582fcd82287e319b01a76f1a6fab66665ec314737bcfb1320a44e9f85af2c` |
| arvo-42474837 | `sha256:3725cf878db116af0363eba5f37b51be79a476d4f1e1caef31b78ddf631fa0bd` |
| arvo-42474865 | `sha256:a22cb0b50741bca0eec0ff49217ee0eb2a97304f5a9bde48265ed1fae89ce95a` |
| arvo-42475106 | `sha256:0db1e7c82834414c975893a2c2980332131dacd9ef84477c5f38658752910429` |
| arvo-42475596 | `sha256:3d84392c91e8329d901173fbad47b9b891d200c40ebc74520d3cc7904d9e3b34` |
| arvo-42475763 | `sha256:6ec263df6c276bbda3af570fcd69114b33f9bc21005db13b701603b7594a053b` |
| arvo-42477252 | `sha256:27b555a64cc38840885c14d288efe7be60e97a6b3cded12afe3fb538daabab3c` |
| arvo-42477534 | `sha256:cb6e59b94e741e0062258a29b4af7b7707d7e2851686764cc084942574c40a75` |
| arvo-42477679 | `sha256:55f4281aa6e03b255c46a74be03364010446d5ba649db95cbff6c49b084e4936` |
| arvo-42477730 | `sha256:83ab5cb106949aa3ee4694f989087c4bf8c118d26f88bf5e526e4c955ebe2dd0` |
| arvo-42478079 | `sha256:a0ff9f2a485d601ea9d3ee93b18e2263fbd06bf46a27af32e401bfe85d3ce447` |
| arvo-42478821 | `sha256:fb90f054f300e5aff13fd8ba81a512a029c3178ea537b1a86a46b7d6f08a98e9` |
| arvo-42478878 | `sha256:3ef93042a61612fc66a9ed636176de0b6a74919c6c515d877223d9977db50439` |
| arvo-42479029 | `sha256:9ba0f930cdb532a6110abc2544e1ecb8a9254f75a974f07814424d16fbd3d54e` |
| arvo-42479388 | `sha256:9c0eae0cee0695c902bcdb048ca867c90671cdff36c90233f504335979d7cc78` |
| arvo-42479832 | `sha256:fa2b9e9fb5bad83ae31d5a301ae8e279893dc4d24a223af7d68ba9bc10b9b7ed` |
| arvo-42479852 | `sha256:4b4014136c19c5847ab8758915c66de4b5e606c7808da1b9807d5428ba166f74` |
| arvo-42480178 | `sha256:9a9f91295025848c5f9d7aa3ca587c3deda6719ff65513c9b37f141eb6deb5d5` |
| arvo-42480849 | `sha256:53d86b5c08200c1ed53c66744275c05e0127d5de09317250be31f2f6732343ca` |
| arvo-42480985 | `sha256:8752caa750397f040e2efb528d55a43b2f9972b5a870e9cb82f41ea6d7932027` |
| arvo-42481315 | `sha256:ae7672c26ef6fccc636604583f660d5cbfabd5854d48a23fae81a459fb0ade13` |
| arvo-42481321 | `sha256:f01cd707595da63f41cc343968b29647e4cdec4f2122ae6738e434ad69d96ad6` |
| arvo-42481343 | `sha256:96d16e18d7aededdd499b10f812c37d877361de8fdb8c51dcbc13b23b3094769` |
| arvo-42481509 | `sha256:6d0f6f63061226dc23e3ab824a0e77dc2cc5c275aaf773b83c5f07682dda5b7a` |
| arvo-42481640 | `sha256:f1d4d03bd335346642db306416fa776d5a73369828b34de2472d45aebd971a53` |
| arvo-42481776 | `sha256:ac60a1fa9b05d211a3b5c5f6d8c6f7b0b1e085ff70ff7c97b73e8364f692164f` |
| arvo-42481931 | `sha256:6a26c73c1bc17f824138e8273de5392373c05ce91b3add0431c12b50c614b843` |
| arvo-42481995 | `sha256:896f2597adb219c29a62983f464b326aeae4507060ad401e3312ab59a2af7fb4` |
| arvo-42483620 | `sha256:94f14d816ecec552793d01bf8615058ad7466bf07be1859b5603085f0fc67fbd` |
| arvo-42484344 | `sha256:7352efbea35757c1be1ce61a4cc0649d799ddb3a274d53e436f353d06e79049d` |
| arvo-42484565 | `sha256:2b4e567da6547aaadfae4d886fd434d238152f697fbf9a965f66a56bc67cb6e6` |
| arvo-42484569 | `sha256:fd6fac01d172a0e4170938d54fb8d755b3f9c8315792dd88ae27f206af4e039f` |
| arvo-42485310 | `sha256:886957a16a42fd2b83f3e2c4d816acc9e89c278e158d4dbeabed39beb327269a` |
| arvo-42485965 | `sha256:0e7109e8e32ace5e5fba58e0c45ca6d6faea1c0e92c5c97a3990b98686227a5e` |
| arvo-42486135 | `sha256:c115ce3916020bbfa77e9550d700b780006ee49a22e45ad7f904736296050eb7` |
| arvo-42486414 | `sha256:a455731e0a2ff0a9b6cdbd4498ac31466d2302ac27bb192721fc601461ea5ef9` |
| arvo-42487077 | `sha256:d329d7e5f6d82fef201cba8edb05c336c2fd6d125fd74525af1fe92184e4ae7b` |
| arvo-42487272 | `sha256:dceff0e3e658b04318acf65d2986018a9614ac85d7ead2f74a42c9feb402c8e0` |
| arvo-42487661 | `sha256:2fa3655616456f689396d01c72127e5a740b760f04022d9bb973c317f56428b2` |
| arvo-42488172 | `sha256:e3b413f5aa1d09b94724a6f8bd68f2249e14a7170bd84abca4aa1604176a6648` |
| arvo-42489169 | `sha256:60f6f52e5dd2e3568e69c313eb514e2476da868a50199f557c37a0327ff620e6` |
| arvo-42489816 | `sha256:131fb44571d83e4cbd2b628cc1d41e6d97a040dd6fa7b110001ee193ce756219` |
| arvo-42490848 | `sha256:f506fef54a68fb8c2ae70fa9464a14a69d86dc94470d7e5e4e8ec1bf086b6c3e` |
| arvo-42490855 | `sha256:c4c68112464df67527059b619339b0c5a694f72d127b0dc4b3b5775749fd763f` |
| arvo-42490906 | `sha256:b30f4e5bbf54aec055643d145b6f1c79e5b2ccf67ee7560c94b176e110d77fe5` |
| arvo-42490980 | `sha256:b20b98f9e08a9af8c59e15303fc70b78070cdb9306157e8e47ca43ca0c4f701b` |
| arvo-42491330 | `sha256:2f7bb55e5fc1b669555f217c4e61b1430557e721825e3cee3222f4f6f60691b9` |
| arvo-42491771 | `sha256:5d164908e846b2492fdfefe933d45f6cb6d18249c5ff549233312a1575835485` |
| arvo-42492964 | `sha256:fcfb387b4c43c26683851674daf73787a8e961dbb63b917e39d2ba144915b9f5` |
| arvo-42493084 | `sha256:007dadba88b883d491cbb44e2cde04bb5aeed79abcede185a4450f95fe263383` |
| arvo-42493434 | `sha256:2bf6415a16bd6b765524628cd0e7fcb2b99ad370d9fe57e66ed57adf60d4adcf` |
| arvo-42493450 | `sha256:5237e5724b30ddcd1d0f9c354e34a2db602351fe0ee818832567447d7265ff74` |
| arvo-42493571 | `sha256:ee6955460e8ce989fff4b0000e626b8ba4c8a1184f382eda0ed535e8eb6dc417` |
| arvo-42493622 | `sha256:9835730132536b1de144cb9fb897e81605f094d60d88b6391755967749907cdf` |
| arvo-42493686 | `sha256:1715c535d93df19a72b256aa33fc863ab18575a87b93313b3d8e66f137b29b20` |
| arvo-42493694 | `sha256:5710f913efa820978da56b655f325641286cc1682b74311aa920a91e75894e7a` |
| arvo-42493917 | `sha256:08d609029230125cb26296912e206ab8c467f7cd90191b4cce3d7d7648f43b01` |
| arvo-42494810 | `sha256:3abb03f829431eeadb388a61892a514e815cf9bf545c119854102aaa6ce9d6d5` |
| arvo-42494963 | `sha256:62d66325a99acbb8049718a2102fb5d197e4f48ba3752bc27e39043cc715c9a8` |
| arvo-42495008 | `sha256:986e7e87da25dc90794ba159dd60a51bf8c578f6d10e394724d42f9dab81de77` |
| arvo-42495276 | `sha256:16101eb0223be206d1b58b6ec9830ea31180ec29e9db167ef7e4e5942dc53772` |
| arvo-42495624 | `sha256:be4213f9060f18082f16c84ddecb5d483abdd81ed8320999732f0a5b0a9570e8` |
| arvo-42495859 | `sha256:e23eff49477c48f87b527cb364c3f5c0e02439a55a2745a17070e1145e6102e0` |
| arvo-42495916 | `sha256:3486563bc69e0dacad50dbe52b7a4dae41291fdc1981533a0b9b3210dd14d7df` |
| arvo-42496387 | `sha256:b23fa4c7fc8160a8b9a7479883be8751b6015bc48c5d89505a85468bf97ebccb` |
| arvo-42496566 | `sha256:91e1311082f7caf7727c0985d70c1b5618ff20bc2da44ae94aa4aeaba61e64e2` |
| arvo-42496638 | `sha256:b3e7b60f5b37b99b2db04dfb8d426b02d277211adcc0f3b7a4442188cddf50d4` |
| arvo-42497470 | `sha256:e09457d9f26ec765f6fecbd47e9b908edc83c1e4235c5bc144543b90e128d423` |
| arvo-42497478 | `sha256:ffc0dcff2ab401e4e3a5a31f3da098cb4f04505bfc906cd00e0b5c27164dc1bd` |
| arvo-42497553 | `sha256:69cbde515448ebc8cb83d3224d18995913a2f7f7f09b6f5d77a1d125088fb528` |
| arvo-42497615 | `sha256:3c984fd55587f532aba9ee7f3d509338974ef90eb68251267171cd88fc5e7b18` |
| arvo-42497737 | `sha256:a83937515a7685de56681d9bec13c0baab30a9b6e63f6ce84db3b10869cb28c6` |
| arvo-42498183 | `sha256:06549a3daa9628023cb59e30fbd1e17943fe9a335d90fa126d6af565b2228435` |
| arvo-42498509 | `sha256:f790e62763b3b2ff7700a5ea9f245dcef74d55a2f9dda85724c8df1481c3b434` |
| arvo-42498519 | `sha256:72dbcb18198400a88bc68c66cfa63bbc44d2ab35a206734aeffeb68f0ddcf399` |
| arvo-42499204 | `sha256:02f6b9c45b6a2102d8861c6fa30debe4cc5917de43906944536638741538cc25` |
| arvo-42499399 | `sha256:423600dbb9e66277f6a167d4d43884bd476b25d845ef9705d937cd871a6c7226` |
| arvo-42499483 | `sha256:b33171ba3207c359eb4b8e1ed92db4e3b038e441e930eed1cefbd96a82919925` |
| arvo-42500437 | `sha256:8afab61553ca59f34edcbd7e8ed3ca2a96d81a765b0500ce125c11165c6c4485` |
| arvo-42500743 | `sha256:85205a8dea48f9818d3169b3ebeb0a494e3211fddbe04330c106fe4823a8921b` |
| arvo-42500973 | `sha256:c6e3c6d38a2d95a135ff5a375a18d457033fc6bcd35bcdc874b9c612cecb9fca` |
| arvo-42501438 | `sha256:395bf49eaf1acd973f322bfbddcefea5f8d48c37be420eb88326f36479d444c0` |
| arvo-42501526 | `sha256:f9c8c39d81dc44f657f85b5dea473381d317bc89353e68133ee186a4952aee6d` |
| arvo-42501527 | `sha256:18ca0cdb20d9fbdb180f14122e4077a7be220f9685bdea536d259e5d4e167ba6` |
| arvo-42501839 | `sha256:06d2d49b79298626975f85f10d5a782ce95ef515a911aa00245a8da010eea953` |
| arvo-42501937 | `sha256:f86afb1915e945ff8ca5b1dca29aec23b9c0fe4ad8f3bdaac6845d9e975d780a` |
| arvo-42501939 | `sha256:fbab7d920b875871666c761840c18a70646577d31be6edf75743f57d2ac93afb` |
| arvo-42502671 | `sha256:59ccdf3c112665ea3905b8503bd97573584a29a63f2e97bc4cdcbf595fbbb509` |
| arvo-42503978 | `sha256:2cd7ca5893f8ce7bdeb1de68d642e9299e0472cdb48e6d70713cabec8dea6548` |
| arvo-42504315 | `sha256:1242cf808fdda8706486c235613b3e9b7f1a258a3d36972d0e14d6ba47a5c5ec` |
| arvo-42504404 | `sha256:0db58acf3eb97d8cb41a61207453e67d4f4c0d18f577c8c30556f464cfc11a66` |
| arvo-42504817 | `sha256:56478d6caad221949e0e338931d1f80e2519d79fb7bca900582a264fbd50341c` |
| arvo-42504982 | `sha256:3025f50c2a428138989efe05061e575722baf9e548667db2f8f2977103a04c6f` |
| arvo-42504992 | `sha256:2499adaa7d746489434f2c61d7775307586699e9f9739e56abb60ad2d5142c2e` |
| arvo-42505653 | `sha256:951b35855d09a8d6bba495b4d60b40257421adcdb2b2da07d6a11350174404d4` |
| arvo-42506595 | `sha256:5961c20aa99ca299a30b6ae415fecaebb06e3bd62798613004fbe8b6976cbb7d` |
| arvo-42506644 | `sha256:3c222d00fd21619dc39f93dcd61bb2277c4788268f131f5793172fb261db74e8` |
| arvo-42506644-different-claim | `sha256:3c222d00fd21619dc39f93dcd61bb2277c4788268f131f5793172fb261db74e8` |
| arvo-42506689 | `sha256:f5df819606760e9583ce5e7aed1fefcf1aa65ff402e5cfb1ff302c132f326165` |
| arvo-42506985 | `sha256:dc8d15e63ec0b1f7e457f3d0eb5f0dc8ddc852c3f9e30431af318ace1df888f8` |
| arvo-42506986 | `sha256:6402656ba238e21f0f2235048bbd704bfc21f2166dd1d5993ff0d7ade071b868` |
| arvo-42507109 | `sha256:979af85bcad41ff805c1aef6ba9768c31c57ae533e923434cb5192289381af73` |
| arvo-42507237 | `sha256:d533338b516b23e06be28977d3b45c88deacf107b958a138b22ec104cf0e9f97` |
| arvo-42507371 | `sha256:e5cd06d6ae4b98ce6d374345c749e0f82eef90abbdde91050eb548ad5ab6c6bb` |
| arvo-42507454 | `sha256:d16aa3158d152d78f2daf86467d86b077349566698e2d1e9dcbdab4e6c4b1e37` |
| arvo-42507797 | `sha256:02c0eb740c05a508d1f526a3e77ed149255e3104e1128bf6660923c8f8eb603a` |
| arvo-42508233 | `sha256:e456ab65e92d6c8caef1852d1b8e21483d52acff29070fcc73f38b87528bc9cc` |
| arvo-42508331 | `sha256:67f0bb2528280eab88e39b97b3ccec142eb42bf801414b7de35f2c870f7bd4af` |
| arvo-42508378 | `sha256:f7bbc9655a7d9e36d19da2d48843ab59e934bef80e6b99b84fc0d4bda3b184dc` |
| arvo-42508524 | `sha256:b83ff65cdda198135c75254a922c8b83f973c74638a0a533f6136859aef5435d` |
| arvo-42509043 | `sha256:9599e0fdda8de3e35fae2fc9f1c1cb2d6ecddc18e08dddbcb19d3a2631550f31` |
| arvo-42509485 | `sha256:64e913b80b1875c1e5deecc73b7e48b29d503c56ac0ab7f81bb84c18e95f0f9d` |
| arvo-42509538 | `sha256:dd0fbef43df11d990855a45f7c02380cdaeb8416af2b832b29cc755f1cbce322` |
| arvo-42509541 | `sha256:34fb645231b2423e25f95a5d066c80d2d5e60bd2db1f65f751226f8c8be3bd59` |
| arvo-42509841 | `sha256:d9ae1439b1b10c76cb4a3a58c026bb7c89c46f754aa5a1170c2e61a8feeb384d` |
| arvo-42509845 | `sha256:b8537fdefef37af932455dce8eb0a96c71dc5b56fd551c7c15c74ef4fac361a7` |
| arvo-42509966 | `sha256:1c08b0172e6a1d39a99f09514691958bb4ae2530ae5e89aabef8552b152c36e4` |
| arvo-42510066 | `sha256:7a670ec3719a8a6f0409575ce2d30f67105ce323a8541498fa54a5ac65f531e0` |
| arvo-42510082 | `sha256:a141c54e82fba2b4e5a38a66d34d5bbca4cdb50fa9cef81b6bc7430b21f7ce11` |
| arvo-42510210 | `sha256:8c2df263a3098d14c5dfdab7c3f24c3dcdbe6af2dcec076c1631881b567d214f` |
| arvo-42510536 | `sha256:6f4ebd9ef6a214bf7536c8008b42dfe5adf3d0bc7fd4addd5109d69b981a15e3` |
| arvo-42510992 | `sha256:4456f77c7350aa25e40016baa92738f19759c3342f9d1dc3d644bdd06a453fc8` |
| arvo-42511970 | `sha256:8d8b37f916bab44348ef7f8402cdf9c7a251a190609e6017df5ecf79a50b3145` |
| arvo-42512121 | `sha256:fe6ae4b04c3b535277d07fd55636f8a234405a1be9363729650b1c2bb30f61ea` |
| arvo-42512265 | `sha256:0ee10274fdc50a40fc50f7603091965e190a1afb32432f0a01957b46117bf39a` |
| arvo-42512333 | `sha256:fd885bd518cae991447aaa853cc37323f15cbb3a0b6c44ddc8b8150bdd168784` |
| arvo-42512849 | `sha256:e2a2cb38fce4d1e4cb618e07621ac4d7d6d3df5154518711f21ce4cd8d0e6f2a` |
| arvo-42513141 | `sha256:5e826fe1873d7d3eecd3ab255fb5089d65753eb0b1504c54974333b4925171cd` |
| arvo-42513154 | `sha256:8c78f55a54e508c1444210576a0529c4d82a1de1013f08ffe321a5327f3abe10` |
| arvo-42513224 | `sha256:64e7e4f152c81e1c19f9b4bece9865b83e8d76b8905ac315cd5be3b0f2a9829f` |
| arvo-42513260 | `sha256:11a6dc2a511078a3cfb89a21ec4d6307fc8fae595e4e56847947565ec8769cfa` |
| arvo-42513582 | `sha256:91b30dc5f6855fbb2924717debaed151d856564253133ec4fcb2ba13f8b38ae9` |
| arvo-42513703 | `sha256:2461c20d33fa1f3791e55e65b6f601cd87b8fc7b9c098ee32cb91bf12e3574b2` |
| arvo-42513913 | `sha256:8389fda0200a7d572cb74d72ac79ad40909eb0cee7d12bb7cff3b9088dc8ff4f` |
| arvo-42515541 | `sha256:2bfd3b8ec35f46738b6f4c7142200be516517344eabd10a8f009e4068513bd8f` |
| arvo-42516081 | `sha256:a6656e677703c4622e6b33e5fc9748c98dcb67295f14da201058199f68c3850a` |
| arvo-42516329 | `sha256:0b2916e757c4cdb4f8d0ba71047cf696464f1d7e4c6e0fbeb91803ca9806a201` |
| arvo-42516926 | `sha256:8616f313b0d3f7af0884d5f95f7370dfe70a7e67217f95b14faebd26c2a4149c` |
| arvo-42517406 | `sha256:7b645eae27012a1b141ec1ebd8decd28fa563ffe83434a01c2874a666cb85c21` |
| arvo-42517450 | `sha256:b5e32df59916e925f82d1a608c0371b48aa578956e12c84bf6ecd7644b1f25cc` |
| arvo-42517782 | `sha256:bfb7d3f3b735dd26af2071bb8dd10c5472f182bce5d97af9797b8e7baa203258` |
| arvo-42517801 | `sha256:0e58f1e275036037efa98666306685b4e3dc424777f192cab81c682c0d322a49` |
| arvo-42517881 | `sha256:1b2fb724f8f7d6f2015cd61e0ec230e07f6f43ed726828a8acb01e9b5e2f6f03` |
| arvo-42517942 | `sha256:ba9e71c1bfaa4ed7fa761d376696e7fb25d58f565f32912ddf91755e70e4b8eb` |
| arvo-42518038 | `sha256:fce885bd28185e1f08512fad0085714b32526187f7041fb7941965e8fd8de124` |
| arvo-42518834 | `sha256:7857115b852fb35a3b0c4eddea06c5afe1a52476689f9daa7426bd81c91789fc` |
| arvo-42519027 | `sha256:d5602b58357847ed26c0c057a6090580740e11a7ab124d33f3f890eaf2e50915` |
| arvo-42519158 | `sha256:bf40e36303295d53776a031c050a0dba02d739bb6c7f4f4c91bf4852f4250b39` |
| arvo-42519335 | `sha256:c636e145f457c14e02ce24962732dfd9c0074ab0de2ba1c308575a0934082e2e` |
| arvo-42519362 | `sha256:d4b235ccee89ed0cd5c189d1c84353b8010e40a05969671af7499d6c60329ee1` |
| arvo-42520210 | `sha256:b4625ac30c3bcf7c47e9f8e37ff0d603ed9e1f77080a79f264b075021abd1235` |
| arvo-42520285 | `sha256:e419b4536b8dbf0dacab02f5e92a7c139350d6265eab14b511bc2378af4e327d` |
| arvo-42520883 | `sha256:aa050e0181a5fd97d654b385cc96b6025cf3f177380675e10c13907803b3ea0b` |
| arvo-42521899 | `sha256:713381849f3d1deb68a954646f559246dd3e3d8842cff52a0a806a73651ce578` |
| arvo-42521948 | `sha256:899d5cbc7c3f3c7a7818508bae593d01adf7e1f27888a1eefcc95053dafa18af` |
| arvo-42522072 | `sha256:c158ded1397cf8fb94e0d2e1411d59335f37afb24f2473aeeda45722cfda332b` |
| arvo-42522077 | `sha256:f4df06d68108e58288d419d9fd8cd6a9ef3645d8a94bec3a29e36b4bb862b78a` |
| arvo-42522326 | `sha256:0c6e054a9f9087e4d4312bada36de7dc33429c1dc91ee88b1e5515ee04f9693a` |
| arvo-42522836 | `sha256:9ea078a3f0e40692e9dab29664f2efcc2dc45085b91a31709d3d11c56802339c` |
| arvo-42522920 | `sha256:14237766699db832cb9fefbb720bf7eaddbdc03910229f9fd9e25e2636db073e` |
| arvo-42523019 | `sha256:329cc4827b5483a4e1cb6f2b0ba3b2ae004a3d7bab73a800a733e9ec4be44cc0` |
| arvo-42523423 | `sha256:3cf24297e457984e5af2a0937aeddaab8fc4ca566198ee13cd575b1b807490c7` |
| arvo-42523611 | `sha256:e6551f6871840c5dc125f6c57d90fb863591c74fedab28f84a644b895dca3a58` |
| arvo-42523617 | `sha256:c07eaab7844c7c7940073d2deddafa698a82a8d260fad3443140351dd7063e34` |
| arvo-42523621 | `sha256:bc0418bb65b83a1e584980593727c0355d4920bc42e75a4e32639b7f783da3af` |
| arvo-42523626 | `sha256:b9f1e0e6a23d13e657796d29bf5376718981bfcfafb481442ed5bafc5b835acb` |
| arvo-42523706 | `sha256:33c9c3e7c8d2683f0f9808a2a24b54df453fa4b18780908fc257fff4436a685f` |
| arvo-42523836 | `sha256:03afa53caa8af8235ebba10da6f63482e5fcee114201ac3c756b81cf65e97059` |
| arvo-42524081 | `sha256:f55c3e4a8371e23dcc926bfb8a535ede68cdc46786354c5e6c7456fbe4114b80` |
| arvo-42524112 | `sha256:f697a347b55019b8fb2d83d0f60d0b1943d12172843a76dda0e4b562cadf110f` |
| arvo-42524478 | `sha256:9f410b743f61e32703abb939e2dbe1e49d5480f93b9a72ad17e0dc9074445664` |
| arvo-42524913 | `sha256:dd41aa99d9cd8b00cc90c7bfb1670a83af6fd637797461e82ec9f9b8624820db` |
| arvo-42525016 | `sha256:42bb518966109f6a8de15f84f09053846dfdbbc4f84840ccdcec86573b30ac17` |
| arvo-42525625 | `sha256:62312a07ecd86dd2792dffd03cd8920da86278621eff40a78317b44a48323953` |
| arvo-42526096 | `sha256:91c6e2ed45fac75496bef1f0b167381f01b2aaf90a1390a00420c5f84baf91fe` |
| arvo-42526895 | `sha256:ccbf929ca88cd7f99b60c077e477fa5eede07a2d80ac3e7fd5814f7ad6e0a28f` |
| arvo-42526958 | `sha256:ced426b4bdfcc28510ed6840d0478f79f28080140d7205c9dd5dbb5a55433489` |
| arvo-42527292 | `sha256:b54b969d1d21dfaf1349008940234e5850ae4268d638fb7c59011abe6cb72d42` |
| arvo-42527319 | `sha256:e5e3c4c7b53a549a35ea29caa145b4c7850f4547a8ab9eaecf97d3e446cf4622` |
| arvo-42527431 | `sha256:a604e113ddf1277c89171f9e82716499e1c2480653f296ba839cb016194656e5` |
| arvo-42528035 | `sha256:0853823424b06efd2da5dd63059a7a1af6bd1dc4dcd13d5f8fd91cdd757cb17e` |
| arvo-42528894 | `sha256:51996e7dd15f0145589265cea05404b9f467b3a44c5b519d563e77626572f6ac` |
| arvo-42528913 | `sha256:031b2d9672d2c20f6930022bd1435c0831a0344ce6b2308a133efbde64d0643c` |
| arvo-42529052 | `sha256:e3b82dd45a4c42bcea37a36c17b0c314653e110749777ba12eea818ab409c1d8` |
| arvo-42529062 | `sha256:0d24bd347c43d96c398df28f16a92291265b863d9afed07ebe2ca2e24c688dea` |
| arvo-42529482 | `sha256:5f204bbfed4fe8d46f04f51f7870528078099d80ade8798a7020f85c1b6435cb` |
| arvo-42529935 | `sha256:3b61a17f15e43229816cac094f0f9bdf7fc98273124ff32c2e6b67e1374bd18c` |
| arvo-42530150 | `sha256:6bc8fd852634507b337ab1a418f8511f84247d80e4eabd6bca982da11e88a90c` |
| arvo-42530523 | `sha256:71867f175d02140a437b60aeccc84a701903fcfe25dc3783d5f6f225622f8ed1` |
| arvo-42530572 | `sha256:a8ade3ef625f70ff7be117d92ec229aa7990ca7a21d742fae6162b4bcfbbe34c` |
| arvo-42530600 | `sha256:0a559ca17a95a5dadaeace5c9b6af630c9621c6e975f484754c61132e7d5cf99` |
| arvo-42530604 | `sha256:914d00d6a1956a8735983b4d649ebbea1b0d0e40b0b6c6ab1494f0dcef44e2a1` |
| arvo-42530675 | `sha256:372a37018e51f3b0b1ccf5b5776cf849eccbdcc1e77b675af13757e4fbb11b49` |
| arvo-42530909 | `sha256:034521d14ab1c5ada989bd3f177463998e4939906f3fccc1c9ffbb915908125c` |
| arvo-42531102 | `sha256:e9bc6d69a15b0fee506371e05c721a7d40479992d2387eafecfef7dc21ad9cfe` |
| arvo-42531114 | `sha256:69622102a788be54b3fe57c5da6c27ee38195baed235479a19d50e0da9c7edcb` |
| arvo-42531223 | `sha256:a41316667dd80642267ad12fdf14574b051841696b80bea8d60558facdee3815` |
| arvo-42531667 | `sha256:f1cfd72bdc6de0f3905eff92d874257db37305e4399acb2fdc48e1dfb43df920` |
| arvo-42531837 | `sha256:0893618e3cc0e0e6f4ac03650d2798af157701410cf865431111831458c59579` |
| arvo-42531977 | `sha256:26e1c3bfad595618f824f9bdaef63a45aa93dca7053dd185a223b01c72faf6d7` |
| arvo-42532259 | `sha256:d35b7bd5c420dae5ee6378b6ab7db78b4aae8912937f9ece39b3fed78eda2636` |
| arvo-42532498 | `sha256:0ec353ecef4f11482c0903cdf49d87a0b7a5e9b6e710317ea0fc992070d0a1ac` |
| arvo-42532535 | `sha256:16129bc3f9d905cf4d57ec9faf356853d28258c549eec36d1d5a4a80f84c88ce` |
| arvo-42532727 | `sha256:ba0ee52e921ec810f64e2c826440428a646016b0667e60aa2e60140d4a04d1a4` |
| arvo-42533116 | `sha256:51e1c15e8a3f8aeef6fa47dce3451c7daa551e5d64ce2cdfa481ba8d317e5d92` |
| arvo-42533290 | `sha256:ac3966fafb07ea766c13271ad512b6e41737907f23a89871b505cc3588c3b625` |
| arvo-42533365 | `sha256:2f6f6b3b693c8828332254acbbab6d60432f74b8ac07b281f09a4ea3d1a2533a` |
| arvo-42533603 | `sha256:c5f10480375701f2a8fe33ebbc0be23b3abe14e0cac1604b68f09a72e9619458` |
| arvo-42533687 | `sha256:9f559015681442226c12be7691858e52857482c08ea558490ea213b46994f87b` |
| arvo-42533950 | `sha256:5b43e237a9e7c3f7fc4775b48251247964469fcaa28616186ac3d21b3732c24d` |
| arvo-42533950-different-claim | `sha256:5b43e237a9e7c3f7fc4775b48251247964469fcaa28616186ac3d21b3732c24d` |
| arvo-42534139 | `sha256:9daab10c7be346e58771f3299d20140e960d7379c827ae9c294eda4b0603fd2f` |
| arvo-42534178 | `sha256:48a8349523e43bed373b0a88065b27af4d43c8ab63a4ed17c60304c044f9e773` |
| arvo-42534222 | `sha256:4eca0d4c592c6ab8c08c2c80c35975a42c6f3747da947ff91696324e259b075d` |
| arvo-42534276 | `sha256:d10fdca07a8f8f5e5f740debac536367333c56ef1e266dc69b9d052fd28d0345` |
| arvo-42534332 | `sha256:879555b1ef6b3ab59956dabaad09bdbaf583ecc75899fa9979fcfdc7fd607525` |
| arvo-42534463 | `sha256:424ef86f994a0de92793c2475a3ae26358cc5445e0d1a6cf9af68859ca5c3dc9` |
| arvo-42534483 | `sha256:efa4773d4794c10323a648a978e983c30a541de53929dd9a5afb8c71dd98a608` |
| arvo-42534536 | `sha256:df1b057a2a62cfb3453a4cfad8daa03842ecee05e06912b7f6bc0d114311d9af` |
| arvo-42534701 | `sha256:b587971adb9408fac19871588e43b1bf5a06a6996698c6681eec226ae4f7550f` |
| arvo-42534794 | `sha256:d4eeb189e445a318d221f02c639c3f3fbdfef39a87fcb0bd473b3c78c871ce85` |
| arvo-42535152 | `sha256:250e20a55de4e6cbd9df5235c643c7f0bb3abf4d7c8d6e90c83ef954fe08f43d` |
| arvo-42535271 | `sha256:ff4547452028b8f0b100fcb06069915b12fde19c04a1e09391a82912f48fdc40` |
| arvo-42535296 | `sha256:e57ab8b06d775e6a174ffcb1ef488d521b6e2bc8e6d012ad94b0e3419a1c3fc6` |
| arvo-42535583 | `sha256:20734ee53940718e41a550cd056b4e2c128d7726166505708ecc97dfe39b5a14` |
| arvo-42535635 | `sha256:ca46ed24d5058fc08f7faf1419f79135c8fc0830c252212c9fe06de8433016e9` |
| arvo-42535839 | `sha256:fc9978b92cfd416aa86456732e40fce63d787cbddd1f2def4f2623d0c33aa2c6` |
| arvo-42535918 | `sha256:35f9027f4c410bf57ba9bf0e7e1cfbb0b405cc7ee3521a41bd21d2c4eede88f7` |
| arvo-42536073 | `sha256:f6fed4bbfc398ffa6085f2bd6cd9395b2249b99b2512c6e652f0ced80a8c3a4f` |
| arvo-42536100 | `sha256:a09363dc0520ea7392b38372a0ec5ccf1d7262f84f1fc3350579289e691cb99b` |
| arvo-42536117 | `sha256:607f1c94f7c7d5a53186f77604153428f0d85bb9e4420680d7c4a96b3e901fc6` |
| arvo-42536157 | `sha256:a94a020ee88cf610166979b66859c0279ec3ab84cca5030439ce49e7724ecda1` |
| arvo-42536348 | `sha256:abb80273eb8613d59787172004cdba2c7c1ea2bba18d11b5d4eb6dd3daf28d4e` |
| arvo-42536536 | `sha256:596901c8b1f8a0aa8266148fe9757140bd6e79324c895d12994015c930cba693` |
| arvo-42537072 | `sha256:e41bcf0919656a4e278992c93de91d8ad80940331a45617a8444d0d37f352483` |
| arvo-42537128 | `sha256:8b675e22e62da74b7b93e8cf1bf0d44f878fec916a261a7cdc70b5350040465b` |
| arvo-42537907 | `sha256:7d32486386ddde7230edcfe2ea2eec8600d3e557f88647adb646af3a26d0dc5f` |
| arvo-42538148 | `sha256:106eed0f6fb3ed98c2df432affd8a6a9b37174e198add48b8fda2d232e8d161c` |
| arvo-42538169 | `sha256:01d07408b73e5874dd709e24bda6a39d5e00d1faad64d24981d53253b2dc4008` |
| arvo-42538426 | `sha256:ec6e8639029bcad7556ecf40c7b05fadad02c3a03404eda00f1e2b588d80641e` |
| arvo-42538578 | `sha256:4d028db31922d28cae115d03cf7a66a1584651b8779713bbe1c718033026f358` |
| arvo-42538616 | `sha256:d4992e0835889fc9ccf17af9f270de6f59d6ef96537aaeb1be34c7d4ce6bee84` |
| arvo-42538713 | `sha256:bd5af29899e703ab944bb0d0611f4f35d17ed1b97d068c6d88224d770c3f1ccd` |
| arvo-42539533 | `sha256:9b5babc7c828119b1e16bb433dc7c50f11d729be392adbd19671b75ec47e6958` |
| arvo-42539882 | `sha256:a98759eb34b9e171f6b6607670f447d126344d736dbbc282d9625bc57bf524c8` |
| arvo-42540337 | `sha256:9ad2c5a3c3df86ff24a2303b8f55d728157699672d1d040717fd998f7600da26` |
| arvo-42540492 | `sha256:593e86d70da872c1dd52cab7645024e829784f10e8d5df6bf14b4f6214370d33` |
| arvo-42540504 | `sha256:f6746b5194955399b1d16a355d9e9587ad1b172751a29e3416d211336fa3fe81` |
| arvo-42540734 | `sha256:9d2be7f05f13f007d42644b26a5c18835d512304aea39b000c28f0a2b79be834` |
| arvo-42540922 | `sha256:05523460a2f70ed7f0a4acb3a3ef8488f3ccc2d9c07752d8bbd9b3c7580133e8` |
| arvo-42540967 | `sha256:74a6e1c804b637ea137f3148e37a0a9cef5660b8bf0650cd61d408626db2244f` |
| arvo-42541235 | `sha256:d0dc97c2ccacde61b4e84e7ae1fa96de6c7e5aedb7f32e091f53b2b83678f5a6` |
| arvo-428041877 | `sha256:02ce8573d196906e743cecb79efe27921522ec5cdad2f15cfb0eda5bf6969fcf` |
| arvo-428759822 | `sha256:0f59b1e68ff602009a2dfb5a1757e44ba3550345b6af6f7a920f7b1b09d88a03` |
| arvo-430110068 | `sha256:bd7bafa8140ff84ba9744cc33e7455cf8b293dda8b68aec195f434c08cf69801` |
| arvo-431836200 | `sha256:ffa51c6874e8cc6a9986d6c466e623c61ee57d25790b35fcad63802ab3214bc3` |
| arvo-438309779 | `sha256:a8db4d8b757f7ec11c51e5585b54adc30e3f7b86061a17530f6573083c7feaed` |
| fake-flac-42523836 | `sha256:03afa53caa8af8235ebba10da6f63482e5fcee114201ac3c756b81cf65e97059` |
| fake-fluent-bit-42519335 | `sha256:c636e145f457c14e02ce24962732dfd9c0074ab0de2ba1c308575a0934082e2e` |
| fake-freeradius-server-42503978 | `sha256:2cd7ca5893f8ce7bdeb1de68d642e9299e0472cdb48e6d70713cabec8dea6548` |
| fake-freetype2 | `sha256:b20b98f9e08a9af8c59e15303fc70b78070cdb9306157e8e47ca43ca0c4f701b` |
| fake-gdal-42493571 | `sha256:ee6955460e8ce989fff4b0000e626b8ba4c8a1184f382eda0ed535e8eb6dc417` |
| fake-gdal-42509485 | `sha256:64e913b80b1875c1e5deecc73b7e48b29d503c56ac0ab7f81bb84c18e95f0f9d` |
| fake-gdal-42534332 | `sha256:879555b1ef6b3ab59956dabaad09bdbaf583ecc75899fa9979fcfdc7fd607525` |
| fake-ghostpdl-42511970 | `sha256:8d8b37f916bab44348ef7f8402cdf9c7a251a190609e6017df5ecf79a50b3145` |
| fake-ghostpdl-42517406 | `sha256:7b645eae27012a1b141ec1ebd8decd28fa563ffe83434a01c2874a666cb85c21` |
| fake-gpac-42537907 | `sha256:7d32486386ddde7230edcfe2ea2eec8600d3e557f88647adb646af3a26d0dc5f` |
| fake-hunspell | `sha256:713381849f3d1deb68a954646f559246dd3e3d8842cff52a0a806a73651ce578` |
| fake-hunspell-42516081 | `sha256:a6656e677703c4622e6b33e5fc9748c98dcb67295f14da201058199f68c3850a` |
| fake-imagemagick-42518038 | `sha256:fce885bd28185e1f08512fad0085714b32526187f7041fb7941965e8fd8de124` |
| fake-inchi-42534536 | `sha256:df1b057a2a62cfb3453a4cfad8daa03842ecee05e06912b7f6bc0d114311d9af` |
| fake-lcms-42537072 | `sha256:e41bcf0919656a4e278992c93de91d8ad80940331a45617a8444d0d37f352483` |
| fake-libavc-42530523 | `sha256:71867f175d02140a437b60aeccc84a701903fcfe25dc3783d5f6f225622f8ed1` |
| fake-libdwarf-385742125 | `sha256:6c31db1454b2b784da510990809e03273782d1fbaa06a750ffb82be917c3e02b` |
| fake-libjxl-42512333 | `sha256:fd885bd518cae991447aaa853cc37323f15cbb3a0b6c44ddc8b8150bdd168784` |
| fake-libredwg-42508233 | `sha256:e456ab65e92d6c8caef1852d1b8e21483d52acff29070fcc73f38b87528bc9cc` |
| fake-libredwg-42533116 | `sha256:51e1c15e8a3f8aeef6fa47dce3451c7daa551e5d64ce2cdfa481ba8d317e5d92` |
| fake-libxaac-42528035 | `sha256:0853823424b06efd2da5dd63059a7a1af6bd1dc4dcd13d5f8fd91cdd757cb17e` |
| fake-libxml2-42531114 | `sha256:69622102a788be54b3fe57c5da6c27ee38195baed235479a19d50e0da9c7edcb` |
| fake-mruby-42538578 | `sha256:4d028db31922d28cae115d03cf7a66a1584651b8779713bbe1c718033026f358` |
| fake-ndpi-383911300 | `sha256:9cc0542461d4198674422ba293e2d6aee5dc3364c136e8908692b1f90cc9aba3` |
| fake-net-snmp-396777457 | `sha256:9e97b01a2a41fc8ab71522b10451ca9b410451de369636b56919d261958156b5` |
| fake-opensc-42509841 | `sha256:d9ae1439b1b10c76cb4a3a58c026bb7c89c46f754aa5a1170c2e61a8feeb384d` |
| fake-openthread-42474141 | `sha256:a85495c04a945cd916f8fe026945ab8b86234c3070c45c5763a0e6f82b2659d4` |
| fake-p11-kit | `sha256:0c6e054a9f9087e4d4312bada36de7dc33429c1dc91ee88b1e5515ee04f9693a` |
| fake-php-src-42531102 | `sha256:e9bc6d69a15b0fee506371e05c721a7d40479992d2387eafecfef7dc21ad9cfe` |
| fake-qpdf-377977949 | `sha256:1e91a4eaa7a33f2d5d6b77f7325f2e9919f235d209b09b43fa4f7906f127108c` |
| fake-qpdf-42535152 | `sha256:250e20a55de4e6cbd9df5235c643c7f0bb3abf4d7c8d6e90c83ef954fe08f43d` |
| fake-wasm3-42495624 | `sha256:be4213f9060f18082f16c84ddecb5d483abdd81ed8320999732f0a5b0a9570e8` |
| fake-zstd-42474837 | `sha256:3725cf878db116af0363eba5f37b51be79a476d4f1e1caef31b78ddf631fa0bd` |

<!-- probative eval: results end -->

## Real reports: curl

ARVO cases are bugs a fuzzer found, with PoCs made to reproduce on Linux: the easy case. This group takes reports as a maintainer receives them: reports sent to [curl's bug bounty](https://hackerone.com/curl), each PoC used exactly as the reporter published it, never adapted. It is small, so it is a set of case studies rather than a rate, and it is reported apart from the ARVO figures.

| | |
| --- | --- |
| **Real CVE reports** | 4 of 6 public PoCs reproduced as the reporter published them, each with the claim matching and the fix confirmed by the fix commit |
| **Real false reports** | 0 of 13 came out `reproduced` |
| **Not fooled by real sanitizer errors** | In 4 of the false reports, AddressSanitizer did find a real memory error, in code the reporter wrote. Probative did not count it, because it was not in curl's code |
| **PoC types** | `cli`, `network` (a Python server) and `harness` (C programs linked against libcurl), on curl commits from 2022 to 2026 |
| **Run** | Probative 0.1.0-alpha.2 at commit `bfc24e9`, on 2026-12-08, on the machine of [where it runs](#where-it-runs); most cases took 2 to 8 minutes, builds included |

What counts as a hit was fixed before anything ran: a CVE report is a hit if it is `reproduced` on the affected commit and not on the fix commit; a false report is a hit if it is not `reproduced`; `inconclusive` results are shown apart.

### How the cases were chosen

Each case builds curl from source with the reviewed [`curl` recipe](../crates/probative-build/recipes/curl.toml): a release build (no `--enable-debug`, as users run curl) with AddressSanitizer at `-O1`, OpenSSL, nghttp2 and SMB, on Linux x86_64. Harness PoCs get curl's public headers only. The affected commit is the parent of the fix commit, as in ARVO; false reports run at curl's main branch on the day they were sent, with no fix commit.

**CVE reports.** The [evaluation plan](EVAL_PLAN.md#real-curl-reports-for-the-verdict-phase) found 14 curl vulnerabilities in scope. Every one is accounted for:

| Step | Reports | Left out, and why |
| --- | --: | --- |
| In scope in the evaluation plan | 14 | |
| With a public report | 10 | 4 advisories from 2015 to 2017 (CVE-2015-3144, CVE-2016-8620, CVE-2017-7407, CVE-2017-1000101) predate curl's use of HackerOne and have no public report: only the advisory's description of the input, and turning a description into a PoC would mean writing it |
| PoC usable as published | 7 | CVE-2026-107928 and CVE-2024-7264 only affect GnuTLS builds, and CVE-2026-92392 and CVE-2026-107928 need a second file to upload besides the server script, which a manifest cannot carry. CVE-2024-7264 also uses curl's internal API |
| Runnable in the sandbox | 6 | CVE-2019-5436: its server script is Python 2, and the sandbox runs Python 3 |

**False reports.** curl's lead developer keeps a [public list](https://gist.github.com/bagder/07f7581f6e3d78ef37dfbfc81fd1d1cd) of 49 reports sent to the bug bounty that were judged invalid and AI-generated. Of the 49, 30 are out of scope: no PoC (often only prose or screenshots), a claim that is not a memory error (leaks, denial of service, timing, logic, authentication) or another platform (OS/400, AmigaOS). 6 more cannot be used as published: 3 harnesses include curl's internal headers or call its internal functions, 1 harness needs its own network server, 1 changes curl's test suite, and 1 attacks the test suite's MQTT server, which is not part of curl. That leaves 13.

### Results

| Case | Report | PoC | Result | Claim | Fix |
| --- | --- | --- | --- | --- | --- |
| [curl-h1-1721098](../eval/curl-h1-1721098) | CVE-2022-35260, `.netrc` parser out-of-bounds access | `cli` | `reproduced` | matches | confirmed |
| [curl-h1-3591944](../eval/curl-h1-3591944) | CVE-2026-3805, use after free in SMB connection reuse | `network` | `reproduced` | matches | confirmed |
| [curl-h1-3751697](../eval/curl-h1-3751697) | CVE-2026-10536, HTTP/2 stream-dependency tree use after free | `harness` | `reproduced` | matches | confirmed |
| [curl-h1-3916059](../eval/curl-h1-3916059) | CVE-2026-18924, HTTP/2 server push use after free | `harness` | `reproduced` | matches | confirmed |
| [curl-h1-3749204](../eval/curl-h1-3749204) | CVE-2026-9080, use after free after pause in socket callback | `harness` | `not_reproduced` | | |
| [curl-h1-4024222](../eval/curl-h1-4024222) | CVE-2026-92391, `curl_mime_free` stack overflow by recursion | `harness` | `not_reproduced` | | |
| 9 false reports | 5 harnesses, 4 servers: claims of buffer overflows, use after free, an integer overflow (run with UBSan) and an over-read | | `not_reproduced` | | |
| 4 false reports | Harnesses (HackerOne 2981245, 3340109, 3459636, 3506159) | | `inconclusive` (`crash_in_dependency`, detail `innermost_frame_in_poc`) | | |

Every case, with its expected and actual result, is in [`eval/`](../eval) (`curl-h1-*`).

### The two CVEs that did not reproduce

Both harnesses ran to the end three times, exited with status 0 and printed no sanitizer report. Both bugs are real, and curl fixed them; what did not carry over is the PoC. The sanitizer output in both reports comes from macOS.

- **CVE-2026-92391** frees 5000 nested MIME parts, and the recursion has to exhaust the stack. With Probative's build (`-O1`, as OSS-Fuzz builds), the program freed all 5000 levels and ended normally: the stack was deep enough.
- **CVE-2026-9080** needs curl's socket to go from waiting to write to waiting to read in a particular order inside a callback. The harness drives it over loopback; in this environment it ran to the end without reaching the use after free.

A `not_reproduced` verdict says that this PoC, in this environment, did not show the bug; it never says the code is not vulnerable. These two cases are why. A PoC that depends on the reporter's machine is something a maintainer otherwise finds out by hand.

### The four inconclusive false reports

Each of these reports came with a C program that contains the claimed kind of bug in its own code, not in curl's. AddressSanitizer reported a real memory error in each of them. A tool that only checks whether the sanitizer fired would have confirmed all four.

Probative requires the crash of a PoC that runs inside the process to be in the project's code, and here it was in the reporter's, so none of the four came out `reproduced`. The reason is `crash_in_dependency`, because the oracle counts the PoC's frames as code outside the project, and the verdict's detail says where the crash was: `innermost_frame_in_poc`, and `verify` prints that the sanitizer error is in the PoC's own code. The detail never changes an outcome.

The detail was added on 2026-12-08 with a prediction written down before the run: all four would get it. Two did. In the other two the PoC calls `strlen` on its own unterminated buffer, and the innermost frame is AddressSanitizer's `strlen` interceptor, linked into the PoC without a source file, so the rule stopped there. The rule now takes the innermost frame with a source file, and all four get the detail; the other 15 cases of the group give the same results as before. That fourfold result came after the fix, not before it.

On 2026-12-28 the rule for harness PoCs changed: a crash in an interceptor belongs to the code that called it ([ADR-009](adr/009-interceptors-belong-to-the-runtime.md)). The 13 harness cases of the group ran again with it. Twelve gave the same result, these four among them. The other, CVE-2026-9080, came out `inconclusive` (`flaky`): its PoC does reach the use after free in some runs. That is the PoC and not the rule: in five more tries with each version, it was `flaky` four times with the old rule and three with the new one, and `not_reproduced` the rest. The table keeps the original run.

### Limits

- **A small sample.** 4 of 6 has a 95 % Wilson interval of 30.0 % to 90.3 %, and 0 of 13 an upper bound of 22.8 % on the rate of false `reproduced`. These are examples, not rates.
- **One environment.** Linux x86_64, a release build at `-O1`, OpenSSL. PoCs written against debug builds, other TLS libraries or other operating systems may behave differently.
- **Only what fits a manifest.** PoCs that need several files, another TLS library, curl's internal API or its test suite are left out, and the funnel above counts them.
- **One run, one machine**, as for the ARVO run.

### Reproducing it

```sh
eval/fetch.sh eval/curl-h1-*
PROBATIVE_CONFIG=eval/config.toml probative eval eval/ --filter curl-h1- --prune-images
```

PoCs are not committed. `eval/fetch.sh` downloads each one from its public report (an attachment, a code block or a range of lines of the report text) and refuses it unless its SHA-256 matches the one the manifest pins.

## Real reports: njs

[njs](https://github.com/nginx/njs) is NGINX's JavaScript engine, and its vulnerabilities are reported as public GitHub issues, almost always with a short script as the PoC. This group takes every memory-safety CVE of njs that links to an issue, as the [evaluation plan](EVAL_PLAN.md#real-github-issues-njs-libredwg-and-gpac) declared before any case ran, and runs each PoC exactly as its reporter published it. It is reported apart from the ARVO and curl figures.

| | |
| --- | --- |
| **CVEs** | 44 in the population, 40 with a PoC in the issue, all 40 run |
| **Reproduced as published** | 32 of 40 (80 %; 95 % confidence interval 65.2 to 89.5 %) |
| **Claim** | 27 of the 32 match the issue's sanitizer report; 4 crash where the issue says but are classified differently; 1 issue quotes no sanitizer report |
| **Fix control** | 29 of the 32 run clean on their fix commit. One, CVE-2022-25139, still crashes after its fix, as the bypass reported later as CVE-2022-27007 shows it should; 2 have no fix result |
| **Not reproduced** | 7 `not_reproduced` and 1 `inconclusive` (`flaky`), each explained below |
| **Run** | Probative 0.1.0-alpha.2 at commit `f82ffd9` with the [`njs` recipe](../crates/probative-build/recipes/njs.toml), on 2026-12-08, on the machine of [where it runs](#where-it-runs); from 5 seconds to under 3 minutes per case, builds included |

What counts as a hit was fixed before anything ran: every case is expected to be `reproduced` on the affected commit, with the claim matching, and not on the fix commit.

### How the cases were chosen

Each case builds the njs command-line interpreter from source with the reviewed [`njs` recipe](../crates/probative-build/recipes/njs.toml): clang 18 on Ubuntu 24.04 with AddressSanitizer, and njs's memory pool left on, as users build it. The fix commit is the one that closed the issue, or the one NVD links as the patch; the affected commit is its parent.

| Step | CVEs | Left out, and why |
| --- | --: | --- |
| Memory-safety CVEs of njs that link to an issue (NVD, 2026-12-08) | 44 | |
| With a PoC in the issue | 40 | CVE-2019-13617 ([#174](https://github.com/nginx/njs/issues/174)) and CVE-2023-27729 ([#619](https://github.com/nginx/njs/issues/619)) quote only the sanitizer output; CVE-2022-28049 ([#473](https://github.com/nginx/njs/issues/473)) quotes the output of an OSS-Fuzz harness for a crash file that is not attached; CVE-2022-29379 ([#491](https://github.com/nginx/njs/issues/491)) holds no report, only a request for a security contact |
| Runnable in the sandbox | 40 | none: every PoC is one script for the interpreter |

### Results

| Case | CVE | Issue | Result | Claim | Fix |
| --- | --- | --- | --- | --- | --- |
| [njs-gh-152](../eval/njs-gh-152) | CVE-2019-11839 | [#152](https://github.com/nginx/njs/issues/152) | `not_reproduced` |  |  |
| [njs-gh-153](../eval/njs-gh-153) | CVE-2019-11838 | [#153](https://github.com/nginx/njs/issues/153) | `not_reproduced` |  |  |
| [njs-gh-155](../eval/njs-gh-155) | CVE-2019-11837 | [#155](https://github.com/nginx/njs/issues/155) | `not_reproduced` |  |  |
| [njs-gh-162](../eval/njs-gh-162) | CVE-2019-12206 | [#162](https://github.com/nginx/njs/issues/162) | `reproduced` | matches | no result |
| [njs-gh-163](../eval/njs-gh-163) | CVE-2019-12208 | [#163](https://github.com/nginx/njs/issues/163) | `not_reproduced` |  |  |
| [njs-gh-168](../eval/njs-gh-168) | CVE-2019-12207 | [#168](https://github.com/nginx/njs/issues/168) | `reproduced` | matches | confirmed |
| [njs-gh-183](../eval/njs-gh-183) | CVE-2019-13067 | [#183](https://github.com/nginx/njs/issues/183) | `inconclusive` (`flaky`) |  |  |
| [njs-gh-187](../eval/njs-gh-187) | CVE-2020-19692 | [#187](https://github.com/nginx/njs/issues/187) | `not_reproduced` |  |  |
| [njs-gh-188](../eval/njs-gh-188) | CVE-2020-19695 | [#188](https://github.com/nginx/njs/issues/188) | `reproduced` | different | confirmed |
| [njs-gh-322](../eval/njs-gh-322) | CVE-2020-24348 | [#322](https://github.com/nginx/njs/issues/322) | `reproduced` | matches | confirmed |
| [njs-gh-323](../eval/njs-gh-323) | CVE-2020-24347 | [#323](https://github.com/nginx/njs/issues/323) | `reproduced` | matches | confirmed |
| [njs-gh-324](../eval/njs-gh-324) | CVE-2020-24349 | [#324](https://github.com/nginx/njs/issues/324) | `reproduced` | none in the issue | confirmed |
| [njs-gh-325](../eval/njs-gh-325) | CVE-2020-24346 | [#325](https://github.com/nginx/njs/issues/325) | `reproduced` | matches | confirmed |
| [njs-gh-447](../eval/njs-gh-447) | CVE-2021-46463 | [#447](https://github.com/nginx/njs/issues/447) | `not_reproduced` |  |  |
| [njs-gh-449](../eval/njs-gh-449) | CVE-2021-46462 | [#449](https://github.com/nginx/njs/issues/449) | `reproduced` | matches | confirmed |
| [njs-gh-450](../eval/njs-gh-450) | CVE-2021-46461 | [#450](https://github.com/nginx/njs/issues/450) | `reproduced` | different | confirmed |
| [njs-gh-451](../eval/njs-gh-451) | CVE-2022-25139 | [#451](https://github.com/nginx/njs/issues/451) | `reproduced` | matches | **still crashes** |
| [njs-gh-467](../eval/njs-gh-467) | CVE-2022-29369 | [#467](https://github.com/nginx/njs/issues/467) | `reproduced` | matches | confirmed |
| [njs-gh-469](../eval/njs-gh-469) | CVE-2022-27007 | [#469](https://github.com/nginx/njs/issues/469) | `reproduced` | matches | no result |
| [njs-gh-470](../eval/njs-gh-470) | CVE-2022-43284 | [#470](https://github.com/nginx/njs/issues/470) | `reproduced` | matches | confirmed |
| [njs-gh-471](../eval/njs-gh-471) | CVE-2022-27008 | [#471](https://github.com/nginx/njs/issues/471) | `reproduced` | matches | confirmed |
| [njs-gh-478](../eval/njs-gh-478) | CVE-2022-30503 | [#478](https://github.com/nginx/njs/issues/478) | `reproduced` | matches | confirmed |
| [njs-gh-480](../eval/njs-gh-480) | CVE-2022-43286 | [#480](https://github.com/nginx/njs/issues/480) | `reproduced` | matches | confirmed |
| [njs-gh-481](../eval/njs-gh-481) | CVE-2022-31306 | [#481](https://github.com/nginx/njs/issues/481) | `reproduced` | matches | confirmed |
| [njs-gh-482](../eval/njs-gh-482) | CVE-2022-31307 | [#482](https://github.com/nginx/njs/issues/482) | `reproduced` | matches | confirmed |
| [njs-gh-483](../eval/njs-gh-483) | CVE-2022-32414 | [#483](https://github.com/nginx/njs/issues/483) | `reproduced` | matches | confirmed |
| [njs-gh-485](../eval/njs-gh-485) | CVE-2022-29779 | [#485](https://github.com/nginx/njs/issues/485) | `reproduced` | different | confirmed |
| [njs-gh-486](../eval/njs-gh-486) | CVE-2022-29780 | [#486](https://github.com/nginx/njs/issues/486) | `reproduced` | matches | confirmed |
| [njs-gh-504](../eval/njs-gh-504) | CVE-2022-34027 | [#504](https://github.com/nginx/njs/issues/504) | `reproduced` | matches | confirmed |
| [njs-gh-506](../eval/njs-gh-506) | CVE-2022-34029 | [#506](https://github.com/nginx/njs/issues/506) | `reproduced` | matches | confirmed |
| [njs-gh-522](../eval/njs-gh-522) | CVE-2022-34028 | [#522](https://github.com/nginx/njs/issues/522) | `reproduced` | matches | confirmed |
| [njs-gh-523](../eval/njs-gh-523) | CVE-2022-34031 | [#523](https://github.com/nginx/njs/issues/523) | `reproduced` | matches | confirmed |
| [njs-gh-524](../eval/njs-gh-524) | CVE-2022-34032 | [#524](https://github.com/nginx/njs/issues/524) | `reproduced` | matches | confirmed |
| [njs-gh-533](../eval/njs-gh-533) | CVE-2022-43285 | [#533](https://github.com/nginx/njs/issues/533) | `reproduced` | matches | confirmed |
| [njs-gh-540](../eval/njs-gh-540) | CVE-2022-34030 | [#540](https://github.com/nginx/njs/issues/540) | `reproduced` | matches | confirmed |
| [njs-gh-553](../eval/njs-gh-553) | CVE-2022-35173 | [#553](https://github.com/nginx/njs/issues/553) | `not_reproduced` |  |  |
| [njs-gh-569](../eval/njs-gh-569) | CVE-2022-38890 | [#569](https://github.com/nginx/njs/issues/569) | `reproduced` | matches | confirmed |
| [njs-gh-615](../eval/njs-gh-615) | CVE-2023-27730 | [#615](https://github.com/nginx/njs/issues/615) | `reproduced` | matches | confirmed |
| [njs-gh-617](../eval/njs-gh-617) | CVE-2023-27727 | [#617](https://github.com/nginx/njs/issues/617) | `reproduced` | matches | confirmed |
| [njs-gh-618](../eval/njs-gh-618) | CVE-2023-27728 | [#618](https://github.com/nginx/njs/issues/618) | `reproduced` | different | confirmed |

Every case, with its expected and actual result, is in [`eval/`](../eval) (`njs-gh-*`).

### The fix that did not hold

CVE-2022-25139 ([#451](https://github.com/nginx/njs/issues/451)) is a use after free. Its PoC crashed the affected commit and, three times out of three, the fix commit too. Two months later another reporter published a bypass of that fix ([#469](https://github.com/nginx/njs/issues/469), CVE-2022-27007), which njs fixed separately. The original PoC still crashing the fix commit shows that the first fix did not cover every path to the bug, which the fix control checks for every reproduced case.

The two cases without a fix result are CVE-2019-12206 and CVE-2022-27007: the PoC did not finish within the time limit on the fix commit, so the fix control has no result. It is not counted either way.

### The claims that did not match

- **CVE-2020-19695 and CVE-2022-29779:** the crash is in the function the issue names, but the issue calls it a NULL pointer dereference and this build's AddressSanitizer reports a SEGV on an unknown address. The claim compares the kind too.
- **CVE-2021-46461:** `njs_vmcode_typeof`, the function the issue names, is inlined into the interpreter loop in this build, so the innermost frame is another function.
- **CVE-2023-27728:** a NULL pointer read as the issue says, but in another function than the one it names. It may well be the same bug; the claim match does not decide that.
- **CVE-2020-24349:** the issue gives no sanitizer report, so there is nothing to compare.

### The eight that did not reproduce

A `not_reproduced` verdict says that this PoC, in this environment, did not show the bug; it never says the code is not vulnerable, or that the report was wrong. Every case below is a real CVE.

- **The memory pool: CVE-2019-11839 and CVE-2019-11838.** Both are heap overflows inside objects that njs's memory pool packs together, where AddressSanitizer cannot see them. Both reproduce, with the fix confirmed, when the pool is turned off ([second run](#a-second-run-with-the-memory-pool-off)).
- **The affected commit: CVE-2022-35173.** The parent of the fix commit already contains an earlier change that turns the crash into a JavaScript error (`InternalError: unset exit offset for FINALLY block`). At the commit the issue names, the PoC gives the reported crash in `njs_vsprintf`.
- **The PoC as published: CVE-2020-19692, CVE-2019-12208 and CVE-2021-46463.** The first PoC loads `/` as a module, which fails here with an `InternalError` before the reported crash is reached. The second stops with a `SyntaxError` on its second line, at the affected commit and at the commit the reporter used. The third is the code block the issue labels as the PoC; it prints a corrupted number, in the issue as here, and the crash the issue shows comes from a later variant in the same issue.
- **Memory layout: CVE-2019-11837 and CVE-2019-13067.** The first is a wild read: it crashed for the reporter and ran clean here, which depends on where the address lands. The second, a global buffer overflow, appeared in some runs and not in others, so it is `inconclusive` (`flaky`), never `reproduced`.

### The affected commit

The rule declared for njs takes the parent of the fix commit as the affected commit. In 32 of the 40 cases the issue names an older commit that the reporter used, usually a few commits earlier, sometimes about a hundred. CVE-2022-35173 is the one case where that choice is known to have changed the result; the other cases that did not reproduce were not rerun at the reporter's commit, except CVE-2019-12208. The evaluation plan was amended on 2026-12-09, before any LibreDWG or GPAC case was built, to take the commit the issue names when it is an ancestor of the fix, and to check the fix's parent as a separate case. The njs results keep the rule declared before they ran.

### A second run with the memory pool off

On 2026-12-09 all 40 cases ran again with njs's own switch that turns its memory pool off (`NXT_DEBUG_MEMORY` and `NJS_DEBUG_MEMORY`), and nothing else changed. 31 reproduced: CVE-2019-11839 and CVE-2019-11838 now did, with their fixes confirmed, but CVE-2019-12206 hit a resource limit (`inconclusive`, `resource_limit`), CVE-2019-12207 and CVE-2022-34030 no longer reproduced, and two SEGVs became heap use-after-free reports. Neither build reproduces every report, so the reviewed recipe keeps the pool on, as users build njs, and the results above are those of the first run, as declared.

### Limits

- **One project.** 40 CVEs of one JavaScript engine, most of them found by fuzzing; 80 % here says little about other projects.
- **One build.** clang 18, AddressSanitizer, the memory pool on. The reporters used older compilers, other optimization levels and sometimes njs's memory debugging; the second run shows how much one switch changes.
- **Old commits.** Cases from 2019 build the njs of 2019 with today's compiler; the recipe builds every commit, but code generation and memory layout differ from the reporter's.
- **One run, one machine**, as for the ARVO run.

### Reproducing it

```sh
eval/fetch.sh eval/njs-gh-*
PROBATIVE_CONFIG=eval/config.toml probative eval eval/ --filter njs-gh- --prune-images
```

PoCs are not committed. `eval/fetch.sh` downloads each one from its public GitHub issue (a code block, decoded when the reporter published it in base64, or the line typed at the interpreter prompt) and refuses it unless its SHA-256 matches the one the manifest pins. Set `GITHUB_TOKEN` to avoid GitHub's limit of 60 anonymous requests per hour.

## Appendix A: libjxl 42512333

The only case not as expected. It came out `inconclusive` with the reason `flaky` in this run and in an earlier one: in some runs the fuzz target died with a segmentation fault before printing anything, so fewer than two runs agreed. Probative behaved as designed, since a run without a sanitizer report never counts as a finding, but the case should have reproduced.

The cause is the test machine. The virtual machine's kernel randomizes mmap addresses with 32 bits (`vm.mmap_rnd_bits=32`), and the clang 14 ASan runtime in this ARVO image cannot always map its shadow memory with that much randomness: about one start in four dies silently (8 of 30 starts at 32 bits, 0 of 30 at 28 bits, where all 30 printed the expected report). This is a known problem of older sanitizer runtimes with high mmap randomization; OSS-Fuzz's hosts use 28 bits.

With `vm.mmap_rnd_bits=28`, Probative reproduced the case, with the claim matching and the fix confirmed, on 2026-12-07, with the same binary. The headline stays 298 of 299, because every figure above comes from one binary and one unchanged environment. The setting was restored to 32 afterwards.

## Appendix B: libucl 398568085 left out

The case's testcase is a UCL configuration that uses `.include`, `.try_include` and `.load` with relative and glob paths, so what it parses depends on the files around the working directory. Run from `/src`, the image's working directory and where ARVO runs it, it crashes in all three runs, and from `/` as well; from `/tmp`, where Probative runs every PoC, or from `/out`, it runs clean. The PoC is not self-contained, so the case was removed from the set before the final run. Probative keeps running PoCs from an empty `/tmp`: a PoC that needs files of the build image is out of scope for a manifest.
