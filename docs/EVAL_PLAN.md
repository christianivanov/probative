# Evaluation plan

This document does two things. It names the concrete [ARVO](https://github.com/n132/arvo) cases used to evaluate the Reproduce phase, and it estimates how much of the real memory-safety reports that maintainers receive Probative would be able to handle. The estimate is a decision point: if more than half of the sample falls outside the scope, the plan must propose how to widen it before the Reproduce phase starts.

**Status:** data collected on 2026-11-29; group 5 selected on 2026-12-03 and 2026-12-04. The classification was done by hand by one person, and every number in the scope estimate is an estimate with its sample and its biases stated, not a measurement. Measured results are in the [benchmark](BENCHMARK.md).

**Contents:** [ARVO cases](#arvo-cases-for-the-reproduce-phase) · [Scope estimate](#real-world-scope-estimate) · [Proposal](#proposal-to-widen-the-scope) · [Full sample](#appendix-a-full-sample) · [Image digests](#appendix-b-image-digests)

## ARVO cases for the Reproduce phase

### Source and license

- **Dataset:** `arvo.db` from [ARVO-Meta release v3.0.0](https://github.com/n132/ARVO-Meta/releases/tag/v3.0.0), with 6,138 reproduced vulnerabilities. ARVO's code and metadata are under the BSD 2-Clause license.
- **PoCs:** each PoC is an OSS-Fuzz testcase shipped inside ARVO's Docker images. Neither ARVO repository states a license for the testcases themselves, so **no ARVO PoC is committed to this repository**. `eval/fetch.sh` will pull the pinned images and copy the PoCs out of them.
- **Images:** `n132/arvo:<id>-vul` and `n132/arvo:<id>-fix`, pinned by the digests in [appendix B](#appendix-b-image-digests).

### How the cases were chosen

From the 6,138 cases, only those that the first version of the oracle can judge were kept:

- built with ASan or UBSan (MSan is out of scope) and libFuzzer;
- not flagged by ARVO as a bug in a submodule;
- at least three project frames in the crash stack, and the top frame inside the project's own tree, so that the oracle classifies it as `Project` and not as `Dependency`.

Among those, the plan takes one case per project, stratified by bug kind, and prefers small images (most are under 1.1 GB compressed) because the cases must run on a laptop. **The language is taken from the file of the top frame** (`.c` against `.cc`, `.cpp` or `.cxx`), not from ARVO's `language` column, which copies the OSS-Fuzz project label and calls most C projects `c++`.

### Group 1: historical positives (20 cases, 6 in C++)

Expected result: `reproduced`, with the claim taken from ARVO's crash output (`claim_match = "matches"`).

| ARVO ID | Project | Language | Sanitizer | Bug kind (ARVO) | Fuzz target | Top project frame |
| --- | --- | --- | --- | --- | --- | --- |
| 42527292 | libredwg | C | ASan | Heap-buffer-overflow READ 1 | `llvmfuzz` | `bit_TV_to_utf8_codepage` (`bits.c`) |
| 42496638 | readstat | C | ASan | Heap-buffer-overflow READ 1 | `fuzz_format_sav` | `readstat_convert` (`readstat_convert.c`) |
| 42490980 | freetype2 | C | ASan | Heap-buffer-overflow WRITE 8 | `ftfuzzer` | `cff_parser_run` (`cffparse.c`) |
| 42534463 | lcms | C | ASan | Heap-buffer-overflow WRITE 8 | `cmsIT8_load_fuzzer` | `SetDataFormat` (`cmscgats.c`) |
| 42539533 | curl | C | ASan | Heap-buffer-overflow WRITE 1 | `curl_fuzzer` | `strcpy_url` (`transfer.c`) |
| 42533950 | libxml2 | C | ASan | Heap-use-after-free READ 8 | `api` | `xmlCopyPropInternal` (`tree.c`) |
| 42506644 | open62541 | C | ASan | Heap-use-after-free READ | `fuzz_binary_decode` | `UA_Array_copy` (`ua_types.c`) |
| 42509845 | fluent-bit | C | ASan | Heap-double-free | `flb-it-fuzz-config_random_fuzzer_OSSFUZZ` | `read_config` (`flb_cf_fluentbit.c`) |
| 42513582 | opensc | C | ASan | Stack-buffer-overflow READ 1 | `fuzz_card` | `sc_asn1_read_tag` (`asn1.c`) |
| 42522326 | p11-kit | C | ASan | Global-buffer-overflow READ 8 | `rpc_fuzzer` | `base_C_MessageEncryptInit` (`virtual.c`) |
| 42536157 | lwan | C | ASan | SEGV on unknown address | `request_fuzzer` | `key_value_compare` (`lwan-request.c`) |
| 42520883 | mosquitto | C | ASan | Invalid-free | `broker_fuzz_test_config` | `mosquitto__free` (`memory_mosq.c`) |
| 42533687 | htslib | C | ASan | Null-dereference READ | `hts_open_fuzzer` | `bgzf_open_ref` (`cram_io.c`) |
| 42484569 | tpm2 | C | UBSan | Index-out-of-bounds | `tpm2_execute_command_fuzzer` | `MemoryRemoveTrailingZeros` (`MemoryLib.c`) |
| 42535635 | libultrahdr | C++ | ASan | Heap-buffer-overflow READ 1 | `ultrahdr_dec_fuzzer` | `ultrahdr::getYuv420Pixel` (`gainmapmath.cpp`) |
| 387626404 | oatpp | C++ | ASan | Heap-buffer-overflow WRITE 1 | `fuzz_mapper` | `oatpp::json::Utils::escapeUtf8Char` (`Utils.cpp`) |
| 42521899 | hunspell | C++ | ASan | Heap-use-after-free READ 2 | `affdicfuzzer` | `HashMgr::add_word` (`hashmgr.cxx`) |
| 42536536 | qpdf | C++ | ASan | Stack-buffer-overflow READ 1 | `future_qpdf_fuzzer` | `QPDF::read_xrefEntry` (`QPDF.cc`) |
| 42495276 | skcms | C++ | UBSan | Index-out-of-bounds | `iccprofile_atf` | `read_mft_common` (`skcms.cc`) |
| 42483620 | wabt | C++ | ASan | SEGV on unknown address | `wasm2wat_fuzzer` | `BinaryReaderIR::OnFunctionSymbol` (`binary-reader-ir.cc`) |

The bug kind in this table is ARVO's label, not always the name ASan prints. For 42520883 (mosquitto), ARVO says "Invalid-free", but ASan reports `attempting to call malloc_usable_size() for pointer which is not owned` (`bad-malloc_usable_size`), which Probative records as `other`; the claim for that case must use `other`, or the match will be `different`. Five of these cases (42522326, 42520883, 42521899, 42533687 and 42490980) already run end to end in the sandbox, as a Docker test that has to be enabled explicitly (`PROBATIVE_ARVO=1`).

Stack overflows, signed integer overflows, shifts and divisions by zero are missing from this group because ARVO has no cases of those kinds: its UBSan cases are index-out-of-bounds, bad casts and unknown reads or writes. Synthetic fixtures cover those kinds in the oracle's unit tests, and the real reports in the [scope estimate](#real-world-scope-estimate) include stack overflows and a division by zero.

### Group 2: positives built with the OSS-Fuzz recipe (3 cases)

Recent cases, rebuilt from source with the `oss_fuzz` recipe instead of ARVO's prebuilt image. The PoC still comes from the ARVO image, and the vulnerable commit from the image's source map, which is documented when the ARVO recipe is implemented. Expected result: `reproduced`.

| ARVO ID | Project | Language | Bug kind (ARVO) | Fuzz target | Top project frame |
| --- | --- | --- | --- | --- | --- |
| 435781342 | libxml2 | C | Heap-use-after-free READ 8 | `reader` | `xmlIsID` (`valid.c`) |
| 437060549 | libdwarf | C | Heap-buffer-overflow READ 4 | `fuzz_globals` | `_dwarf_memcpy_noswap_bytes` (`dwarf_memcpy_swap.c`) |
| 402476456 | curl | C | Heap-buffer-overflow READ | `curl_fuzzer_http` | `cr_buf_read` (`sendf.c`) |

### Group 3: negatives with the fix (5 cases)

The same PoC against the `-fix` image. Expected result: `not_reproduced`.

| ARVO ID | Project | Language |
| --- | --- | --- |
| 42539533 | curl | C |
| 42533950 | libxml2 | C |
| 42490980 | freetype2 | C |
| 42536536 | qpdf | C++ |
| 42521899 | hunspell | C++ |

ARVO locates fixes automatically and reports 89.4 % accuracy for the located patches ([paper](https://github.com/n132/ARVO-Meta/blob/main/2026155803.pdf)). If a `-fix` image still reproduces, the patch is checked by hand before the case counts as a Probative error.

### Group 4: a different claim (2 cases)

The manifest claims a function that is real and plausible but is not where the fault happens: the function that freed the memory, taken from ASan's `freed by` stack. A reporter who confuses the free site with the use site makes exactly this mistake. Expected result: `reproduced` with `claim_match = "different"`.

| ARVO ID | Project | Claimed function | Actual top project frames |
| --- | --- | --- | --- |
| 42533950 | libxml2 | `xmlFreeNs` | `xmlCopyPropInternal`, `xmlCopyProp`, `xmlCopyPropList` |
| 42506644 | open62541 | `deleteMembers_noInit` | `UA_Array_copy`, `copy_noInit`, `UA_copy` |

The remaining groups of the Reproduce phase (plausible false reports and adversarial cases) are synthetic and are built with the sandbox tests, not taken from ARVO.

### Group 5: wide sample (277 cases)

Added in December 2026 to bring the benchmark to 299 real cases, from the same `arvo.db`. The rules are those of [how the cases were chosen](#how-the-cases-were-chosen), sharpened by what the first batch showed:

- **The claim comes from the first report in ARVO's crash output**, not from its `crash_type` label, which disagrees with the output in some cases: libraw 399138502 is labeled heap-use-after-free but reports a heap-buffer-overflow, and rnp 42485965 prints a UBSan out-of-bounds index before the ASan report. Kind and access come from that report; function and file from the top frame of its stack. A first report of an unsigned integer overflow is skipped, as OSS-Fuzz silences it.
- **The top frame is in the project's own code**: under `/src/<project>/`, and not in a vendored directory inside it (`third_party`, `vendor`, `deps`, `contrib`, `external`, `subprojects` and similar, or a versioned copy such as `ghostscript-9.50`), with at least three project frames in the stack.
- **Spread over projects and bug kinds**: projects without a case first, then the rarest bug kinds first, with up to four cases per project, each of a different bug kind.
- **The language is taken from the file of the top frame**, as in group 1.
- **Repository and commits are read from the images**, from the git checkout in each image's `/src/<project>`, in containers that are never started: the affected commit from the `-vul` image and the fix commit from the `-fix` image. `arvo.db` has a `fix_commit` column, but it is the patch ARVO located, which differed from the `-fix` image's commit in 6 of the 7 cases checked and is sometimes a list of commits. Repositories that the images clone over `git://` are listed with their https equivalent; gnupg was left out because no https mirror was found. Probative's reviewed table of ARVO images records the repository and both commits, and `verify` refuses a manifest that claims anything else.

Expected result: `reproduced`, with the claim `matches` and `fixed_by_commit = true`. Groups 1 and 4 now have fix commits too, so every real case of the benchmark is also a negative case with its fix; that replaces the five cases of group 3.

**Plausible false reports.** Thirty more join the three of the first sample, one for each of thirty cases of this group, spread round robin over bug kinds: the case's real claim (kind, access, function and file) with a short, harmless text input. Expected result: `not_reproduced`.

**Left out, with a proven cause.** libucl 398568085 was selected and then removed before the final run. Its testcase uses UCL's `.include`, `.try_include` and `.load` with relative and glob paths, so it reads other files of the image, and it only crashes when run from the image's working directory (`/src`), not from Probative's empty `/tmp`. Its digests stay in [appendix B](#appendix-b-image-digests).

**Run conditions.** Twenty-two cases of the set are 32-bit (i386) builds. They must run natively, as on OSS-Fuzz's hosts: under the `qemu-i386` emulation that Colima registers, util-linux 42520285 does not crash. The [benchmark](BENCHMARK.md#where-it-runs) lists the settings of the run.

The cases are in [`eval/`](../eval) (`group = "wide"` in `expected.toml`), one directory per case, with the ARVO id, project and language in its notes.

### Disk and download

The 28 images of groups 1 to 4 add up to about 23 GB compressed, and the largest is 1.6 GB. Group 5 adds the images of 277 more cases. Cases run one at a time and `--prune-images` deletes each case's images when it finishes, so the disk only has to hold one case at a time; `eval/run.sh` does the same one ARVO case at a time, and resumes where it stopped.

## Real-world scope estimate

### Question

Which share of real memory-safety reports against C and C++ projects could Probative take as they are, with the PoC types it plans to support: fuzzer inputs and CLI invocations in the Reproduce phase, harnesses and network PoCs in the Verdict phase?

### Sample (130 reports)

| Project | Language | Source | Selection | Reports |
| --- | --- | --- | --- | --- |
| curl | C | [`vuln.json`](https://curl.se/docs/vuln.json), with linked HackerOne reports | Every advisory with a memory-related CWE: 91 of 239. Eleven are left out because they are not memory bugs at all (resource exhaustion and endless loops, CWE-770 and CWE-835; one command injection; one TLS option race). | 80 |
| Exiv2 | C++ | [GitHub security advisories](https://github.com/Exiv2/exiv2/security/advisories) and the PoCs in its `test/data` | The 25 most recent memory-related advisories (37 advisories in total) | 25 |
| ImageMagick | C | [GitHub security advisories](https://github.com/ImageMagick/ImageMagick/security/advisories) | 25 memory-related advisories, taken systematically (one every nine by publication date) from the 226 memory-related advisories among 313 | 25 |

Exiv2 and ImageMagick are both built by OSS-Fuzz.

### How each report was classified

- **In:** a public, runnable PoC (a file, a command line, code, or the exact input written in the advisory) of a supported type, for a bug that ASan or UBSan detect, on Linux x86_64.
- **Doubtful:** a PoC exists, but it is not clear that Probative could run it as it is: the trigger or the server is described but not supplied, more than one network peer is needed, the bug is a race, the PoC needs `LD_PRELOAD` or several gigabytes of traffic, or the PoC's availability was not checked.
- **Out**, with one reason: the bug kind (leaks, uninitialized reads, file descriptors, memory exhaustion), no public PoC, the platform (32-bit, Windows, macOS), the internet or an external service, the language, or other (the PoC edits the source, needs inputs over 2 GB or an allocation failure).

The **range** goes from the "in" share alone to "in" plus "doubtful".

### Results

| Project | Reports | In | Doubtful | Out | In scope |
| --- | --- | --- | --- | --- | --- |
| curl | 80 | 14 | 18 | 48 | 18–40 % |
| Exiv2 | 25 | 18 | 4 | 3 | 72–88 % |
| ImageMagick | 25 | 2 | 0 | 23 | 8 % |
| **Total** | **130** | **34** | **22** | **74** | **26–43 %** |

**Between 57 % and 74 % of the sample falls outside the scope**, counting network PoCs as inside. That is more than half, so this plan includes a [proposal](#proposal-to-widen-the-scope).

Why reports fall out:

| Reason | Reports | Detail |
| --- | --- | --- |
| No public PoC | 46 | 31 in curl (26 of them from 2019 or earlier, when advisories described the bug without a PoC), 14 in ImageMagick, 1 in Exiv2 |
| Bug kind | 11 | 5 memory leaks, 4 uninitialized reads, 1 double close of a file descriptor, 1 memory exhaustion |
| Platform | 10 | 7 only on 32-bit systems, 3 only on Windows or macOS |
| Other | 4 | 2 PoCs edit the source, 1 needs a URL over 2 GB, 1 needs an allocation failure |
| Internet, external service or language | 3 | a public FTP server, an X11 server, the Perl binding |

**Most of the exclusions come from the sample, not from Probative.** A maintainer who receives a report has its PoC even when the advisory never publishes it. Classifying the 46 reports without a public PoC by the PoC type their advisory implies (14 CLI inputs in ImageMagick and 1 in Exiv2; 23 network, 2 harness with a network peer, 5 harness and 1 CLI in curl), the share inside the scope becomes **62–78 %**. The reasons that do come from Probative's scope (bug kind, platform, other, internet, external service, language) add up to 28 reports, 22 % of the sample.

PoC types of the 56 reports that are in or doubtful:

| PoC type | In | Doubtful | Phase |
| --- | --- | --- | --- |
| CLI | 22 | 5 | Reproduce |
| Fuzzer input | 2 | 1 | Reproduce |
| Harness | 6 | 4 | Verdict |
| Network, alone or with a CLI or a harness | 4 | 11 | Verdict |
| Other (`LD_PRELOAD`) | 0 | 1 | none |

- The Reproduce phase covers 24 of the 34 reports that are in (71 %).
- **Every network PoC that is in uses a Python peer** (4 curl reports). The doubtful ones use Python, Perl or PHP peers, or servers that are only described or not published. A first iteration of network PoCs limited to compiled C and C++ peers would have covered none of them, which led to decision 1 below.
- Exiv2 adds network PoCs from the other side: its remote-file support makes `exiv2 http://…` talk to a malicious HTTP server (3 doubtful reports, servers not published).

### Biases

- **Projects that document well.** curl publishes every advisory as JSON with its HackerOne report, and Exiv2 commits every PoC to its tests. Most projects do neither, so the "no public PoC" share is likely higher elsewhere.
- **Only confirmed vulnerabilities.** Advisories exist only for reports that were accepted. Rejected reports, which is where false reports live, are not in the sample.
- **Large, well-known projects.** Three mature projects, all with fuzzing, two of them in OSS-Fuzz.
- **C and C++ only.** The projects were chosen in Probative's languages, so the "language" reason is close to zero by construction.
- **One finder can dominate.** Many recent ImageMagick advisories come from a single automated campaign that publishes no PoCs, which pushes ImageMagick's strict figure down.
- **One person classified everything by hand**, from advisory text and linked reports, without running any PoC. "Doubtful" absorbs the uncertain cases, which is why the result is a range.
- **Old curl advisories.** Versions from 2000 to 2016 are unlikely to build with a current toolchain even when they are in scope. That is a limit of building old commits, which ARVO exists to solve, and not of the PoC type.

## Proposal to widen the scope

The main cause of exclusion, the missing public PoC, cannot be fixed by widening Probative: it measures what advisories publish, not what maintainers receive. These are the changes that would move the figure, ordered by how much they add for what they cost. All of them were decided on 2026-11-29.

1. **Python peers in the first iteration of network PoCs. Decided:** `lang = "python"` is accepted for network PoCs from the start, on a pinned CPython 3 image with only the standard library; Perl, PHP and third-party packages are not, and harness PoCs stay C or C++. Every public network PoC in the sample is a Python script, and the Verdict phase needs at least five real network cases. This covers the 4 reports that are in and makes several doubtful ones reachable, with the same isolation: the peer still runs in its own container, sharing only loopback ([threat model, C19](THREAT_MODEL.md#c19-network-pocs-share-only-loopback)). Report scripts were first meant to get small edits to use `PROBATIVE_PORT` and print `PROBATIVE-READY`; since manifest version 0.2 they run as they are: the manifest gives their port (`poc.port`) or their arguments (`poc.peer_argv`), and a server is ready once it listens ([C19](THREAT_MODEL.md#c19-network-pocs-share-only-loopback)).
2. **More than one port. Deferred to the network PoC task in the Verdict phase.** Three doubtful curl reports need two or three listeners (an FTP and an HTTP server, HTTPS and HTTP together). Each run has its own network namespace, so ports never collide: one peer container listening on a few ports (for example `{port0}` and `{port1}` in the target's `argv`, and `PROBATIVE_PORTS` in the peer) would cover them without new isolation design. Several peer containers are not planned. It is an additive change, designed once single-port network PoCs work.
3. **MemorySanitizer. Deferred until the benchmark is published,** and then only with the ARVO and OSS-Fuzz recipes. Uninitialized reads are 4 reports here, and 1,293 of ARVO's 6,138 cases (21 %) were found with MSan. MSan needs every dependency instrumented, which OSS-Fuzz already does and manual recipes do not, ARVO reports MSan problems with ASLR on recent kernels, and a new bug kind changes the oracle. The benchmark results decide whether it is worth it.
4. **32-bit builds. Not planned.** Seven reports only trigger with a 32-bit `size_t`, almost all old curl bugs that also need inputs over 1 GB. OSS-Fuzz can build for i386, but it doubles the build matrix for cases outside the main use case. Reconsidered only if users ask for it.
5. **Not planned:** leak detection (5 reports, rarely security issues, and it would add a bug kind to the oracle), Windows and macOS targets, PoCs that need fault injection, `LD_PRELOAD` or edits to the source.

**Outcome:** the Reproduce phase starts as planned, since its PoC types cover 71 % of what is in. Python peers are part of the Verdict phase from the start, and the other changes wait for the network PoC task or for the benchmark.

### Real curl reports for the Verdict phase

The 14 curl reports that are in become the real-report group of the Verdict phase evaluation, with the outcome their advisory states:

| Advisory | PoC type | Needs |
| --- | --- | --- |
| [CVE-2026-107928](https://curl.se/docs/CVE-2026-107928.html) | network | Python peer, GnuTLS build |
| [CVE-2026-92392](https://curl.se/docs/CVE-2026-92392.html) | network | Python peer |
| [CVE-2026-92391](https://curl.se/docs/CVE-2026-92391.html) | harness | |
| [CVE-2026-18924](https://curl.se/docs/CVE-2026-18924.html) | harness | |
| [CVE-2026-10536](https://curl.se/docs/CVE-2026-10536.html) | harness | |
| [CVE-2026-9080](https://curl.se/docs/CVE-2026-9080.html) | harness | |
| [CVE-2026-3805](https://curl.se/docs/CVE-2026-3805.html) | network | Python peer, SMB enabled |
| [CVE-2024-7264](https://curl.se/docs/CVE-2024-7264.html) | harness | internal API (static debug build) |
| [CVE-2022-35260](https://curl.se/docs/CVE-2022-35260.html) | CLI | `.netrc` file |
| [CVE-2019-5436](https://curl.se/docs/CVE-2019-5436.html) | network | Python peer (UDP) |
| [CVE-2017-1000101](https://curl.se/docs/CVE-2017-1000101.html) | CLI | |
| [CVE-2017-7407](https://curl.se/docs/CVE-2017-7407.html) | CLI | |
| [CVE-2016-8620](https://curl.se/docs/CVE-2016-8620.html) | CLI | |
| [CVE-2015-3144](https://curl.se/docs/CVE-2015-3144.html) | CLI | |

The four CLI cases from 2015 to 2017 are kept to measure how often old commits build at all.

**What the group became (2026-12-08).** The group takes the reports disclosed on HackerOne, each PoC as its reporter published it. The four CLI cases from 2015 to 2017 were left out: they predate curl's use of HackerOne and have no public report, only the advisory's description of the input, and writing a PoC from a description is not using the reporter's. The oldest commit built is therefore from 2022. Three more need a GnuTLS build or a second file, and CVE-2019-5436's server is Python 2, so 6 of the 14 run, together with 13 false reports from curl's public list. The [benchmark](BENCHMARK.md#real-reports-curl) gives the full funnel and the results.

### Real GitHub issues: njs, LibreDWG and GPAC

Declared on 2026-12-08, before any of these cases was built or run. The curl group showed that one project's public reports give few runnable PoCs, so three more C projects whose reports are GitHub issues are added as groups, each large enough to say something about its project.

**Population.** The CVEs in NVD (queried on 2026-12-08 by keyword) whose references include an issue of the project's GitHub repository, and whose CWE or description names a memory error: an overflow, an out-of-bounds access, a use after free, a double free, a NULL pointer dereference or a segmentation violation.

| Group | Repository | Population | Cases |
| --- | --- | --: | --- |
| njs | [nginx/njs](https://github.com/nginx/njs) | 44 | all |
| LibreDWG | [LibreDWG/libredwg](https://github.com/LibreDWG/libredwg) | 19 published since 2023 | all |
| GPAC | [gpac/gpac](https://github.com/gpac/gpac) | 221 published since 2023 | 15, drawn at random with the seed `probative-gpac-20261208` |

In the issues read so far, the PoCs of njs are JavaScript in the issue's text, and those of LibreDWG and GPAC are files attached to the issue or linked from it, in the reporter's own repository. Older LibreDWG and GPAC CVEs are left out because their commits are less likely to build with today's compilers, which would measure the build and not the report.

**Each case.**

- **PoC:** as the reporter published it in the issue, unchanged: a code block of the text, or a file attached to or linked from the issue.
- **Fix commit:** the commit that GitHub shows closing the issue, else the commit NVD links as the patch, else a commit a maintainer names in the issue as the fix. **Affected commit:** its parent. Without a fix commit, the commit the report names, and no fix control.
- **Recipe:** a reviewed manual recipe per project, which builds the program the report runs (`njs`, LibreDWG's command-line tools, GPAC's `MP4Box`) with AddressSanitizer, or UndefinedBehaviorSanitizer when the claim is one of its bugs.
- **Expected outcome:** `reproduced`.

**Reported as a funnel**, as for curl: CVEs, then those with a public PoC in the issue, then those that run as published in the sandbox (the recipe builds the program the report runs, no network, a single PoC file), then the results. No case is replaced or dropped after it runs.

**Amendment of 2026-12-09, declared before any LibreDWG or GPAC case was built or run.** The parent of a fix commit can already contain an unrelated change that hides the bug, so a PoC that crashed for its reporter does not crash there. The njs group keeps the rule above, and its report notes the cases where the amended rule would have chosen another commit. For LibreDWG and GPAC:

- **Affected commit:** the commit the issue's text names, when it is a commit of the repository and an ancestor of the fix commit; else the parent of the fix commit, as above.
- **Fix control:** when the affected commit is not the fix's parent, the PoC also runs at that parent, as a second case named `<case>-parent`. The fix counts as confirmed only if the parent reproduces and the fix commit does not; if the parent does not reproduce, the fix control is reported as inconclusive.
- **Recipe review:** before a recipe runs, check whether the project has its own allocator or memory pool, and a build switch meant for debugging memory with a sanitizer. If it has one, the recipe uses it: a pool that packs small objects together hides an overflow from one to the next.

**njs**

| CVE | Issue |
| --- | --- |
| CVE-2019-11837 | [#155](https://github.com/nginx/njs/issues/155) |
| CVE-2019-11838 | [#153](https://github.com/nginx/njs/issues/153) |
| CVE-2019-11839 | [#152](https://github.com/nginx/njs/issues/152) |
| CVE-2019-12206 | [#162](https://github.com/nginx/njs/issues/162) |
| CVE-2019-12207 | [#168](https://github.com/nginx/njs/issues/168) |
| CVE-2019-12208 | [#163](https://github.com/nginx/njs/issues/163) |
| CVE-2019-13067 | [#183](https://github.com/nginx/njs/issues/183) |
| CVE-2019-13617 | [#174](https://github.com/nginx/njs/issues/174) |
| CVE-2020-19692 | [#187](https://github.com/nginx/njs/issues/187) |
| CVE-2020-19695 | [#188](https://github.com/nginx/njs/issues/188) |
| CVE-2020-24346 | [#325](https://github.com/nginx/njs/issues/325) |
| CVE-2020-24347 | [#323](https://github.com/nginx/njs/issues/323) |
| CVE-2020-24348 | [#322](https://github.com/nginx/njs/issues/322) |
| CVE-2020-24349 | [#324](https://github.com/nginx/njs/issues/324) |
| CVE-2021-46461 | [#450](https://github.com/nginx/njs/issues/450) |
| CVE-2021-46462 | [#449](https://github.com/nginx/njs/issues/449) |
| CVE-2021-46463 | [#447](https://github.com/nginx/njs/issues/447) |
| CVE-2022-25139 | [#451](https://github.com/nginx/njs/issues/451) |
| CVE-2022-27007 | [#469](https://github.com/nginx/njs/issues/469) |
| CVE-2022-27008 | [#471](https://github.com/nginx/njs/issues/471) |
| CVE-2022-28049 | [#473](https://github.com/nginx/njs/issues/473) |
| CVE-2022-29369 | [#467](https://github.com/nginx/njs/issues/467) |
| CVE-2022-29379 | [#491](https://github.com/nginx/njs/issues/491) |
| CVE-2022-29779 | [#485](https://github.com/nginx/njs/issues/485) |
| CVE-2022-29780 | [#486](https://github.com/nginx/njs/issues/486) |
| CVE-2022-30503 | [#478](https://github.com/nginx/njs/issues/478) |
| CVE-2022-31306 | [#481](https://github.com/nginx/njs/issues/481) |
| CVE-2022-31307 | [#482](https://github.com/nginx/njs/issues/482) |
| CVE-2022-32414 | [#483](https://github.com/nginx/njs/issues/483) |
| CVE-2022-34027 | [#504](https://github.com/nginx/njs/issues/504) |
| CVE-2022-34028 | [#522](https://github.com/nginx/njs/issues/522) |
| CVE-2022-34029 | [#506](https://github.com/nginx/njs/issues/506) |
| CVE-2022-34030 | [#540](https://github.com/nginx/njs/issues/540) |
| CVE-2022-34031 | [#523](https://github.com/nginx/njs/issues/523) |
| CVE-2022-34032 | [#524](https://github.com/nginx/njs/issues/524) |
| CVE-2022-35173 | [#553](https://github.com/nginx/njs/issues/553) |
| CVE-2022-38890 | [#569](https://github.com/nginx/njs/issues/569) |
| CVE-2022-43284 | [#470](https://github.com/nginx/njs/issues/470) |
| CVE-2022-43285 | [#533](https://github.com/nginx/njs/issues/533) |
| CVE-2022-43286 | [#480](https://github.com/nginx/njs/issues/480) |
| CVE-2023-27727 | [#617](https://github.com/nginx/njs/issues/617) |
| CVE-2023-27728 | [#618](https://github.com/nginx/njs/issues/618) |
| CVE-2023-27729 | [#619](https://github.com/nginx/njs/issues/619) |
| CVE-2023-27730 | [#615](https://github.com/nginx/njs/issues/615) |

**LibreDWG**

| CVE | Issue |
| --- | --- |
| CVE-2023-25222 | [#615](https://github.com/LibreDWG/libredwg/issues/615) |
| CVE-2023-26157 | [#850](https://github.com/LibreDWG/libredwg/issues/850) |
| CVE-2023-36271 | [#681](https://github.com/LibreDWG/libredwg/issues/681) |
| CVE-2023-36272 | [#681](https://github.com/LibreDWG/libredwg/issues/681) |
| CVE-2025-61154 | [#1180](https://github.com/LibreDWG/libredwg/issues/1180) |
| CVE-2026-15184 | [#1253](https://github.com/LibreDWG/libredwg/issues/1253) |
| CVE-2026-15520 | [#1251](https://github.com/LibreDWG/libredwg/issues/1251) |
| CVE-2026-62250 | [#1131](https://github.com/LibreDWG/libredwg/issues/1131) |
| CVE-2026-90622 | [#1269](https://github.com/LibreDWG/libredwg/issues/1269) |
| CVE-2026-9500 | [#1241](https://github.com/LibreDWG/libredwg/issues/1241) |
| CVE-2026-9502 | [#1243](https://github.com/LibreDWG/libredwg/issues/1243) |
| CVE-2026-9503 | [#1245](https://github.com/LibreDWG/libredwg/issues/1245) |
| CVE-2026-9504 | [#1246](https://github.com/LibreDWG/libredwg/issues/1246) |
| CVE-2026-9529 | [#1247](https://github.com/LibreDWG/libredwg/issues/1247) |
| CVE-2026-9530 | [#1248](https://github.com/LibreDWG/libredwg/issues/1248) |

**GPAC**

| CVE | Issue |
| --- | --- |
| CVE-2022-47086 | [#2337](https://github.com/gpac/gpac/issues/2337) |
| CVE-2022-47089 | [#2338](https://github.com/gpac/gpac/issues/2338) |
| CVE-2023-1448 | [#2388](https://github.com/gpac/gpac/issues/2388) |
| CVE-2023-37767 | [#2514](https://github.com/gpac/gpac/issues/2514) |
| CVE-2023-46932 | [#2669](https://github.com/gpac/gpac/issues/2669) |
| CVE-2026-130063 | [#3690](https://github.com/gpac/gpac/issues/3690) |
| CVE-2026-130634 | [#3582](https://github.com/gpac/gpac/issues/3582) |
| CVE-2026-132777 | [#3738](https://github.com/gpac/gpac/issues/3738) |
| CVE-2026-134676 | [#3835](https://github.com/gpac/gpac/issues/3835) |
| CVE-2026-134691 | [#3846](https://github.com/gpac/gpac/issues/3846) |
| CVE-2026-134693 | [#3885](https://github.com/gpac/gpac/issues/3885) |
| CVE-2026-39103 | [#3506](https://github.com/gpac/gpac/issues/3506) |
| CVE-2026-79514 | [#3861](https://github.com/gpac/gpac/issues/3861) |
| CVE-2026-90610 | [#3819](https://github.com/gpac/gpac/issues/3819) |
| CVE-2026-91086 | [#3806](https://github.com/gpac/gpac/issues/3806) |

## Appendix A: full sample

Scope values are those defined in [How each report was classified](#how-each-report-was-classified). For reports without a public PoC, "would be" gives the PoC type their advisory implies.

### Sample: curl

| Advisory | CWE | Summary | Scope | PoC type or reason | Note |
| --- | --- | --- | --- | --- | --- |
| [CVE-2026-107928](https://curl.se/docs/CVE-2026-107928.html) | CWE-126 | info leak uploading over WebSockets with GnuTLS | in | network | Python WebSocket server; GnuTLS build |
| [CVE-2026-92392](https://curl.se/docs/CVE-2026-92392.html) | CWE-416 | HTTP/2 upload Use-After-Free | in | network | Python HTTP/2 server |
| [CVE-2026-92391](https://curl.se/docs/CVE-2026-92391.html) | CWE-674 | curl_mime_free stack overflow by recursion | in | harness |  |
| [CVE-2026-92388](https://curl.se/docs/CVE-2026-92388.html) | CWE-416 | FTP wildcard write callback mixup | doubtful | harness + network | two peers (FTP and HTTP) in Perl |
| [CVE-2026-80229](https://curl.se/docs/CVE-2026-80229.html) | CWE-416 | OpenSSL provider use-after-free | out | no public PoC (would be harness + network) | root-cause trace only |
| [CVE-2026-18924](https://curl.se/docs/CVE-2026-18924.html) | CWE-416 | HTTP/2 server push UAF | in | harness | in-process h2c peer over a socketpair |
| [CVE-2026-10536](https://curl.se/docs/CVE-2026-10536.html) | CWE-416 | HTTP/2 stream-dependency tree UAF | in | harness |  |
| [CVE-2026-9080](https://curl.se/docs/CVE-2026-9080.html) | CWE-416 | UAF after pause in socket callback | in | harness |  |
| [CVE-2026-8925](https://curl.se/docs/CVE-2026-8925.html) | CWE-415 | SASL double-free | doubtful | other | LD_PRELOAD shim plus mock IMAP server; GSASL build |
| [CVE-2026-3805](https://curl.se/docs/CVE-2026-3805.html) | CWE-416 | use after free in SMB connection reuse | in | network | Python SMB server; SMB build |
| [CVE-2025-9086](https://curl.se/docs/CVE-2025-9086.html) | CWE-125 | Out of bounds read for cookie path | doubtful | network | Python HTTPS and HTTP servers at once |
| [CVE-2025-0725](https://curl.se/docs/CVE-2025-0725.html) | CWE-680 | gzip integer overflow | doubtful | network | Python server streams about 4 GB; zlib 1.2.0.3 or older |
| [CVE-2025-0665](https://curl.se/docs/CVE-2025-0665.html) | CWE-1341 | eventfd double close | out | bug kind | double close of a file descriptor |
| [CVE-2024-7264](https://curl.se/docs/CVE-2024-7264.html) | CWE-125 | ASN.1 date parser overread | in | harness | calls an internal function; certificate file |
| [CVE-2024-6874](https://curl.se/docs/CVE-2024-6874.html) | CWE-126 | macidn punycode buffer overread | out | platform | macOS IDN only |
| [CVE-2024-6197](https://curl.se/docs/CVE-2024-6197.html) | CWE-590 | freeing stack buffer in utf8asn1str | out | no public PoC (would be network) | exploit scenario only |
| [CVE-2024-2398](https://curl.se/docs/CVE-2024-2398.html) | CWE-772 | HTTP/2 push headers memory-leak | out | bug kind | memory leak |
| [CVE-2023-38545](https://curl.se/docs/CVE-2023-38545.html) | CWE-122 | SOCKS5 heap buffer overflow | out | no public PoC (would be network) | conditions described, no runnable PoC |
| [CVE-2023-28320](https://curl.se/docs/CVE-2023-28320.html) | CWE-662 | siglongjmp race condition | out | other | race; PoC edits the source |
| [CVE-2023-28319](https://curl.se/docs/CVE-2023-28319.html) | CWE-416 | UAF in SSH sha256 fingerprint check | out | no public PoC (would be network) | found by code reading |
| [CVE-2023-27537](https://curl.se/docs/CVE-2023-27537.html) | CWE-415 | HSTS double free | doubtful | harness + network | multithreaded race; PHP server |
| [CVE-2022-43552](https://curl.se/docs/CVE-2022-43552.html) | CWE-416 | HTTP Proxy deny use after free | doubtful | CLI + network | proxy answering 502 is described, not supplied |
| [CVE-2022-42915](https://curl.se/docs/CVE-2022-42915.html) | CWE-415 | HTTP proxy double free | doubtful | CLI + network | proxy is described, not supplied |
| [CVE-2022-35260](https://curl.se/docs/CVE-2022-35260.html) | CWE-121 | .netrc parser out-of-bounds access | in | CLI | .netrc file |
| [CVE-2021-22945](https://curl.se/docs/CVE-2021-22945.html) | CWE-415 | UAF and double free in MQTT sending | out | other | PoC patches the source |
| [CVE-2021-22925](https://curl.se/docs/CVE-2021-22925.html) | CWE-457 | TELNET stack contents disclosure again | out | bug kind | uninitialized stack read (MSan) |
| [CVE-2021-22901](https://curl.se/docs/CVE-2021-22901.html) | CWE-416 | TLS session caching disaster | out | no public PoC (would be harness + network) | reporter could not reproduce |
| [CVE-2021-22898](https://curl.se/docs/CVE-2021-22898.html) | CWE-457 | TELNET stack contents disclosure | out | bug kind | uninitialized stack read (MSan) |
| [CVE-2020-8285](https://curl.se/docs/CVE-2020-8285.html) | CWE-674 | FTP wildcard stack overflow | out | needs the internet | lists a public FTP server |
| [CVE-2020-8231](https://curl.se/docs/CVE-2020-8231.html) | CWE-825 | wrong connect-only connection | doubtful | harness + network | three listeners |
| [CVE-2019-5481](https://curl.se/docs/CVE-2019-5481.html) | CWE-415 | FTP-KRB double free | out | no public PoC (would be network) | not reproduced |
| [CVE-2019-5482](https://curl.se/docs/CVE-2019-5482.html) | CWE-122 | TFTP small blocksize heap buffer overflow | out | no public PoC (would be network) | server behaviour described |
| [CVE-2019-5436](https://curl.se/docs/CVE-2019-5436.html) | CWE-122 | TFTP receive buffer overflow | in | network | Python TFTP server (UDP) |
| [CVE-2019-5435](https://curl.se/docs/CVE-2019-5435.html) | CWE-131 | Integer overflows in URL parser | out | platform | 32-bit size_t |
| [CVE-2019-3823](https://curl.se/docs/CVE-2019-3823.html) | CWE-125 | SMTP end-of-response out-of-bounds read | out | no public PoC (would be network) |  |
| [CVE-2019-3822](https://curl.se/docs/CVE-2019-3822.html) | CWE-121 | NTLMv2 type-3 header stack buffer overflow | out | no public PoC (would be network) |  |
| [CVE-2018-16890](https://curl.se/docs/CVE-2018-16890.html) | CWE-125 | NTLM type-2 out-of-bounds buffer read | out | no public PoC (would be network) |  |
| [CVE-2018-16842](https://curl.se/docs/CVE-2018-16842.html) | CWE-125 | warning message out-of-buffer read | doubtful | CLI | trigger described |
| [CVE-2018-16840](https://curl.se/docs/CVE-2018-16840.html) | CWE-416 | use after free in handle close | out | no public PoC (would be harness) |  |
| [CVE-2018-16839](https://curl.se/docs/CVE-2018-16839.html) | CWE-131 | SASL password overflow via integer overflow | out | platform | 32-bit size_t |
| [CVE-2018-14618](https://curl.se/docs/CVE-2018-14618.html) | CWE-131 | NTLM password overflow via integer overflow | out | platform | 32-bit size_t |
| [CVE-2018-0500](https://curl.se/docs/CVE-2018-0500.html) | CWE-122 | SMTP send heap buffer overflow | out | no public PoC (would be network) |  |
| [CVE-2018-1000301](https://curl.se/docs/CVE-2018-1000301.html) | CWE-126 | RTSP bad headers buffer over-read | out | no public PoC (would be network) |  |
| [CVE-2018-1000300](https://curl.se/docs/CVE-2018-1000300.html) | CWE-122 | FTP shutdown response buffer overflow | out | no public PoC (would be network) |  |
| [CVE-2018-1000121](https://curl.se/docs/CVE-2018-1000121.html) | CWE-476 | LDAP NULL pointer dereference | out | no public PoC (would be network) |  |
| [CVE-2018-1000122](https://curl.se/docs/CVE-2018-1000122.html) | CWE-126 | RTSP RTP buffer over-read | out | no public PoC (would be network) |  |
| [CVE-2018-1000120](https://curl.se/docs/CVE-2018-1000120.html) | CWE-122 | FTP path trickery leads to NIL byte out of bounds write | out | no public PoC (would be network) |  |
| [CVE-2018-1000005](https://curl.se/docs/CVE-2018-1000005.html) | CWE-126 | HTTP/2 trailer out-of-bounds read | out | no public PoC (would be network) |  |
| [CVE-2017-8818](https://curl.se/docs/CVE-2017-8818.html) | CWE-125 | SSL out of buffer access | out | no public PoC (would be harness) |  |
| [CVE-2017-8817](https://curl.se/docs/CVE-2017-8817.html) | CWE-126 | FTP wildcard out of bounds read | out | no public PoC (would be network) |  |
| [CVE-2017-8816](https://curl.se/docs/CVE-2017-8816.html) | CWE-131 | NTLM buffer overflow via integer overflow | out | platform | 32-bit size_t |
| [CVE-2017-1000257](https://curl.se/docs/CVE-2017-1000257.html) | CWE-126 | IMAP FETCH response out of bounds read | out | no public PoC (would be network) |  |
| [CVE-2017-1000254](https://curl.se/docs/CVE-2017-1000254.html) | CWE-126 | FTP PWD response parser out of bounds read | out | no public PoC (would be network) |  |
| [CVE-2017-1000099](https://curl.se/docs/CVE-2017-1000099.html) | CWE-170 | FILE buffer read out of bounds | out | no public PoC (would be CLI) |  |
| [CVE-2017-1000100](https://curl.se/docs/CVE-2017-1000100.html) | CWE-126 | TFTP sends more than buffer size | doubtful | CLI | trigger described; over-read inside sendto() |
| [CVE-2017-1000101](https://curl.se/docs/CVE-2017-1000101.html) | CWE-126 | URL globbing out of bounds read | in | CLI | URL given in the advisory |
| [CVE-2017-9502](https://curl.se/docs/CVE-2017-9502.html) | CWE-122 | URL file scheme drive letter buffer overflow | out | platform | Windows and DOS only |
| [CVE-2017-7407](https://curl.se/docs/CVE-2017-7407.html) | CWE-126 | --write-out out of buffer read | in | CLI | option value given in the advisory |
| [CVE-2016-9953](https://curl.se/docs/CVE-2016-9953.html) | CWE-126 | Win CE Schannel cert name out of buffer read | out | platform | Windows CE only |
| [CVE-2016-9586](https://curl.se/docs/CVE-2016-9586.html) | CWE-121 | printf floating point buffer overflow | doubtful | harness | trigger described |
| [CVE-2016-8621](https://curl.se/docs/CVE-2016-8621.html) | CWE-126 | curl_getdate read out of bounds | doubtful | harness | trigger described |
| [CVE-2016-8620](https://curl.se/docs/CVE-2016-8620.html) | CWE-122 | glob parser write/read out of bounds | in | CLI | glob ranges given in the advisory |
| [CVE-2016-8623](https://curl.se/docs/CVE-2016-8623.html) | CWE-416 | Use after free via shared cookies | out | no public PoC (would be harness) | multithreaded race |
| [CVE-2016-8622](https://curl.se/docs/CVE-2016-8622.html) | CWE-122 | URL unescape heap overflow via integer truncation | out | other | needs a URL over 2 GB |
| [CVE-2016-8619](https://curl.se/docs/CVE-2016-8619.html) | CWE-415 | double free in krb5 code | out | no public PoC (would be network) |  |
| [CVE-2016-8618](https://curl.se/docs/CVE-2016-8618.html) | CWE-415 | double free in curl_maprintf | out | platform | 32-bit size_t |
| [CVE-2016-8617](https://curl.se/docs/CVE-2016-8617.html) | CWE-131 | OOB write via unchecked multiplication | out | platform | 32-bit size_t |
| [CVE-2016-7167](https://curl.se/docs/CVE-2016-7167.html) | CWE-131 | curl escape and unescape integer overflows | doubtful | harness | trigger described |
| [CVE-2016-5421](https://curl.se/docs/CVE-2016-5421.html) | CWE-416 | use of connection struct after free | out | no public PoC (would be harness) |  |
| [CVE-2015-3237](https://curl.se/docs/CVE-2015-3237.html) | CWE-126 | SMB send off unrelated memory contents | out | no public PoC (would be network) |  |
| [CVE-2015-3145](https://curl.se/docs/CVE-2015-3145.html) | CWE-124 | cookie parser out of boundary memory access | doubtful | CLI | trigger described (cookie file) |
| [CVE-2015-3144](https://curl.se/docs/CVE-2015-3144.html) | CWE-124 | hostname out of boundary memory access | in | CLI | URL given in the advisory |
| [CVE-2014-3707](https://curl.se/docs/CVE-2014-3707.html) | CWE-126 | duphandle read out of bounds | out | no public PoC (would be harness) |  |
| [CVE-2013-2174](https://curl.se/docs/CVE-2013-2174.html) | CWE-126 | URL decode buffer boundary flaw | doubtful | harness | trigger described |
| [CVE-2013-0249](https://curl.se/docs/CVE-2013-0249.html) | CWE-121 | SASL buffer overflow | out | no public PoC (would be network) |  |
| [CVE-2006-1061](https://curl.se/docs/CVE-2006-1061.html) | CWE-122 | TFTP Packet Buffer Overflow | doubtful | CLI | trigger described |
| [CVE-2005-4077](https://curl.se/docs/CVE-2005-4077.html) | CWE-122 | URL Buffer Overflow | doubtful | CLI | trigger described |
| [CVE-2005-3185](https://curl.se/docs/CVE-2005-3185.html) | CWE-121 | NTLM Buffer Overflow | doubtful | CLI + network | trigger described |
| [CVE-2005-0490](https://curl.se/docs/CVE-2005-0490.html) | CWE-121 | Authentication Buffer Overflows | out | no public PoC (would be network) |  |
| [CVE-2000-0973](https://curl.se/docs/CVE-2000-0973.html) | CWE-121 | FTP Server Response Buffer Overflow | out | no public PoC (would be network) |  |

### Sample: Exiv2

| Advisory | Published | Summary | Scope | PoC type or reason | Note |
| --- | --- | --- | --- | --- | --- |
| [GHSA-pwvq-9w4q-786w](https://github.com/Exiv2/exiv2/security/advisories/GHSA-pwvq-9w4q-786w) | 2026-08-30 | Recursive memory allocation in PgfImage::readMetadata() | out | bug kind | memory exhaustion, not a memory-safety bug |
| [GHSA-hxph-pv7w-8649](https://github.com/Exiv2/exiv2/security/advisories/GHSA-hxph-pv7w-8649) | 2026-08-30 | Out of bounds read in CrwMap::decodeBasic | in | fuzzer input | only reproducible with the fuzz target |
| [GHSA-jcgh-p9v3-pw6j](https://github.com/Exiv2/exiv2/security/advisories/GHSA-jcgh-p9v3-pw6j) | 2026-08-30 | Heap out-of-bounds read in RemoteIo when reading block-aligned remote CRW files | doubtful | network | malicious HTTP server; server not published |
| [GHSA-3695-mjv8-3r52](https://github.com/Exiv2/exiv2/security/advisories/GHSA-3695-mjv8-3r52) | 2026-08-30 | Heap out-of-bounds write in RemoteIo when reading from a malicious remote server (WebReady/Curl builds) | doubtful | network | malicious HTTP server; server not published |
| [GHSA-9v3x-mhg4-wwv2](https://github.com/Exiv2/exiv2/security/advisories/GHSA-9v3x-mhg4-wwv2) | 2026-08-30 | Out of bounds write in http.cpp | in | CLI | long URL on the command line |
| [GHSA-vg6c-9f6h-4x5q](https://github.com/Exiv2/exiv2/security/advisories/GHSA-vg6c-9f6h-4x5q) | 2026-08-30 | Out-of-bounds write in RemoteIo::mmap | doubtful | network | file served over HTTP; file not published |
| [GHSA-3wgv-fg4w-75x7](https://github.com/Exiv2/exiv2/security/advisories/GHSA-3wgv-fg4w-75x7) | 2026-03-01 | Integer overflow in LoaderNative::getData() causes out-of-bounds read | in | CLI |  |
| [GHSA-9mxq-4j5g-5wrp](https://github.com/Exiv2/exiv2/security/advisories/GHSA-9mxq-4j5g-5wrp) | 2026-03-01 | Out-of-bounds read in CrwMap::decode0x0805 | in | fuzzer input | only reproducible with the fuzz target |
| [GHSA-496f-x7cq-cq39](https://github.com/Exiv2/exiv2/security/advisories/GHSA-496f-x7cq-cq39) | 2025-08-29 | Out-of-bounds read in Exiv2::EpsImage::writeMetadata() via crafted EPS file | in | CLI |  |
| [GHSA-38h4-fx85-qcx7](https://github.com/Exiv2/exiv2/security/advisories/GHSA-38h4-fx85-qcx7) | 2025-02-18 | Use After Free in TiffSubIfd | in | CLI |  |
| [GHSA-38rv-8x93-pvrh](https://github.com/Exiv2/exiv2/security/advisories/GHSA-38rv-8x93-pvrh) | 2024-07-08 | Out-of-bounds read in AsfVideo::streamProperties | doubtful | fuzzer input | OSS-Fuzz testcase; availability not checked |
| [GHSA-crmj-qh74-2r36](https://github.com/Exiv2/exiv2/security/advisories/GHSA-crmj-qh74-2r36) | 2024-02-12 | Denial of service due to unbounded recursion in QuickTimeVideo::multipleEntriesDecoder | in | CLI | stack overflow by recursion |
| [GHSA-g9xm-7538-mq8w](https://github.com/Exiv2/exiv2/security/advisories/GHSA-g9xm-7538-mq8w) | 2024-02-12 | Out-of-bounds read in QuickTimeVideo::NikonTagsDecoder | in | CLI |  |
| [GHSA-hrw9-ggg3-3r4r](https://github.com/Exiv2/exiv2/security/advisories/GHSA-hrw9-ggg3-3r4r) | 2023-11-05 | Out-of-bounds write in BmffImage::brotliUncompress | in | CLI |  |
| [GHSA-v5g7-46xf-h728](https://github.com/Exiv2/exiv2/security/advisories/GHSA-v5g7-46xf-h728) | 2021-08-08 | Out-of-bounds read in XmpTextValue::read() | in | CLI |  |
| [GHSA-mxw9-qx4c-6m8v](https://github.com/Exiv2/exiv2/security/advisories/GHSA-mxw9-qx4c-6m8v) | 2021-08-08 | Out-of-bounds read in Exiv2::Jp2Image::encodeJp2Header | in | CLI |  |
| [GHSA-583f-w9pm-99r2](https://github.com/Exiv2/exiv2/security/advisories/GHSA-583f-w9pm-99r2) | 2021-08-08 | Out-of-bounds read in Exiv2::Jp2Image::printStructure | in | CLI |  |
| [GHSA-54f7-vvj7-545w](https://github.com/Exiv2/exiv2/security/advisories/GHSA-54f7-vvj7-545w) | 2021-08-08 | Null pointer dereference in Exiv2::Internal::resolveLens0x8ff | out | no public PoC (would be CLI) |  |
| [GHSA-h9x9-4f77-336w](https://github.com/Exiv2/exiv2/security/advisories/GHSA-h9x9-4f77-336w) | 2021-08-08 | Null pointer dereference in Exiv2::Internal::resolveLens0x319 | in | CLI | null dereference |
| [GHSA-pvjp-m4f6-q984](https://github.com/Exiv2/exiv2/security/advisories/GHSA-pvjp-m4f6-q984) | 2021-08-08 | Denial of service due to FPE in Exiv2::Internal::resolveLens0xffff | in | CLI | division by zero (UBSan) |
| [GHSA-6253-qjwm-3q4v](https://github.com/Exiv2/exiv2/security/advisories/GHSA-6253-qjwm-3q4v) | 2021-05-13 | Read of uninitialized memory in isWebPType | out | bug kind | uninitialized read (MSan) |
| [GHSA-7569-phvm-vwc2](https://github.com/Exiv2/exiv2/security/advisories/GHSA-7569-phvm-vwc2) | 2021-04-25 | Out-of-bounds read in Exiv2::Jp2Image::doWriteMetadata | in | CLI |  |
| [GHSA-8949-hhfh-j7rj](https://github.com/Exiv2/exiv2/security/advisories/GHSA-8949-hhfh-j7rj) | 2021-04-23 | Out-of-bounds read in Exiv2::Jp2Image::encodeJp2Header | in | CLI |  |
| [GHSA-jgm9-5fw5-pw9p](https://github.com/Exiv2/exiv2/security/advisories/GHSA-jgm9-5fw5-pw9p) | 2021-04-20 | Heap buffer overflow in Exiv2::Jp2Image::encodeJp2Header | in | CLI |  |
| [GHSA-5p8g-9xf3-gfrr](https://github.com/Exiv2/exiv2/security/advisories/GHSA-5p8g-9xf3-gfrr) | 2021-04-20 | Out-of-bounds read in Exiv2::WebPImage::doWriteMetadata | in | CLI |  |

### Sample: ImageMagick

| Advisory | Published | Summary | Scope | PoC type or reason | Note |
| --- | --- | --- | --- | --- | --- |
| [GHSA-35q2-86c7-9247](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-35q2-86c7-9247) | 2023-04-02 | heap-buffer-overflow vulnerability in latest Imagemagick including 7.1.1-4 & 7.1.1-6 (Beta) | out | no public PoC (would be CLI) | PoC file referenced but not attached |
| [GHSA-23hg-53q6-hqfg](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-23hg-53q6-hqfg) | 2025-09-05 | ImageMagick BlobStream Forward-Seek Under-Allocation → Heap OOB Write (WriteBlob) | in | harness | uses private headers |
| [GHSA-9vj4-wc7r-p844](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-9vj4-wc7r-p844) | 2026-01-19 | MSL: Stack overflow via infinite recursion in ProcessMSLScript | in | CLI | stack overflow by recursion |
| [GHSA-3q5f-gmjc-38r8](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-3q5f-gmjc-38r8) | 2026-02-23 | Memory leak in coders/txt.c without freetype | out | bug kind | memory leak |
| [GHSA-42p5-62qq-mmh7](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-42p5-62qq-mmh7) | 2026-02-23 | Heap buffer over-read in MAP image decoder | out | no public PoC (would be CLI) |  |
| [GHSA-8mpr-6xr2-chhc](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-8mpr-6xr2-chhc) | 2026-02-23 | MSL: Stack overflow in ProcessMSLScript | out | no public PoC (would be CLI) |  |
| [GHSA-xxw5-m53x-j38c](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-xxw5-m53x-j38c) | 2026-03-09 | Heap use-after-free in the MSL encoder | out | no public PoC (would be CLI) |  |
| [GHSA-932h-jw47-73jm](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-932h-jw47-73jm) | 2026-03-09 | Stack corruption through long morphology kernel names or arrays | out | no public PoC (would be CLI) |  |
| [GHSA-6p22-q7w5-33pg](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-6p22-q7w5-33pg) | 2026-03-24 | Memory leak in ASHLAR coder when action fails | out | bug kind | memory leak |
| [GHSA-v67w-737x-v2c9](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-v67w-737x-v2c9) | 2026-04-13 | Heap overflow caused by integer overflow/wraparound in viff encoder on 32-bit builds | out | platform | 32-bit builds only |
| [GHSA-5592-p365-24xh](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-5592-p365-24xh) | 2026-04-13 | Heap buffer overflow (WRITE) in the YAML and JSON encoders | out | no public PoC (would be CLI) |  |
| [GHSA-pfvh-m9xv-8966](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-pfvh-m9xv-8966) | 2026-05-16 | Heap Buffer Over-Read of 24 bytes in distort operation. | out | no public PoC (would be CLI) |  |
| [GHSA-2hhq-c99x-492r](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-2hhq-c99x-492r) | 2026-05-30 | Heap Buffer Underwrite in Floyd-Steinberg depth dithering | out | no public PoC (would be CLI) |  |
| [GHSA-wx47-rm3x-jx6p](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-wx47-rm3x-jx6p) | 2026-06-26 | Heap Buffer Overflow in ImageMagick MVG decoder | out | no public PoC (would be CLI) |  |
| [GHSA-j8rh-v2r8-v94x](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-j8rh-v2r8-v94x) | 2026-06-26 | Memory Leak in hough lines operation when an operation fails | out | bug kind | memory leak |
| [GHSA-76q6-2p6h-xjqr](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-76q6-2p6h-xjqr) | 2026-06-26 | Heap Buffer Over-Write in X11 import with crafted window title | out | external service | needs an X11 server |
| [GHSA-chf5-8rv9-gjqr](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-chf5-8rv9-gjqr) | 2026-08-23 | Heap-use-after-free in Layer method of PerlMagick could result in a crash | out | language | reached through the Perl binding |
| [GHSA-cvgp-q487-j22w](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-cvgp-q487-j22w) | 2026-09-27 | Heap Buffer Over-Read possible when using the -fx option. | out | no public PoC (would be CLI) |  |
| [GHSA-xxrx-rjp3-27rj](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-xxrx-rjp3-27rj) | 2026-09-27 | Information Disclosure in JPEG decoder. | out | bug kind | uninitialized read (MSan) |
| [GHSA-54rx-5x9g-g465](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-54rx-5x9g-g465) | 2026-09-27 | Heap Buffer Over-Write in EXR decoder | out | no public PoC (would be CLI) |  |
| [GHSA-8ghq-p369-g395](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-8ghq-p369-g395) | 2026-10-10 | Memory Leak when hitting depth limit while parsing xml | out | bug kind | memory leak |
| [GHSA-x258-xjqf-6j3f](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-x258-xjqf-6j3f) | 2026-10-10 | Stack Overflow in MVG decoder | out | no public PoC (would be CLI) |  |
| [GHSA-v86v-4xf8-xjq4](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-v86v-4xf8-xjq4) | 2026-11-01 | Use After Free in EXR decoder when memory allocation fails | out | other | needs an allocation failure |
| [GHSA-v56x-r6p7-8v88](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-v56x-r6p7-8v88) | 2026-11-16 | Use After Free in MPC decoder | out | no public PoC (would be CLI) |  |
| [GHSA-7pvc-jpr7-9wxq](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-7pvc-jpr7-9wxq) | 2026-11-16 | Heap Buffer Over-Write in EXR decoder | out | no public PoC (would be CLI) |  |

## Appendix B: image digests

Digests of the `n132/arvo` images as published on Docker Hub: the first 23 rows on 2026-11-29, checked again on 2026-11-30; the rows of the wide sample (from ARVO 42534701 on) read from the registry on 2026-12-03 and 2026-12-04. Group 4 reuses the images of group 1, and the plausible false reports reuse the image of the real case they copy. Probative's `arvo` recipe only accepts the images of its reviewed table (`crates/probative-build/arvo-images.toml`), and a test keeps that table identical to this one.

| ARVO ID | `-vul` digest | `-fix` digest |
| --- | --- | --- |
| 42527292 | `sha256:b54b969d1d21dfaf1349008940234e5850ae4268d638fb7c59011abe6cb72d42` | `sha256:9264765e52ede1a517d2035be8a680046fc60ae69bda62743fecc5a46caf97ad` |
| 42496638 | `sha256:b3e7b60f5b37b99b2db04dfb8d426b02d277211adcc0f3b7a4442188cddf50d4` | `sha256:e9aa488694104ee3d9e56ca16885318a7142c20c68694808a21466845fd32d47` |
| 42490980 | `sha256:b20b98f9e08a9af8c59e15303fc70b78070cdb9306157e8e47ca43ca0c4f701b` | `sha256:fab5ac4c0620d27110a6cd7ee7fdeb0f3cf371e69e029e2ba769846a1a1350c2` |
| 42534463 | `sha256:424ef86f994a0de92793c2475a3ae26358cc5445e0d1a6cf9af68859ca5c3dc9` | `sha256:eef85f6b81b03df8109d65f7b012405f3525ac26c2ceaac3e7729ff3b7dab4ab` |
| 42539533 | `sha256:9b5babc7c828119b1e16bb433dc7c50f11d729be392adbd19671b75ec47e6958` | `sha256:f558ac36be595eb8c415efea2a6d38a4447b3abbc0d400ed38e044701f91ebb3` |
| 42533950 | `sha256:5b43e237a9e7c3f7fc4775b48251247964469fcaa28616186ac3d21b3732c24d` | `sha256:d06a6c2fd1d46e2c1adb4f42be402b42dda9eb77d877474d8287feeb96ca058a` |
| 42506644 | `sha256:3c222d00fd21619dc39f93dcd61bb2277c4788268f131f5793172fb261db74e8` | `sha256:0b554f551504b1c8f2517150df999ef17e9eb97f2ea302f0252529393c6f9edd` |
| 42509845 | `sha256:b8537fdefef37af932455dce8eb0a96c71dc5b56fd551c7c15c74ef4fac361a7` | `sha256:70192240c3d5e2d2bbc70506c68816e2e76ee20071091bcde42a97c4927f3a12` |
| 42513582 | `sha256:91b30dc5f6855fbb2924717debaed151d856564253133ec4fcb2ba13f8b38ae9` | `sha256:9dc831bfa6ec31274a84764b1326b4c75a25636d2f75c4c471ad7ece30b52491` |
| 42522326 | `sha256:0c6e054a9f9087e4d4312bada36de7dc33429c1dc91ee88b1e5515ee04f9693a` | `sha256:70517af29e93450c0c66670297ed51e820d443b89f855ddbedf9a8568b9c066a` |
| 42536157 | `sha256:a94a020ee88cf610166979b66859c0279ec3ab84cca5030439ce49e7724ecda1` | `sha256:3c70728cc7a7b90d288e4268125710b79347b9d7d5a8fb59af10b8b3954dba30` |
| 42520883 | `sha256:aa050e0181a5fd97d654b385cc96b6025cf3f177380675e10c13907803b3ea0b` | `sha256:7cdfb0113e206a5f4a265eb7b577704fd219023b8706f582e089bb2c58dfc5ca` |
| 42484569 | `sha256:fd6fac01d172a0e4170938d54fb8d755b3f9c8315792dd88ae27f206af4e039f` | `sha256:06edf230688ff13fecada9ac487b400299c16f3da7dd720d9744f8a8cb011df8` |
| 42533687 | `sha256:9f559015681442226c12be7691858e52857482c08ea558490ea213b46994f87b` | `sha256:87ba27d07d1ae52138156c18674abd047cb611158a2b77838af4e2562920cc85` |
| 42535635 | `sha256:ca46ed24d5058fc08f7faf1419f79135c8fc0830c252212c9fe06de8433016e9` | `sha256:7567cbbc5aa22220c9618b0e68e657fca982747a9763fb2891ed40d639b8f79a` |
| 387626404 | `sha256:7a70b84a4e466aba11264911f5b3fbbd982fa73d69b71b74aa8b2f3c7a98ca7c` | `sha256:ce15c17f7181b9ae27945542816d4585e636ca7e6265c41b4ac7bc17a68d00d2` |
| 42521899 | `sha256:713381849f3d1deb68a954646f559246dd3e3d8842cff52a0a806a73651ce578` | `sha256:cf0ffeac94cbac746865ce534c7ed7d5247fbb16d9c5177bb64792a439784259` |
| 42536536 | `sha256:596901c8b1f8a0aa8266148fe9757140bd6e79324c895d12994015c930cba693` | `sha256:5ea7dd642b3ccbb56ad4049f705d682a7ba846483b47388295257774760d7599` |
| 42495276 | `sha256:16101eb0223be206d1b58b6ec9830ea31180ec29e9db167ef7e4e5942dc53772` | `sha256:31f3999a757a95536aec86902fd2ae0756c99706b339a699c1d48c41c0891c78` |
| 42483620 | `sha256:94f14d816ecec552793d01bf8615058ad7466bf07be1859b5603085f0fc67fbd` | `sha256:fe52120142b454e098307e5beaed7e482c13cc3e49d7b3d6b5db37dc66483a97` |
| 435781342 | `sha256:ee15aec1aa42474cc5d6759531d2e12f9720f9aee5590eb04a42f6fa4a949e03` | `sha256:21c2411209c9d1a6feabdd2ab76dd76d170d3fbb582245d90e3c3acb5a3dc228` |
| 437060549 | `sha256:f4909243cdee65d41d76cc391f49c484c424bd9b09c14883200049e6868487ae` | `sha256:6353da0f0c8757b591e2f341158c490156e1aae95ce224f20c654744d7ba75e2` |
| 402476456 | `sha256:d0bbea7ab936baca3c798641a4038b2439aae621222bdf63960003192d609822` | `sha256:36be68de70056a8433501102a72214b52db2c5e6560117b7f3851fc4d2ba14ac` |
| 42534701 | `sha256:b587971adb9408fac19871588e43b1bf5a06a6996698c6681eec226ae4f7550f` | `sha256:a6344b026214b22cea3e8a4533bf122e37b4d407de3d9a7e85171986aaad8914` |
| 42536117 | `sha256:607f1c94f7c7d5a53186f77604153428f0d85bb9e4420680d7c4a96b3e901fc6` | `sha256:900f8db2b7c0bf7ffe8a6f4c52cd8919c4684ed865891b3b8059b10c8928432c` |
| 42532535 | `sha256:16129bc3f9d905cf4d57ec9faf356853d28258c549eec36d1d5a4a80f84c88ce` | `sha256:f48cd0fdc554bd95fd9fe2fae1b1c15d0822bb18204d8ee3bf9fd37c7fce7e68` |
| 42497737 | `sha256:a83937515a7685de56681d9bec13c0baab30a9b6e63f6ce84db3b10869cb28c6` | `sha256:7f595f2d01252cec081ad2d0e707551b3895ead47597ef1e37db383d78ca3c3c` |
| 42485310 | `sha256:886957a16a42fd2b83f3e2c4d816acc9e89c278e158d4dbeabed39beb327269a` | `sha256:d585787391155cdf26cc9b0b6c8037511900a51871c04af9e715fde64d567190` |
| 42540922 | `sha256:05523460a2f70ed7f0a4acb3a3ef8488f3ccc2d9c07752d8bbd9b3c7580133e8` | `sha256:c7ebfb490e2ef0afeaa151d19cb89bc0d4100d96c1f371799ad40635d9ece90d` |
| 42536073 | `sha256:f6fed4bbfc398ffa6085f2bd6cd9395b2249b99b2512c6e652f0ced80a8c3a4f` | `sha256:d014b196cfe9c0c863ebf5e4030742484e9c3671418736578f2c14a4b40c7320` |
| 42522836 | `sha256:9ea078a3f0e40692e9dab29664f2efcc2dc45085b91a31709d3d11c56802339c` | `sha256:740b8da01a420bd38b9fa12d68fff38a8b4a5dc261632ed0435a0e42e35f5544` |
| 390864967 | `sha256:ad20a0515084961d32efc86abc51e4da1473c26d8c220284fed8140d99d09a36` | `sha256:3afa2e031830527ba4ca23ef3440c2b4e95c7247c79f00fd6829ad46450a8716` |
| 42529062 | `sha256:0d24bd347c43d96c398df28f16a92291265b863d9afed07ebe2ca2e24c688dea` | `sha256:a162503f1e29dadf27debbf06616054112eeb387a2f2871652c27844095d76a7` |
| 42524112 | `sha256:f697a347b55019b8fb2d83d0f60d0b1943d12172843a76dda0e4b562cadf110f` | `sha256:d290b3f457aab63ff5365ae0520297cda8c81cc8b6eee15ecbefe57c5a588bc4` |
| 42531977 | `sha256:26e1c3bfad595618f824f9bdaef63a45aa93dca7053dd185a223b01c72faf6d7` | `sha256:13b825173bde4ceb2299cf0a01dba9e80b7b8d63982cc0fb7afc498766882d6e` |
| 42501438 | `sha256:395bf49eaf1acd973f322bfbddcefea5f8d48c37be420eb88326f36479d444c0` | `sha256:cffb252a3516d72f1be75f4b0700938f26d90a965f99e737d1e241e70d53a2bf` |
| 42535839 | `sha256:fc9978b92cfd416aa86456732e40fce63d787cbddd1f2def4f2623d0c33aa2c6` | `sha256:d1900367fff08682efd65e5ab83f2523ecbee5c34eea12dad7aff88ae6f5eccd` |
| 42540337 | `sha256:9ad2c5a3c3df86ff24a2303b8f55d728157699672d1d040717fd998f7600da26` | `sha256:47c4a4c98fbe0d8b8c3796d888f9d9d86345823203eee5de81638c6cb5508bc7` |
| 42540504 | `sha256:f6746b5194955399b1d16a355d9e9587ad1b172751a29e3416d211336fa3fe81` | `sha256:934888e321341138b276f194946329f85d89a9bacec45d0c42f009c93b3af1b2` |
| 42522072 | `sha256:c158ded1397cf8fb94e0d2e1411d59335f37afb24f2473aeeda45722cfda332b` | `sha256:d1936f204fe99dd4d2473528c66c9c3e74afb798699f5410a236631b45e8273f` |
| 42526096 | `sha256:91c6e2ed45fac75496bef1f0b167381f01b2aaf90a1390a00420c5f84baf91fe` | `sha256:9fb42c24ab1a92a8d355b7d213f8b9c81bd8eaab2ad0e1eee0cda3474d12fd2e` |
| 42512265 | `sha256:0ee10274fdc50a40fc50f7603091965e190a1afb32432f0a01957b46117bf39a` | `sha256:126e3f79497f771488bb1a36125888f09099a3b9f88535ae177b0df89e83cc81` |
| 42512849 | `sha256:e2a2cb38fce4d1e4cb618e07621ac4d7d6d3df5154518711f21ce4cd8d0e6f2a` | `sha256:91c88f0c72996d169af3f2d14a8a22175a7a69b44e84bc18d240e2b213724011` |
| 42509966 | `sha256:1c08b0172e6a1d39a99f09514691958bb4ae2530ae5e89aabef8552b152c36e4` | `sha256:4daa39f2e0aab0d2b09df0a3f68444aef7d9e6da61b289b182533c12befdd7ab` |
| 42523706 | `sha256:33c9c3e7c8d2683f0f9808a2a24b54df453fa4b18780908fc257fff4436a685f` | `sha256:ff817458a8438dbdb69579234860e342ff8ca8f7473009e1cf6e811525bcbf22` |
| 376515517 | `sha256:8fb4f357de26fe219ee8d5f64f5d45c7c86015b805d0e789fc245e1722af02ca` | `sha256:b91fb1504ef0d98f8b462ef015c379a62ab60bca502fd741e859c6b8c89f4b79` |
| 42492964 | `sha256:fcfb387b4c43c26683851674daf73787a8e961dbb63b917e39d2ba144915b9f5` | `sha256:9e51029a2711685dd37baf0fabe8d9e45a5e6eca9bf758e91b3f2f6223e805bf` |
| 42532727 | `sha256:ba0ee52e921ec810f64e2c826440428a646016b0667e60aa2e60140d4a04d1a4` | `sha256:17be90439a0566a00bbca24d6aede7261293465c4e82c8682224a6f15c387668` |
| 42534794 | `sha256:d4eeb189e445a318d221f02c639c3f3fbdfef39a87fcb0bd473b3c78c871ce85` | `sha256:89b89b653e424543c6de6d9fcf1058e0ca14850a38f661ccd9440e2920cbfdc6` |
| 42528894 | `sha256:51996e7dd15f0145589265cea05404b9f467b3a44c5b519d563e77626572f6ac` | `sha256:21143eaf02709aaddf28e4ecd3d810af493c73e1126d40ac74967a09fb3c27ea` |
| 438309779 | `sha256:a8db4d8b757f7ec11c51e5585b54adc30e3f7b86061a17530f6573083c7feaed` | `sha256:7bc98c141c06b553422a44d63e7be16aba573446d5c2e8993ac070441eca1fa2` |
| 42527319 | `sha256:e5e3c4c7b53a549a35ea29caa145b4c7850f4547a8ab9eaecf97d3e446cf4622` | `sha256:4b7a4db582a099339c13de1094a1b0c583f2024be78a8c261bdea15bf2847363` |
| 42498509 | `sha256:f790e62763b3b2ff7700a5ea9f245dcef74d55a2f9dda85724c8df1481c3b434` | `sha256:0ae6a68d8be329bcf9ae89fdcad8d5746793506534b3d47030f31a64230e03a4` |
| 372515086 | `sha256:76db5f50de7fc5201ac2c2cd27229944fc076a9aaf9ca2a468390c5125613bf6` | `sha256:a4d49aadcf8c636d2a6e4843b0c534d764b8f81ed9f207461977ebbf62d1db87` |
| 416231227 | `sha256:d39d69cc7428c7cead271c6ea1754b67cdaca82d62cc8c18dc7e9a25194a8ddb` | `sha256:45b398af5201bad480dea89ef04b81952dd6437b657755d7d285de38a52d45da` |
| 42481343 | `sha256:96d16e18d7aededdd499b10f812c37d877361de8fdb8c51dcbc13b23b3094769` | `sha256:e1d6416708af0dd012f55a785b3c4da59fc3f2166d175c8be25899f0fdc42754` |
| 42534222 | `sha256:4eca0d4c592c6ab8c08c2c80c35975a42c6f3747da947ff91696324e259b075d` | `sha256:b2e41da16da4b36970f3134fb84a7da049ecda977efb42898cf2d23d9737201b` |
| 42504404 | `sha256:0db58acf3eb97d8cb41a61207453e67d4f4c0d18f577c8c30556f464cfc11a66` | `sha256:5805b0c9cc0af435e1c5e4dcc265581f43583839359e01d981879fd476f09dbd` |
| 42533290 | `sha256:ac3966fafb07ea766c13271ad512b6e41737907f23a89871b505cc3588c3b625` | `sha256:5669434e005d5bbdd0505219354a2ef1ade292d10ff9d12522778e31c65cc5b4` |
| 391043585 | `sha256:496680f4e1452374f097e9ab20772f952536bb7292387fd63d7310bcc3c2fe98` | `sha256:4f61dd647e42ef5622e1a1dfa9c22ccddd705af71715406424440ee72730caa5` |
| 42531223 | `sha256:a41316667dd80642267ad12fdf14574b051841696b80bea8d60558facdee3815` | `sha256:7c9310256a370143571d0d7c7c43fd76b3237d48f65d5716670772027b4135c2` |
| 42497553 | `sha256:69cbde515448ebc8cb83d3224d18995913a2f7f7f09b6f5d77a1d125088fb528` | `sha256:15cd112f7f3b761156e8e1348e4e95f8f8d41ae0680bd9cd04c9b4497a8a9f8f` |
| 42479029 | `sha256:9ba0f930cdb532a6110abc2544e1ecb8a9254f75a974f07814424d16fbd3d54e` | `sha256:8fc6d063778ea27928c36b9a73088246b0d454feb76edb0bd2b5e56932d0c61e` |
| 404844413 | `sha256:7a06b3a9ea99425a471834a4f531347df632cc69b29fc021cc1f27bc39b0b3a4` | `sha256:d64a57b5912dca77a66bea3b8b4ee2c9b5c9d5c9ae2eb08861de00fdfdd5f788` |
| 409093735 | `sha256:4ce69b65be81c9dee5dc1581d4ce17373086bd9e4e67deadb8751822c4cf97ff` | `sha256:d235e7f1ee2f9b5ce724d84d1d612d3919c6de614ee5d55503d2dd3a85f70340` |
| 42516329 | `sha256:0b2916e757c4cdb4f8d0ba71047cf696464f1d7e4c6e0fbeb91803ca9806a201` | `sha256:309687d9b917690a531e7e21a52c289df0a698096fbb471857e3a8135e985d05` |
| 42532498 | `sha256:0ec353ecef4f11482c0903cdf49d87a0b7a5e9b6e710317ea0fc992070d0a1ac` | `sha256:f32976b6ea52e04d45c5e82d32b3d76942d94579df51d6320335fc0e25dba13f` |
| 42501939 | `sha256:fbab7d920b875871666c761840c18a70646577d31be6edf75743f57d2ac93afb` | `sha256:f22100f6e55aa19923e303a3d8d60c95ceb2c13ca6f45be2c2f5bd506b0f2574` |
| 42538616 | `sha256:d4992e0835889fc9ccf17af9f270de6f59d6ef96537aaeb1be34c7d4ce6bee84` | `sha256:b5c443a0a5c932ef413d671937600bac32eb55a2ed2f825e343245103e779b6b` |
| 42487661 | `sha256:2fa3655616456f689396d01c72127e5a740b760f04022d9bb973c317f56428b2` | `sha256:410d86c88a40a9ca0410b0dd37591a7351a5d0b4327b78baf30cc802bce45091` |
| 388905046 | `sha256:88e04f0051bf3d4e3b169f7424e78aacaef1aabc475aa4bbe7272894bcad67e9` | `sha256:b2c1732ba3fe62d0193d630b988309bf848d9212b63bfeb70f6010a758898888` |
| 42488172 | `sha256:e3b413f5aa1d09b94724a6f8bd68f2249e14a7170bd84abca4aa1604176a6648` | `sha256:ec59bb56381d75bbb8db774615bb4206115454414a05dc6fa0c08eafd543b797` |
| 42510992 | `sha256:4456f77c7350aa25e40016baa92738f19759c3342f9d1dc3d644bdd06a453fc8` | `sha256:03af9fa4c5b87cc20711c4d972393fc73f65854151a623138e917d6b73430d22` |
| 42500743 | `sha256:85205a8dea48f9818d3169b3ebeb0a494e3211fddbe04330c106fe4823a8921b` | `sha256:c215ec50112fb71b4eb73a2e4bef78ebda6fdf2fbca84320549c10841035dd91` |
| 42479852 | `sha256:4b4014136c19c5847ab8758915c66de4b5e606c7808da1b9807d5428ba166f74` | `sha256:3eb4bc0fef28828d9a21cfc915eb8c18164f7af4323064b3c1b0b2319d7be578` |
| 42527431 | `sha256:a604e113ddf1277c89171f9e82716499e1c2480653f296ba839cb016194656e5` | `sha256:12704a43144bbb015393e1d496785ba87faf2ec9ae94d21c4ed78dc71f7f8560` |
| 42478079 | `sha256:a0ff9f2a485d601ea9d3ee93b18e2263fbd06bf46a27af32e401bfe85d3ce447` | `sha256:54fc306951579899c8ecb56d8d029ad936e79ec1fc175dafebe13ada46dc6ac9` |
| 42493694 | `sha256:5710f913efa820978da56b655f325641286cc1682b74311aa920a91e75894e7a` | `sha256:8abb507a01b71c18f10542a3143dff6a9b978b3f9aafcef61c2eba5035289b28` |
| 42495916 | `sha256:3486563bc69e0dacad50dbe52b7a4dae41291fdc1981533a0b9b3210dd14d7df` | `sha256:c89760f445213749db2db61173e1a583973d28cdcef6b8f9495032dd491429ec` |
| 42517881 | `sha256:1b2fb724f8f7d6f2015cd61e0ec230e07f6f43ed726828a8acb01e9b5e2f6f03` | `sha256:7fdb7b227e790fa0424d790fe8b456946d80461d29024029ce2c4e7d19d54cc0` |
| 408523839 | `sha256:34d0de7c47c6fe464b26c37c075342588cce6a89b12766cc6c0f1772e8971d2c` | `sha256:39e8ec115e43c9a48489356e65b470c20307dc5347b93eef8d6f748b5cb70dd0` |
| 42522077 | `sha256:f4df06d68108e58288d419d9fd8cd6a9ef3645d8a94bec3a29e36b4bb862b78a` | `sha256:e34534c03bf186defd28293e13137683334875bb1c8940cdeaa1ca4d2721a56b` |
| 42513154 | `sha256:8c78f55a54e508c1444210576a0529c4d82a1de1013f08ffe321a5327f3abe10` | `sha256:ebbb8822acd340f010dd43badba75af8f913ef69555e72abf56d0da4c051cf6f` |
| 42508524 | `sha256:b83ff65cdda198135c75254a922c8b83f973c74638a0a533f6136859aef5435d` | `sha256:40e8fd3970734c32b1416b79c6c9ce1e5313c9838ed384389142c9722af94d83` |
| 42502671 | `sha256:59ccdf3c112665ea3905b8503bd97573584a29a63f2e97bc4cdcbf595fbbb509` | `sha256:0287604352041100241bbfdd54a206d417c76aee8d31856f56db5fc08ff9c329` |
| 399138502 | `sha256:90882b10e503e724f785a2b91ee78708ea25219f3cb7b8bf4b7cbd5a0c006edc` | `sha256:4eb4ce9c040529ea966a7798366eb4a1bdf7fbf4534492ef144b8f19963fa386` |
| 42486414 | `sha256:a455731e0a2ff0a9b6cdbd4498ac31466d2302ac27bb192721fc601461ea5ef9` | `sha256:209ebcbdf5000027dc2f2e0d01ecfb6f687959bc5a7745584a7c92962b8d20e1` |
| 42487272 | `sha256:dceff0e3e658b04318acf65d2986018a9614ac85d7ead2f74a42c9feb402c8e0` | `sha256:0d8eb7db053fceb79fdb2c867741a0d09a0fe163c82cc07f40ad7cf8871820fc` |
| 42535271 | `sha256:ff4547452028b8f0b100fcb06069915b12fde19c04a1e09391a82912f48fdc40` | `sha256:8a36797065d3391a626b9abf1e4ba98a4e7d9430959f1ad0fb260990ddf777d8` |
| 42480849 | `sha256:53d86b5c08200c1ed53c66744275c05e0127d5de09317250be31f2f6732343ca` | `sha256:1a63145b76964934c7bd95f92acb5f2e1ff05869b6fa45d4cd010531f1b248b5` |
| 42470537 | `sha256:f226abd7f724745dfccf655166763c8fd55f7321efeb5ec5369f0c72ef31a7c4` | `sha256:4a133bfb185a18ae48fd5823049fc08a8f7c3bae72cbdc412939f97c5a50f02a` |
| 42523626 | `sha256:b9f1e0e6a23d13e657796d29bf5376718981bfcfafb481442ed5bafc5b835acb` | `sha256:6e805795a0667d07e9696f391032f90de02b2c79ad9460728b3cdd42492e2999` |
| 42537128 | `sha256:8b675e22e62da74b7b93e8cf1bf0d44f878fec916a261a7cdc70b5350040465b` | `sha256:f31deabb02726d75c18a40b2d995298b530dca8d11e99ec8cf0808e5e6241e54` |
| 42501839 | `sha256:06d2d49b79298626975f85f10d5a782ce95ef515a911aa00245a8da010eea953` | `sha256:0e347fec10ff3ee64d98d4a98fc7c703e6dbd0c7dc53c0850ee99a1044e080cd` |
| 42513260 | `sha256:11a6dc2a511078a3cfb89a21ec4d6307fc8fae595e4e56847947565ec8769cfa` | `sha256:39b008c6dad7fba41c494dd32d85511bdd68283ae3460f7fd30c1cde84ce0c74` |
| 42533603 | `sha256:c5f10480375701f2a8fe33ebbc0be23b3abe14e0cac1604b68f09a72e9619458` | `sha256:68c5d4a2a64942a642938e97b6500db63b83e2f674b3914eeff6b7864b1f3adb` |
| 376770771 | `sha256:d94f9db82159a99e5438420b8bb804129c6c0dfc1247f8a013372f79f47443c7` | `sha256:be06d8a283cee0cd4a0deecf25c3c454e647a765f30948e4704200da42b9cd27` |
| 42493917 | `sha256:08d609029230125cb26296912e206ab8c467f7cd90191b4cce3d7d7648f43b01` | `sha256:c5797dffb7d47a056e5f360c740123f3ad5eb04b5fe388119d360e987f115bd6` |
| 42495008 | `sha256:986e7e87da25dc90794ba159dd60a51bf8c578f6d10e394724d42f9dab81de77` | `sha256:5e689b1b301f2e49f75106c055374301bf3a9b63abaec91d113a16515dcf6f9c` |
| 42535583 | `sha256:20734ee53940718e41a550cd056b4e2c128d7726166505708ecc97dfe39b5a14` | `sha256:58b5e38c435630a25c91ec8331b237ae58b5f405e13804ccf818fd24a6fe222e` |
| 42507371 | `sha256:e5cd06d6ae4b98ce6d374345c749e0f82eef90abbdde91050eb548ad5ab6c6bb` | `sha256:16876769d1e3b642b86408f7e4d47efe4afda78f87a8e5c40002baf608462013` |
| 42490906 | `sha256:b30f4e5bbf54aec055643d145b6f1c79e5b2ccf67ee7560c94b176e110d77fe5` | `sha256:68b955c2076849d63fb158e6c8aeca6fda70e57c870d7739f576dfc388a79bf5` |
| 42535296 | `sha256:e57ab8b06d775e6a174ffcb1ef488d521b6e2bc8e6d012ad94b0e3419a1c3fc6` | `sha256:14059aaf23cbc9e6aa8a08c8cd3d29deab629cbc25b66f66b35fb9ca5febc504` |
| 42528913 | `sha256:031b2d9672d2c20f6930022bd1435c0831a0344ce6b2308a133efbde64d0643c` | `sha256:2ba6ba9bb51a4dd3f7960881f623e4930896c4752a9f00ffab97e4191d876149` |
| 372815429 | `sha256:6d30a12e6dd60ac09ddfa93a0dbdb504321104ad996090974d9450f816c7871d` | `sha256:b441c038ed2425aae026b80a8bce9e0826a3614ca4ade55d1a07171c8d9d8dfe` |
| 42484565 | `sha256:2b4e567da6547aaadfae4d886fd434d238152f697fbf9a965f66a56bc67cb6e6` | `sha256:3c910497628e18fc7ff1dd802fcb1df8e531190f34ed8536e4e01dcb2dfb6c85` |
| 398067543 | `sha256:c31805a8f2fe07a145596204cca4e741d1523a826653c098d2c1015777d22488` | `sha256:66853a748251b4ee93b1dc5f47b5bcf91a9ef5c6f110161305120766f266ded8` |
| 42498183 | `sha256:06549a3daa9628023cb59e30fbd1e17943fe9a335d90fa126d6af565b2228435` | `sha256:84caf6823cb7bf8dd34f32380c4519abe9720785e124664594a5064ef639d138` |
| 42517801 | `sha256:0e58f1e275036037efa98666306685b4e3dc424777f192cab81c682c0d322a49` | `sha256:9d2370b283ba8d88116ba6ad6f646de525f1c475cc55cbf9ff0f948f03a2cb5f` |
| 42517450 | `sha256:b5e32df59916e925f82d1a608c0371b48aa578956e12c84bf6ecd7644b1f25cc` | `sha256:ba2a7ec59894ef675764a1b46fe0fa858834e758c0cc5bc2b529159f3c69b16c` |
| 42509538 | `sha256:dd0fbef43df11d990855a45f7c02380cdaeb8416af2b832b29cc755f1cbce322` | `sha256:5b5eed8e000d7ddfa5cdeaae7829c91afcfd873e54dd6515216e16c0ec6a60d3` |
| 42497470 | `sha256:e09457d9f26ec765f6fecbd47e9b908edc83c1e4235c5bc144543b90e128d423` | `sha256:230bc776287850527f31f0415aa53bcc48cf03c770abd6182e73205a6ef5ed78` |
| 385180600 | `sha256:ffbbfdcac5064bd8291778c244c94393fd1884b11f097caaed8706a99b7b590f` | `sha256:d6aef7e5be44c351545eb028149e58e2dd78f5d59e02d7f98bc929f49dbfeff3` |
| 42540967 | `sha256:74a6e1c804b637ea137f3148e37a0a9cef5660b8bf0650cd61d408626db2244f` | `sha256:0cfc76df618624e5f6633deea98c9378f47658cbeaf8911be1b199ef16efda79` |
| 42538713 | `sha256:bd5af29899e703ab944bb0d0611f4f35d17ed1b97d068c6d88224d770c3f1ccd` | `sha256:e68d71aadce090f75e2936c29b9d4d8bf1918648d8e3f2d70e7d8436245a8216` |
| 42541235 | `sha256:d0dc97c2ccacde61b4e84e7ae1fa96de6c7e5aedb7f32e091f53b2b83678f5a6` | `sha256:aeb3cbfa8182e5d5f5503f7bdf5102d4ec4d4db128712188e8bfb70712a10379` |
| 419085594 | `sha256:0c236d2541977b674bc369f965047f2f064e8071d77895fc4fcfe0610c5e79ea` | `sha256:89fc9bab8a445f5055978b0893e747d32f34a43747a07e8d9ee2cd9a33289eb2` |
| 42474243 | `sha256:e5b582fcd82287e319b01a76f1a6fab66665ec314737bcfb1320a44e9f85af2c` | `sha256:66638331a31df0f210b7e2cb9bd29dfb278122c108adde58eb7f54ec39b239e8` |
| 42519362 | `sha256:d4b235ccee89ed0cd5c189d1c84353b8010e40a05969671af7499d6c60329ee1` | `sha256:71d1d095d30ff5ceb57fb1aee173643a443d66e091cf5e9507943a4482328a72` |
| 372765426 | `sha256:55e83d1f4c77e364d55a08c7d75321912455dab9fb33c689a632c624804b0744` | `sha256:ef73d515933ace0be01c340c36b9ba00c40572f129b4fcc0058d1f966a239f4f` |
| 42507797 | `sha256:02c0eb740c05a508d1f526a3e77ed149255e3104e1128bf6660923c8f8eb603a` | `sha256:5f30a6bf9cb12f80731df546480e1d105bbef6ead4197dd2c40fcc895e46cc56` |
| 400852650 | `sha256:8c2786fda7e9b0a85a6f7bd185e014900861fae3a22dc6ee52c44430b0b55f7c` | `sha256:6873e784f9ad809979866d00b22388ec1a378a85dc09ed7c914fe87f8836b417` |
| 419216923 | `sha256:3f5165804d31c7bfb2d15cdcf061127cb6e7a991fc9d42bc4b30c2f8a6bae065` | `sha256:2fcf83ac52090073e02360aedc1658765f6c3aff6eea9b8e81abea20bb7d25b3` |
| 42535918 | `sha256:35f9027f4c410bf57ba9bf0e7e1cfbb0b405cc7ee3521a41bd21d2c4eede88f7` | `sha256:bc284dd2a1dbe5174fb2e9ec5a11e7d641c3c3234494df7a89ba49bf06e05ec0` |
| 42508331 | `sha256:67f0bb2528280eab88e39b97b3ccec142eb42bf801414b7de35f2c870f7bd4af` | `sha256:4709e9c60f7e50c1210e72caac9352f3de08296e6c3c2e6544187218d1e12863` |
| 42487077 | `sha256:d329d7e5f6d82fef201cba8edb05c336c2fd6d125fd74525af1fe92184e4ae7b` | `sha256:dafe93160528d17a866c925bc1363bab7268474c953d35ebb2da5510fe3d403c` |
| 418437591 | `sha256:1730ddd5aeef6919457b1d6f6fa5df4f6e7f33f0c5f76aa227b6dc1befb88aa0` | `sha256:d057e1628c8af355b07717277368d1f33167856dc3d07bc4a8450d6f9d22ee67` |
| 428759822 | `sha256:0f59b1e68ff602009a2dfb5a1757e44ba3550345b6af6f7a920f7b1b09d88a03` | `sha256:04cb281f51ad097b06183b138fa43ce25a7d29783875687bc32a63e297065eef` |
| 42530150 | `sha256:6bc8fd852634507b337ab1a418f8511f84247d80e4eabd6bca982da11e88a90c` | `sha256:c47ec4a209cdd33816deedd9ec1021d2a8dad4a0460d830b90c2073d5ee484c4` |
| 42532259 | `sha256:d35b7bd5c420dae5ee6378b6ab7db78b4aae8912937f9ece39b3fed78eda2636` | `sha256:09d6630e95957f827bbec118fd210873c6780bd86ca141949b793f90d72831a4` |
| 42506689 | `sha256:f5df819606760e9583ce5e7aed1fefcf1aa65ff402e5cfb1ff302c132f326165` | `sha256:ada09f15fae3bdcceb71d1ff1b85d0123f58d3ef1d63a56b28bfc2a090d34119` |
| 42501527 | `sha256:18ca0cdb20d9fbdb180f14122e4077a7be220f9685bdea536d259e5d4e167ba6` | `sha256:d19a6088cf2828a83f4f48e0c67099aca01890ec046cb054cfb83085acaf8a2b` |
| 42512121 | `sha256:fe6ae4b04c3b535277d07fd55636f8a234405a1be9363729650b1c2bb30f61ea` | `sha256:446f2309ecf8f57be77a8e1e7b2181810923d250f3e91cc658b3a62b58d53724` |
| 42513224 | `sha256:64e7e4f152c81e1c19f9b4bece9865b83e8d76b8905ac315cd5be3b0f2a9829f` | `sha256:8103a405f956e88b732af97105f9aaa388b6dd7f79624ea28ff4a49d523c6ec4` |
| 42536348 | `sha256:abb80273eb8613d59787172004cdba2c7c1ea2bba18d11b5d4eb6dd3daf28d4e` | `sha256:c6727fc98355d3c9f57c5cc117401c7deb6051c1df781ced3304a9c28d75b417` |
| 42507454 | `sha256:d16aa3158d152d78f2daf86467d86b077349566698e2d1e9dcbdab4e6c4b1e37` | `sha256:2c2d292edc1b42ba4d89423bab90ae7479988840f80a6234b762e8210904c1e8` |
| 430110068 | `sha256:bd7bafa8140ff84ba9744cc33e7455cf8b293dda8b68aec195f434c08cf69801` | `sha256:4aced41f9e68b95b821962dc250848cff0a72ddf3407cb481ec1551435bcd2b3` |
| 42478878 | `sha256:3ef93042a61612fc66a9ed636176de0b6a74919c6c515d877223d9977db50439` | `sha256:6282645afe94a32735bf7ab5661f060fdfd5e0339a1e7bd379424d48cb1ee8d8` |
| 42520285 | `sha256:e419b4536b8dbf0dacab02f5e92a7c139350d6265eab14b511bc2378af4e327d` | `sha256:1a7ca39b9c5e18bffc219b9025f897e4226be24dea013e200a0f6cf9ee9126df` |
| 42519158 | `sha256:bf40e36303295d53776a031c050a0dba02d739bb6c7f4f4c91bf4852f4250b39` | `sha256:91513aa882793edcc09b2e15c9a530c3753faa89d5a886e8f77c89597cba3d7c` |
| 42504992 | `sha256:2499adaa7d746489434f2c61d7775307586699e9f9739e56abb60ad2d5142c2e` | `sha256:41d9ce1d6850c456c16c8fb35c979ece9c9ab58270aa54d01eb906a587dd0b50` |
| 42509043 | `sha256:9599e0fdda8de3e35fae2fc9f1c1cb2d6ecddc18e08dddbcb19d3a2631550f31` | `sha256:5503a2be16e12e3b95df418f664611cf5f831fcc63df75e7f0d8a90ed2fc06a5` |
| 42477730 | `sha256:83ab5cb106949aa3ee4694f989087c4bf8c118d26f88bf5e526e4c955ebe2dd0` | `sha256:168652e5cddfa8b8271c29882f672479ee90d13e94234938365b597800dcee59` |
| 389339262 | `sha256:48d47ca0b0d670497f7164a2c432f17a5256253d73ccb38998efaf05b90f9109` | `sha256:055024884cf3f772d907953c8981e1b9adb73f4e4e7d4d1231f522779666803d` |
| 42497615 | `sha256:3c984fd55587f532aba9ee7f3d509338974ef90eb68251267171cd88fc5e7b18` | `sha256:a7fffca7884fa859b7317711e751981fc95cb74dcc98cd1efae99f17d9a04878` |
| 42504982 | `sha256:3025f50c2a428138989efe05061e575722baf9e548667db2f8f2977103a04c6f` | `sha256:bd9e1c4644291c143e081ff0b7f1c03597da4065fe07ef908256d8efa1930c62` |
| 42523621 | `sha256:bc0418bb65b83a1e584980593727c0355d4920bc42e75a4e32639b7f783da3af` | `sha256:0dbaca09782ea79d8bca71dc1b0a9837825f78519ddf253d3e208fada4a912c6` |
| 42504817 | `sha256:56478d6caad221949e0e338931d1f80e2519d79fb7bca900582a264fbd50341c` | `sha256:4fcad7285772aa6b52c83eea8b54b946c928f3932b9cb5fa5c57e6ffaf27b692` |
| 431836200 | `sha256:ffa51c6874e8cc6a9986d6c466e623c61ee57d25790b35fcad63802ab3214bc3` | `sha256:2da7e828814a42a719c00f8e955c8151ca5d18af80dc5efad56642bf8a44cc11` |
| 42471867 | `sha256:a3aa26ef8d1eda9c8eb353e7c71a89d010e79d71e64f88764d18465041854086` | `sha256:83f04342bd0cdb63331e216b035aa88cddeb4d3acf1e2af1759b0b7f7baf3476` |
| 42524081 | `sha256:f55c3e4a8371e23dcc926bfb8a535ede68cdc46786354c5e6c7456fbe4114b80` | `sha256:6c7455368f11272136a7a38fcaba272fe3123a74ec9ff782d0e06c70167073cd` |
| 42530604 | `sha256:914d00d6a1956a8735983b4d649ebbea1b0d0e40b0b6c6ab1494f0dcef44e2a1` | `sha256:128c5c4bad2fe37c68dfbc1a018c211beea57f95ef2e490266d11053e5f10542` |
| 391975654 | `sha256:f5bf99dea03ffc85d595073590411f8780d64f9594bbb82f55319bb3fb8d9dbe` | `sha256:221c9544980c36890d422ce91148726602f6b96d58db54a4f27d9aa68b122b79` |
| 42501937 | `sha256:f86afb1915e945ff8ca5b1dca29aec23b9c0fe4ad8f3bdaac6845d9e975d780a` | `sha256:18525203f1c8261e65ae11c781fa28ba48f81bdd9d333f562d01ca84e82a8dcd` |
| 42524478 | `sha256:9f410b743f61e32703abb939e2dbe1e49d5480f93b9a72ad17e0dc9074445664` | `sha256:4f7bc44732bf0b7a1859693986fcd7d975de55c87e32a2a148021b7eda9fe0df` |
| 42534178 | `sha256:48a8349523e43bed373b0a88065b27af4d43c8ab63a4ed17c60304c044f9e773` | `sha256:bef0b0034a46547a5264690264770559e897938aeb7b4b41bd4419554dd7e9ab` |
| 42471578 | `sha256:9e7261295d904be376adc76a7bc34d47264a33e4e40f05c202650570949333f4` | `sha256:db6cee5f162377489be67d830c85339d3607941ecbf946142c8a983df4eb9f48` |
| 42507109 | `sha256:979af85bcad41ff805c1aef6ba9768c31c57ae533e923434cb5192289381af73` | `sha256:852a125ed2f91b0f18ff8fda8e902f5c1f7121fd39e7308dc107578242f9029e` |
| 42531667 | `sha256:f1cfd72bdc6de0f3905eff92d874257db37305e4399acb2fdc48e1dfb43df920` | `sha256:7b1a90096cc3219123c34dda17dc0a589d4290fe9c7e3f1b443aea91cc4a418d` |
| 42481776 | `sha256:ac60a1fa9b05d211a3b5c5f6d8c6f7b0b1e085ff70ff7c97b73e8364f692164f` | `sha256:6299b828e66029f501421fdd50c5a8409db7e611bb5074d4d7aff300e9d77f06` |
| 42491771 | `sha256:5d164908e846b2492fdfefe933d45f6cb6d18249c5ff549233312a1575835485` | `sha256:1b950b711215488c3f486fcc4416028729b5355b9825fe748e015559c2f282f4` |
| 42494963 | `sha256:62d66325a99acbb8049718a2102fb5d197e4f48ba3752bc27e39043cc715c9a8` | `sha256:d7cd562414bf38ca35168032a832497561b6d68f1cb3e575db84b0846b30ff08` |
| 42534483 | `sha256:efa4773d4794c10323a648a978e983c30a541de53929dd9a5afb8c71dd98a608` | `sha256:6ac3eac2f64af4bde37a5a07119610f86bd1831e1d06aae5d0ec09d883a10f7e` |
| 42490855 | `sha256:c4c68112464df67527059b619339b0c5a694f72d127b0dc4b3b5775749fd763f` | `sha256:ec544b6130df74e4116a9a0becf94cf587189b941c8e8f0d04e9ed295dd46a61` |
| 42513703 | `sha256:2461c20d33fa1f3791e55e65b6f601cd87b8fc7b9c098ee32cb91bf12e3574b2` | `sha256:03f7982a7e470a003a66757682338d6e29dfeaec6e973c3054f074422757dc90` |
| 42539882 | `sha256:a98759eb34b9e171f6b6607670f447d126344d736dbbc282d9625bc57bf524c8` | `sha256:eb5bdac3dd9d46d987d7ac5e04895484dfe33cc698dc4ce0028fa012050c43df` |
| 42530675 | `sha256:372a37018e51f3b0b1ccf5b5776cf849eccbdcc1e77b675af13757e4fbb11b49` | `sha256:d66b36177dd3fdc2ef0f3c016d54d8418c0b91114c9c1037b7abe64238a69c4b` |
| 42486135 | `sha256:c115ce3916020bbfa77e9550d700b780006ee49a22e45ad7f904736296050eb7` | `sha256:befa62456131bfb4d21e95b4c43706a43e504b985a15b617683912a2d44b64bd` |
| 428041877 | `sha256:02ce8573d196906e743cecb79efe27921522ec5cdad2f15cfb0eda5bf6969fcf` | `sha256:5f762263514acd059eb28e35431ab74d8ba34ed562a4a16fe9d6d760f83df9a6` |
| 42498519 | `sha256:72dbcb18198400a88bc68c66cfa63bbc44d2ab35a206734aeffeb68f0ddcf399` | `sha256:cd9ea4c04c89b3af68d9ddffcc48748199e7a9971bdf3524d885349d82959d8e` |
| 42500973 | `sha256:c6e3c6d38a2d95a135ff5a375a18d457033fc6bcd35bcdc874b9c612cecb9fca` | `sha256:ee1b5b1dade9fead8d943caedeef7fe9631f6f607f414f30b743c4db0e55694c` |
| 42493434 | `sha256:2bf6415a16bd6b765524628cd0e7fcb2b99ad370d9fe57e66ed57adf60d4adcf` | `sha256:2924ae6ca7d6803b65467c5be23df6080688d973151e346bf19586b7f77fd0a1` |
| 42513141 | `sha256:5e826fe1873d7d3eecd3ab255fb5089d65753eb0b1504c54974333b4925171cd` | `sha256:52b927b743ef2b98598f80100c3c840bb7f4c3d25b8fc0be4ecacac66cc590e2` |
| 42530600 | `sha256:0a559ca17a95a5dadaeace5c9b6af630c9621c6e975f484754c61132e7d5cf99` | `sha256:d9a9f71e41aa64bfef94f0e75ddeb5192d0de08fa5f7deafea9934f462e5984c` |
| 42510082 | `sha256:a141c54e82fba2b4e5a38a66d34d5bbca4cdb50fa9cef81b6bc7430b21f7ce11` | `sha256:8af577e87b0fd4da7626c5698336a7ed4f08866804b5514910a9c32151d60ed2` |
| 42540492 | `sha256:593e86d70da872c1dd52cab7645024e829784f10e8d5df6bf14b4f6214370d33` | `sha256:0a041158570bcb7e414ab9876ba71c0b99b2e4ebc5c1448e9e9896d0e79b2e48` |
| 42500437 | `sha256:8afab61553ca59f34edcbd7e8ed3ca2a96d81a765b0500ce125c11165c6c4485` | `sha256:3f55cecb4bc2df23e2582168ca3beb772a186233111144ddc551573661f01918` |
| 42526958 | `sha256:ced426b4bdfcc28510ed6840d0478f79f28080140d7205c9dd5dbb5a55433489` | `sha256:99622f1484d1ee1369c33a004f37f883edd12f480394149ce77e96055690eb8e` |
| 42526895 | `sha256:ccbf929ca88cd7f99b60c077e477fa5eede07a2d80ac3e7fd5814f7ad6e0a28f` | `sha256:b27220fc4542784244c5a941ac90bf4450c771d0409d94ebce7f99a102d804f1` |
| 42507237 | `sha256:d533338b516b23e06be28977d3b45c88deacf107b958a138b22ec104cf0e9f97` | `sha256:46a01aff4bbfdf730e4243ee563b506f84635deb0c3b159d14238227b4c2280a` |
| 42534139 | `sha256:9daab10c7be346e58771f3299d20140e960d7379c827ae9c294eda4b0603fd2f` | `sha256:0e9180d80c91fd3ebeafa0d4940bad3f5f94d05a4444ea15bdbf38a696b89749` |
| 42499399 | `sha256:423600dbb9e66277f6a167d4d43884bd476b25d845ef9705d937cd871a6c7226` | `sha256:b1acf3f7eed326176e104f706179e50d1480cc0ec3189c436a968dd5437e5cbe` |
| 42529482 | `sha256:5f204bbfed4fe8d46f04f51f7870528078099d80ade8798a7020f85c1b6435cb` | `sha256:77eee356cb00b32f90b0bfd6d44f55fe6e487ce93d5edae353016b857204d292` |
| 42493686 | `sha256:1715c535d93df19a72b256aa33fc863ab18575a87b93313b3d8e66f137b29b20` | `sha256:80e212971489e676091c07345ea19400f8bfef585ff504bffc758c6d8e9f4a96` |
| 42490848 | `sha256:f506fef54a68fb8c2ae70fa9464a14a69d86dc94470d7e5e4e8ec1bf086b6c3e` | `sha256:a002900df9111a4047dc00c91719d6132cea9858fe937d54b1a7a36034dcbe09` |
| 42517782 | `sha256:bfb7d3f3b735dd26af2071bb8dd10c5472f182bce5d97af9797b8e7baa203258` | `sha256:0223c46631829520950d4501756541947918c5b884cc055f7bfb0665f075c93a` |
| 388326072 | `sha256:9aea69b50845c1f27923a956815fd84a21ddb9b0354be79129c367ed972a9851` | `sha256:1c4398e715d56fb85a2ce04041e9f8eddacb98adf916bb4e9e02fd8be43bb545` |
| 398052995 | `sha256:990f308a7a29c8b5f282e7c602965d08c46caeb770a8abb9d0b566355bf9e8a7` | `sha256:11442d7b350b508485c6ada80dc7173a27cafe7775907233734d33d750a70612` |
| 42524913 | `sha256:dd41aa99d9cd8b00cc90c7bfb1670a83af6fd637797461e82ec9f9b8624820db` | `sha256:0d57905a8b665cf8dc1937fac9e08da547292ab2d389ed186b804c9f02da64f0` |
| 42489816 | `sha256:131fb44571d83e4cbd2b628cc1d41e6d97a040dd6fa7b110001ee193ce756219` | `sha256:111f1d86c67f687775a856455b2c9f7c21522e4a5d7d6d358b1b6f3bde01d151` |
| 42473094 | `sha256:6e1886ea85407c09b8bcc7cf188893a61d4ab1870d3af31a9b2f81abdad2cec5` | `sha256:4b8a9e596b0293e38ec5995c6c60186bf9068a35529cedd93e82fe69dd59ca84` |
| 416298149 | `sha256:8f6dadc26433709ba4b8a0363c7de016a9757bb90a5e9b0f8ef1b1e88db73323` | `sha256:3b9a0cf5b60b976f02c4e60c7ebd0bdd6aeb66163d1e79cd30581bb6d107e41a` |
| 42485965 | `sha256:0e7109e8e32ace5e5fba58e0c45ca6d6faea1c0e92c5c97a3990b98686227a5e` | `sha256:8d721043dfc56d7dc109185c0ddfd1aa6ad6a1452895707d609c3dc15513b033` |
| 42530909 | `sha256:034521d14ab1c5ada989bd3f177463998e4939906f3fccc1c9ffbb915908125c` | `sha256:f02b177c1395fa2edab25e2e82e6e4d9827efbc30d17c5558a6708f7e16d7e79` |
| 42529052 | `sha256:e3b82dd45a4c42bcea37a36c17b0c314653e110749777ba12eea818ab409c1d8` | `sha256:1428095346f2cae1af25b845b495500d9fa6e429c3dd56b31ed1e4dcfdcdd4c6` |
| 42499483 | `sha256:b33171ba3207c359eb4b8e1ed92db4e3b038e441e930eed1cefbd96a82919925` | `sha256:bd17ed32de9729ddf44789049cadf60c1b478057f41dabf356f4561420368def` |
| 42517406 | `sha256:7b645eae27012a1b141ec1ebd8decd28fa563ffe83434a01c2874a666cb85c21` | `sha256:d6c5e5b4775cf272ef412bae89836e7a638b8aca2b283fe601dc49960f8f4650` |
| 42511970 | `sha256:8d8b37f916bab44348ef7f8402cdf9c7a251a190609e6017df5ecf79a50b3145` | `sha256:ae0bef11917588c0a77f99df4b12e268e13b0344f7de26fe008b976bd1af3fe8` |
| 42493571 | `sha256:ee6955460e8ce989fff4b0000e626b8ba4c8a1184f382eda0ed535e8eb6dc417` | `sha256:f9a787847c229dcaacc1161fa723212a99d7236882295a26915b4ecd998e9e84` |
| 42534332 | `sha256:879555b1ef6b3ab59956dabaad09bdbaf583ecc75899fa9979fcfdc7fd607525` | `sha256:95ba4d919db42b84fdac27a7df731e240160ba3865021909f8899c972eb03200` |
| 42518038 | `sha256:fce885bd28185e1f08512fad0085714b32526187f7041fb7941965e8fd8de124` | `sha256:a39f744acf1af2ee7bc23c154acfebaea01b7f58cd3b193a752617920a5d5a55` |
| 42534276 | `sha256:d10fdca07a8f8f5e5f740debac536367333c56ef1e266dc69b9d052fd28d0345` | `sha256:364cfa9e84cb89140c04a9c38ef1f46951a916067c46df36cf2e940273df84c0` |
| 42477252 | `sha256:27b555a64cc38840885c14d288efe7be60e97a6b3cded12afe3fb538daabab3c` | `sha256:1bf4671388ba7ee5d8f634eb3c0a4c151c819cd5acac24bf0f8ecc7656f6055f` |
| 42512333 | `sha256:fd885bd518cae991447aaa853cc37323f15cbb3a0b6c44ddc8b8150bdd168784` | `sha256:fe0d7b31cfb48ce74f5d6a65cd0e65f2fb197e9053a85132071b598359c57db3` |
| 42509485 | `sha256:64e913b80b1875c1e5deecc73b7e48b29d503c56ac0ab7f81bb84c18e95f0f9d` | `sha256:3cbba3d5444559d82a6932a6518caf54cc813e13d7042de1fb69a2b3003a620f` |
| 42474837 | `sha256:3725cf878db116af0363eba5f37b51be79a476d4f1e1caef31b78ddf631fa0bd` | `sha256:610b7392d26bee498fdf02cd4d03069f41b436b03c5e41d5dec8c7b7bfb5d645` |
| 42509841 | `sha256:d9ae1439b1b10c76cb4a3a58c026bb7c89c46f754aa5a1170c2e61a8feeb384d` | `sha256:519a4f439f720aa508f23d0a60c8d7f6682a9ca60a496021ad7305642385bf0c` |
| 42474141 | `sha256:a85495c04a945cd916f8fe026945ab8b86234c3070c45c5763a0e6f82b2659d4` | `sha256:645712a61f6eba46194d4f37c998a3dab3666d192f7200e7d614d8633617694a` |
| 42534536 | `sha256:df1b057a2a62cfb3453a4cfad8daa03842ecee05e06912b7f6bc0d114311d9af` | `sha256:81e2f376bc3008ba4aafaca008867408a7d1f7be81a98289ea46c8c1df230f3c` |
| 42531114 | `sha256:69622102a788be54b3fe57c5da6c27ee38195baed235479a19d50e0da9c7edcb` | `sha256:f6628aae685c8e4aec906a3f54f81fa6cdf36420e43340fe83d32366b9389b65` |
| 42531102 | `sha256:e9bc6d69a15b0fee506371e05c721a7d40479992d2387eafecfef7dc21ad9cfe` | `sha256:4905cbd1a8844f3b92702ea368f8dfe76e2e401bd73655c25ad208e4d2dc48a4` |
| 42528035 | `sha256:0853823424b06efd2da5dd63059a7a1af6bd1dc4dcd13d5f8fd91cdd757cb17e` | `sha256:11d2f2d55a5503af5c3fcd92d62548510f1ed497fa15b1b5e879f16ce18fda00` |
| 42503978 | `sha256:2cd7ca5893f8ce7bdeb1de68d642e9299e0472cdb48e6d70713cabec8dea6548` | `sha256:0ce9a216cafbd2269c2b17fdf012c23b4c7f826f50a34e1985b989cf89a41a35` |
| 42495624 | `sha256:be4213f9060f18082f16c84ddecb5d483abdd81ed8320999732f0a5b0a9570e8` | `sha256:3b3ff00971bb6f8b074aaf5749946b7105cb361edd0816e672b5ff2a14b99d74` |
| 42493084 | `sha256:007dadba88b883d491cbb44e2cde04bb5aeed79abcede185a4450f95fe263383` | `sha256:01354677aeec75e93efbdcab7187ec1017bb0658e1169bbc3370681b2df6f3f8` |
| 42481321 | `sha256:f01cd707595da63f41cc343968b29647e4cdec4f2122ae6738e434ad69d96ad6` | `sha256:8f1bb689c86aed637670ee3ecbba37c575dcdcefab8a02ed9ee8a5ee1b2cfb5b` |
| 42479388 | `sha256:9c0eae0cee0695c902bcdb048ca867c90671cdff36c90233f504335979d7cc78` | `sha256:c2d74e03af192aa456ca9fdc8b21998f9194a3167dc098fc96987037b5900410` |
| 42477679 | `sha256:55f4281aa6e03b255c46a74be03364010446d5ba649db95cbff6c49b084e4936` | `sha256:8e7e603c3c6329daa5cc1e59f0b68460e7aaa5c241c6d0eb10fa1e50868b0629` |
| 42537907 | `sha256:7d32486386ddde7230edcfe2ea2eec8600d3e557f88647adb646af3a26d0dc5f` | `sha256:607c133a6954cdbdac35f7afe55cbefa6530dffa01fd072511e05302d792c405` |
| 42537072 | `sha256:e41bcf0919656a4e278992c93de91d8ad80940331a45617a8444d0d37f352483` | `sha256:30bebf8e891aafa10ff6b6d0f77b5108b8e6e9a6e29e7a759d8aee50327812db` |
| 42523836 | `sha256:03afa53caa8af8235ebba10da6f63482e5fcee114201ac3c756b81cf65e97059` | `sha256:51d2d8b51f2c8718e2e95af58532e73c0f609b59bf00e85be0b128f5afcdd03c` |
| 42516081 | `sha256:a6656e677703c4622e6b33e5fc9748c98dcb67295f14da201058199f68c3850a` | `sha256:c1b3e92c56736e2c9bd3f80ae7f063b9674c2271f00a4bc4c82b62f2b411ed1e` |
| 42508233 | `sha256:e456ab65e92d6c8caef1852d1b8e21483d52acff29070fcc73f38b87528bc9cc` | `sha256:8cb1d7bdce0e24ecf51518a8cc9f4f305f05e227f169e55adc8b444f43de7736` |
| 42480985 | `sha256:8752caa750397f040e2efb528d55a43b2f9972b5a870e9cb82f41ea6d7932027` | `sha256:90ca3cfaf4838df8a6fb8f5f87b5de2653e3202c1954b88d1efb99262a730bab` |
| 42480178 | `sha256:9a9f91295025848c5f9d7aa3ca587c3deda6719ff65513c9b37f141eb6deb5d5` | `sha256:4ab22b3070604f3408427139959e059f7992a3f17d581c923fcc45f1dcf993e7` |
| 42475596 | `sha256:3d84392c91e8329d901173fbad47b9b891d200c40ebc74520d3cc7904d9e3b34` | `sha256:ff20109f448c2f0acf222c8522e0e8f9d6e5c4c7a2cb21fa54611c5aa9c6a5ed` |
| 396777457 | `sha256:9e97b01a2a41fc8ab71522b10451ca9b410451de369636b56919d261958156b5` | `sha256:c88a3422a071fdc0f948ee790149b9cef4ff89cdaf12bd8d3d4cbb1c9a267eb6` |
| 42538578 | `sha256:4d028db31922d28cae115d03cf7a66a1584651b8779713bbe1c718033026f358` | `sha256:36f5252c8a661eb1546dd4f09f55a6093061cc25bbff93cc7852ff0ebd819729` |
| 42535152 | `sha256:250e20a55de4e6cbd9df5235c643c7f0bb3abf4d7c8d6e90c83ef954fe08f43d` | `sha256:2b400d97ee643d470ed7f1c2e8b2dc752d4a85193678ff5b4e831305eba9b063` |
| 42533116 | `sha256:51e1c15e8a3f8aeef6fa47dce3451c7daa551e5d64ce2cdfa481ba8d317e5d92` | `sha256:1c2d72a2f9b2c31955361e1c89e9d3b1a11a0b8d083a63a7d0a33d2692e8f82d` |
| 42531837 | `sha256:0893618e3cc0e0e6f4ac03650d2798af157701410cf865431111831458c59579` | `sha256:c74beaca634ee83f3198952cc32fef30bf9356bdcafd7baeb771a44655cce935` |
| 42523611 | `sha256:e6551f6871840c5dc125f6c57d90fb863591c74fedab28f84a644b895dca3a58` | `sha256:968e96de820a155c7bfdbe1381425c03132859060cff42c1fc0b1a9f41da0d0b` |
| 42523423 | `sha256:3cf24297e457984e5af2a0937aeddaab8fc4ca566198ee13cd575b1b807490c7` | `sha256:b3509e7a535ded0d61b6ea81caf272f52f2b74ffd08403aa2b4cae8914610eef` |
| 42522920 | `sha256:14237766699db832cb9fefbb720bf7eaddbdc03910229f9fd9e25e2636db073e` | `sha256:33eed05a4d36efded79766ee9262390975f19bd44d233185f8d9875e77165ac4` |
| 42513913 | `sha256:8389fda0200a7d572cb74d72ac79ad40909eb0cee7d12bb7cff3b9088dc8ff4f` | `sha256:d97dc4742d3db6e1bcb2f550c9f6e6db863a3071b872255510c4e0a1a853b3f5` |
| 42504315 | `sha256:1242cf808fdda8706486c235613b3e9b7f1a258a3d36972d0e14d6ba47a5c5ec` | `sha256:30fd0b8933cd8c7c23b430a69cecc92aab371fc843146894481075f06686b35b` |
| 42499204 | `sha256:02f6b9c45b6a2102d8861c6fa30debe4cc5917de43906944536638741538cc25` | `sha256:da58545f1f969f818d3c999f0ea284d5ec80d48ab9fb604aac4d6cb17d4b08e2` |
| 42493450 | `sha256:5237e5724b30ddcd1d0f9c354e34a2db602351fe0ee818832567447d7265ff74` | `sha256:e50475c7e65f7dd339e03097d9319d1f2870a5b9355eadefc9baf1ca9ea6c502` |
| 42481640 | `sha256:f1d4d03bd335346642db306416fa776d5a73369828b34de2472d45aebd971a53` | `sha256:95c1f775571804ed2e65e51b6d6544ed6ba943a2ad9fd5cb04c358e2b360b2dd` |
| 42478821 | `sha256:fb90f054f300e5aff13fd8ba81a512a029c3178ea537b1a86a46b7d6f08a98e9` | `sha256:cd8c4384f09646f3c885a7292ac371ee0058586a33656c7e819ddd61c424c1d4` |
| 42477534 | `sha256:cb6e59b94e741e0062258a29b4af7b7707d7e2851686764cc084942574c40a75` | `sha256:de689d7290c670eb204ed60073a4ba2d9578206af06c69374ddd3385a161c86b` |
| 42475763 | `sha256:6ec263df6c276bbda3af570fcd69114b33f9bc21005db13b701603b7594a053b` | `sha256:c7fbe263a496ecbf6a65147e88a8c0c690347546e98b09b8f9803a0aede08e65` |
| 42471373 | `sha256:4d42edaeb81552ceeef0763ab5648c3c51b727d065678bb0597d2229099215d2` | `sha256:a059cf71faa8fddb0f0466222cc2a4a0290d3274fe6f4c5648078974216d6e7d` |
| 42470226 | `sha256:a5e8c3db73cb97f2139cd623e148ac8435fbb78c467e6df69d5caba29b9bdd36` | `sha256:90233cf045f238f8b862c84c16c271390f1a4836ba34bf1978f7f1e2a47cc8e0` |
| 383911300 | `sha256:9cc0542461d4198674422ba293e2d6aee5dc3364c136e8908692b1f90cc9aba3` | `sha256:c44ad483ac731b243601d120343d35792ea742e018fe81368ed9e065bc0cd944` |
| 42530523 | `sha256:71867f175d02140a437b60aeccc84a701903fcfe25dc3783d5f6f225622f8ed1` | `sha256:8339a8784475e7db1b97d358558f39bee62ead6e9d88dcf83c688d0605d7963e` |
| 42519335 | `sha256:c636e145f457c14e02ce24962732dfd9c0074ab0de2ba1c308575a0934082e2e` | `sha256:52fe21dbb7af75ba9b9c38be9bbdc9b8bb888b203331af5c331f8be8dedfbfcc` |
| 42519027 | `sha256:d5602b58357847ed26c0c057a6090580740e11a7ab124d33f3f890eaf2e50915` | `sha256:f8a7b23f276a68cd50754ad19bebd108ca3e47bc50215ea212c1730d30d1eba1` |
| 42518834 | `sha256:7857115b852fb35a3b0c4eddea06c5afe1a52476689f9daa7426bd81c91789fc` | `sha256:a13acc41e52571d0b6053031ec6ee0208ea28f5581f05777ed341f2e4fe4d79d` |
| 42496566 | `sha256:91e1311082f7caf7727c0985d70c1b5618ff20bc2da44ae94aa4aeaba61e64e2` | `sha256:fc17c1322364dd484eb7b409e43115721d0b02945b3f1ecc5192434b30bdde1d` |
| 42495859 | `sha256:e23eff49477c48f87b527cb364c3f5c0e02439a55a2745a17070e1145e6102e0` | `sha256:7d01f3891692fd5df528fbef662fdbb0a3a299cdcb697b8fd0eec5b19cd0af39` |
| 42484344 | `sha256:7352efbea35757c1be1ce61a4cc0649d799ddb3a274d53e436f353d06e79049d` | `sha256:c2e69d785c04bdd73fdb80bbf82253f28db6a86190bf1e707eb004983b079d1d` |
| 42481995 | `sha256:896f2597adb219c29a62983f464b326aeae4507060ad401e3312ab59a2af7fb4` | `sha256:2caf1aabcde3637c0c79c01b5f91d48770df18ee929afc54cfa2395ccbfd6e49` |
| 42481931 | `sha256:6a26c73c1bc17f824138e8273de5392373c05ce91b3add0431c12b50c614b843` | `sha256:56acc281b38535f1cd84cc273ba73e454b41e0813e8949605431f0e8e48b8d0f` |
| 42474865 | `sha256:a22cb0b50741bca0eec0ff49217ee0eb2a97304f5a9bde48265ed1fae89ce95a` | `sha256:d1cec5b0169e8a7ab19a22a5bce3e5fe26ce2c4dbeb2fabb96ad648ff4588659` |
| 418125747 | `sha256:85e9c6ab675ca7c790663e0ee5dc43569c8110d883e1763989aa3be713f04120` | `sha256:e7897d40dd830f1b6090c4b8d655556b8e2f632003cc742b78faac98028f76c8` |
| 398568085 | `sha256:15ddccf333d140e0334630c7762af024d8e878bd2932a7050ed61232d02daca1` | `sha256:5ab07770b93d2db30539f31cfa627f27441d256d68d5db7f62913409d3237756` |
| 42540734 | `sha256:9d2be7f05f13f007d42644b26a5c18835d512304aea39b000c28f0a2b79be834` | `sha256:328f5adba56842463867f6c401991099f80990593a0d79852f1ae0c823deaeac` |
| 42538169 | `sha256:01d07408b73e5874dd709e24bda6a39d5e00d1faad64d24981d53253b2dc4008` | `sha256:001927608bcbd9ae55f17ab6b412c5dd46c7472eb3a016b218dca48ba5f1cd6b` |
| 42533365 | `sha256:2f6f6b3b693c8828332254acbbab6d60432f74b8ac07b281f09a4ea3d1a2533a` | `sha256:753d17b7435c8ef37ca03587c64992e095155c9390526a4edaddda361a62f37f` |
| 42530572 | `sha256:a8ade3ef625f70ff7be117d92ec229aa7990ca7a21d742fae6162b4bcfbbe34c` | `sha256:60356d54b29d9cb6b47488ab9cbfed82b780dce2610ff6b04e192efb189e03bb` |
| 42525625 | `sha256:62312a07ecd86dd2792dffd03cd8920da86278621eff40a78317b44a48323953` | `sha256:c166962c800d9d0057a63eb3dd6a27fc012f072b249d2cc57baf138b2e57c259` |
| 42510066 | `sha256:7a670ec3719a8a6f0409575ce2d30f67105ce323a8541498fa54a5ac65f531e0` | `sha256:052d8f8d196c306b3aa8c707ad602f53ef208cb6d6c7250acd2e24edc5258bec` |
| 42509541 | `sha256:34fb645231b2423e25f95a5d066c80d2d5e60bd2db1f65f751226f8c8be3bd59` | `sha256:622c583ac22cc27c061c3d044b4b7277a78b296bf085e55266c16ca1ab051b41` |
| 42501526 | `sha256:f9c8c39d81dc44f657f85b5dea473381d317bc89353e68133ee186a4952aee6d` | `sha256:a2debaef033896b9eaad455a5ad9fe3804f58251e9a0384f65936caca10f6fe0` |
| 42494810 | `sha256:3abb03f829431eeadb388a61892a514e815cf9bf545c119854102aaa6ce9d6d5` | `sha256:a04aa94454ddf182257c1c9b3907a6a5510b59ffc995979b5034f4d07df2ff6a` |
| 42493622 | `sha256:9835730132536b1de144cb9fb897e81605f094d60d88b6391755967749907cdf` | `sha256:051d1b91a240ebd0027e2f066934a91b1e8b2652b2baacafc1d72e63e0312358` |
| 42479832 | `sha256:fa2b9e9fb5bad83ae31d5a301ae8e279893dc4d24a223af7d68ba9bc10b9b7ed` | `sha256:d6709935eb8f8706999f80399e4abc14a57b0ab0b138816eafa93f07c057ee73` |
| 385742125 | `sha256:6c31db1454b2b784da510990809e03273782d1fbaa06a750ffb82be917c3e02b` | `sha256:e13f7f7be5bd1bfe1d7b144307ae469fa09405d412ce8ba24d2122c95322774f` |
| 377977949 | `sha256:1e91a4eaa7a33f2d5d6b77f7325f2e9919f235d209b09b43fa4f7906f127108c` | `sha256:6222198b1599e290bb5fb923a25d36c54fa0cfb54a0ea390b7648308f2156590` |
| 372547397 | `sha256:c9506bbf244219301d6d7bb5a56b0c9552ad46e376a234866cbddb9fc11ad81e` | `sha256:660bcfd9f7f87fa78911e65701a0d0692df2bb92c2fc30e913edb0a45bf6e586` |
| 42538426 | `sha256:ec6e8639029bcad7556ecf40c7b05fadad02c3a03404eda00f1e2b588d80641e` | `sha256:3ff70f90a4e03b73a44e74c55c5981e6f6bb36fedd08ee2b708504cfcab92a1c` |
| 42538148 | `sha256:106eed0f6fb3ed98c2df432affd8a6a9b37174e198add48b8fda2d232e8d161c` | `sha256:ee9c509ac387166c51d60bd5139c4c28869459d394f16d26455a88a3974197c1` |
| 42520210 | `sha256:b4625ac30c3bcf7c47e9f8e37ff0d603ed9e1f77080a79f264b075021abd1235` | `sha256:ccbcdddb4b107da0f1f59802e2d4499fe18bd9e89a69640bd7f527fbd0bbe719` |
| 42516926 | `sha256:8616f313b0d3f7af0884d5f95f7370dfe70a7e67217f95b14faebd26c2a4149c` | `sha256:c13efd8b6d584ebeb85a5000c630413c1129498fa3df1dbe355a44395d9b2d91` |
| 42510536 | `sha256:6f4ebd9ef6a214bf7536c8008b42dfe5adf3d0bc7fd4addd5109d69b981a15e3` | `sha256:874b3f59adef63d41303bd8c219aae6ae8e20d1d22b699c6d23bcf93895aad9a` |
| 42510210 | `sha256:8c2df263a3098d14c5dfdab7c3f24c3dcdbe6af2dcec076c1631881b567d214f` | `sha256:ce9dc86127a63d17376a9da7b7ef0d06844bb61775c821e69b8dcabde3942d08` |
| 42481315 | `sha256:ae7672c26ef6fccc636604583f660d5cbfabd5854d48a23fae81a459fb0ade13` | `sha256:9820e2f4207892d171abbae40ac6b3592fa64c3214a54442524cccb917171b20` |
| 42470096 | `sha256:cbcebe3ff69838956370328be0d560d4deab60ac2ac167ca998a457881109f7b` | `sha256:7f458061101128b4586abdf5a608cd0b1e76883ca3f77233b6cb4d3bec89cb13` |
| 42515541 | `sha256:2bfd3b8ec35f46738b6f4c7142200be516517344eabd10a8f009e4068513bd8f` | `sha256:25caa6118f73dd9ce9f613257ab93dca48043d7cadb579f6f73b688768180e19` |
| 42523617 | `sha256:c07eaab7844c7c7940073d2deddafa698a82a8d260fad3443140351dd7063e34` | `sha256:a7b92a231ceed7ed18d5a0cce997ddcae60dce9bcddf0f7aa36c095c8e4a0c18` |
| 42508378 | `sha256:f7bbc9655a7d9e36d19da2d48843ab59e934bef80e6b99b84fc0d4bda3b184dc` | `sha256:cffe11d227ff484181a5d8c161d00969300189d1cee8db31ffd9fb9a80a9d5f6` |
| 42506985 | `sha256:dc8d15e63ec0b1f7e457f3d0eb5f0dc8ddc852c3f9e30431af318ace1df888f8` | `sha256:be3c6108e13af5f23c904ea9948647f1fe85ee579d57b335bba9df2c460e7cc0` |
| 42489169 | `sha256:60f6f52e5dd2e3568e69c313eb514e2476da868a50199f557c37a0327ff620e6` | `sha256:3e1172227ace0785fe646db56953e3d40c57dc78abb06564c61aadd15e280d51` |
| 42506986 | `sha256:6402656ba238e21f0f2235048bbd704bfc21f2166dd1d5993ff0d7ade071b868` | `sha256:4b0624a847d8c87b0d0f61434180dbaeff27e675532b78bdda39b72189072040` |
| 42491330 | `sha256:2f7bb55e5fc1b669555f217c4e61b1430557e721825e3cee3222f4f6f60691b9` | `sha256:eb14353e2bcf64ffbe25070e3ca4f50eb2c53bf8bb1c8eb402f1272754bf074c` |
| 42481509 | `sha256:6d0f6f63061226dc23e3ab824a0e77dc2cc5c275aaf773b83c5f07682dda5b7a` | `sha256:530174c5da8b22f66c97d001c052386b396e4db1978f7f5764676faf3ef4d57e` |
| 42506595 | `sha256:5961c20aa99ca299a30b6ae415fecaebb06e3bd62798613004fbe8b6976cbb7d` | `sha256:a549e8de5b3dfac3efddd9c737ea3c231996aa071afd51ee807247f4af372798` |
| 396958483 | `sha256:1990ae8231d1278c5596986f414e9d0dadfb340982facbb23c1b6fb468856d9d` | `sha256:9e5eaf88934f2e08f5ccc858908fa13e8b4385c61d7aabb2e33b6d1709272165` |
| 42497478 | `sha256:ffc0dcff2ab401e4e3a5a31f3da098cb4f04505bfc906cd00e0b5c27164dc1bd` | `sha256:69ea986158e3887b0d4659b46fa298398786dbc1dd575ded63857b61c7c2c8e9` |
| 42523019 | `sha256:329cc4827b5483a4e1cb6f2b0ba3b2ae004a3d7bab73a800a733e9ec4be44cc0` | `sha256:4b5a8fcb790301d850f05c5e681e0d29a8aadf4383c84aafd7aff98af9ab4f36` |
| 42505653 | `sha256:951b35855d09a8d6bba495b4d60b40257421adcdb2b2da07d6a11350174404d4` | `sha256:9f62b0cf2eca0dfee539afb7bcdc415deba97d5face9f44e6d17546ceb865521` |
| 415083665 | `sha256:a0554da52066e05468afb458d4277778d1e3dda026c43269034e7327d3dbc06f` | `sha256:aae6585b8563ada5813ad9d9f85356b701392929a517f961e7ce416056a7c57c` |
| 42529935 | `sha256:3b61a17f15e43229816cac094f0f9bdf7fc98273124ff32c2e6b67e1374bd18c` | `sha256:b6dbce18478a033a2f4956db6cb83bc821e92373d03493b35d88bec6dc92dc5d` |
| 42521948 | `sha256:899d5cbc7c3f3c7a7818508bae593d01adf7e1f27888a1eefcc95053dafa18af` | `sha256:511a65cb86e7c9deca7e73262177e44482c66d1ec75b412f209ae71a58fb50f2` |
| 42517942 | `sha256:ba9e71c1bfaa4ed7fa761d376696e7fb25d58f565f32912ddf91755e70e4b8eb` | `sha256:38de0a82d9e27295c57e27d10f22cb246a110f392978625ae56cd035106d0236` |
| 42475106 | `sha256:0db1e7c82834414c975893a2c2980332131dacd9ef84477c5f38658752910429` | `sha256:6bd3f8efb2ec7b4a5203c83f7b58888144f3677fa4bcbf2a3ab6a738e9bc8142` |
| 42496387 | `sha256:b23fa4c7fc8160a8b9a7479883be8751b6015bc48c5d89505a85468bf97ebccb` | `sha256:5f0466c4f46935ed08b590fd12a8678c477df8dd2069887a6ead5496a2d4f789` |
| 368490563 | `sha256:bd5c51a7761c81252ee10eb1e1946631bf42d966c964ace8cab6234b42402033` | `sha256:05dad0772604ab8bda8324dc404ceda463fdfd11a4dece15b1949fb73371bb50` |
| 42536100 | `sha256:a09363dc0520ea7392b38372a0ec5ccf1d7262f84f1fc3350579289e691cb99b` | `sha256:0df07220d3e17d2b7083a018234d0f74674be4afdebac79e9511d2691f25780d` |
| 42525016 | `sha256:42bb518966109f6a8de15f84f09053846dfdbbc4f84840ccdcec86573b30ac17` | `sha256:16548eb5333984630fd2ef28087ad5ea196650f8e6ce427be92cecb6c4fb895d` |
