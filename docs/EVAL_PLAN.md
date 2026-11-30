# Evaluation plan

This document does two things. It names the concrete [ARVO](https://github.com/n132/arvo) cases used to evaluate the Reproduce phase, and it estimates how much of the real memory-safety reports that maintainers receive Probative would be able to handle. The estimate is a decision point: if more than half of the sample falls outside the scope, the plan must propose how to widen it before the Reproduce phase starts.

**Status:** data collected on 2026-11-29. The classification was done by hand by one person, and every number below is an estimate with its sample and its biases stated, not a measurement. The [benchmark](BENCHMARK.md) is where measured results will be published.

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

### Disk and download

The 28 images above add up to about 23 GB compressed, and the largest is 1.6 GB. Cases run one at a time and `--prune-images` deletes each case's images when it finishes, so the disk only has to hold one case at a time.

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

1. **Python peers in the first iteration of network PoCs. Decided:** `lang = "python"` is accepted for network PoCs from the start, on a pinned CPython 3 image with only the standard library; Perl, PHP and third-party packages are not, and harness PoCs stay C or C++. Every public network PoC in the sample is a Python script, and the Verdict phase needs at least five real network cases. This covers the 4 reports that are in and makes several doubtful ones reachable, with the same isolation: the peer still runs in its own container, sharing only loopback ([threat model, C19](THREAT_MODEL.md#c19-network-pocs-share-only-loopback)). Report scripts still need small edits to use `PROBATIVE_PORT` and print `PROBATIVE-READY`.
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

Digests of the `n132/arvo` images as published on Docker Hub on 2026-11-29, checked again on 2026-11-30. Group 4 reuses the images of group 1. Probative's `arvo` recipe only accepts the images of its reviewed table (`crates/probative-build/arvo-images.toml`), and a test keeps that table identical to this one.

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
