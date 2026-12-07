# Verifying a Probative verdict

A Probative verdict is a signed JSON document. This guide is for someone who received one, a maintainer, a reporter or a coordinator, and wants to check it **without trusting the person or the machine that produced it**. You do not need Probative for the first two steps.

**Contents:** [What you need](#what-you-need) · [1. Check the signature](#1-check-the-signature) · [2. Decide whether you trust the key](#2-decide-whether-you-trust-the-key) · [3. Check the images](#3-check-the-images) · [4. Run it again](#4-run-it-again) · [What a verdict proves](#what-a-verdict-proves-and-what-it-does-not) · [Examples](#examples)

## What you need

- The verdict file (`<id>.json`).
- For step 4 only: the case's `probative.toml` and its PoC file, Probative and Docker.

The verdict format is defined by [`verdict.schema.json`](verdict.schema.json) and [ADR-003](adr/003-verdict-format.md).

## 1. Check the signature

The signature covers every field of the verdict except `signature` itself:

1. Remove the `signature` member from the top-level object.
2. Serialize what is left with the **JSON Canonicalization Scheme** ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)): members sorted by name, no whitespace, strings escaped as ECMAScript does. Verdicts hold only objects, arrays, strings, integers, booleans and `null`, so no floating-point rules apply.
3. Verify `signature.value` (base64, 64 bytes) as an **Ed25519** signature ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)) of those UTF-8 bytes, with `signature.public_key` (base64, 32 bytes).
4. Check that `signature.key_id` is the first 16 hexadecimal characters of the SHA-256 of the public key's 32 bytes.

Because the signed bytes are canonical, re-indenting the file or reordering its members does not invalidate it; changing any value does.

[`tools/verify_verdict.py`](tools/verify_verdict.py) does exactly this with only the Python standard library, about 200 lines you can read before running. Its Ed25519 code is the reference verification from RFC 8032.

```console
$ python3 docs/tools/verify_verdict.py verdict.json
valid signature by key f3a526f0b21c3b8d (key not in --trust)
outcome: reproduced
```

Any other JCS and Ed25519 implementation works too, for example the `cryptography` package in Python or `openssl pkeyutl -verify -rawin` with OpenSSL 3.

With Probative installed, `probative check verdict.json` does the same and also checks the verdict's shape.

## 2. Decide whether you trust the key

A valid signature only proves that whoever holds the private key signed this exact content. Which key that should be is a separate question, and the verdict cannot answer it, because it carries its own public key.

Get the key id and public key of the person or team you expect the verdict from **through a channel you already trust**: their security policy (`SECURITY.md`), their website, a signed message, a call. They can print both with `probative keys show`. Then:

```console
$ python3 docs/tools/verify_verdict.py verdict.json --trust f3a526f0b21c3b8d=<base64 public key>
valid signature by key f3a526f0b21c3b8d (trusted)
```

or add the same `"<key_id>=<public key>"` entry to `[trust] keys` in your Probative configuration, so `probative check` exits with 0 instead of 4.

## 3. Check the images

The `build` object and `run_image_digest` record what ran:

| Field | What it is | How to check it |
| --- | --- | --- |
| `build.base_image_digest` | The public image the build started from: a pinned OSS-Fuzz builder, a manual recipe's base image, or an ARVO image | Pull it by digest from its registry (`docker pull <name>@<digest>`); Probative only uses digests from reviewed tables in its repository |
| `build.oss_fuzz_commit`, `build.arvo_id`, `build.manual` with `recipe_sha256` | The recipe | The OSS-Fuzz commit and ARVO id are public; a manual recipe's SHA-256 must match the recipe file in Probative's `crates/probative-build/recipes/` (`recipe_source = "builtin"`) or the producer's local recipe |
| `build.build_image_digest`, `run_image_digest` | Local image ids on the producer's machine | Reproducible only for ARVO images, where the build image is the pulled image itself; for builds from source they identify the producer's images and differ on your machine |
| `poc.sha256`, `manifest_sha256` | The PoC and the manifest | Hash the files you were given (`sha256sum`) and compare |

## 4. Run it again

The strongest check is to reproduce the case yourself, which needs the manifest and the PoC:

```console
$ probative check verdict.json --rerun --manifest probative.toml
```

Probative refuses a manifest whose hash differs from `manifest_sha256` (and a manual recipe whose hash differs from `recipe_sha256`), builds and runs the case three times, and compares the outcome and the dedup signature, never the timestamps. Your own run produces new run-by-run details (exit codes, timings, the secret sanitizer exit codes), which is expected.

## What a verdict proves, and what it does not

A valid, trusted `reproduced` verdict says that, on the producer's machine, the PoC made the sanitizer report the same memory error in the project's own code in at least two of three runs, at the recorded commit, built with the recorded recipe; that each counted report came with the run's secret sanitizer exit code; and, with `fixed_by_commit: true`, that the fix commit made it go away.

It does **not** prove:

- **That the bug is exploitable.** `severity_hint` is a fixed heuristic on the bug kind and access, never an assessment.
- **That the report's prose is right.** Only `claim_match` compares the finding with what the report claimed (kind, access, function and file).
- **That the build's inputs were sound.** A verdict is only as trustworthy as the inputs of the build: the allowlisted repository at a reachable commit, the pinned OSS-Fuzz commit or ARVO image, and whatever the build fetches. Probative records the repository, commits and pinned images, but not what build scripts download while they run; a compromised dependency could change the binary, sanitizer reports included ([threat model](THREAT_MODEL.md#system-overview)).
- **That the producer ran an unmodified Probative.** The signature identifies a key, not a binary. Step 4 removes the need to trust them.
- **For `harness` PoCs, as much as for other types.** A harness runs inside the target process and could imitate a sanitizer report convincingly; Probative applies stricter rules to them (see the [threat model, C22](THREAT_MODEL.md#c22-sanitizer-reports-are-bound-to-a-secret-exit-code)), and rerunning is recommended.

And the other outcomes are not their opposites:

- **`not_reproduced` does not mean the report is false.** Three clean runs at this commit, with this recipe and these limits; a different build configuration, platform or limit might behave differently.
- **`inconclusive` is not a failure to reproduce.** `inconclusive_reason` says what stopped a decision (a failed build, a timeout, a crash outside the project, an unsymbolized stack, flaky runs, or output without a report that counts).

## Examples

[`examples/verdicts/signed/`](examples/verdicts/signed) holds verdicts produced by real runs and signed with a key used only for documentation, whose private key was discarded after signing:

| Key id | Public key |
| --- | --- |
| `f3a526f0b21c3b8d` | `IlHkJyoG5fvESkmRfT/NfP9JTnx2SYRfyfQlplbuH10=` |

Try both checks on them:

```console
$ python3 docs/tools/verify_verdict.py docs/examples/verdicts/signed/reproduced-arvo-42522326.json --trust f3a526f0b21c3b8d=IlHkJyoG5fvESkmRfT/NfP9JTnx2SYRfyfQlplbuH10=
$ probative check docs/examples/verdicts/signed/reproduced-arvo-42522326.json
```

Their manifests are the evaluation cases [`eval/arvo-42522326`](../eval/arvo-42522326) and [`eval/fake-p11-kit`](../eval/fake-p11-kit), so step 4 works too; the ARVO testcase is copied out of its pinned image by [`eval/fetch.sh`](../eval/fetch.sh), since ARVO PoCs are not committed to this repository:

```console
$ eval/fetch.sh eval/arvo-42522326
$ PROBATIVE_CONFIG=eval/config.toml probative check docs/examples/verdicts/signed/reproduced-arvo-42522326.json --rerun --manifest eval/arvo-42522326/probative.toml
```

[`examples/verdicts/signed/KEY`](examples/verdicts/signed/KEY) holds the same key as a `[trust] keys` entry.
