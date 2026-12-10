# The Probative GitHub Action

The repository is also a GitHub Action ([`action.yml`](../action.yml)) that verifies a case in a workflow. It downloads the binary of a Probative release you name, checks the release's [Sigstore signature and checksum](RELEASES.md) before running anything, runs `probative verify` on your manifest with Docker, and publishes **only the signed verdict and its Markdown summary**: as the job summary and, by default, as a workflow artifact. It never publishes the PoC's output or the sandbox's logs.

> [!WARNING]
> **Do not use it for embargoed reports in a public repository.** Workflow logs, job summaries and artifacts of a public repository are public, and so is everything you commit to run a case. Run embargoed cases on your own machine, or in a private repository whose access you control.
>
> **Never run it on `pull_request` events from forks**, or on any event that lets someone else choose the manifest or the PoC: the case would run with your workflow's secrets and permissions. Use it on `push`, `workflow_dispatch` or a schedule, for cases you have reviewed.

## Usage

```yaml
on: workflow_dispatch

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest           # Linux x86_64 with Docker
    steps:
      - uses: actions/checkout@<commit sha>
      - id: probative
        uses: christianivanov/probative@<commit sha of a release tag>
        with:
          manifest: cases/report-123/probative.toml
          version: v0.1.0-alpha.4
          config: cases/config.toml          # allowlist and limits
          signing-key: ${{ secrets.PROBATIVE_SIGNING_KEY }}
      - run: echo "outcome: ${{ steps.probative.outputs.outcome }}"
```

| Input | Default | Meaning |
| --- | --- | --- |
| `manifest` | (required) | The case's `probative.toml` |
| `version` | (required) | A release tag. There is no `latest`, so runs are reproducible |
| `config` | defaults | A Probative configuration file; at least `[allowlist] repos` for the case's repository |
| `signing-key` | a key for this run only | The base64 seed in your `keys/ed25519.key`, from a secret. Verdicts signed with a throwaway key verify, but nobody should trust that key |
| `upload` | `true` | Upload `verdict.json` and `summary.md` as the `probative-verdict` artifact |
| `repository` | `christianivanov/probative` | Where the releases are downloaded from |

Outputs: `outcome` (`reproduced`, `not_reproduced` or `inconclusive`) and `verdict` (the verdict's path). The step does not fail on any outcome; check `outcome` if a job should. It fails if the release's signature or checksum does not verify, or if `verify` fails as a tool.

The action warns when the runner's `vm.mmap_rnd_bits` is above 28: sanitizer runtimes of older LLVM versions, such as those in some ARVO images, can then crash at startup and make a case `inconclusive` ([BENCHMARK.md, appendix A](BENCHMARK.md#appendix-a-libjxl-42512333)). Add `sudo sysctl -w vm.mmap_rnd_bits=28` as a step before it if your cases need it. GitHub's hosted runners have about 14 GB of free disk: ARVO images fit, but some large OSS-Fuzz builds may not.

Pin the action itself by commit SHA, like any other action; `v0.1.0-alpha.2` and older tags do not contain it, and `v0.1.0-alpha.3` has no release. The repository's own [`action` workflow](../.github/workflows/action.yml) runs it on an evaluation case after each release.
