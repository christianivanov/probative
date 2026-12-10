# Releases and how to verify them

Probative releases are built only by the [release workflow](../.github/workflows/release.yml), from a version tag, on GitHub Actions: never on a maintainer's machine. Each release on the [releases page](https://github.com/christianivanov/probative/releases) has:

| File | What it is |
| --- | --- |
| `probative-<version>-x86_64-unknown-linux-musl.tar.gz` | A static Linux x86_64 binary: no runtime dependencies besides Docker |
| `SHA256SUMS` | The SHA-256 of each archive |
| `SHA256SUMS.sigstore.json` | A [Sigstore](https://www.sigstore.dev) signature of `SHA256SUMS`, made without long-lived keys by the release workflow's GitHub identity |

Every archive also has a [build provenance attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations) that ties it to the workflow run and the commit it was built from. Releases are pre-releases until the first stable version. There is no macOS binary: on an Intel Mac, build Probative from source as the [README](../README.md#quickstart) shows (0.1.0-alpha.2 and earlier also had a macOS Intel binary).

## Verify a download

Download the archive for your platform, `SHA256SUMS` and `SHA256SUMS.sigstore.json` into one directory.

**1. The checksum.**

```sh
sha256sum --check --ignore-missing SHA256SUMS      # on macOS: shasum -a 256 --check --ignore-missing SHA256SUMS
```

**2. The signature of the checksums**, with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2 or later. It proves that `SHA256SUMS` was signed by this repository's release workflow, for this tag:

```sh
TAG=v0.1.0-alpha.4
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/christianivanov/probative/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

**3. Optionally, the provenance** of the archive, with the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify probative-$TAG-x86_64-unknown-linux-musl.tar.gz --repo christianivanov/probative
```

Then unpack it and put `probative` on your `PATH`:

```sh
tar -xzf probative-$TAG-x86_64-unknown-linux-musl.tar.gz
install -m 0755 probative-$TAG-x86_64-unknown-linux-musl/probative ~/.local/bin/probative
probative doctor
```

## Building from source instead

```sh
cargo install --locked --git https://github.com/christianivanov/probative --tag "$TAG" probative
```

Probative is not published on crates.io yet.
