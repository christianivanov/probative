# ADR-007: Inject the PoC through a derived image

- **Status:** Proposed
- **Date:** 2026-11-27, revised 2026-11-29 when it was implemented

## Context

The PoC has to be inside the run container, which has a read-only root filesystem, no bind mounts and no network ([ADR-001](001-sandbox-backend.md)). The obvious tool, `docker cp`, does not work there: the Docker daemon refuses to copy into a container whose `ReadonlyRootfs` is set, whether or not it is running ("container rootfs is marked read-only", in `checkWritablePath`, `daemon/archive_unix.go` in [moby/moby](https://github.com/moby/moby/blob/a63d92884480c7e6e5985264a0d2c8f6ec262957/daemon/archive_unix.go#L183)). The PoC should also be part of what a verdict pins, so that a re-run uses exactly the same bytes.

## Decision

- For each case, Probative makes a small **derived image** from the build image, without running anything:
  1. create a container from the build image, with no network, and never start it;
  2. upload a tar archive with `/poc/` (mode `0555`) and the PoC (mode `0444`), both owned by root and dated at the epoch. The archive contains only the PoC bytes, read once and hashed (see [C10](../THREAT_MODEL.md#c10-strict-manifest-and-poc-validation));
  3. commit the container as the run image and remove it.
- Copying into that container works because it is not the run container: its root filesystem is not read-only, and it never runs. The run container is then created from the committed image, read-only.
- The image is tagged `probative-run:<SHA-256 of the build image digest and the PoC SHA-256>` and labelled with both, and its digest is recorded in the verdict as `run_image_digest`. The same build and PoC reuse the same image.

## Alternatives considered

- **Build a derived image from a Dockerfile** (`FROM <build image digest>`, `COPY poc /poc/`). This was the first design. It needs an image builder, either BuildKit or the deprecated classic builder, which differ in how they resolve a local image by digest and in how they reach the network. Committing a stopped container needs neither and runs nothing.
- **`docker cp` into the run container.** Refused by the daemon with a read-only root filesystem.
- **Bind-mounting the PoC.** Bind mounts are forbidden in run containers, because one mistake in the mounted path exposes the host.
- **A named volume filled by a helper container.** Needs an extra writable container, leaves state outside images and gives no digest to pin.
- **Streaming the PoC through stdin.** Only works for programs that read their input from stdin, and not for file arguments.

## Consequences

- The run image digest identifies the build and the PoC together, which makes verdicts easier to reproduce and to audit.
- Each case adds one thin image layer, which `probative cache prune` cleans up.
- The PoC is stored in the local image store. Run images are never pushed to a registry, because PoCs are usually under embargo.
