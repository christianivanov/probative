# Manual recipes

A manual recipe tells Probative how to build a project outside [OSS-Fuzz](https://github.com/google/oss-fuzz) with a sanitizer, and which of its binaries a `cli` PoC may run. Manifests only name a recipe (`manual = "exiv2-cli"`); they can never supply one. The design is in [ADR-006](../../../docs/adr/006-recipes-as-trusted-configuration.md).

Recipes in this directory are reviewed and compiled into Probative. You can also keep your own recipes in your local recipe directory (`[recipes] local_dir` in the configuration; `probative recipes list` shows where it is). Local recipes run exactly like these, in the same isolated build container. The directory and its files must be yours and not writable by others, and a local recipe cannot reuse the name of one here. A useful local recipe can be proposed here with a pull request.

```toml
name = "exiv2-cli"                     # the file name without .toml
base_image = "ubuntu@sha256:…"         # pinned by digest; must use apt
packages = ["clang", "libclang-rt-18-dev", "cmake", "ninja-build", "zlib1g-dev"]
repo_dir = "/src/exiv2"                # where Probative clones the repository
env = { CC = "clang", CXX = "clang++" }
steps = [                              # each runs in its own shell, in repo_dir
    'cmake -S . -B build -G Ninja -DBUILD_SHARED_LIBS=OFF',
    'cmake --build build --target exiv2 -j"$(nproc)"',
]

[binaries]                             # what a cli PoC may run
exiv2 = "/src/exiv2/build/bin/exiv2"
```

What Probative does around the recipe:

- installs `git`, `ca-certificates` and `llvm` before your packages, with `--no-install-recommends`: list the sanitizer runtimes too (`libclang-rt-<version>-dev` on Debian and Ubuntu);
- clones the manifest's repository into `repo_dir` and checks that the commit is on a branch or tag;
- sets `CFLAGS`, `CXXFLAGS` and `LDFLAGS` to the sanitizer flags, so a recipe must not set them (nor the sanitizer options, `LD_PRELOAD` or `LD_LIBRARY_PATH`), and the build system must honour them;
- copies each declared binary to `/out/bin/<name>`, then removes the source and build tree. Link binaries statically, so they do not need files from the build tree when the PoC runs.
