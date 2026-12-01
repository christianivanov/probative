#!/bin/sh
# Fetches the PoCs of the evaluation cases that are not committed: ARVO
# testcases, which declare no license, are copied out of their pinned image
# (see docs/EVAL_PLAN.md). The image is pulled by digest from the reviewed
# table and a container is created but never started; nothing from the image
# runs, and the PoC is never executed on this machine.
#
# Usage: eval/fetch.sh [case directory ...]   (default: every case in eval/)
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
table="$root/crates/probative-build/arvo-images.toml"

digest_of() {
    awk -v id="$1" '
        /^\[\[case\]\]/ { found = 0 }
        $1 == "id" && $3 == "\"" id "\"" { found = 1 }
        found && $1 == "vul" { gsub(/"/, "", $3); print $3; exit }
    ' "$table"
}

if [ "$#" -eq 0 ]; then
    set -- "$root"/eval/*/
fi

for case in "$@"; do
    case=${case%/}
    manifest="$case/probative.toml"
    [ -f "$manifest" ] || continue
    grep -q '^recipe = "arvo"' "$manifest" || continue
    id=$(sed -n 's/^arvo_id = "\([0-9]*\)".*/\1/p' "$manifest")
    # The PoC file of the [poc] table (a [claim] table has a file too).
    file=$(awk '/^\[/ { poc = ($0 == "[poc]") } poc && $1 == "file" { gsub(/"/, "", $3); print $3; exit }' "$manifest")
    target="$case/$file"
    if [ -s "$target" ]; then
        continue
    fi
    digest=$(digest_of "$id")
    if [ -z "$digest" ]; then
        echo "fetch.sh: ARVO case $id is not in $table" >&2
        exit 1
    fi
    image="n132/arvo@$digest"
    echo "fetch.sh: $(basename "$case"): testcase of $image"
    docker pull --quiet --platform linux/amd64 "$image" >/dev/null
    container=$(docker create --network none --platform linux/amd64 "$image")
    mkdir -p "$(dirname "$target")"
    if docker cp "$container:/tmp/poc" - | tar -xOf - > "$target.tmp"; then
        mv "$target.tmp" "$target"
    else
        rm -f "$target.tmp"
        echo "fetch.sh: could not copy the testcase of $image" >&2
    fi
    docker rm "$container" >/dev/null
done
