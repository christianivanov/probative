#!/bin/sh
# Runs the evaluation cases in batches, one ARVO image at a time: it copies
# the testcases out of the image (eval/fetch.sh), runs every case on that
# image, saves each result to a JSON Lines file and removes the image before
# the next one, so the disk only ever holds one case's images. A run that is
# interrupted resumes where it stopped: cases already in the results file are
# skipped. The report is rewritten after each image.
#
# Usage: eval/run.sh [--limit N] [case directory ...]   (default: every case)
#
#   PROBATIVE=probative          the binary to run
#   RESULTS=eval/results.jsonl   where results are saved
#   REPORT=docs/BENCHMARK.md     the report to rewrite
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
table="$root/crates/probative-build/arvo-images.toml"
probative=${PROBATIVE:-probative}
results=${RESULTS:-$root/eval/results.jsonl}
report=${REPORT:-$root/docs/BENCHMARK.md}
export PROBATIVE_CONFIG="${PROBATIVE_CONFIG:-$root/eval/config.toml}"

limit=0
if [ "${1:-}" = "--limit" ]; then
    limit=$2
    shift 2
fi
if [ "$#" -eq 0 ]; then
    set -- "$root"/eval/*/
fi

arvo_id() {
    sed -n 's/^arvo_id = "\([0-9]*\)".*/\1/p' "$1/probative.toml"
}

# The ARVO ids of the selected cases, in order, once each.
ids=$(for case in "$@"; do
    case=${case%/}
    [ -f "$case/expected.toml" ] || continue
    arvo_id "$case"
done | awk '!seen[$0]++')

done_ids=0
for id in $ids; do
    if [ "$limit" -gt 0 ] && [ "$done_ids" -ge "$limit" ]; then
        break
    fi
    # Every selected case on this image.
    names=""
    dirs=""
    for case in "$@"; do
        case=${case%/}
        [ -f "$case/expected.toml" ] || continue
        [ "$(arvo_id "$case")" = "$id" ] || continue
        name=$(basename "$case")
        if [ -f "$results" ] && grep -q "\"id\":\"$name\",.*\"outcome\":\"" "$results"; then
            continue
        fi
        names="$names $name"
        dirs="$dirs $case"
    done
    [ -n "$names" ] || continue
    done_ids=$((done_ids + 1))
    echo "run.sh: ARVO $id:$names"
    # shellcheck disable=SC2086
    "$root/eval/fetch.sh" $dirs
    filters=""
    for name in $names; do
        filters="$filters --filter $name"
    done
    # shellcheck disable=SC2086
    "$probative" eval "$root/eval" $filters --prune-images --results "$results" --report "$report" || true
    # The pulled ARVO images, also when a case failed before Probative
    # recorded them.
    for variant in vul fix; do
        digest=$(awk -v id="$id" -v variant="$variant" '
            /^\[\[case\]\]/ { found = 0 }
            $1 == "id" && $3 == "\"" id "\"" { found = 1 }
            found && $1 == variant { gsub(/"/, "", $3); print $3; exit }
        ' "$table")
        [ -n "$digest" ] && docker rmi "n132/arvo@$digest" >/dev/null 2>&1 || true
    done
done
