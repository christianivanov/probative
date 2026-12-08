#!/bin/sh
# Fetches the PoCs of the evaluation cases that are not committed, and never
# runs them on this machine:
#
# - ARVO testcases, which declare no license, are copied out of their pinned
#   image (see docs/EVAL_PLAN.md). The image is pulled by digest from the
#   reviewed table and a container is created but never started; nothing
#   from the image runs. Cases built from source whose PoC is an ARVO
#   testcase name it in [extensions.source] arvo_poc.
# - The curl report group (eval/curl-h1-*) downloads each PoC from its
#   disclosed HackerOne report, as the reporter published it: an attachment
#   by name, a fenced code block of the report text by index, or a range of
#   lines of the report text (code pasted without a fence), byte for byte. The bytes must match the SHA-256 that the manifest's
#   [extensions.source] table pins, or nothing is kept. Needs curl and
#   python3.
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

# The PoC file of the [poc] table (a [claim] table has a file too).
poc_file() {
    awk '/^\[/ { poc = ($0 == "[poc]") } poc && $1 == "file" { gsub(/"/, "", $3); print $3; exit }' "$1"
}

# A value of the [extensions.source] table of a manifest.
source_value() {
    awk -v key="$2" '
        /^\[/ { src = ($0 == "[extensions.source]") }
        src && $1 == key { sub(/^[^=]*= */, ""); gsub(/"/, ""); print; exit }
    ' "$1"
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    else
        shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}

# Downloads the PoC of a curl report case into $1, from the manifest $2.
fetch_hackerone() {
    report=$(source_value "$2" hackerone_report)
    want=$(source_value "$2" sha256)
    attachment=$(source_value "$2" attachment)
    block=$(source_value "$2" code_block)
    lines=$(source_value "$2" text_lines)
    json=$(mktemp)
    curl -fsS -A probative-eval -o "$json" "https://hackerone.com/reports/$report.json"
    mkdir -p "$(dirname "$1")"
    if [ -n "$attachment" ]; then
        url=$(python3 -I - "$json" "$attachment" <<'EOF'
import json, sys
report = json.load(open(sys.argv[1]))
urls = [a["expiring_url"] for a in report.get("attachments") or [] if a.get("file_name") == sys.argv[2]]
if len(urls) != 1:
    sys.exit("fetch.sh: the report has no single attachment named " + sys.argv[2])
print(urls[0])
EOF
)
        curl -fsS -o "$1.tmp" "$url"
    else
        python3 -I - "$json" "$block" "$lines" > "$1.tmp" <<'EOF'
import json, re, sys
text = json.load(open(sys.argv[1]))["vulnerability_information"]
if sys.argv[3]:
    first, last = (int(n) for n in sys.argv[3].split("-"))
    sys.stdout.write("\n".join(text.split("\n")[first - 1:last]) + "\n")
else:
    blocks = re.findall(r"```[^\n]*\n(.*?)```", text, re.S)
    sys.stdout.write(blocks[int(sys.argv[2])])
EOF
    fi
    rm -f "$json"
    got=$(sha256_of "$1.tmp")
    if [ "$got" != "$want" ]; then
        rm -f "$1.tmp"
        echo "fetch.sh: $1: SHA-256 $got, the manifest pins $want" >&2
        exit 1
    fi
    mv "$1.tmp" "$1"
}

if [ "$#" -eq 0 ]; then
    set -- "$root"/eval/*/
fi

for case in "$@"; do
    case=${case%/}
    manifest="$case/probative.toml"
    [ -f "$manifest" ] || continue
    target="$case/$(poc_file "$manifest")"
    if grep -q '^hackerone_report = ' "$manifest"; then
        if [ ! -s "$target" ]; then
            echo "fetch.sh: $(basename "$case"): PoC of HackerOne report $(source_value "$manifest" hackerone_report)"
            fetch_hackerone "$target" "$manifest"
        fi
        continue
    fi
    # An ARVO case, or a case built another way whose PoC is an ARVO
    # testcase ([extensions.source] arvo_poc).
    id=$(sed -n 's/^arvo_id = "\([0-9]*\)".*/\1/p' "$manifest")
    [ -n "$id" ] || id=$(source_value "$manifest" arvo_poc)
    [ -n "$id" ] || continue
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
