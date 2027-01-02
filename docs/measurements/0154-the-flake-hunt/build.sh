#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# build.sh <root>: the workspace's L1-L2 test binaries built in <root> (as the
# mechanism stage builds them), listed in <root>/hunt-bins.tsv:
#   executable \t package root \t package \t target kind/name
set -uo pipefail
root=$1
. "$HOME/.cargo/env"
cd "$root" || exit 2
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-48}
nice -n 19 timeout 3600 cargo test --workspace --lib --bins --tests --no-run --message-format=json \
    > hunt-build.json 2> hunt-build.err || { tail -40 hunt-build.err; exit 1; }
python3 -I - "$root" <<'EOF'
import json, os, sys
root = sys.argv[1]
rows = []
for line in open(os.path.join(root, "hunt-build.json")):
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") != "compiler-artifact" or not m.get("executable") or not m["profile"]["test"]:
        continue
    t = m["target"]
    name = os.path.basename(os.path.dirname(m["manifest_path"]))
    rows.append((m["executable"], os.path.dirname(m["manifest_path"]), name, t["kind"][0] + "/" + t["name"]))
with open(os.path.join(root, "hunt-bins.tsv"), "w") as out:
    for r in sorted(set(rows)):
        out.write("\t".join(r) + "\n")
print(len(rows), "binaries")
EOF
