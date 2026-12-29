#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Needs the network: it fetches serde-saphyr from crates.io, which no lock
# file of the workspace names, so no registry made from them holds it.
#
# Records the former parser's reading of every YAML file of the repository
# into readings.json beside this script, for the differential test
# (tests/corpus.rs, §5d rule 32). The former parser is serde-saphyr 1.3.0,
# which atomos read its configurations with until atomos-yaml (decision
# 0126); it is no dependency of the workspace any more, so its readings are
# frozen here, made by a program of its own in a directory of its own.
#
# Each file is listed by its path from the repository's root with a reading
# of each content it was frozen with: the SHA-256 of the content and what the
# former parser read, the value as JSON, its keys in order, or the reason it
# refused the file. A reading is appended for a content not frozen before,
# and none is rewritten: a file that changed keeps its old readings, which
# the readings of its other contents stand beside. The files are those named
# as arguments, by their paths from the repository's root, or else every
# tracked YAML file outside fuzz/: the fuzzing corpora hold inputs made to be
# refused, not configurations. Each lies beneath a place the test names --
# PLACES in tests/corpus.rs, the one list of them -- by the lint stage's
# repository rule §5d.32 (atomos-conformance, M0.183), which reads
# that list and every such file, so the test reads each file frozen here and
# a change to one runs it (M0.27), with no edit by hand. The files
# atomos-yaml reads otherwise on purpose -- a YAML 1.1 word, a plain value
# over several lines -- are kept under "by_design" by hand, each with the
# refusal atomos-yaml gives instead, and carried over from the file this
# script replaces.
#
# Run it from anywhere, on the tree as it is: make-fixtures.sh [path...]. Offline (CARGO_NET_OFFLINE)
# it refuses at once, saying so, rather than when cargo finds no
# serde-saphyr.
set -eu
case "${CARGO_NET_OFFLINE:-}" in
true)
    echo "make-fixtures.sh: needs the network: it fetches serde-saphyr from crates.io, which no lock file of the workspace names; run it without CARGO_NET_OFFLINE" >&2
    exit 1
    ;;
esac
here="$(cd "$(dirname "$0")" && pwd)"
root="$(git -C "$here" rev-parse --show-toplevel)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir "$work/src"
cp "$root/rust-toolchain.toml" "$work/"
cat >"$work/Cargo.toml" <<'EOF'
[package]
name = "former-readings"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
serde-saphyr = "=1.3.0"
serde_json = "1"

[workspace]
EOF
cat >"$work/src/main.rs" <<'EOF'
//! One JSON line per path read from standard input, NUL-separated and
//! relative to the first argument: the path, and serde-saphyr's reading of
//! the file or its reason for refusing it.
use std::io::Read as _;

fn main() {
    let root = std::env::args().nth(1).expect("the repository's root");
    let mut paths = String::new();
    std::io::stdin().read_to_string(&mut paths).expect("the paths");
    for path in paths.split('\0').filter(|path| !path.is_empty()) {
        let text = std::fs::read_to_string(format!("{root}/{path}")).expect("a file");
        let reading = match serde_saphyr::from_str::<serde_json::Value>(&text) {
            Ok(value) => serde_json::json!({ "path": path, "reading": value }),
            Err(error) => serde_json::json!({
                "path": path,
                "refused": error.without_snippet().to_string(),
            }),
        };
        println!("{reading}");
    }
}
EOF

if [ "$#" -gt 0 ]; then
    printf '%s\0' "$@" >"$work/paths"
else
    git -C "$root" ls-files -z -- '*.yaml' '*.yml' ':!:fuzz/' >"$work/paths"
fi
CARGO_TARGET_DIR="$work/target" cargo run --quiet --release \
    --manifest-path "$work/Cargo.toml" -- "$root" <"$work/paths" >"$work/readings.jsonl"

python3 -I - "$root" "$work/readings.jsonl" "$here/readings.json" <<'EOF'
import hashlib, json, os, sys

root, lines, out = sys.argv[1:]
by_design = {}
files = {}
if os.path.exists(out):
    with open(out, encoding="utf-8") as kept:
        frozen = json.load(kept)
        by_design = frozen.get("by_design", {})
        files = frozen.get("files", {})
with open(lines, encoding="utf-8") as read:
    for line in read:
        entry = json.loads(line)
        path = entry.pop("path")
        with open(os.path.join(root, path), "rb") as file:
            entry = {"sha256": hashlib.sha256(file.read()).hexdigest(), **entry}
        readings = files.setdefault(path, [])
        if all(reading["sha256"] != entry["sha256"] for reading in readings):
            readings.append(entry)
document = {"former": "serde-saphyr 1.3.0", "by_design": by_design, "files": files}
with open(out, "w", encoding="utf-8") as written:
    written.write("{\n")
    written.write(f'"former": {json.dumps(document["former"])},\n')
    written.write(f'"by_design": {json.dumps(by_design, sort_keys=True, ensure_ascii=False)},\n')
    written.write('"files": {\n')
    rows = [f"{json.dumps(path)}: {json.dumps(readings, sort_keys=True, ensure_ascii=False, separators=(',', ':'))}"
            for path, readings in sorted(files.items())]
    written.write(",\n".join(rows))
    written.write("\n}\n}\n")
EOF
