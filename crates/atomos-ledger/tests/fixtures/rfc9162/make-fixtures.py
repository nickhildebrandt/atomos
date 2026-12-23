#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Writes `probes` from transparency-dev/merkle's proof probes.

The probes are the RFC 9162 (formerly RFC 6962) inclusion and consistency
proofs of transparency-dev/merkle's `testdata/inclusion` and
`testdata/consistency`, each a JSON file, written here one to a line so
that the crate's test reads them without a JSON reader:

    inclusion <index> <size> <root> <leaf> <proof> <ok|err> <description>
    consistency <first> <second> <first root> <second root> <proof> <ok|err> <description>

every hash in hexadecimal, `-` for none, a proof's hashes joined by commas,
`~` for an empty one.

    python3 -I make-fixtures.py <checkout of transparency-dev/merkle> > probes
"""

import base64
import json
import pathlib
import subprocess
import sys


def hexed(value):
    if not value:
        return "-"
    return base64.b64decode(value).hex()


def proof(values):
    if not values:
        return "-"
    return ",".join(base64.b64decode(value).hex() or "~" for value in values)


def main():
    checkout = pathlib.Path(sys.argv[1])
    commit = subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    print("# RFC 9162's inclusion and consistency proofs: the probes of")
    print(f"# https://github.com/transparency-dev/merkle at {commit},")
    print("# testdata/inclusion and testdata/consistency (Apache-2.0), one to a")
    print("# line, as make-fixtures.py writes them.")
    for path in sorted((checkout / "testdata" / "inclusion").rglob("*.json")):
        probe = json.loads(path.read_text())
        print(" ".join([
            "inclusion", str(probe["leafIdx"]), str(probe["treeSize"]),
            hexed(probe["root"]), hexed(probe["leafHash"]), proof(probe["proof"]),
            "err" if probe["wantErr"] else "ok", probe["desc"],
        ]))
    for path in sorted((checkout / "testdata" / "consistency").rglob("*.json")):
        probe = json.loads(path.read_text())
        print(" ".join([
            "consistency", str(probe["size1"]), str(probe["size2"]),
            hexed(probe["root1"]), hexed(probe["root2"]), proof(probe["proof"]),
            "err" if probe["wantErr"] else "ok", probe["desc"],
        ]))


main()
