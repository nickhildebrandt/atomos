#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The JSONPath Compliance Test Suite, made again from upstream's files.

Run from the crate's directory, with a checkout of
<https://github.com/jsonpath-standard/jsonpath-compliance-test-suite> at
commit 9c3681e0822c4ac3c806c5c9b07c3737bc7d82be:

    python3 -I tests/fixtures/compliance/make-fixtures.py <checkout>

Each of upstream's three files is checked against its SHA-256 at that
commit, then written here: `cts.json` with each character beyond ASCII
written as its JSON escape -- `\\uXXXX`, lowercase, a surrogate pair beyond
the Basic Multilingual Plane -- so that the repository's files stay ASCII
(CONTRIBUTING.md section 1), and parsed again to the very value upstream's
holds; `LICENSE` and `NOTICE` with their CRLF line ends made LF and their
trailing blank lines dropped, their words unchanged. SHA256SUMS beside
them pins what this writes.
"""

import hashlib
import json
import sys
from pathlib import Path

UPSTREAM = {
    "cts.json": "9041d15d892e65c6ded600581abed3c2fa988c3987e4dff91db90e5a2eede858",
    "LICENSE": "0a76d5e15eeff92346a8783de64d5164c4d527a163f8599733e4e0ab941b59c0",
    "NOTICE": "e34cdb81d4ace9bfc808641845e63aa63fbc17ec4433256e6b887cb1eeb5fb70",
}
"""Each file's SHA-256 at upstream's commit 9c3681e0."""


def escaped(text):
    """`text` with each character beyond ASCII as its JSON escape."""
    out = []
    for character in text:
        code = ord(character)
        if code < 0x80:
            out.append(character)
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            code -= 0x10000
            out.append(f"\\u{0xD800 + (code >> 10):04x}\\u{0xDC00 + (code & 0x3FF):04x}")
    return "".join(out)


def plain(text):
    """`text` with LF line ends and no trailing blank line."""
    return text.replace("\r\n", "\n").rstrip("\n") + "\n"


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: make-fixtures.py <checkout of the compliance test suite>")
    checkout = Path(sys.argv[1])
    here = Path(__file__).resolve().parent
    for name, digest in UPSTREAM.items():
        data = (checkout / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            sys.exit(f"{checkout / name} is not upstream's {name} at 9c3681e0")
        text = data.decode("utf-8")
        if name == "cts.json":
            made = escaped(text)
            if json.loads(made) != json.loads(text):
                sys.exit("cts.json made ASCII holds another value")
        else:
            made = plain(text)
        (here / name).write_bytes(made.encode("ascii"))


if __name__ == "__main__":
    main()
