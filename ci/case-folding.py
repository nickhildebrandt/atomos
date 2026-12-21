#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Writes atomos-matching's case-folding table from the Unicode Character
Database's CaseFolding.txt (decision 0205).

The table must be of the very Unicode version unicode-normalization's
decompositions and combining classes are of -- one folding, one version --
so the version is the crate's `UNICODE_VERSION`, which the folding's unit
test holds the table's `VERSION` to. The file is the UCD's own, of that
version, fetched by hand from the Unicode Consortium's site
(www.unicode.org/Public/<version>/ucd/CaseFolding.txt) and checked here
against its SHA-256 before a line of it is read:

    python3 -I ci/case-folding.py CaseFolding.txt \\
        > crates/atomos-matching/src/folding/table.rs

The full folding is statuses C (common) and F (full); S (simple) and T
(the Turkic letters) are not, as `toCasefold` defines it (The Unicode
Standard, chapter 3, D145).
"""

import hashlib
import sys

# The UCD version unicode-normalization 0.1.26's tables are of, and the
# SHA-256 of that version's CaseFolding.txt.
VERSION = (18, 0, 0)
DIGEST = "a004797658a457bec4dc11683e39f69249ea3b595b752dbea6721c4c9f587b0d"

HEADER = """\
// SPDX-License-Identifier: Apache-2.0

//! Unicode's full case folding (statuses C and F of the Unicode Character
//! Database's `CaseFolding.txt`) of Unicode {dotted}, the version
//! `unicode-normalization`'s decompositions and combining classes are of:
//! every character whose folding is not itself, in the order of their code
//! points. Written by `ci/case-folding.py` from that file (SHA-256
//! `{digest}`), not by hand; derived from the Unicode Character Database
//! under the Unicode License v3 (ATTRIBUTION.md).

/// The Unicode version of the table.
pub(super) const VERSION: (u8, u8, u8) = ({major}, {minor}, {update});

/// Each character whose full case folding differs from it, and its
/// folding, by code point.
pub(super) const CASE_FOLDING: &[(char, &str)] = &[
"""


def escaped(codes):
    """The code points `codes` as Rust escapes."""
    return "".join("\\u{%04X}" % code for code in codes)


def main(path):
    with open(path, "rb") as file:
        data = file.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != DIGEST:
        sys.exit(f"{path}: SHA-256 {digest}, not {DIGEST}")
    dotted = "%d.%d.%d" % VERSION
    lines = data.decode("utf-8").splitlines()
    if not lines or lines[0] != f"# CaseFolding-{dotted}.txt":
        sys.exit(f"{path}: not CaseFolding-{dotted}.txt")
    folding = {}
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        code, status, mapping = [field.strip() for field in line.split(";")[:3]]
        if status in ("C", "F"):
            folding[int(code, 16)] = [int(part, 16) for part in mapping.split()]
    out = [HEADER.format(dotted=dotted, digest=digest, major=VERSION[0],
                         minor=VERSION[1], update=VERSION[2])]
    for code in sorted(folding):
        out.append("    ('%s', \"%s\"),\n" % (escaped([code]), escaped(folding[code])))
    out.append("];\n")
    sys.stdout.write("".join(out))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: case-folding.py CaseFolding.txt")
    main(sys.argv[1])
