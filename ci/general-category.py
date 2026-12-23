#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Writes atomos-jsonpath's General Category table from the Unicode
Character Database's DerivedGeneralCategory.txt (decision 0288).

I-Regexp's character class escapes `\\p{..}` and `\\P{..}` name a General
Category (RFC 9485, section 3), so the regexps of atomos-jsonpath need the
category of every code point. The table is of atomos's one Unicode
version, atomos-matching's `UNICODE_VERSION`, which its case folding is of
-- one Unicode, one version, across the workspace: the table asserts it as
it is built, so that a table of another version does not compile. The file is the UCD's own, of that version, fetched by
hand from the Unicode Consortium's site
(www.unicode.org/Public/<version>/ucd/extracted/DerivedGeneralCategory.txt)
and checked here against its SHA-256 before a line of it is read:

    python3 -I ci/general-category.py DerivedGeneralCategory.txt \\
        > crates/atomos-jsonpath/src/iregexp/category/table.rs

The file lists every code point once, the unassigned (Cn) among them; the
table is the same partition of U+0000 to U+10FFFF into runs of one
category, each run by where it begins, so that a code point's category is
found by a binary search. The script refuses a file that leaves a code
point out or names one twice. It writes what rustfmt would: the numbers and
the categories each filled into lines of at most 100 columns.
"""

import hashlib
import sys

# The UCD version atomos-matching's case folding is of, and the SHA-256 of
# that version's DerivedGeneralCategory.txt.
VERSION = (18, 0, 0)
DIGEST = "d6b151d2d40ee9b1876d26f417980f45ffae47b6055ccf7203cb31f07a030f94"

# The thirty General Category values, as the UCD abbreviates them.
CATEGORIES = [
    "Cc", "Cf", "Cn", "Co", "Cs",
    "Ll", "Lm", "Lo", "Lt", "Lu",
    "Mc", "Me", "Mn",
    "Nd", "Nl", "No",
    "Pc", "Pd", "Pe", "Pf", "Pi", "Po", "Ps",
    "Sc", "Sk", "Sm", "So",
    "Zl", "Zp", "Zs",
]

# The last code point.
LAST = 0x10FFFF

HEADER = """\
// SPDX-License-Identifier: Apache-2.0

//! Unicode's General Category (the Unicode Character Database's
//! `extracted/DerivedGeneralCategory.txt`) of Unicode {dotted}, the version
//! atomos-matching's `UNICODE_VERSION` names: the code points U+0000 to
//! U+10FFFF as runs of one category, each by where it begins. Written by
//! `ci/general-category.py` from that file (SHA-256
//! `{digest}`), not by hand; derived from the Unicode Character Database
//! under the Unicode License v3 (ATTRIBUTION.md).

{imports}

// Generated for Unicode {dotted}, atomos's one version: built only where
// atomos-matching's `UNICODE_VERSION` names it, so that the two tables of
// Unicode's data never stand on two versions.
const _: () = assert!(
    atomos_matching::UNICODE_VERSION.0 == {major}
        && atomos_matching::UNICODE_VERSION.1 == {minor}
        && atomos_matching::UNICODE_VERSION.2 == {update},
    "the General Categories are of another Unicode version than atomos-matching's"
);

/// Where each run of code points of one General Category begins, in
/// ascending order: the first at U+0000, each lasting to the next.
pub(super) const STARTS: &[u32] = &[
"""

MIDDLE = """\
];

/// The General Category of each run, beside its start in `STARTS`.
pub(super) const CATEGORIES: &[Category] = &[
"""


def literal(code):
    """`code` as a hexadecimal literal, its digits grouped by four."""
    digits = "%04X" % code
    groups = []
    while len(digits) > 4:
        groups.insert(0, digits[-4:])
        digits = digits[:-4]
    groups.insert(0, digits)
    return "0x" + "_".join(groups)


def filled(items):
    """`items` as rustfmt fills short elements of an array: as many to a
    line as 100 columns hold, after an indentation of four."""
    lines, line = [], "   "
    for item in items:
        piece = " " + item + ","
        if len(line) + len(piece) > 100:
            lines.append(line + "\n")
            line = "   "
        line += piece
    if line.strip():
        lines.append(line + "\n")
    return "".join(lines)


def imports():
    """The `use` of every category, as rustfmt writes one too long for a
    line."""
    names = ["self"] + CATEGORIES
    single = "use super::Category::{%s};" % ", ".join(names)
    if len(single) <= 100:
        return single
    return "use super::Category::{\n" + filled(names) + "};"


def main(path):
    with open(path, "rb") as file:
        data = file.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != DIGEST:
        sys.exit(f"{path}: SHA-256 {digest}, not {DIGEST}")
    dotted = "%d.%d.%d" % VERSION
    lines = data.decode("utf-8").splitlines()
    if not lines or lines[0] != f"# DerivedGeneralCategory-{dotted}.txt":
        sys.exit(f"{path}: not DerivedGeneralCategory-{dotted}.txt")
    ranges = []
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        codes, category = [field.strip() for field in line.split(";")]
        if category not in CATEGORIES:
            sys.exit(f"{path}: an unknown category {category}")
        first, _, last = codes.partition("..")
        first = int(first, 16)
        last = int(last, 16) if last else first
        ranges.append((first, last, category))
    ranges.sort()
    starts, categories, expected = [], [], 0
    for first, last, category in ranges:
        if first != expected:
            sys.exit(f"{path}: U+{expected:04X} has no category, or two")
        if not categories or categories[-1] != category:
            starts.append(first)
            categories.append(category)
        expected = last + 1
    if expected != LAST + 1:
        sys.exit(f"{path}: the code points end at U+{expected - 1:04X}")
    out = [HEADER.format(dotted=dotted, digest=digest, imports=imports(),
                         major=VERSION[0], minor=VERSION[1],
                         update=VERSION[2])]
    out.append(filled(literal(start) for start in starts))
    out.append(MIDDLE)
    out.append(filled(categories))
    out.append("];\n")
    sys.stdout.write("".join(out))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: general-category.py DerivedGeneralCategory.txt")
    main(sys.argv[1])
