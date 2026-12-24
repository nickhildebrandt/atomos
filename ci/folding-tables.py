#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Writes atomos-matching's folding tables from the Unicode Character
Database (decision 0205): the full case folding, from CaseFolding.txt, and
the property Default_Ignorable_Code_Point, from DerivedCoreProperties.txt.

The tables must be of the very Unicode version unicode-normalization's
decompositions and combining classes are of -- one folding, one version --
so the version is the crate's `UNICODE_VERSION`, which a compile-time
assertion and the folding's unit test hold the tables' `VERSION` to. The
files are the UCD's own, of that version, fetched by hand from the Unicode
Consortium's site (www.unicode.org/Public/<version>/ucd/) and each checked
here against its SHA-256 before a line of it is read:

    python3 -I ci/folding-tables.py CaseFolding.txt \\
        DerivedCoreProperties.txt > crates/atomos-matching/src/folding/table.rs

The full folding is statuses C (common) and F (full); S (simple) and T
(the Turkic letters) are not, as `toCasefold` defines it (The Unicode
Standard, chapter 3, D145). The default-ignorable code points are written
as the property is, unassigned ones among them; which of them the folding
keeps is the folding's to say, not the table's.
"""

import hashlib
import sys

# The UCD version unicode-normalization 0.1.26's tables are of, and the
# SHA-256 of that version's CaseFolding.txt and DerivedCoreProperties.txt.
VERSION = (18, 0, 0)
CASE_FOLDING_DIGEST = "a004797658a457bec4dc11683e39f69249ea3b595b752dbea6721c4c9f587b0d"
DERIVED_CORE_PROPERTIES_DIGEST = "09c928886a178fcafd93c29e4bd59073a058e5a100b716d425cb563ab50f68c9"

# The property of DerivedCoreProperties.txt the folding drops by.
DEFAULT_IGNORABLE = "Default_Ignorable_Code_Point"

HEADER = """\
// SPDX-License-Identifier: Apache-2.0

//! Unicode's full case folding (statuses C and F of the Unicode Character
//! Database's `CaseFolding.txt`) and its property
//! `Default_Ignorable_Code_Point` (`DerivedCoreProperties.txt`) of Unicode
//! {dotted}, the version `unicode-normalization`'s decompositions and
//! combining classes are of. Written by `ci/folding-tables.py` from those
//! files (SHA-256 `{case_folding_digest}`
//! and `{derived_core_properties_digest}`),
//! not by hand; derived from the Unicode Character Database under the
//! Unicode License v3 (ATTRIBUTION.md).

/// The Unicode version of the tables.
pub(super) const VERSION: (u8, u8, u8) = ({major}, {minor}, {update});
"""

DEFAULT_IGNORABLE_TABLE = """
/// The code points of the property `Default_Ignorable_Code_Point`, as
/// runs of consecutive code points, the first and the last of each, in
/// order.
pub(super) const DEFAULT_IGNORABLE: &[(char, char)] = &[
"""

CASE_FOLDING_TABLE = """
/// Each character whose full case folding differs from it, and its
/// folding, by code point.
pub(super) const CASE_FOLDING: &[(char, &str)] = &[
"""

# The end of a table.
END = "];\n"


def escaped(codes):
    """The code points `codes` as Rust escapes."""
    return "".join("\\u{%04X}" % code for code in codes)


def read(path, name, digest):
    """The lines of the UCD file `name` of the version at `path`, its
    SHA-256 checked to be `digest`."""
    with open(path, "rb") as file:
        data = file.read()
    found = hashlib.sha256(data).hexdigest()
    if found != digest:
        sys.exit(f"{path}: SHA-256 {found}, not {digest}")
    dotted = "%d.%d.%d" % VERSION
    lines = data.decode("utf-8").splitlines()
    if not lines or lines[0] != f"# {name}-{dotted}.txt":
        sys.exit(f"{path}: not {name}-{dotted}.txt")
    return [line.split("#", 1)[0].strip() for line in lines]


def case_folding(path):
    """Each code point whose full case folding differs from it, and its
    folding, from CaseFolding.txt."""
    folding = {}
    for line in read(path, "CaseFolding", CASE_FOLDING_DIGEST):
        if not line:
            continue
        code, status, mapping = [field.strip() for field in line.split(";")[:3]]
        if status in ("C", "F"):
            folding[int(code, 16)] = [int(part, 16) for part in mapping.split()]
    return folding


def default_ignorable(path):
    """The runs of consecutive code points of Default_Ignorable_Code_Point,
    first and last, in order, from DerivedCoreProperties.txt."""
    codes = []
    for line in read(path, "DerivedCoreProperties", DERIVED_CORE_PROPERTIES_DIGEST):
        fields = [field.strip() for field in line.split(";")]
        # A binary property's line has two fields; an enumerated one's,
        # such as InCB's, three.
        if fields[1:] != [DEFAULT_IGNORABLE]:
            continue
        first, _, last = fields[0].partition("..")
        codes.extend(range(int(first, 16), int(last or first, 16) + 1))
    if not codes:
        sys.exit(f"{path}: no {DEFAULT_IGNORABLE}")
    runs = []
    for code in sorted(set(codes)):
        if runs and runs[-1][1] + 1 == code:
            runs[-1][1] = code
        else:
            runs.append([code, code])
    return runs


def main(case_folding_path, derived_core_properties_path):
    folding = case_folding(case_folding_path)
    ignorable = default_ignorable(derived_core_properties_path)
    out = [HEADER.format(dotted="%d.%d.%d" % VERSION,
                         case_folding_digest=CASE_FOLDING_DIGEST,
                         derived_core_properties_digest=DERIVED_CORE_PROPERTIES_DIGEST,
                         major=VERSION[0], minor=VERSION[1], update=VERSION[2])]
    out.append(DEFAULT_IGNORABLE_TABLE)
    for first, last in ignorable:
        out.append("    ('%s', '%s'),\n" % (escaped([first]), escaped([last])))
    out.append(END)
    out.append(CASE_FOLDING_TABLE)
    for code in sorted(folding):
        out.append("    ('%s', \"%s\"),\n" % (escaped([code]), escaped(folding[code])))
    out.append(END)
    sys.stdout.write("".join(out))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: folding-tables.py CaseFolding.txt DerivedCoreProperties.txt")
    main(sys.argv[1], sys.argv[2])
