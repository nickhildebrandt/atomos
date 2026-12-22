#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The CVSS vectors the scan's scores are held to, with the scores an
implementation of its own gives them, made again.

`scored.tsv` is a vector and its score a line, a tab between: every distinct
vector of OSV's archive of `crates.io` of 2026-12-22 -- RustSec's and
GitHub's, CVSS 3.0, 3.1 and 4.0, 522 of them -- and vectors of every
version drawn at random, of a fixed seed, with metrics of every group: the
threat, environmental and supplemental ones of 4.0, the temporal and
environmental ones of 3.x. Each is scored by Red Hat's `cvss` library
(PyPI's `cvss` 3.6, LGPL-3.0-or-later, read and not taken in): its CVSS 4.0
is FIRST's reference calculation, which Red Hat co-wrote; its 3.x the
specification's formulae. A score of 3.x is the base score; of 4.0 the
score of every metric the vector gives.

Run from this directory, with the library unpacked and the archive fetched:

    python3 -I make-scored.py <directory holding cvss/> <crates.io all.zip>
"""

import json
import random
import sys
import zipfile

sys.path.insert(0, sys.argv[1])
from cvss import CVSS3, CVSS4  # noqa: E402  (the oracle, from the directory named)

THREE_BASE = [("AV", "NALP"), ("AC", "LH"), ("PR", "NLH"), ("UI", "NR"), ("S", "UC"),
              ("C", "HLN"), ("I", "HLN"), ("A", "HLN")]
THREE_MORE = [("E", "XUPFH"), ("RL", "XOTWU"), ("RC", "XURC"), ("CR", "XLMH"),
              ("IR", "XLMH"), ("AR", "XLMH"), ("MAV", "XNALP"), ("MAC", "XLH"),
              ("MPR", "XNLH"), ("MUI", "XNR"), ("MS", "XUC"), ("MC", "XNLH"),
              ("MI", "XNLH"), ("MA", "XNLH")]
FOUR_BASE = [("AV", "NALP"), ("AC", "LH"), ("AT", "NP"), ("PR", "NLH"), ("UI", "NPA"),
             ("VC", "HLN"), ("VI", "HLN"), ("VA", "HLN"), ("SC", "HLN"), ("SI", "HLN"),
             ("SA", "HLN")]
FOUR_MORE = [("E", "XAPU"), ("CR", "XHML"), ("IR", "XHML"), ("AR", "XHML"),
             ("MAV", "XNALP"), ("MAC", "XLH"), ("MAT", "XNP"), ("MPR", "XNLH"),
             ("MUI", "XNPA"), ("MVC", "XHLN"), ("MVI", "XHLN"), ("MVA", "XHLN"),
             ("MSC", "XHLN"), ("MSI", "XSHLN"), ("MSA", "XSHLN"), ("S", "XNP"),
             ("AU", "XNY"), ("R", "XAUI"), ("V", "XDC"), ("RE", "XLMH"),
             ("U", ["X", "Clear", "Green", "Amber", "Red"])]


def drawn(chance, prefix, base, more):
    """A vector of every base metric and some of the rest, in the order of
    the specification."""
    parts = [f"{name}:{chance.choice(list(values))}" for name, values in base]
    parts += [f"{name}:{chance.choice(list(values))}" for name, values in more
              if chance.random() < 0.4]
    return "/".join([prefix] + parts)


def main():
    vectors = set()
    archive = zipfile.ZipFile(sys.argv[2])
    for name in archive.namelist():
        for severity in json.loads(archive.read(name)).get("severity", []):
            vectors.add(severity["score"])
    chance = random.Random(20261222)
    for _ in range(400):
        vectors.add(drawn(chance, "CVSS:4.0", FOUR_BASE, FOUR_MORE))
    for prefix in ("CVSS:3.0", "CVSS:3.1"):
        for _ in range(100):
            vectors.add(drawn(chance, prefix, THREE_BASE, THREE_MORE))
    lines = []
    for vector in sorted(vectors):
        if vector.startswith("CVSS:4.0/"):
            score = CVSS4(vector).base_score
        else:
            score = CVSS3(vector).scores()[0]
        lines.append(f"{vector}\t{float(score):.1f}\n")
    with open("scored.tsv", "w", encoding="ascii") as out:
        out.writelines(lines)


main()
