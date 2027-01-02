#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Summarises measure-rebuilds.tsv per result: rebuilds, their classes, the
files that caused them."""
import csv
import sys
from collections import Counter, defaultdict

rows = list(csv.DictReader(open(sys.argv[1]), delimiter="\t"))
REAL = {"zfs": {"8"}, "ingress": set(), "recipes": set()}
ARGUABLE = {"zfs": {"14"}, "ingress": {"14"}, "recipes": {"14"}}


def klass(row, name):
    hits = [h.rsplit("=", 1) for h in row["hits(file=class)"].split(";") if h]
    kinds = {k for _, k in hits}
    if row["i"] in REAL[name]:
        return "a-real"
    if row["i"] in ARGUABLE[name]:
        return "a?-facility-interface"
    if "code" in kinds:
        return "c-other-code"
    if name == "recipes" and any(p.startswith("crates/atomos-recipe/data/") for p, _ in hits):
        return "d-recipe-data"
    if "test-code" in kinds:
        return "c-test-code-only"
    if kinds & {"manifest", "data", "data-tsv"}:
        return "e-manifest/toolchain"
    if kinds:
        return "b-comment/doc-only"
    return "f-no-file(lock/features)"


per = defaultdict(dict)
for name in ("zfs", "ingress", "recipes"):
    moved = [r for r in rows if r["result"] == name and r["change"] == "moved"]
    same = [r for r in rows if r["result"] == name and r["change"] != "moved"]
    c = Counter()
    files = Counter()
    crates = Counter()
    for r in moved:
        k = klass(r, name)
        per[name][r["i"]] = k
        c[k] += 1
        for h in r["hits(file=class)"].split(";"):
            if h:
                p, kind = h.rsplit("=", 1)
                files[(p, kind)] += 1
        for crate in {"/".join(h.split("/")[:2]) if h.startswith("crates/") else h.split("=")[0]
                      for h in r["hits(file=class)"].split(";") if h}:
            crates[crate] += 1
    print(f"== {name}: moved {len(moved)} of 100; hit-but-same {len(same)}")
    for k in sorted(c):
        print(f"   {k}: {c[k]}  commits {[r['i'] + ':' + r['commit'] for r in moved if klass(r, name) == k]}")
    print("   top crates (commits):", crates.most_common(12))
    print("   top files (commits):", files.most_common(15))

# union: zfs/ingress result kept under recipe_key(RECIPES, module key)
for name in ("zfs", "ingress"):
    union = set(per[name]) | set(per["recipes"])
    only_r = set(per["recipes"]) - set(per[name])
    print(f"== {name} effective (module epoch or RECIPES): {len(union)}; RECIPES-only {len(only_r)} {sorted(only_r, key=int)}")
recipes_after = [i for i in per["recipes"] if int(i) > 67]
print("== RECIPES moves after commit 67 (the 10 new typed recipes' lifetime, 33 transitions):", len(recipes_after))
both = set(per["zfs"]) == set(per["ingress"])
print("zfs and ingress moved in the same commits:", both)
