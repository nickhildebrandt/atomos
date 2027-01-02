#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reads raw-vm.log (the VM run of tools/run.sh) and git history, and writes
measure-rebuilds.tsv: one row per (commit, result) where the result's key input
changed, with the files that caused it and each file's diff class."""
import re
import subprocess
import sys
from collections import defaultdict

REPO = subprocess.run(["git", "rev-parse", "--show-toplevel"], check=True,
                      capture_output=True, text=True).stdout.strip()
LOG = sys.argv[1]
TSV = sys.argv[2]


def git(*args):
    return subprocess.run(["git", "-C", REPO, *args], check=True,
                          capture_output=True, text=True).stdout


commits = []  # (i, sha)
epoch = defaultdict(dict)  # i -> name -> value
stale = defaultdict(dict)
count = defaultdict(dict)
hits = defaultdict(lambda: defaultdict(list))  # i -> name -> [path]
items = defaultdict(lambda: defaultdict(list))
sets = defaultdict(lambda: defaultdict(list))
recipe = defaultdict(dict)  # i -> recipe -> (key, plan)
cur = None
for line in open(LOG, encoding="utf-8", errors="replace"):
    line = line.rstrip("\n")
    m = re.match(r"COMMIT (\d+) ([0-9a-f]{40})", line)
    if m:
        cur = int(m.group(1))
        commits.append((cur, m.group(2)))
        continue
    f = line.split("\t")
    if cur is None or len(f) < 2:
        continue
    tag = f[0]
    if tag == "EPOCH":
        epoch[cur][{"RECIPES": "recipes"}.get(f[1], f[1])] = f[2]
    elif tag == "STALE":
        stale[cur][{"RECIPES": "recipes"}.get(f[1], f[1])] = f[2]
    elif tag == "COUNT":
        count[cur][f[1]] = int(f[2])
    elif tag == "HIT":
        hits[cur][f[1]].append(f[2])
    elif tag == "ITEM":
        items[cur][f[1]].append(f[2])
    elif tag in ("SET+", "SET-"):
        sets[cur][f[1]].append(tag[-1] + f[2])
    elif tag == "RECIPE":
        recipe[cur][f[1]] = (f[2], f[3])

# zfs/ingress: the module epoch is the key's epoch, but the result is kept
# under recipe_key(RECIPES epoch, key): so the effective key moves with either.
ids = {"zfs": "zfs", "ingress": "ingress"}


def diff_class(prev, sha, path):
    """comment: only comment/blank lines changed; code otherwise; plus kinds by
    extension."""
    out = git("diff", "-U0", prev, sha, "--", path)
    if not out:
        return "absent"
    if path.endswith(".md"):
        return "doc"
    changed = [l[1:] for l in out.splitlines()
               if (l.startswith("+") or l.startswith("-"))
               and not l.startswith("+++") and not l.startswith("---")]
    if path.endswith(".rs"):
        mark = ("//",)
    elif path.endswith((".toml", ".yaml", ".yml", ".tsv", ".conf", ".sh")):
        mark = ("#",)
    else:
        mark = None
    if mark and all((not l.strip()) or l.strip().startswith(mark) for l in changed):
        return "comment"
    if path.endswith("Cargo.toml"):
        meta = [l for l in changed if l.strip() and not l.strip().startswith("#")]
        if all(re.match(r'\s*description\s*=', l) for l in meta):
            return "manifest-description"
        return "manifest"
    if path.endswith(".tsv"):
        return "data-tsv"
    if path.endswith(".rs"):
        # test-code: every hunk lies at or below the file's first
        # `#[cfg(test)]` line, on both sides of the diff
        def test_start(rev):
            try:
                text = git("show", f"{rev}:{path}")
            except subprocess.CalledProcessError:
                return None
            for n, l in enumerate(text.splitlines(), 1):
                if l.strip() == "#[cfg(test)]":
                    return n
            return None
        old_t, new_t = test_start(prev), test_start(sha)
        if old_t is not None and new_t is not None:
            ok = True
            for h in re.finditer(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", out, re.M):
                a, b, c, d = int(h.group(1)), h.group(2), int(h.group(3)), h.group(4)
                b = 1 if b is None else int(b)
                d = 1 if d is None else int(d)
                if (b and a < old_t) or (d and c < new_t):
                    ok = False
            if ok:
                return "test-code"
        return "code"
    return "data"


rows = []
order = [c for c in commits]
for k in range(1, len(order)):
    i, sha = order[k]
    p, prev = order[k - 1]
    subject = git("log", "-1", "--format=%s", sha).strip()
    for name in ("zfs", "ingress", "recipes"):
        moved = epoch[i].get(name) != epoch[p].get(name)
        if not moved and not hits[i][name]:
            continue
        classes = []
        for path in hits[i][name]:
            classes.append(f"{path}={diff_class(prev, sha, path)}")
        rows.append([str(i), sha[:10], name, epoch[p].get(name, ""), epoch[i].get(name, ""),
                     "moved" if moved else "SAME", stale[i].get(name, ""),
                     ";".join(classes), ";".join(items[i][name])[:300],
                     ";".join(sets[i][name])[:300], subject])
    # typed recipes
    for r in sorted(set(recipe[i]) | set(recipe[p])):
        a, b = recipe[p].get(r), recipe[i].get(r)
        if a != b:
            what = "new" if a is None else ("gone" if b is None else
                   ("plan+key" if a[1] != b[1] else "key-only"))
            rows.append([str(i), sha[:10], "typed:" + r, a[0] if a else "", b[0] if b else "",
                         what, "", "", "", "", subject])

with open(TSV, "w") as out:
    out.write("\t".join(["i", "commit", "result", "before", "after", "change", "stale",
                         "hits(file=class)", "items(pinned/roots/crates/modules)",
                         "set(+/-files)", "subject"]) + "\n")
    for r in rows:
        out.write("\t".join(r) + "\n")
print(len(commits), "commits;", len(rows), "rows")
for name in ("zfs", "ingress", "recipes"):
    n = sum(1 for k in range(1, len(order))
            if epoch[order[k][0]].get(name) != epoch[order[k - 1][0]].get(name))
    print(name, "moved", n, "counts", count[order[0][0]].get(name), count[order[-1][0]].get(name))
