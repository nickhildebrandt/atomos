# SPDX-License-Identifier: Apache-2.0
"""Cargo local-registry form from Cargo.lock: the .crate files as fetched (sha256
from the lock), plus index files whose lines are taken from index.crates.io and
kept only where (vers, cksum) equals the lock's entry.  python3 -I.
  localreg.py <Cargo.lock> <out dir>"""
import json, os, shutil, sys, tomllib, urllib.request

STORE = "/var/tmp/ecosystemrecipes-lab/store"
lock, out = sys.argv[1:3]
d = tomllib.load(open(lock, "rb"))
os.makedirs(os.path.join(out, "index"), exist_ok=True)
by_name = {}
for p in d["package"]:
    if p.get("source") in ("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"):
        by_name.setdefault(p["name"], {})[p["version"]] = p["checksum"]


def ipath(n):
    n = n.lower()
    return {1: "1/" + n, 2: "2/" + n, 3: f"3/{n[0]}/{n}"}.get(len(n), f"{n[:2]}/{n[2:4]}/{n}")


lines_kept = 0
for name, vers in by_name.items():
    rel = ipath(name)
    body = urllib.request.urlopen("https://index.crates.io/" + rel, timeout=60).read().decode()
    keep = []
    for line in body.splitlines():
        j = json.loads(line)
        if vers.get(j["vers"]) == j["cksum"]:
            keep.append(line)
    if len(keep) != len(vers):
        sys.exit(f"{name}: index has {len(keep)} of {len(vers)} locked versions")
    dst = os.path.join(out, "index", rel)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    open(dst, "w").write("\n".join(keep) + "\n")
    lines_kept += len(keep)
    for v, ck in vers.items():
        src = os.path.join(STORE, "sha256", ck[:2], ck)  # fetched and checked by lockfetch.py
        shutil.copyfile(src, os.path.join(out, f"{name}-{v}.crate"))
print("LOCALREG crates", lines_kept)
