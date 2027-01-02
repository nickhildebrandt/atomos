# SPDX-License-Identifier: Apache-2.0
"""python3 -I show.py <out> <address> [<port>|handed|run <n>]: the chains of one client."""
import sys, collections, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import analyse as A
out = Path(sys.argv[1])
reasons = {int(n): s for n, s in re.findall(r'\{\s*(\d+),\s*"(\w+)"\s*\}', (out / "kfree_skb.format").read_text())}
by = collections.defaultdict(list)
for e in A.events(out / "trace.txt"):
    try:
        by[A.key(e)].append(e)
    except Exception:
        pass
what = sys.argv[3] if len(sys.argv) > 3 else None
for k, evs in sorted(by.items(), key=lambda kv: kv[1][0]["t"]):
    if k[0] != sys.argv[2]:
        continue
    if what == "handed":
        if k[1] < 32768 or not (any(e["ev"] == "synack" for e in evs) and any(e["ev"] == "tcp" for e in evs)):
            continue
    elif what == "window":
        lo, hi = float(sys.argv[4]), float(sys.argv[5])
        evs = [e for e in evs if lo <= e["t"] <= hi]
        if k[1] < 32768 or not evs:
            continue
    elif what and int(what) != k[1]:
        continue
    print(f"== {k[0]}:{k[1]} at {evs[0]['t']:.6f}")
    for e in evs[:40]:
        print(f"  +{e['t'] - evs[0]['t']:9.6f} cpu{e['cpu']:<3} {A.said(e, reasons)}")
    if what == "handed":
        break
