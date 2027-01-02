# SPDX-License-Identifier: Apache-2.0
"""synproxytrace lab: the report's tables from a run's records.

  analyse.py <ttfb run dir> <cpu run dir>

Reads <ttfb>/cells/cells.jsonl, <ttfb>/mech/mech.jsonl, <cpu>/cpu/cpu.jsonl
and prints Markdown tables.
"""

import collections
import json
import statistics
import sys
from pathlib import Path

ARMS = ("base", "d1", "d1380", "c1", "c2w0", "c2w1")


def load(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def cells(records):
    print("| arm | loss % | client | clients | first byte | hung (connected) | hung (connecting) | "
          "other | p50 ms | p99 ms | p99.9 ms | over 1 s | cookie valid / invalid |")
    print("| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
    order = {a: i for i, a in enumerate(ARMS)}
    kinds = {"speaks": 0, "speaks1": 1, "waits": 2}
    for r in sorted(records, key=lambda r: (kinds.get(r.get("kind"), 9), float(r.get("loss", 0)),
                                            order.get(r.get("arm"), 9))):
        if "error" in r:
            print(f"| {r['cell']} | error: {r['error'][:120]} |")
            continue
        o = r["outcomes"]
        ok = o.get("ok", 0)
        hc, hn = o.get("hung_connected", 0), o.get("hung_connecting", 0)
        other = sum(v for k, v in o.items() if k not in ("ok", "hung_connected", "hung_connecting"))
        t = r["ttfb_ms"]
        c = r["counters"]
        cookies = f"{c.get('synproxy.cookie_valid', 0)} / {c.get('synproxy.cookie_invalid', 0)}"
        if r["arm"] == "c1":
            cookies = f"listener: {c.get('server.TcpExtSyncookiesRecv')} / {c.get('server.TcpExtSyncookiesFailed')}"
        print(f"| {r['arm']} | {r['loss']} | {r['kind']} | {r['count']} | {ok} | {hc} | {hn} | {other} | "
              f"{t['p50']} | {t['p99']} | {t['p999']} | {r['over_1s']} | {cookies} |")


def mech(records):
    groups = collections.defaultdict(list)
    for r in records:
        if "error" in r:
            groups[(r["case"], "error")].append(r)
            continue
        groups[(r["arm"], r["lost"], r["kind"])].append(r)
    print("| arm | packet lost once | client | outcomes (3 tries) | first byte after (s) | proxy's cookies valid / invalid |")
    print("| --- | --- | --- | --- | --- | --- |")
    order = {a: i for i, a in enumerate(ARMS)}
    for key in sorted(groups, key=lambda k: (order.get(k[0], 9), k[1:])):
        rs = groups[key]
        if key[1] == "error":
            print(f"| {key[0]} | error | {rs[0]['error'][:120]} |")
            continue
        outcomes = ", ".join(r["outcome"] for r in rs)
        times = ", ".join(f"{r['t']:.3f}" for r in rs if r["outcome"] == "ok") or "--"
        c = rs[0]["counters"]
        cookies = " ; ".join(f"{r['counters'].get('synproxy.cookie_valid', 0)} / "
                             f"{r['counters'].get('synproxy.cookie_invalid', 0)}" for r in rs)
        print(f"| {key[0]} | {key[1]} | {key[2]} | {outcomes} | {times} | {cookies} |")


def cpu(records):
    rows = collections.defaultdict(list)
    for r in records:
        if "error" in r:
            print(f"error {r['arm']}: {r['error'][:200]}")
            continue
        rows[(int(r["rate"]), r["arm"])].append(r)
    means = {k: statistics.mean(x["busy_cores"] for x in v) for k, v in rows.items()}
    print("| SYN/s asked | arm | runs | reached (k/s) | answered / sent | busy cores (each run) | mean | "
          "above its drop baseline | per SYN above it (us) |")
    print("| ---: | --- | ---: | --- | --- | --- | ---: | ---: | ---: |")
    baseline = {"skbdrop": None, "xdpdrop": None, "base": "skbdrop", "d1": "skbdrop", "c1": "skbdrop",
                "c2": "xdpdrop"}
    for (rate, arm), rs in sorted(rows.items()):
        mean = means[(rate, arm)]
        ref = baseline.get(arm)
        above = mean - means[(rate, ref)] if ref else None
        reached = ", ".join(str(round(x["sent"] / x["wall_s"] / 1000)) for x in rs)
        answered = ", ".join(f"{x['answered'] / x['sent']:.4f}" if x["answered"] is not None else "-" for x in rs)
        each = ", ".join(f"{x['busy_cores']:.2f}" for x in rs)
        per = f"{above / rate * 1e6:.2f}" if above is not None else "--"
        print(f"| {rate} | {arm} | {len(rs)} | {reached} | {answered} | {each} | {mean:.2f} | "
              f"{'--' if above is None else f'{above:.2f}'} | {per} |")


def main():
    ttfb, cpu_dir = Path(sys.argv[1]), Path(sys.argv[2])
    print("## Cells\n")
    cells(load(ttfb / "cells" / "cells.jsonl"))
    print("\n## Mechanism\n")
    mech(load(ttfb / "mech" / "mech.jsonl"))
    print("\n## Processor time\n")
    cpu(load(cpu_dir / "cpu" / "cpu.jsonl"))


if __name__ == "__main__":
    main()
