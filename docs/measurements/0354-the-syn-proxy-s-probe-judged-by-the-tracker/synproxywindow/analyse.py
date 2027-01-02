# SPDX-License-Identifier: Apache-2.0
"""synproxywindow lab: the tables of results.md from a run's records.

  analyse.py <run dir>     (runs/<label>/: mss/mss.jsonl, rmech/mech.jsonl, cells/cells.jsonl)
"""

import json
import sys
from collections import defaultdict
from pathlib import Path

MSSTAB = (536, 1300, 1440, 1460)


def step(m):
    return max(x for x in MSSTAB if x <= m) if m >= 536 else 536


def rng(values, digits=3, scale=1.0):
    values = [v * scale for v in values if v is not None]
    if not values:
        return "-"
    lo, hi = min(values), max(values)
    return f"{lo:.{digits}f}" if round(lo, digits) == round(hi, digits) else f"{lo:.{digits}f}-{hi:.{digits}f}"


def uniq(values):
    seen = []
    for v in values:
        if v not in seen:
            seen.append(v)
    return ", ".join(map(str, seen)) if seen else "-"


def counters(records):
    out = []
    for r in records:
        c = r.get("counters", {})
        out.append(f"{c.get('synproxy.cookie_valid')}/{c.get('synproxy.cookie_invalid')}/"
                   f"{c.get('synproxy.cookie_retrans')}")
    return uniq(out)


def outcomes(records):
    tally = defaultdict(int)
    for r in records:
        tally[r.get("outcome", "error:" + r.get("error", "")[:40])] += 1
    return ", ".join(f"{k} {v}" for k, v in sorted(tally.items()))


def mss_table(path):
    groups = defaultdict(list)
    for line in path.read_text().splitlines():
        r = json.loads(line)
        groups[(r["mss"], r["arm"], r["lost"])].append(r)
    print("| client MSS (its SYN) | step <= it | arm | lost | tries | outcome | ttfb s | proxy's SYN to the server: MSS "
          "| server socket mss (TCP_MAXSEG) / advmss | client socket mss / advmss | server side is | cookies valid/invalid/retrans |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for (mss, arm, lost), rs in sorted(groups.items(), key=lambda k: (k[0][0], k[0][1] != "d1", k[0][1],
                                                                      ["none", "ack", "serversyn"].index(k[0][2]))):
        syn = uniq([tuple(r.get("wire_client_syn_mss", [])) for r in rs])
        server_syn = uniq(["/".join(map(str, r.get("wire_server_syn_mss", []))) for r in rs])
        server = uniq([f"{s['maxseg']} / {s['advmss']}" for r in rs for s in r.get("server", [])])
        client = uniq([f"{r['client']['maxseg']} / {r['client']['advmss']}" for r in rs if "client" in r])
        kinds = []
        for r in rs:
            syns = r.get("wire_server_syn_mss", [])
            if not r.get("server"):
                kinds.append("no connection")
                continue
            last = syns[-1] if syns else None
            if last == mss:
                kinds.append("own")
            elif last == step(mss):
                kinds.append("step at/below")
            elif last is not None and last > mss:
                kinds.append(f"larger ({last})")
            else:
                kinds.append(f"other ({last})")
        ok = [r["t"] for r in rs if r.get("outcome") == "ok"]
        print(f"| {mss} ({syn.strip('()').rstrip(',')}) | {step(mss)} | {arm} | {lost} | {len(rs)} | {outcomes(rs)} "
              f"| {rng(ok)} | {server_syn} | {server} | {client} | {uniq(kinds)} | {counters(rs)} |")


def kindkey(kind):
    base, _, gap = kind.partition("@")
    return (["rfc1122", "rfc1122w", "speaks", "speaks1", "waits"].index(base), int(gap or 0))


def wire_gap(r):
    """ms from the client's handshake ACK to its first data segment at the router's port."""
    w = r.get("wire_client", [])
    if len(w) >= 3:
        return float(w[2].split()[0]) - float(w[1].split()[0])
    return None


def gap_table(path):
    groups = defaultdict(list)
    for line in path.read_text().splitlines():
        r = json.loads(line)
        groups[r["kind"]].append(r)
    print("| kind | tries | outcome | ACK-to-data gap at the router, ms | first byte consumed (cookies valid 2) | "
          "ttfb s, consumed | ttfb s, not consumed |")
    print("| --- | --- | --- | --- | --- | --- | --- |")
    for kind, rs in sorted(groups.items(), key=lambda k: kindkey(k[0])):
        stolen = [r for r in rs if r.get("counters", {}).get("synproxy.cookie_valid") == 2]
        kept = [r for r in rs if r.get("counters", {}).get("synproxy.cookie_valid") == 1]
        print(f"| {kind} | {len(rs)} | {outcomes(rs)} | {rng([wire_gap(r) for r in rs])} | {len(stolen)} of {len(rs)} "
              f"| {rng([r['t'] for r in stolen if r.get('outcome') == 'ok'])} "
              f"| {rng([r['t'] for r in kept if r.get('outcome') == 'ok'])} |")


def mech_table(path):
    groups = defaultdict(list)
    for line in path.read_text().splitlines():
        r = json.loads(line)
        groups[(r["arm"], r["lost"], r["kind"])].append(r)
    print("| arm | lost | kind | tries | outcome | ttfb s | client data segments / timeouts / probes / rack | "
          "server SYNs (MSS) | cookies valid/invalid/retrans | first segments at the router's port |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for (arm, lost, kind), rs in sorted(groups.items(), key=lambda k: (k[0][0] != "base", ["none", "ack", "serversyn"]
                                                                      .index(k[0][1]), kindkey(k[0][2]))):
        ok = [r["t"] for r in rs if r.get("outcome") == "ok"]
        segs = uniq([f"{r['counts']['data_segments_out']}/{r['counts']['timeouts']}/{r['counts']['probes']}/"
                     f"{r['counts'].get('rack_retrans', 0)}" for r in rs if "counts" in r])
        syns = uniq([len(r.get("wire_server_syns", [])) for r in rs])
        wire = rs[0].get("wire_client", [])
        wire = "; ".join(" ".join(w.split()[1:4] + w.split()[6:8]) + f" @{w.split()[0]}" for w in wire[1:4])
        print(f"| {arm} | {lost} | {kind} | {len(rs)} | {outcomes(rs)} | {rng(ok)} | {segs} | {syns} | {counters(rs)} "
              f"| {wire} |")


def cells_table(path):
    print("| arm | loss % | kind | clients (at once) | ok / hung / other | ttfb p50 / p90 / p99 ms | served > 1 s / > 3 s "
          "| cookies valid / invalid / retrans | raw client: data segs / timeouts / probes / rack | took s |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    rows = [json.loads(x) for x in path.read_text().splitlines()]
    rows.sort(key=lambda r: (r.get("arm") != "base", float(r.get("loss", 0)), kindkey(r.get("kind", "speaks"))))
    for r in rows:
        if "error" in r:
            print(f"| {r['cell']} | error {r['error'][:100]} |")
            continue
        o = r["outcomes"]
        hung = sum(v for k, v in o.items() if k.startswith("hung"))
        other = sum(v for k, v in o.items() if k != "ok" and not k.startswith("hung"))
        t = r["ttfb_ms"]
        c = r["counters"]
        raw = r.get("rawclient") or {}
        rawtxt = (f"{raw.get('data_segments_out')} / {raw.get('timeouts')} / {raw.get('probes')} / "
                  f"{raw.get('rack_retrans', 0)}") if raw else "-"
        print(f"| {r['arm']} | {r['loss']} | {r['kind']} | {r['count']} ({r['at_once']}) | {o.get('ok', 0)} / {hung} / "
              f"{other} {'' if not other else str({k: v for k, v in o.items() if k != 'ok' and not k.startswith('hung')})}"
              f"| {t['p50']} / {t['p90']} / {t['p99']} | {r['over_1s']} / {r['over_3s']} | "
              f"{c.get('synproxy.cookie_valid')} / {c.get('synproxy.cookie_invalid')} / {c.get('synproxy.cookie_retrans')} "
              f"| {rawtxt} | {r['took_s']} |")


def main():
    run = Path(sys.argv[1])
    for name, fn in (("mss/mss.jsonl", mss_table), ("rmech/mech.jsonl", mech_table), ("gap/mech.jsonl", gap_table),
                     ("cells/cells.jsonl", cells_table)):
        if (run / name).exists():
            print(f"\n### {name}\n")
            fn(run / name)


if __name__ == "__main__":
    main()
