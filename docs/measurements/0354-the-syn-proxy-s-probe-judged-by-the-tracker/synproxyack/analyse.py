# SPDX-License-Identifier: Apache-2.0
"""Reads a synproxyack lab's outputs (guest.py's trace.txt and runs/) and says,
for every connection of a world client the SYN proxy answered, what became of
it -- and, for each red run, the whole path of each connection not handed on.

    python3 -I analyse.py <out directory>
"""

import collections
import re
import socket
import sys
from pathlib import Path

LINE = re.compile(r"^\s*(?P<task>.+?)-(?P<pid>\d+)\s+\[(?P<cpu>\d+)\]\s+\S+\s+(?P<ts>[\d.]+):\s+"
                  r"(?P<event>\w+):\s+\((?P<where>[^)]*)\)\s*(?P<args>.*)$")
ARG = re.compile(r"(\w+)=(\S+)")


def be32(v):
    return int.from_bytes(int(v).to_bytes(4, "little"), "big")


def be16(v):
    return int.from_bytes(int(v).to_bytes(2, "little"), "big")


def addr(v):
    return socket.inet_ntoa(int(v).to_bytes(4, "little"))


FLAGS = {0x02: "SYN", 0x12: "SYN-ACK", 0x10: "ACK", 0x11: "FIN-ACK", 0x04: "RST", 0x14: "RST-ACK",
         0x18: "PSH-ACK"}


def number(text):
    return int(text, 16) if text.startswith("0x") else int(text)


def events(path):
    stacks = collections.defaultdict(list)
    for raw in open(path, errors="replace"):
        m = LINE.match(raw)
        if not m:
            continue
        a = {k: v for k, v in ARG.findall(m["args"])}
        e = {"t": float(m["ts"]), "cpu": int(m["cpu"]), "ev": m["event"], "task": m["task"]}
        for k, v in a.items():
            try:
                e[k] = number(v)
            except ValueError:
                e[k] = v
        ev = e["ev"]
        if ev in ("ack", "ck"):
            stacks[e["cpu"]].append(e)
            continue
        if ev in ("ckret", "ackret"):
            want = "ck" if ev == "ckret" else "ack"
            stack = stacks[e["cpu"]]
            while stack and stack[-1]["ev"] != want:
                stack.pop()
            if stack:
                entry = stack.pop()
                entry["mss" if ev == "ckret" else "ret"] = e.get("mss", e.get("ret"))
                if ev == "ackret":
                    yield entry
                else:
                    yield entry
            continue
        yield e


def key(e):
    """(client address, client port) of an event."""
    ev = e["ev"]
    if ev in ("synack", "ack", "ck", "tcp", "cookie"):
        return addr(e["sa"]), be16(e["sport"])
    if be16(e["dport"]) == 8080 and e.get("sa0") == 5:
        return addr(e["sa"]), be16(e["sport"])
    return addr(e["da"]), be16(e["dport"])


def said(e, reasons):
    ev = e["ev"]
    if ev == "synack":
        return (f"synack  SYN seq={be32(e['seq'])} opts={e['options']:#x} mss_enc={e['mss_encode']} "
                f"wscale={e['wscale']} tsval={e['tsval']:#x} count={e['jiffies'] // 15000}")
    if ev == "ack":
        path = "hook" if e["recv_seq"] != be32(e["seq"]) else "nft"
        return (f"ack     {FLAGS.get(e['flags'], hex(e['flags']))} seq={be32(e['seq'])} "
                f"ack={be32(e['ack'])} win={be16(e['win'])} tsecr={e['tsecr']:#x} recv_seq={e['recv_seq']} "
                f"path={path} count={e['jiffies'] // 15000} -> {'VALID' if e.get('ret') else 'REFUSED'}")
    if ev == "ck":
        return f"cookie  seq={be32(e['seq'])} ack={be32(e['ack'])} -> mss {e.get('mss')}"
    if ev == "cookie":
        return f"cookie  made for SYN seq={be32(e['seq'])}: {e['cookie']}"
    if ev == "tcp":
        return f"tcp_v4_rcv SYN seq={be32(e['seq'])} (the listener hears it)"
    where = {1: "lo"}.get(e.get("dev"), f"if{e.get('dev')}")
    text = (f"{ev:7} {where} {FLAGS.get(e['flags'], hex(e['flags']))} seq={be32(e['seq'])} "
            f"ack={be32(e['ack'])} win={be16(e['win'])} skb={e['skb']:#x}")
    if ev == "drop":
        text += f" REASON={reasons.get(e['reason'], e['reason'])}"
    if ev in ("confret", "ctinret"):
        text += " -> NF_DROP"
    if ev == "seqadj":
        text += f" ct={e['ct']:#x} ctinfo={e['ctinfo']}"
    return text


def main():
    out = Path(sys.argv[1])
    reasons = {}
    fmt = out / "kfree_skb.format"
    if fmt.exists():
        reasons = {int(n): s for n, s in re.findall(r'\{\s*(\d+),\s*"(\w+)"\s*\}', fmt.read_text())}
    runs = []
    for f in sorted((out / "runs").glob("*.txt")):
        text = f.read_text(errors="replace")
        head = re.match(r"run (\d+) slot (\d+) gateway (\S+) began ([\d.]+) ended ([\d.]+) exit (-?\d+)", text)
        connected = re.findall(r"connected: (\d+) of 10", text)
        runs.append({"n": int(head[1]), "gw": head[3], "began": float(head[4]), "ended": float(head[5]),
                     "exit": int(head[6]), "connected": connected, "text": text})
    trace = list(events(out / "trace.txt"))
    by = collections.defaultdict(list)
    for e in trace:
        try:
            by[key(e)].append(e)
        except (KeyError, ValueError, OverflowError):
            continue
    kinds = collections.Counter(e["ev"] for e in trace)
    print(f"runs {len(runs)}, red {sum(1 for r in runs if r['exit'])}; events {dict(kinds)}")
    stalled = [r for r in runs if any(c != "10" for c in r["connected"])]
    print(f"runs with fewer than 10 of 10: {len(stalled)}")
    # Every connection the proxy answered: what became of it.
    fates = collections.Counter()
    unhanded = []
    for k, evs in by.items():
        if k[1] < 32768 or not any(e["ev"] == "synack" for e in evs):
            continue
        valid = [e for e in evs if e["ev"] == "ack" and e.get("ret")]
        outs = [e for e in evs if e["ev"] == "out"]
        heard = [e for e in evs if e["ev"] == "tcp" and outs and e["t"] >= outs[0]["t"]]
        refused = [e for e in evs if e["ev"] == "ack" and not e.get("ret")]
        if heard:
            fate = "handed on"
        elif outs:
            fate = "server SYN sent, never heard"
        elif valid:
            fate = "cookie valid, no server SYN"
        elif refused:
            fate = "only refused ACKs"
        else:
            fate = "no ACK judged"
        fates[fate] += 1
        if fate != "handed on":
            unhanded.append((k, fate, evs))
    print("fates of answered connections:", dict(fates))
    refusals = collections.Counter(
        ("hook" if e["recv_seq"] != be32(e["seq"]) else "nft", "valid" if e.get("ret") else "refused")
        for e in trace if e["ev"] == "ack")
    print("ACKs judged (path, verdict):", dict(refusals))
    drops = collections.Counter(reasons.get(e["reason"], e["reason"]) for e in trace if e["ev"] == "drop")
    print("drops of world clients' packets by reason:", dict(drops))
    for k, fate, evs in unhanded:
        owner = [r for r in runs if r["gw"] == k[0] and r["began"] <= evs[0]["t"] <= r["ended"]]
        run = f"run {owner[0]['n']} exit {owner[0]['exit']} {owner[0]['connected']}" if owner else "run ?"
        print(f"\n== {k[0]}:{k[1]} -- {fate} ({run})")
        t0 = evs[0]["t"]
        for e in evs[:60]:
            print(f"  +{e['t'] - t0:9.6f} cpu{e['cpu']:<3} {said(e, reasons)}")
        if len(evs) > 60:
            print(f"  ... {len(evs) - 60} more")
    for r in runs:
        if r["exit"]:
            tail = "\n    ".join(r["text"].splitlines()[-25:])
            print(f"\n== red run {r['n']} ({r['gw']}):\n    {tail}")
    for name in ("softnet-before.txt", "softnet-after.txt"):
        p = out / name
        if p.exists():
            dropped = sum(int(line.split()[1], 16) for line in p.read_text().splitlines())
            print(f"{name}: backlog drops summed over CPUs {dropped}")


if __name__ == "__main__":
    main()
