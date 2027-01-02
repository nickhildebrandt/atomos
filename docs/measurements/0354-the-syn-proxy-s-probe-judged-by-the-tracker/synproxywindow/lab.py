# SPDX-License-Identifier: Apache-2.0
"""synproxywindow lab (from synproxytrace's lab.py), run as root in the QEMU
guest (guest.py starts it).

  lab.py build                       compile the XDP loss objects
  lab.py cells <worker> <arm> <out> <count> <losses> <kinds> <at once>
  lab.py rmech <worker> <arm> <out> <tries> <kinds> [<losts> [<deadline>]]
  lab.py mss <worker> <out> <msses> <tries>

synproxywindow uses the arms base and d1 only (the others' code is kept as
synproxytrace wrote it, unused), the kinds of peers.py and rfc1122
(rawclient.py, from 10.<w>.0.6), and sniff.py's captures of the router's
client port and loopback in `rmech` and `mss`.

The arms (what answers a SYN to the service's port, every SYN of it, as
under a flood above the threshold):
  base    the atomos ruleset's form: SYN notrack, `synproxy mss 1380 wscale 7
          timestamp sack-perm` in input, the proxy's SYN-ACK (window 0)
          notrack in output; nf_conntrack_tcp_loose 0; the service on the
          router itself
  d1      base, and the proxy's SYN-ACK given a window of 1 in that output
          rule (`tcp window 0 notrack tcp window set 1`)
  d1380   the same with a window of 1380, one segment
  c1      no proxy: the port kept from the tracker both ways and accepted
          untracked; the listener's own SYN cookies (tcp_syncookies 2 in the
          cells, every SYN answered by a cookie; 1 under the flood of `cpu`)
  c2w0    a server behind the router: the kernel's XDP SYN-proxy program
          (selftests/bpf xdp_synproxy_kern.c of linux-6.12.y, MSS 1380)
          answers SYNs on the router's outer port by XDP_TX, its SYN-ACK of
          window 0 as upstream writes it; the ACK passes to `synproxy` in
          forward
  c2w1    the same, its SYN-ACK of window 1

Topology of worker w: c<w> (clients, 10.<w>.0.2-5) -- veth -- r<w>
(router, 10.<w>.0.1; for c2 also 172.16.<w>.1) -- veth -- s<w> (server
172.16.<w>.2, c2 only). The path's loss p: netem on the clients' veth out
(with 10 ms of delay) and the lab's XDP loss program on its way in, both p;
and on the server's path: netem on the router's loopback (the proxy's SYN to
a local server and its ACK cross it) or on both ends of the router-server
veth (c2). c1 has no server path.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

LAB = Path(__file__).resolve().parent
BUILD = Path("/tmp/lab-build")
PY = sys.executable
PORT = 8080
os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
ARMS = ("base", "d1", "d1380", "c1", "c2w0", "c2w1")


def sh(*argv, check=True, inp=None):
    done = subprocess.run([str(a) for a in argv], capture_output=True, text=True, input=inp)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(map(str, argv))}: {done.returncode} {done.stdout} {done.stderr}")
    return done.stdout + done.stderr


def ns(name, *argv, check=True, inp=None):
    return sh("ip", "netns", "exec", name, *argv, check=check, inp=inp)


def build():
    BUILD.mkdir(parents=True, exist_ok=True)
    flags = ["clang-19", "-target", "bpf", "-mcpu=v3", "-O2", "-g", "-Wall", "-Wno-unused-function",
             "-I/usr/include/x86_64-linux-gnu"]
    for loss in ("0", "0.5", "2"):
        threshold = int(float(loss) / 100 * 2**32)
        sh(*flags, f"-DLAB_LOSS={threshold}u", "-c", LAB / "xdp_small.c", "-o", BUILD / f"loss{loss}.o")
    print("built", " ".join(sorted(p.name for p in BUILD.iterdir())), flush=True)
    for tool in ("ss", "nstat", "nft", "tc", "ethtool"):
        print(tool, sh("sh", "-c", f"command -v {tool}", check=False).strip(), flush=True)


class Net:
    """One worker's namespaces for one arm and loss."""

    def __init__(self, w, arm, loss, server_delay=None, advmss=None):
        self.w, self.arm, self.loss = w, arm, loss
        # the clients' own MSS (synproxywindow): the advmss metric of a host
        # route to the server in the client namespace, which the SYN carries
        self.advmss = advmss
        # a delay on the router-server veth, each way (c2 only): a LAN's
        self.server_delay = server_delay or os.environ.get("LAB_SERVER_DELAY", "0")
        self.c, self.r, self.s = f"c{w}", f"r{w}", f"s{w}"
        self.ca, self.ra, self.rb, self.sb = f"c{w}a", f"r{w}a", f"r{w}b", f"s{w}b"
        self.router = f"10.{w}.0.1"
        self.sources = [f"10.{w}.0.{n}" for n in range(2, 6)]
        # the raw RFC 1122 client's own address: its kernel's RSTs from it are
        # dropped, no other client's
        self.raw_source = f"10.{w}.0.6"
        self.behind = arm.startswith("c2")
        self.server = f"172.16.{w}.2" if self.behind else self.router
        self.procs = []

    def up(self):
        self.down()
        names = [self.c, self.r] + ([self.s] if self.behind else [])
        for name in names:
            sh("ip", "netns", "add", name)
            ns(name, "ip", "link", "set", "lo", "up")
        # 16 queues each way: an XDP program on a veth runs in one NAPI
        # context a receive queue, so one queue would put every sender's
        # frames through one processor (as a card's receive-side scaling
        # would not)
        queues = ("numtxqueues", "16", "numrxqueues", "16")
        sh("ip", "link", "add", self.ca, "netns", self.c, *queues, "type", "veth", "peer", "name", self.ra,
           "netns", self.r, *queues)
        for source in self.sources + [self.raw_source]:
            ns(self.c, "ip", "addr", "add", f"{source}/24", "dev", self.ca)
        ns(self.r, "ip", "addr", "add", f"{self.router}/24", "dev", self.ra)
        ns(self.c, "ip", "link", "set", self.ca, "up")
        ns(self.r, "ip", "link", "set", self.ra, "up")
        # the clients' segments carry a whole checksum, as from the internet
        # (a veth leaves it to an offload, which XDP would read as wrong)
        ns(self.c, "ethtool", "-K", self.ca, "tx", "off")
        ns(self.c, "ip", "route", "add", "default", "via", self.router)
        if self.advmss:
            ns(self.c, "ip", "route", "add", f"{self.server}/32", "dev", self.ca, "advmss", str(self.advmss))
        # the raw client's kernel answers its SYN-ACKs and data with RSTs: dropped
        # unless the raw client sent them itself (rawclient.py's SO_MARK)
        ns(self.c, "nft", "-f", "-", inp=f"""
table ip rawclient {{
    chain out {{
        type filter hook output priority 0; policy accept;
        ip saddr {self.raw_source} tcp dport {PORT} tcp flags & rst == rst meta mark != 0x4c41 counter drop
    }}
}}
""")
        if self.behind:
            sh("ip", "link", "add", self.rb, "netns", self.r, "type", "veth", "peer", "name", self.sb,
               "netns", self.s)
            ns(self.r, "ip", "addr", "add", f"172.16.{self.w}.1/24", "dev", self.rb)
            ns(self.s, "ip", "addr", "add", f"{self.server}/24", "dev", self.sb)
            ns(self.r, "ip", "link", "set", self.rb, "up")
            ns(self.s, "ip", "link", "set", self.sb, "up")
            ns(self.s, "ip", "route", "add", "default", "via", f"172.16.{self.w}.1")
            ns(self.r, "sysctl", "-qw", "net.ipv4.ip_forward=1")
        # atomos' tracking (firewall/mod.rs `tracking`): no connection taken
        # up in its middle, timestamps on
        ns(self.r, "sysctl", "-qw", "net.netfilter.nf_conntrack_tcp_loose=0")
        ns(self.r, "sysctl", "-qw", "net.ipv4.tcp_timestamps=1")
        ns(self.r, "sysctl", "-qw", f"net.ipv4.tcp_syncookies={2 if self.arm == 'c1' else 1}")
        ns(self.r, "nft", "-f", "-", inp=self.ruleset())
        # the path's loss, both ways
        p = self.loss
        ns(self.c, "tc", "qdisc", "add", "dev", self.ca, "root", "netem", "limit", "100000",
           "delay", "10ms", *(["loss", f"{p}%"] if p != "0" else []))
        ns(self.c, "ip", "link", "set", "dev", self.ca, "xdpdrv", "obj", BUILD / f"loss{p}.o", "sec", "xdp")
        if self.behind and self.server_delay != "0":
            for space, device in ((self.r, self.rb), (self.s, self.sb)):
                ns(space, "tc", "qdisc", "add", "dev", device, "root", "netem", "limit", "100000",
                   "delay", self.server_delay, *(["loss", f"{p}%"] if p != "0" else []))
        elif p != "0":
            if self.behind:
                ns(self.r, "tc", "qdisc", "add", "dev", self.rb, "root", "netem", "limit", "100000",
                   "loss", f"{p}%")
                ns(self.s, "tc", "qdisc", "add", "dev", self.sb, "root", "netem", "limit", "100000",
                   "loss", f"{p}%")
            elif self.arm != "c1":
                ns(self.r, "tc", "qdisc", "add", "dev", "lo", "root", "netem", "limit", "100000",
                   "loss", f"{p}%")
        if self.behind:
            ns(self.r, "ip", "link", "set", "dev", self.ra, "xdpdrv", "obj",
               BUILD / f"cookie{self.arm[-1]}.o", "sec", "xdp")

    def ruleset(self):
        local = f'iifname "{self.ra}" tcp dport {PORT} fib daddr . iif type local'
        syn = "tcp flags & (fin|syn|rst|ack) == syn"
        proxy = "synproxy mss 1380 wscale 7 timestamp sack-perm"
        answer = f"meta nfproto ipv4 tcp sport {PORT} tcp flags & (fin|syn|rst|ack) == syn|ack tcp window 0 notrack"
        if self.arm in ("base", "d1", "d1380"):
            window = {"base": "", "d1": " tcp window set 1", "d1380": " tcp window set 1380"}[self.arm]
            return f"""
table inet lab {{
    chain early {{
        type filter hook prerouting priority raw; policy accept;
        {local} {syn} notrack
    }}
    chain early_output {{
        type filter hook output priority raw; policy accept;
        {answer}{window}
    }}
    chain input {{
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        {local} ct state {{ invalid, untracked }} {proxy}
        ct state invalid drop
        iif lo accept
        meta l4proto icmp accept
        iifname "{self.ra}" tcp dport {PORT} accept
    }}
}}
"""
        if self.arm == "c1":
            return f"""
table inet lab {{
    chain early {{
        type filter hook prerouting priority raw; policy accept;
        {local} notrack
    }}
    chain early_output {{
        type filter hook output priority raw; policy accept;
        oifname "{self.ra}" tcp sport {PORT} notrack
    }}
    chain input {{
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        {local} ct state untracked accept
        ct state invalid drop
        iif lo accept
        meta l4proto icmp accept
    }}
}}
"""
        return f"""
table inet lab {{
    chain forward {{
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        iifname "{self.ra}" ip daddr {self.server} tcp dport {PORT} ct state {{ invalid, untracked }} {proxy}
        ct state invalid drop
        meta l4proto icmp accept
        iifname "{self.ra}" ip daddr {self.server} tcp dport {PORT} accept
    }}
}}
"""

    def serve(self, kind, log=None):
        where = self.s if self.behind else self.r
        env = dict(os.environ, **({"LAB_SERVER_LOG": str(log)} if log else {}))
        proc = subprocess.Popen(["ip", "netns", "exec", where, PY, "-I", LAB / "peers.py", "server",
                                 self.server, str(PORT), "waits" if kind == "waits" else "speaks"],
                                stdout=subprocess.PIPE, text=True, env=env)
        line = proc.stdout.readline().strip()
        if line != "listening":
            raise RuntimeError(f"server said {line!r}")
        self.procs.append(proc)

    def sniff(self, out, name):
        """Captures on the router's client port and loopback (sniff.py)."""
        self.sniffs = []
        for space, device in ((self.r, self.ra), (self.r, "lo")):
            path = Path(out) / f"{name}.{device}.txt"
            proc = subprocess.Popen(["ip", "netns", "exec", space, PY, "-I", LAB / "sniff.py", device, str(PORT),
                                     str(path)], stdout=subprocess.PIPE, text=True)
            if proc.stdout.readline().strip() != "ready":
                raise RuntimeError(f"sniff {device} not ready")
            self.sniffs.append((proc, path))

    def unsniff(self):
        texts = {}
        for proc, path in getattr(self, "sniffs", []):
            proc.terminate()
            proc.wait(timeout=20)
            texts[path.name.split(".")[-2]] = path.read_text() if path.exists() else ""
        self.sniffs = []
        return texts

    def clients(self, kind, count, at_once, deadline, raw, probe=False, trace=False):
        """The clients of a kind, in the client namespace; their JSON in `raw`."""
        if kind.startswith("rfc1122"):
            base, _, gap = kind.partition("@")
            flags = ",".join((["trace"] if trace else []) + (["w"] if base == "rfc1122w" else [])
                             + ([f"gap={gap}"] if gap else [])) or "-"
            ns(self.c, PY, "-I", LAB / "rawclient.py", self.raw_source, self.server, PORT, count, at_once, deadline,
               raw, flags)
        else:
            env = ["env", f"LAB_PROBE={self.r}"] if probe else []
            ns(self.c, *env, PY, "-I", LAB / "peers.py", "clients", self.server, PORT, kind, count, at_once,
               deadline, raw, *(self.sources if count > 1 else self.sources[:1]))
        return json.loads(Path(raw).read_text())

    def counters(self):
        found = {}
        text = ns(self.r, "cat", "/proc/net/stat/synproxy", check=False)
        lines = text.splitlines()
        if lines and lines[0].startswith("entries"):
            names = lines[0].split()
            sums = [0] * len(names)
            for line in lines[1:]:
                for i, v in enumerate(line.split()):
                    sums[i] += int(v, 16)
            found.update({f"synproxy.{n}": v for n, v in zip(names, sums) if n != "entries"})
        nstat = ns(self.c, "nstat", "-az", "--json", check=False)
        try:
            kernel = json.loads(nstat)["kernel"]
            for key in ("TcpRetransSegs", "TcpExtTCPTimeouts", "TcpExtTCPLossProbes", "TcpActiveOpens",
                        "TcpExtTCPSynRetrans", "TcpOutRsts", "TcpEstabResets", "TcpAttemptFails",
                        "TcpOutSegs", "TcpInSegs", "TcpExtTCPWinProbe", "TcpExtDelayedACKs",
                        "TcpExtTCPPureAcks", "TcpExtTCPHPAcks"):
                found[f"client.{key}"] = kernel.get(key)
        except (ValueError, KeyError):
            found["client.nstat"] = nstat[:200]
        server = self.s if self.behind else self.r
        nstat = ns(server, "nstat", "-az", "--json", check=False)
        try:
            kernel = json.loads(nstat)["kernel"]
            for key in ("TcpExtSyncookiesSent", "TcpExtSyncookiesRecv", "TcpExtSyncookiesFailed",
                        "TcpPassiveOpens", "TcpExtListenDrops", "TcpExtListenOverflows"):
                found[f"server.{key}"] = kernel.get(key)
        except (ValueError, KeyError):
            found["server.nstat"] = nstat[:200]
        return found

    def down(self):
        self.unsniff()
        for proc in self.procs:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        self.procs = []
        for name in (self.c, self.r, self.s):
            sh("ip", "netns", "del", name, check=False)


def summary(results):
    outcomes = {}
    for one in results:
        outcomes[one["outcome"]] = outcomes.get(one["outcome"], 0) + 1
    times = sorted(one["t"] * 1000 for one in results if one["outcome"] == "ok")

    def q(p):
        if not times:
            return None
        return round(times[min(len(times) - 1, int(p * len(times)))], 2)

    return {"outcomes": outcomes, "ttfb_ms": {"p50": q(0.5), "p90": q(0.9), "p99": q(0.99),
                                               "p999": q(0.999), "max": q(1.0)},
            "over_1s": sum(1 for t in times if t > 1000), "over_3s": sum(1 for t in times if t > 3000)}


def cells(w, arm, out, count, losses, kinds, at_once="200"):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for loss in losses.split(","):
        for kind in kinds.split(","):
            name = f"{arm}-loss{loss}-{kind}-x{at_once}" + (f"-serverdelay{os.environ['LAB_SERVER_DELAY']}"
                                                if os.environ.get("LAB_SERVER_DELAY") else "")
            net = Net(int(w), arm, loss)
            began = time.monotonic()
            try:
                net.up()
                net.serve(kind)
                raw = out / f"{name}.json"
                data = net.clients(kind, int(count), int(at_once), 30, raw)
                record = {"cell": name, "arm": arm, "loss": loss, "kind": kind, "count": int(count), "at_once": int(at_once),
                          "server_delay": os.environ.get("LAB_SERVER_DELAY", "0"),
                          "took_s": round(data["took"], 1), **summary(data["results"]),
                          "counters": net.counters(),
                          "rawclient": rawsum(data["results"]) if kind.startswith("rfc1122") else None,
                          "rst_drops": rstdrops(net)}
            except Exception as why:  # a cell that breaks is said, and the next runs
                record = {"cell": name, "error": str(why)[:2000]}
            finally:
                net.down()
            record["wall_s"] = round(time.monotonic() - began, 1)
            print("CELL " + json.dumps(record), flush=True)
            with open(out / "cells.jsonl", "a") as f:
                f.write(json.dumps(record) + "\n")


MECH = {
    # the client's handshake ACK: the first bare ACK of 52 bytes to the port
    "ack": ("ra", 'ip daddr {server} tcp dport 8080 tcp flags == ack ip length 52'),
    # the proxy's SYN to the server, on the router's loopback or the server's port
    "serversyn": ("server", 'ip saddr 10.{w}.0.0/24 tcp dport 8080 tcp flags & (syn|ack) == syn'),
}


def plant(net, lost):
    """One loss, once: the first packet the rule matches is dropped."""
    if lost == "none":
        return None
    where, match = MECH[lost]
    space, device = (net.r, net.ra) if where == "ra" else (net.r, "lo")
    rule = match.format(server=net.server, w=net.w)
    ns(space, "nft", "-f", "-", inp=f"""
table netdev lost {{
    chain once {{
        type filter hook ingress device "{device}" priority 0; policy accept;
        {rule} limit rate 1/hour burst 1 packets counter drop
    }}
}}
""")
    return space


def dropped(space):
    if space is None:
        return None
    text = " ".join(ns(space, "nft", "list", "chain", "netdev", "lost", "once").split())
    return text.split("counter ")[-1].split(" drop")[0]


def rstdrops(net):
    text = " ".join(ns(net.c, "nft", "list", "chain", "ip", "rawclient", "out", check=False).split())
    return text.split("counter ")[-1].split(" drop")[0] if "counter " in text else text[-80:]


def rawsum(results):
    total = {}
    for one in results:
        for key, value in (one or {}).get("counts", {}).items():
            if isinstance(value, int):
                total[key] = total.get(key, 0) + value
    return total


def synmss(lines, src, flags="[S]", way=None):
    """The MSS options of the SYNs (or SYN-ACKs) from `src` in a capture's
    lines (on lo each segment shows twice: way `out` counts it once)."""
    found = []
    for line in lines.splitlines():
        parts = line.split()
        if (len(parts) > 6 and parts[2].startswith(src + ":") and parts[5] == flags and "mss " in line
                and (way is None or parts[1] == way)):
            found.append(int(line.split("mss ")[1].split(",")[0].split(">")[0]))
    return found


def first_data(lines, client):
    """The client's segments to the port as the router's port saw them, up
    to and with its first data segment: the wire's answer to "one byte right
    behind the ACK?"."""
    seen = []
    for line in lines.splitlines():
        parts = line.split()
        if len(parts) > 6 and parts[2].startswith(client + ":") and parts[1] == "in":
            seen.append(" ".join(parts[0:1] + parts[5:12]))
            if " len 0 " not in line and "[S]" not in line:
                break
    return seen


def rmech(w, arm, out, tries, kinds, losts="none,ack,serversyn", deadline=30):
    deadline = float(deadline)
    """synproxywindow question 2: one loss planted once, each kind (rfc1122
    beside Linux's speaks and speaks1), `tries` times, both of the router's
    ports captured."""
    out = Path(out)
    (out / "sniff").mkdir(parents=True, exist_ok=True)
    for lost in losts.split(","):
        for kind in kinds.split(","):
            for attempt in range(int(tries)):
                net = Net(int(w), arm, "0")
                name = f"{arm}-lost-{lost}-{kind}-{attempt}"
                record = {"case": name, "arm": arm, "lost": lost, "kind": kind}
                try:
                    net.up()
                    space = plant(net, lost)
                    log = out / f"{name}.server.jsonl"
                    net.serve(kind, log=log)
                    net.sniff(out / "sniff", name)
                    data = net.clients(kind, 1, 1, deadline, out / f"{name}.json", trace=True)
                    time.sleep(0.3)
                    caps = net.unsniff()
                    result = data["results"][0]
                    client = net.raw_source if kind.startswith("rfc1122") else net.sources[0]
                    record.update({**result, "dropped": dropped(space), "counters": net.counters(),
                                   "rst_drops": rstdrops(net),
                                   "server": [json.loads(x) for x in log.read_text().splitlines()]
                                   if log.exists() else [],
                                   "wire_client": first_data(caps.get(net.ra, ""), client),
                                   "wire_server_syns": synmss(caps.get("lo", ""), client, way="out"),
                                   "segments_ra": len(caps.get(net.ra, "").splitlines()),
                                   "segments_lo": len(caps.get("lo", "").splitlines())})
                except Exception as why:
                    record["error"] = str(why)[:2000]
                finally:
                    net.down()
                print("MECH " + json.dumps({k: v for k, v in record.items() if k != "trace"}), flush=True)
                with open(out / "mech.jsonl", "a") as f:
                    f.write(json.dumps(record) + "\n")


def msscells(w, out, msses, tries, deadline=30):
    """synproxywindow question 1: the MSS a connection ends with when the
    client's own MSS is m: Linux's `speaks`, arms d1 and base, with no loss,
    the handshake ACK lost once and the server SYN lost once. base is run
    with loss too: Linux's zero-window probe (seq ISN) decodes to the next
    larger cookie index (kernel-source.md section 5), so below 1460 it may
    be handed on, with another MSS, where at 1460 it hangs."""
    out = Path(out)
    (out / "sniff").mkdir(parents=True, exist_ok=True)
    plan = [(arm, lost) for arm in ("d1", "base") for lost in ("none", "ack", "serversyn")]
    for mss in msses.split(","):
        for arm, lost in plan:
            for attempt in range(int(tries)):
                net = Net(int(w), arm, "0", advmss=int(mss))
                name = f"mss{mss}-{arm}-lost-{lost}-{attempt}"
                record = {"case": name, "mss": int(mss), "arm": arm, "lost": lost}
                try:
                    net.up()
                    space = plant(net, lost)
                    log = out / f"{name}.server.jsonl"
                    net.serve("speaks", log=log)
                    net.sniff(out / "sniff", name)
                    data = net.clients("speaks", 1, 1, deadline, out / f"{name}.json", probe=True)
                    time.sleep(0.3)
                    caps = net.unsniff()
                    result = data["results"][0]
                    client = net.sources[0]
                    record.update({**result, "dropped": dropped(space), "counters": net.counters(),
                                   "server": [json.loads(x) for x in log.read_text().splitlines()]
                                   if log.exists() else [],
                                   "wire_client_syn_mss": synmss(caps.get(net.ra, ""), client),
                                   "wire_proxy_synack_mss": synmss(caps.get(net.ra, ""), net.server, "[S.]"),
                                   "wire_server_syn_mss": synmss(caps.get("lo", ""), client, way="out"),
                                   "wire_server_synack_mss": synmss(caps.get("lo", ""), net.server, "[S.]",
                                                                    way="out"),
                                   "route": " ".join(ns(net.c, "ip", "route", "show", f"{net.server}/32").split())})
                except Exception as why:
                    record["error"] = str(why)[:2000]
                finally:
                    net.down()
                print("MSS " + json.dumps({k: v for k, v in record.items() if not k.startswith("ss_")}), flush=True)
                with open(out / "mss.jsonl", "a") as f:
                    f.write(json.dumps(record) + "\n")


def main():
    what = sys.argv[1]
    if what == "build":
        build()
    elif what == "cells":
        cells(*sys.argv[2:9])
    elif what == "rmech":
        rmech(*sys.argv[2:9])
    elif what == "mss":
        msscells(*sys.argv[2:6])


if __name__ == "__main__":
    main()
