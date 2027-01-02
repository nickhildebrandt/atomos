# SPDX-License-Identifier: Apache-2.0
"""synproxytrace lab, run as root in the QEMU guest (guest.py starts it).

  lab.py build                       compile gen.c and the XDP objects
  lab.py cells <worker> <arm> <out> <count> <losses> <kinds>
  lab.py mech <worker> <arm> <out>
  lab.py cpu <out> <rate> <threads> <seconds> <arms>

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
    sh("gcc", "-O2", "-Wall", "-pthread", "-o", BUILD / "gen", LAB / "gen.c")
    vmlinux = BUILD / "vmlinux.h"
    # the running kernel's types and nf_conntrack's (a module), for the
    # program's nf_conn and its kfuncs
    sh("modprobe", "nf_conntrack")
    text = sh("bpftool", "btf", "dump", "file", "/sys/kernel/btf/nf_conntrack", "format", "c")
    vmlinux.write_text(text)
    flags = ["clang-19", "-target", "bpf", "-mcpu=v3", "-O2", "-g", "-Wall", "-Wno-unused-function",
             f"-I{LAB}", f"-I{BUILD}", "-I/usr/include/x86_64-linux-gnu"]
    for window in (0, 1):
        sh(*flags, f"-DLAB_WINDOW={window}", f"-DLAB_PORT={PORT}", "-c", LAB / "xdp_cookie.c",
           "-o", BUILD / f"cookie{window}.o")
    sh(*flags, "-DLAB_DROP", "-c", LAB / "xdp_small.c", "-o", BUILD / "drop.o")
    sh(*flags, "-c", LAB / "xdp_small.c", "-o", BUILD / "pass.o")
    for loss in ("0", "0.5", "2"):
        threshold = int(float(loss) / 100 * 2**32)
        sh(*flags, f"-DLAB_LOSS={threshold}u", "-c", LAB / "xdp_small.c", "-o", BUILD / f"loss{loss}.o")
    print("built", " ".join(sorted(p.name for p in BUILD.iterdir())), flush=True)


class Net:
    """One worker's namespaces for one arm and loss."""

    def __init__(self, w, arm, loss, server_delay=None):
        self.w, self.arm, self.loss = w, arm, loss
        # a delay on the router-server veth, each way (c2 only): a LAN's
        self.server_delay = server_delay or os.environ.get("LAB_SERVER_DELAY", "0")
        self.c, self.r, self.s = f"c{w}", f"r{w}", f"s{w}"
        self.ca, self.ra, self.rb, self.sb = f"c{w}a", f"r{w}a", f"r{w}b", f"s{w}b"
        self.router = f"10.{w}.0.1"
        self.sources = [f"10.{w}.0.{n}" for n in range(2, 6)]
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
        for source in self.sources:
            ns(self.c, "ip", "addr", "add", f"{source}/24", "dev", self.ca)
        ns(self.r, "ip", "addr", "add", f"{self.router}/24", "dev", self.ra)
        ns(self.c, "ip", "link", "set", self.ca, "up")
        ns(self.r, "ip", "link", "set", self.ra, "up")
        # the clients' segments carry a whole checksum, as from the internet
        # (a veth leaves it to an offload, which XDP would read as wrong)
        ns(self.c, "ethtool", "-K", self.ca, "tx", "off")
        ns(self.c, "ip", "route", "add", "default", "via", self.router)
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

    def serve(self, kind):
        where = self.s if self.behind else self.r
        proc = subprocess.Popen(["ip", "netns", "exec", where, PY, "-I", LAB / "peers.py", "server",
                                 self.server, str(PORT), kind], stdout=subprocess.PIPE, text=True)
        line = proc.stdout.readline().strip()
        if line != "listening":
            raise RuntimeError(f"server said {line!r}")
        self.procs.append(proc)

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
            name = f"{arm}-loss{loss}-{kind}" + (f"-serverdelay{os.environ['LAB_SERVER_DELAY']}"
                                                if os.environ.get("LAB_SERVER_DELAY") else "")
            net = Net(int(w), arm, loss)
            began = time.monotonic()
            try:
                net.up()
                net.serve(kind)
                raw = out / f"{name}.json"
                ns(net.c, PY, "-I", LAB / "peers.py", "clients", net.server, PORT, kind, count, at_once, 30,
                   raw, *net.sources)
                data = json.loads(raw.read_text())
                record = {"cell": name, "arm": arm, "loss": loss, "kind": kind, "count": int(count), "at_once": int(at_once),
                          "server_delay": os.environ.get("LAB_SERVER_DELAY", "0"),
                          "took_s": round(data["took"], 1), **summary(data["results"]),
                          "counters": net.counters()}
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


def mech(w, arm, out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for lost, (where, match) in MECH.items():
        if lost == "serversyn" and arm == "c1":
            continue
        for kind in ("speaks", "waits"):
            for attempt in range(3):
                net = Net(int(w), arm, "0")
                name = f"{arm}-lost-{lost}-{kind}-{attempt}"
                try:
                    net.up()
                    if where == "ra":
                        space, device = net.r, net.ra
                    elif net.behind:
                        space, device = net.s, net.sb
                    else:
                        space, device = net.r, "lo"
                    rule = match.format(server=net.server, w=w)
                    ns(space, "nft", "-f", "-", inp=f"""
table netdev lost {{
    chain once {{
        type filter hook ingress device "{device}" priority 0; policy accept;
        {rule} limit rate 1/hour burst 1 packets counter drop
    }}
}}
""")
                    net.serve(kind)
                    raw = out / f"{name}.json"
                    ns(net.c, PY, "-I", LAB / "peers.py", "clients", net.server, PORT, kind, 1, 1, 60, raw,
                       net.sources[0])
                    result = json.loads(raw.read_text())["results"][0]
                    dropped = ns(space, "nft", "list", "chain", "netdev", "lost", "once")
                    record = {"case": name, "arm": arm, "lost": lost, "kind": kind, **result,
                              "dropped": " ".join(dropped.split())[-60:], "counters": net.counters()}
                except Exception as why:
                    record = {"case": name, "error": str(why)[:2000]}
                finally:
                    net.down()
                print("MECH " + json.dumps(record), flush=True)
                with open(out / "mech.jsonl", "a") as f:
                    f.write(json.dumps(record) + "\n")


def stat():
    with open("/proc/stat") as f:
        line = f.readline().split()
    v = [int(x) for x in line[1:9]]
    user, nice, system, idle, iowait, irq, softirq, steal = v
    return {"busy": user + nice + system + irq + softirq, "softirq": softirq, "system": system,
            "user": user + nice, "idle": idle + iowait, "steal": steal}


def xdp_counts(space, device):
    shown = json.loads(ns(space, "ip", "-j", "link", "show", "dev", device))
    prog = shown[0].get("xdp", {}).get("prog", {}).get("id")
    if not prog:
        return None
    info = json.loads(sh("bpftool", "-j", "prog", "show", "id", prog))
    for map_id in info.get("map_ids", []):
        m = json.loads(sh("bpftool", "-j", "map", "dump", "id", map_id))
        if m and "values" in m[0]:
            def number(value):
                if isinstance(value, list):  # raw bytes, little-endian, as hex strings
                    return int.from_bytes(bytes(int(x, 16) for x in value), "little")
                return int(value)
            return [sum(number(v["value"]) for v in e["values"]) for e in m]
    return None


def cpu(out, rate, threads, seconds, arms):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    hz = os.sysconf("SC_CLK_TCK")
    for arm in arms.split(","):
        record = {"arm": arm, "rate": float(rate), "threads": int(threads), "seconds": float(seconds)}
        real = {"skbdrop": "base", "xdpdrop": "c2w1", "c2": "c2w1"}.get(arm, arm)
        net = Net(0, real, "0")
        try:
            net.up()
            # the flood's sink: every answer dropped where it arrives, counted
            ns(net.c, "ip", "link", "set", "dev", net.ca, "xdp", "off")
            ns(net.c, "tc", "qdisc", "del", "dev", net.ca, "root", check=False)
            ns(net.c, "ip", "link", "set", "dev", net.ca, "xdpdrv", "obj", BUILD / "drop.o", "sec", "xdp")
            ns(net.r, "ip", "route", "add", "default", "via", net.sources[0])
            if arm == "skbdrop":
                ns(net.r, "nft", "-f", "-", inp=f"""
table netdev sink {{
    chain in {{ type filter hook ingress device "{net.ra}" priority -500; policy drop; }}
}}
""")
            if arm == "xdpdrop":
                ns(net.r, "ip", "link", "set", "dev", net.ra, "xdp", "off")
                ns(net.r, "ip", "link", "set", "dev", net.ra, "xdpdrv", "obj", BUILD / "drop.o", "sec", "xdp")
            if arm == "c1":
                ns(net.r, "sysctl", "-qw", "net.ipv4.tcp_syncookies=1")
                net.serve("speaks")
            target = net.server
            dmac = json.loads(ns(net.r, "ip", "-j", "link", "show", "dev", net.ra))[0]["address"]
            smac = json.loads(ns(net.c, "ip", "-j", "link", "show", "dev", net.ca))[0]["address"]
            # the sink drops ARP too: the answers' next hop is known statically
            ns(net.r, "ip", "neigh", "replace", net.sources[0], "lladdr", smac, "dev", net.ra,
               "nud", "permanent")
            softnet_before = Path("/proc/net/softnet_stat").read_text()
            before = stat()
            t0 = time.monotonic()
            said = ns(net.c, BUILD / "gen", net.ca, dmac, smac, target, PORT, rate, threads, 1, seconds)
            wall = time.monotonic() - t0
            after = stat()
            softnet_after = Path("/proc/net/softnet_stat").read_text()
            dropped = 0
            for b, a in zip(softnet_before.splitlines(), softnet_after.splitlines()):
                dropped += int(a.split()[1], 16) - int(b.split()[1], 16)
            sent = int(said.split("gen total ")[1].split()[0])
            sink = xdp_counts(net.c, net.ca)
            record.update({
                "gen": said.strip().splitlines()[-1], "sent": sent, "wall_s": round(wall, 2),
                "answered": sink[0] if sink else None,
                "busy_cores": round((after["busy"] - before["busy"]) / hz / wall, 3),
                "softirq_cores": round((after["softirq"] - before["softirq"]) / hz / wall, 3),
                "system_cores": round((after["system"] - before["system"]) / hz / wall, 3),
                "user_cores": round((after["user"] - before["user"]) / hz / wall, 3),
                "steal_cores": round((after["steal"] - before["steal"]) / hz / wall, 3),
                "backlog_dropped": dropped,
                "counters": net.counters(),
            })
        except Exception as why:
            record["error"] = str(why)[:2000]
        finally:
            net.down()
        print("CPU " + json.dumps(record), flush=True)
        with open(out / "cpu.jsonl", "a") as f:
            f.write(json.dumps(record) + "\n")


def dump(out, arms):
    """A few clients one after another, every packet on both ends of the
    clients' veth written down: where the time to the first byte goes."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for arm in arms.split(","):
        net = Net(0, arm, "0")
        try:
            net.up()
            net.serve("speaks")
            caps = []
            for space, device in ((net.c, net.ca), (net.r, net.ra)):
                pcap = out / f"{arm}-{device}.pcap"
                caps.append((subprocess.Popen(["ip", "netns", "exec", space, "tcpdump", "-i", device, "-w",
                                               str(pcap), "-s", "128", "-U", "tcp"],
                                              stderr=subprocess.DEVNULL), pcap))
            time.sleep(1)
            raw = out / f"{arm}.json"
            ns(net.c, PY, "-I", LAB / "peers.py", "clients", net.server, PORT, "speaks", 20, 1, 30, raw,
               net.sources[0])
            time.sleep(1)
            for proc, _ in caps:
                proc.terminate()
                proc.wait(timeout=10)
            data = json.loads(raw.read_text())
            print(f"DUMP {arm} ttfb_ms " + " ".join(f"{r['t'] * 1000:.1f}" for r in data["results"]), flush=True)
            for _, pcap in caps:
                shown = sh("tcpdump", "-r", pcap, "-nn", "-ttt", "-S", check=False)
                (out / f"{pcap.stem}.txt").write_text(shown)
                print(f"DUMP {pcap.stem} first 40 lines:\n" + "\n".join(shown.splitlines()[:40]), flush=True)
        except Exception as why:
            print(f"DUMP {arm} error {why}", flush=True)
        finally:
            net.down()


def main():
    what = sys.argv[1]
    if what == "dump":
        dump(*sys.argv[2:4])
    if what == "build":
        build()
    elif what == "cells":
        cells(*sys.argv[2:9])
    elif what == "mech":
        mech(*sys.argv[2:5])
    elif what == "cpu":
        cpu(*sys.argv[2:7])


if __name__ == "__main__":
    main()
