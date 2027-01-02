# SPDX-License-Identifier: Apache-2.0
"""The congestion control lab's guest: PID 1 of a QEMU machine whose root is
the build VM's own, read-only over virtiofs, on Debian's generic kernel, so
that it may load tcp_bbr, sch_netem and veth, which no user namespace of the
build VM may.

Three network namespaces on two pairs of virtual wire, offloads off so that
the bottleneck sees every segment: C (the sender, 10.1.0.2), R (the path),
S (the receiver, 10.2.0.2 and 10.2.0.3). R holds the path: towards S a
bottleneck of 100 Mbit/s with 25 ms of delay, a buffer of a share of the
path's bandwidth-delay product and random loss (netem); towards C 25 ms of
delay, so that the round trip is 50 ms. C names its congestion control on
the route to each address of S (`congctl`), as the Network Manager names
BBR on a way out's routes; iperf3 sets none of its own, and says the one
its connection got.

Kernel command line: lab_rounds=<n> lab_seconds=<single run> lab_pair=<pair run>
lab_set=<path|queues>. `path`: single connections and pairs on the netem
path above. `queues`: pairs only, the path's whole round trip on S's
answers (netem on s0), the bottleneck a token bucket of 100 Mbit/s on R
towards S, and under it a FIFO of one or four bandwidth-delay products, or
fq_codel -- the queueing discipline alone told apart, as a router whose
way out is shaped (M5.28) holds the bottleneck itself.
"""

import ctypes
import json
import os
import subprocess
import sys
import time

RATE_MBIT = 100
DELAY_MS = 25  # each way: a round trip of 50 ms
BDP_PACKETS = RATE_MBIT * 1_000_000 * 2 * DELAY_MS // 1000 // 8 // 1500  # 416
LOSSES = ["0", "0.1", "1"]
SINGLES = ["cubic", "bbr"]
PAIRS = [("bbr", "cubic"), ("bbr", "bbr"), ("cubic", "cubic")]
BUFFERS = [0.25, 1, 4]  # shares of the bandwidth-delay product
# netem's limit counts the packets its delay holds as well as those queued
# for the rate: at 100 Mbit/s its 25 ms hold half a bandwidth-delay product.
DELAY_LINE = BDP_PACKETS // 2
QUEUES = [("fifo", 1), ("fifo", 4), ("fq_codel", None)]


def say(kind, value):
    print(f"@@bbr {kind} {json.dumps(value)}", flush=True)


def run(*argv, check=True):
    done = subprocess.run(argv, capture_output=True, text=True)
    if done.returncode != 0 and check:
        say("FAILED", {"argv": argv, "code": done.returncode, "stderr": done.stderr.strip()})
        sys.exit(1)
    return done.stdout


def ns(name, *argv, check=True):
    return run("ip", "netns", "exec", name, *argv, check=check)


def mounted():
    # By the call itself: the root comes from a user namespace on the host,
    # where root's files are nobody's, so mount(8)'s set-user-ID bit makes
    # it nobody here (measurement 0372's method).
    libc = ctypes.CDLL(None, use_errno=True)
    for path in ("/proc", "/sys", "/dev", "/run", "/tmp"):
        kind = {"/proc": "proc", "/sys": "sysfs", "/dev": "devtmpfs"}.get(path, "tmpfs")
        if libc.mount(kind.encode(), path.encode(), kind.encode(), 0, None) != 0:
            raise OSError(ctypes.get_errno(), f"mount {path}")
    fd = os.open("/dev/console", os.O_RDWR)
    for n in (0, 1, 2):
        os.dup2(fd, n)


def parameters():
    with open("/proc/cmdline") as f:
        words = f.read().split()
    found = dict(word.split("=", 1) for word in words if word.startswith("lab_"))
    return (int(found["lab_rounds"]), int(found["lab_seconds"]), int(found["lab_pair"]),
            found.get("lab_set", "path"))


def steal():
    with open("/proc/stat") as f:
        fields = [int(value) for value in f.readline().split()[1:]]
    return fields


def offloads_off(name, device):
    ns(name, "/usr/sbin/ethtool", "-K", device, "tso", "off", "gso", "off", "gro", "off")


def loaded(module):
    with open("/proc/modules") as f:
        return any(line.split()[0] == module for line in f)


def autoloaded():
    """Whether a writer holding CAP_NET_ADMIN -- this PID 1, root of the
    machine's first user namespace, as the Network Manager's service is --
    gets tcp_bbr loaded by naming it on a route, as the kernel's
    tcp_ca_find_autoload loads it (`request_module("tcp_%s")`)."""
    before = loaded("tcp_bbr")
    run("ip", "link", "set", "lo", "up")
    done = subprocess.run(["ip", "route", "add", "192.0.2.0/24", "dev", "lo", "congctl", "bbr"],
                          capture_output=True, text=True)
    say("autoload", {"loaded_before": before, "route_add": done.returncode,
                     "stderr": done.stderr.strip(), "loaded_after": loaded("tcp_bbr"),
                     "route": run("ip", "route", "show", "192.0.2.0/24").strip()})
    run("ip", "route", "del", "192.0.2.0/24", "dev", "lo")


def wired():
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    autoloaded()
    for module in ("veth", "sch_netem", "sch_tbf", "sch_fq_codel", "tcp_bbr"):
        run("modprobe", module)
    run("ip", "link", "set", "lo", "up")
    for name in ("C", "R", "S"):
        run("ip", "netns", "add", name)
        ns(name, "ip", "link", "set", "lo", "up")
    run("ip", "link", "add", "c0", "netns", "C", "type", "veth", "peer", "r0", "netns", "R")
    run("ip", "link", "add", "r1", "netns", "R", "type", "veth", "peer", "s0", "netns", "S")
    for name, device, address in (("C", "c0", "10.1.0.2/24"), ("R", "r0", "10.1.0.1/24"),
                                  ("R", "r1", "10.2.0.1/24"), ("S", "s0", "10.2.0.2/24")):
        ns(name, "ip", "addr", "add", address, "dev", device)
        ns(name, "ip", "link", "set", device, "up")
        offloads_off(name, device)
    ns("S", "ip", "addr", "add", "10.2.0.3/24", "dev", "s0")
    ns("S", "ip", "route", "add", "default", "via", "10.2.0.1")
    ns("R", "sysctl", "-qw", "net.ipv4.ip_forward=1")
    ns("R", "tc", "qdisc", "add", "dev", "r0", "root", "netem", "delay", f"{DELAY_MS}ms",
       "limit", "100000")
    say("kernel", {"release": os.uname().release,
                   "available": run("cat", "/proc/sys/net/ipv4/tcp_available_congestion_control")
                   .strip(),
                   "default": run("cat", "/proc/sys/net/ipv4/tcp_congestion_control").strip(),
                   "bdp_packets": BDP_PACKETS, "cpus": os.cpu_count()})


def path(loss, buffer_packets):
    ns("R", "tc", "qdisc", "replace", "dev", "r1", "root", "netem", "delay", f"{DELAY_MS}ms",
       "loss", f"{loss}%", "rate", f"{RATE_MBIT}mbit", "limit",
       str(DELAY_LINE + buffer_packets))


def queued(discipline, buffer_bdp):
    """The bottleneck under a token bucket, the delay on S's answers."""
    ns("S", "tc", "qdisc", "replace", "dev", "s0", "root", "netem", "delay",
       f"{2 * DELAY_MS}ms", "limit", "100000")
    ns("R", "tc", "qdisc", "replace", "dev", "r0", "root", "pfifo_fast")
    ns("R", "tc", "qdisc", "del", "dev", "r1", "root", check=False)
    ns("R", "tc", "qdisc", "add", "dev", "r1", "root", "handle", "1:", "tbf", "rate",
       f"{RATE_MBIT}mbit", "burst", "64kb", "latency", "1s")
    if discipline == "fifo":
        ns("R", "tc", "qdisc", "add", "dev", "r1", "parent", "1:1", "pfifo", "limit",
           str(BDP_PACKETS * buffer_bdp))
    else:
        ns("R", "tc", "qdisc", "add", "dev", "r1", "parent", "1:1", "fq_codel")
    say("qdiscs", ns("R", "tc", "qdisc", "show").strip().splitlines()
        + ns("S", "tc", "qdisc", "show", "dev", "s0").strip().splitlines())


def routed(first, second):
    """C's routes to S's two addresses, each naming its congestion control."""
    for address, congestion in (("10.2.0.2/32", first), ("10.2.0.3/32", second)):
        ns("C", "ip", "route", "replace", address, "via", "10.1.0.1", "congctl", congestion)
    shown = ns("C", "ip", "route", "show")
    say("routes", shown.strip().splitlines())


def client(address, port, seconds):
    return subprocess.Popen(
        ["ip", "netns", "exec", "C", "iperf3", "-J", "-c", address, "-p", str(port),
         "-t", str(seconds), "-i", "1"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def finished(process):
    out, err = process.communicate()
    try:
        result = json.loads(out)
    except json.JSONDecodeError:
        return {"error": (out + err)[-2000:]}
    end = result.get("end", {})
    sent = end.get("streams", [{}])[0].get("sender", {})
    return {
        "received_bps": end.get("sum_received", {}).get("bits_per_second"),
        "sent_bps": end.get("sum_sent", {}).get("bits_per_second"),
        "retransmits": end.get("sum_sent", {}).get("retransmits"),
        "congestion": end.get("sender_tcp_congestion"),
        "mean_rtt_us": sent.get("mean_rtt"),
        "max_rtt_us": sent.get("max_rtt"),
        "min_rtt_us": sent.get("min_rtt"),
        "intervals": [interval.get("sum", {}).get("bits_per_second")
                      for interval in result.get("intervals", [])],
        "error": result.get("error"),
    }


def measured(kind, setting, processes):
    before = steal()
    results = [finished(process) for process in processes]
    after = steal()
    delta = [b - a for a, b in zip(before, after)]
    total = sum(delta[:8])
    say(kind, {**setting, "results": results,
               "steal": delta[7] / total if total else None, "jiffies": total})


def main():
    mounted()
    try:
        rounds, seconds, pair, chosen = parameters()
        wired()
        servers = [subprocess.Popen(["ip", "netns", "exec", "S", "iperf3", "-s", "-B", address,
                                     "-p", str(port)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                   for address, port in (("10.2.0.2", 5201), ("10.2.0.3", 5202))]
        time.sleep(1)
        for round_ in range(rounds if chosen == "path" else 0):
            for loss in LOSSES:
                path(loss, BDP_PACKETS)
                for congestion in SINGLES:
                    routed(congestion, congestion)
                    measured("single", {"round": round_, "loss": loss, "buffer_bdp": 1,
                                        "congestion": congestion},
                             [client("10.2.0.2", 5201, seconds)])
            for buffer in BUFFERS:
                path("0", max(2, int(BDP_PACKETS * buffer)))
                for first, second in PAIRS:
                    routed(first, second)
                    measured("pair", {"round": round_, "buffer_bdp": buffer,
                                      "first": first, "second": second},
                             [client("10.2.0.2", 5201, pair), client("10.2.0.3", 5202, pair)])
        for round_ in range(rounds if chosen == "queues" else 0):
            for discipline, buffer_bdp in QUEUES:
                queued(discipline, buffer_bdp)
                for first, second in PAIRS:
                    routed(first, second)
                    measured("queued", {"round": round_, "discipline": discipline,
                                        "buffer_bdp": buffer_bdp,
                                        "first": first, "second": second},
                             [client("10.2.0.2", 5201, pair), client("10.2.0.3", 5202, pair)])
        for server in servers:
            server.terminate()
        say("DONE", {})
    except Exception as error:  # the lab says why it stopped, whatever it was
        say("FAILED", {"error": repr(error)})
    finally:
        os.sync()
        libc = ctypes.CDLL(None, use_errno=True)
        libc.reboot(0x4321FEDC)  # LINUX_REBOOT_CMD_POWER_OFF


if __name__ == "__main__":
    main()
