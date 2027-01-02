# SPDX-License-Identifier: Apache-2.0
"""PID 1 of the synproxywindow lab's QEMU guest (from synproxytrace's): Debian's generic kernel, the
build VM's root read-only over virtiofs, a writable share `out`.

The kernel command line names the mode (lab_mode) and its arguments:
  smoke  build, then every arm's mechanism cases and a few clients a cell
  ttfb   build, then every arm's mechanism cases, then each arm's cells
         (lab_count clients each), one worker an arm, all at once
  cpu    build, then the flood's processor time, every arm (lab_rate SYN/s,
         lab_threads senders, lab_seconds, lab_repeats times)
  window synproxywindow: build, then (lab_parts, default mss,mech,cells)
         mss   question 1, client MSS lab_msses, lab_tries each
         mech  question 2, arms base and d1 at once, kinds lab_kinds
               (rfc1122,rfc1122w,speaks,speaks1), lab_tries each
         gap   d1, no loss, rfc1122 writing lab_gaps us after its ACK,
               lab_gaptries each
         cells lab_count clients of kinds lab_cellkinds, lab_atonce at once,
               losses lab_losses, arms base and d1 at once
Everything goes to out/: guest.txt, and lab.py's records.
"""

import ctypes
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

OUT = "/run/out"
LAB = Path(__file__).resolve().parent
libc = ctypes.CDLL(None, use_errno=True)
log = None
ARMS = ("base", "d1", "d1380", "c1", "c2w0", "c2w1")


def say(text):
    line = f"@@guest {time.monotonic():.3f} {text}"
    print(line, flush=True)
    if log:
        log.write(line + "\n")
        log.flush()


def mount(kind, path, source=None):
    os.makedirs(path, exist_ok=True)
    if libc.mount((source or kind).encode(), path.encode(), kind.encode(), 0, None) != 0:
        raise OSError(ctypes.get_errno(), f"mount {kind} {path}")


def lab(*args, timeout=14400):
    argv = [sys.executable, "-I", str(LAB / "lab.py"), *map(str, args)]
    say("run " + " ".join(argv[3:]))
    name = "-".join(str(a).replace("/", "_") for a in args[:3])
    with open(f"{OUT}/{name}.log", "w") as f:
        done = subprocess.run(argv, stdout=f, stderr=subprocess.STDOUT, timeout=timeout)
    say(f"exit {done.returncode} " + " ".join(map(str, args[:3])))
    return done.returncode


def main():
    global log
    for path, kind in (("/proc", "proc"), ("/sys", "sysfs"), ("/dev", "devtmpfs"),
                       ("/run", "tmpfs"), ("/tmp", "tmpfs")):
        mount(kind, path)
    mount("bpf", "/sys/fs/bpf")
    fd = os.open("/dev/console", os.O_RDWR)
    for n in (0, 1, 2):
        os.dup2(fd, n)
    mount("virtiofs", OUT, source="out")
    log = open(f"{OUT}/guest.txt", "w")
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    mode = os.environ.get("lab_mode", "smoke")
    say(f"kernel {os.uname().release} cpus {os.cpu_count()} mode {mode}")
    for module in ("nf_conntrack", "nf_synproxy_core", "nft_synproxy", "nft_limit", "nft_fib_inet",
                   "nft_fib_ipv4", "sch_netem", "veth", "nf_tables"):
        subprocess.run(["modprobe", module], check=True)
    for key, value in (("net/core/bpf_jit_harden", "2"),):
        Path(f"/proc/sys/{key}").write_text(value)
    for key in ("net/core/bpf_jit_harden", "net/core/netdev_max_backlog", "net/ipv4/tcp_syncookies",
                "net/core/somaxconn", "net/ipv4/tcp_max_syn_backlog", "net/netfilter/nf_conntrack_max",
                "net/netfilter/nf_conntrack_buckets"):
        say(f"sysctl {key} {Path(f'/proc/sys/{key}').read_text().strip()}")
    try:
        if lab("build") != 0:
            raise SystemExit("build failed")
        if mode in ("smoke", "ttfb"):
            count = os.environ.get("lab_count", "200")
            losses = os.environ.get("lab_losses", "0,0.5,2")
            kinds = os.environ.get("lab_kinds", "speaks,waits,speaks1")
            arms = os.environ.get("lab_arms", ",".join(ARMS)).split(",")
            with ThreadPoolExecutor(len(arms)) as pool:
                list(pool.map(lambda a: lab("mech", arms.index(a), a, f"{OUT}/mech"), arms))
            with ThreadPoolExecutor(len(arms)) as pool:
                list(pool.map(lambda a: lab("cells", arms.index(a), a, f"{OUT}/cells", count, losses, kinds),
                              arms))
        if mode == "window":
            parts = os.environ.get("lab_parts", "mss,mech,gap,cells").split(",")
            tries = os.environ.get("lab_tries", "3")
            arms = ["base", "d1"]
            if "mss" in parts:
                lab("mss", 0, f"{OUT}/mss", os.environ.get("lab_msses", "536,1000,1300,1400,1440,1460"), tries)
            if "mech" in parts:
                kinds = os.environ.get("lab_kinds", "rfc1122,rfc1122w,speaks,speaks1")
                with ThreadPoolExecutor(len(arms)) as pool:
                    list(pool.map(lambda a: lab("rmech", arms.index(a), a, f"{OUT}/rmech", tries, kinds), arms))
            if "gap" in parts:
                # how long after its ACK a sender's first byte must come not to be
                # consumed as a handshake: d1, no loss, rfc1122 at application gaps
                gaps = os.environ.get("lab_gaps", "0,50,100,200,300,500,1000,2000").split(",")
                lab("rmech", 0, "d1", f"{OUT}/gap", os.environ.get("lab_gaptries", "10"),
                    ",".join(f"rfc1122@{g}" for g in gaps), "none", "10")
            if "cells" in parts:
                with ThreadPoolExecutor(len(arms)) as pool:
                    list(pool.map(lambda a: lab("cells", arms.index(a), a, f"{OUT}/cells",
                                                os.environ.get("lab_count", "1000"),
                                                os.environ.get("lab_losses", "0,0.5,2"),
                                                os.environ.get("lab_cellkinds", "rfc1122,rfc1122w,speaks"),
                                                os.environ.get("lab_atonce", "50")), arms))
        if mode == "latency":
            for arm in os.environ.get("lab_arms", ",".join(ARMS)).split(","):
                lab("cells", 0, arm, f"{OUT}/cells", os.environ.get("lab_count", "300"), "0",
                    "speaks,waits,speaks1", "1")
        if mode == "seq":
            # every arm alone in the guest, one after another: no arm shares
            # the guest's processors with another arm's clients
            for arm in os.environ.get("lab_arms", "base,d1,c1,c2w0,c2w1").split(","):
                lab("cells", 0, arm, f"{OUT}/cells", os.environ.get("lab_count", "10000"), "0",
                    "speaks,speaks1,waits", "200")
            # the race of a 1-byte segment with the hand-on over a LAN with delay
            os.environ["LAB_SERVER_DELAY"] = os.environ.get("lab_serverdelay", "2ms")
            for arm in ("c2w0", "c2w1"):
                lab("cells", 0, arm, f"{OUT}/race", os.environ.get("lab_count", "10000"), "0,0.5",
                    "speaks,speaks1", "200")
        if mode == "segments":
            for at_once in ("1", "200"):
                for arm in os.environ.get("lab_arms", "base,d1").split(","):
                    lab("cells", 0, arm, f"{OUT}/cells{at_once}", os.environ.get("lab_count", "2000"), "0",
                        "speaks", at_once)
        if mode == "dump":
            lab("dump", f"{OUT}/dump", os.environ.get("lab_arms", "base,d1,c1"))
        if mode == "cpu":
            arms = os.environ.get("lab_arms", "skbdrop,base,d1,c1,xdpdrop,c2")
            for n in range(int(os.environ.get("lab_repeats", "3"))):
                for rate in os.environ.get("lab_rate", "1000000").split(","):
                    lab("cpu", f"{OUT}/cpu", rate, os.environ.get("lab_threads", "8"),
                        os.environ.get("lab_seconds", "10"), arms)
    except Exception as why:
        say(f"FAILED {why!r}")
    say("END")
    log.close()
    os.sync()
    libc.reboot(0x4321FEDC)  # LINUX_REBOOT_CMD_POWER_OFF


if __name__ == "__main__":
    main()
