#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""guestroom lab: per-second figures of a probe log between two UTC epoch seconds.

an.py <probe log> <from epoch> <to epoch> [step]
Prints a table every [step] seconds and a summary of the span.
Pages are 4 KiB; GiB = 2^30.
"""
import sys

PAGE = 4096
GIB = 1 << 30


def rows(path):
    for line in open(path, errors="replace"):
        if not line.startswith("S "):
            continue
        v = {}
        for item in line.split()[1:]:
            if "=" in item:
                k, x = item.split("=", 1)
                v[k] = x
        try:
            v["t"] = float(v["t"])
        except (KeyError, ValueError):
            continue
        yield v


def num(v, k):
    try:
        return int(v[k])
    except (KeyError, ValueError):
        return 0


def psi(v, k):
    # psi_memory_full=<total us>
    return num(v, k)


def main():
    path, lo, hi = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
    step = int(sys.argv[4]) if len(sys.argv) > 4 else 60
    prev = None
    out = []
    for v in rows(path):
        if v["t"] < lo or v["t"] > hi:
            prev = v
            continue
        g = lambda k: num(v, k) * PAGE / GIB
        r = {
            "t": v["t"],
            "free": g("nr_free_pages"),
            "anon": g("nr_anon_pages"),
            "file": g("nr_file_pages"),
            "afile": g("nr_active_file"),
            "ifile": g("nr_inactive_file"),
            "shmem": g("nr_shmem"),
            "slab_r": g("nr_slab_reclaimable"),
            "slab_u": g("nr_slab_unreclaimable"),
            "dirty": g("nr_dirty"),
            "thr": g("nr_dirty_threshold"),
            "avail": num(v, "MemAvailable") * 1024 / GIB,
            "mach": num(v, "machines_rss_kb") * 1024 / GIB,
            "nmach": num(v, "machines_n"),
            "cpu_late": num(v, "cpu_late_max_ms"),
            "cpu_rd": num(v, "cpu_late_rd_ms"),
            "io_w": num(v, "io_write_max_us") / 1000,
            "io_c": num(v, "io_create_max_us") / 1000,
            "mem_t": num(v, "mem_touch_max_us") / 1000,
        }
        if prev is not None:
            dt = max(v["t"] - prev["t"], 0.001)
            d = lambda k: (num(v, k) - num(prev, k)) / dt
            r["stall"] = d("allocstall_normal") + d("allocstall_movable")
            r["scan_d"] = d("pgscan_direct")
            r["refault_f"] = d("workingset_refault_file")
            r["memfull"] = d("psi_memory_full") / 1e6
            r["iofull"] = d("psi_io_full") / 1e6
            r["pgpgin"] = d("pgpgin") / 1024 / 1024  # GiB/s (pgpgin in KiB)
        prev = v
        out.append(r)
    if not out:
        print("no samples")
        return
    keys = ["free", "anon", "mach", "nmach", "file", "afile", "ifile", "shmem", "slab_r", "slab_u",
            "dirty", "thr", "avail", "stall", "scan_d", "refault_f", "memfull", "iofull",
            "cpu_late", "cpu_rd", "io_w", "io_c", "mem_t"]
    print("t(utc) " + " ".join(f"{k:>8}" for k in keys))
    for i, r in enumerate(out):
        if i % step == 0:
            ts = __import__("time").strftime("%H:%M:%S", __import__("time").gmtime(r["t"]))
            print(ts + " " + " ".join(f"{r.get(k, 0):8.1f}" for k in keys))
    n = len(out)
    print(f"\nspan {n} samples")
    for k in keys:
        xs = sorted(r.get(k, 0) for r in out)
        print(f"{k:>10}: min {xs[0]:10.2f} p50 {xs[n // 2]:10.2f} p99 {xs[min(n - 1, n * 99 // 100)]:10.2f} max {xs[-1]:10.2f}")
    tot = lambda k: sum(r.get(k, 0) for r in out)
    print(f"total direct-reclaim stalls {tot('stall'):.0f}, seconds with stalls {sum(1 for r in out if r.get('stall', 0) > 0)}")
    print(f"total file refaults {tot('refault_f'):.0f} pages = {tot('refault_f') * PAGE / GIB:.1f} GiB")
    print(f"PSI memory full total {tot('memfull'):.1f} s, io full {tot('iofull'):.1f} s")
    print(f"seconds with dirty threshold < 1 GiB: {sum(1 for r in out if r['thr'] < 1)}")
    # non-guest memory outside the kernel: anon + file - machines' rss
    ng = sorted(r["anon"] + r["file"] - r["mach"] for r in out)
    print(f"anon+file-machines (GiB): p50 {ng[n // 2]:.1f} max {ng[-1]:.1f}")
    busy = [r for r in out if r["mach"] > 32]
    if busy:
        m = len(busy)
        for label, f in [("non-guest anon", lambda r: r["anon"] - r["mach"]),
                         ("non-guest anon + active file", lambda r: r["anon"] - r["mach"] + r["afile"]),
                         ("non-guest anon + file", lambda r: r["anon"] - r["mach"] + r["file"]),
                         ("kernel residual (total-free-file-anon)", lambda r: 251.69 - r["free"] - r["file"] - r["anon"])]:
            xs = sorted(f(r) for r in busy)
            print(f"while guests > 32 GiB ({m} s): {label}: p50 {xs[m // 2]:.1f} p95 {xs[m * 95 // 100]:.1f} max {xs[-1]:.1f}")
        print(f"machines max {max(r['mach'] for r in out):.1f} GiB, free min {min(r['free'] for r in busy):.1f}")


main()
