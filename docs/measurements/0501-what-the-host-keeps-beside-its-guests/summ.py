#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""guestroom lab: the measurement's figures of one run's tier span: summ.py <probe log> <from HH:MM:SS> <to HH:MM:SS> [kept-at-start GiB]"""
import sys, time, calendar
G = 1 << 30
P = 4096
TOTAL = 263914180 * 1024 / G


def epoch(hms):
    return calendar.timegm(time.strptime('2026-12-28 ' + hms, '%Y-%m-%d %H:%M:%S'))


def rows(path):
    for line in open(path, errors='replace'):
        if line.startswith('S '):
            v = dict(i.split('=', 1) for i in line.split()[1:] if '=' in i)
            try:
                v['t'] = float(v['t'])
            except Exception:
                continue
            yield v


def n(v, k):
    try:
        return int(v[k])
    except Exception:
        return 0


path, lo, hi = sys.argv[1], epoch(sys.argv[2]), epoch(sys.argv[3])
rs = [v for v in rows(path) if lo <= v['t'] <= hi]
pairs = list(zip(rs, rs[1:]))
d = lambda a, b, k: n(b, k) - n(a, k)
stalls = sum(d(a, b, 'allocstall_normal') + d(a, b, 'allocstall_movable') for a, b in pairs)
stall_s = sum(1 for a, b in pairs if d(a, b, 'allocstall_normal') + d(a, b, 'allocstall_movable') > 0)
memfull = (n(rs[-1], 'psi_memory_full') - n(rs[0], 'psi_memory_full')) / 1e6
memsome = (n(rs[-1], 'psi_memory_some') - n(rs[0], 'psi_memory_some')) / 1e6
iofull = (n(rs[-1], 'psi_io_full') - n(rs[0], 'psi_io_full')) / 1e6
refault = (n(rs[-1], 'workingset_refault_file') - n(rs[0], 'workingset_refault_file')) * P / G
thr_low = sum(1 for v in rs if n(v, 'nr_dirty_threshold') * P / G < 1)
pick = lambda k, f=max: f(n(v, k) for v in rs)
print(f"span {len(rs)} s")
print(f"direct-reclaim stalls {stalls} in {stall_s} s; PSI memory full {memfull:.1f} s, some {memsome:.1f} s; io full {iofull:.1f} s")
print(f"file refaults {refault:.1f} GiB; seconds with dirty threshold < 1 GiB: {thr_low}")
print(f"MemAvailable min {pick('MemAvailable', min) / 1048576:.1f} GiB; free min {pick('nr_free_pages', min) * P / G:.1f} GiB; dirty max {pick('nr_dirty') * P / G:.1f} GiB; threshold min {pick('nr_dirty_threshold', min) * P / G:.1f} GiB")
print(f"machines max {pick('machines_rss_kb') / 1048576:.1f} GiB ({pick('machines_n')} processes)")
print(f"longest canary: cpu {pick('cpu_late_max_ms')} ms (run delay {pick('cpu_late_rd_ms')}), write {pick('io_write_max_us') / 1000:.1f} ms, create {pick('io_create_max_us') / 1000:.1f} ms, memory {pick('mem_touch_max_us') / 1000:.1f} ms")
busy = [v for v in rs if n(v, 'machines_rss_kb') / 1048576 > 32]
if busy:
    def q(xs, p):
        xs = sorted(xs)
        return xs[min(len(xs) - 1, len(xs) * p // 100)]
    nga = [(n(v, 'nr_anon_pages') * P - n(v, 'machines_rss_kb') * 1024) / G for v in busy]
    ws = [(n(v, 'nr_anon_pages') * P - n(v, 'machines_rss_kb') * 1024 + n(v, 'nr_active_file') * P) / G for v in busy]
    kr = [TOTAL - (n(v, 'nr_free_pages') + n(v, 'nr_file_pages') + n(v, 'nr_anon_pages')) * P / G for v in busy]
    print(f"while guests hold > 32 GiB ({len(busy)} s): non-guest anon p50 {q(nga, 50):.1f} p99 {q(nga, 99):.1f}; + active file p50 {q(ws, 50):.1f} p99 {q(ws, 99):.1f}; kernel residual p50 {q(kr, 50):.1f} p99 {q(kr, 99):.1f} max {max(kr):.1f} GiB")
