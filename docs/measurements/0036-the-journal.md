# 0036 — The journal: what forwarding to syslog and compressing cost

**Date:** 2026-10-17
**Question:** Cutting the journal to atomos (§12e): Debian's systemd has
journald hand every line to a syslog daemon, and an atomos machine has none
(§12d). What does that forwarding cost when nothing listens, and what does
compression — journald's default, which the CIS benchmark asks to be set —
cost and save?
**Answer:** **Forwarding to a syslog daemon that is not there doubles what
journald spends**: 540 ms of processor time for 100,000 short lines with
Debian's setting, 240–250 ms without — the same in all three rounds — and the
lines are in the journal 0.26 s sooner. **Compression costs a sixth more
processor time on long lines and keeps a third of them**: 20,000 lines of a
kibibyte took 220–230 ms uncompressed and 260–270 ms compressed, and the
journal grew by 24 MiB against 8 MiB. Both settings stay as atomos writes them:
`ForwardToSyslog=no`, `Compress=yes`.

---

## Input

An image built from this commit's tree, `logaudit`: every module that runs a
daemon (`networks` with a network run and one joined, `dns`,
`firewall`, `ssh`, `services`, `packages`), no pool, so the journal in memory.
systemd 257 (257.13-1~deb13u1), Linux 6.12.113+deb13-amd64.

## Hardware

The guest: one virtual processor (`-cpu host`, KVM), 2 GiB of memory, on an
AMD Ryzen 7 PRO 8700G (Zen 4) host with 60 GB of memory and an NVMe SSD,
nothing else running in a virtual machine.

## Method

A script on the machine (`measure-journald`, copied in with `files:`), which
for each setting writes it into `/run/systemd/journald.conf.d/zz-measure.conf`
— read after every file of atomos's, so it has the last word — restarts
journald, rotates and empties the journal, and then has a transient unit print
the lines to its standard output, which systemd hands to journald:

```sh
systemd-run --wait --quiet -p StandardOutput=journal sh -c \
  "pad=$(head -c $BYTES /dev/zero | tr '\0' x); i=0
   while [ $i -lt $LINES ]; do echo \"line $i $pad\"; i=$((i+1)); done"
```

journald's processor time is the change in `utime + stime` of its process
(`/proc/<pid>/stat`, in clock ticks of 10 ms) across the run, which waits two
seconds after the unit ends for what journald still holds; the wall time is the
run without those two seconds; the growth is `du -sb /run/log/journal` before and
after, which moves in journald's allocation steps of 8 MiB. The four settings in
turn, three rounds:

| Setting | Lines | Line |
| --- | --- | --- |
| `ForwardToSyslog=yes`, Debian's | 100,000 | 60 bytes of text and the counter |
| `ForwardToSyslog=no`, atomos's | 100,000 | the same |
| `Compress=no` | 20,000 | 1,024 bytes and the counter |
| `Compress=yes`, atomos's | 20,000 | the same |

## Raw numbers

```
forward=yes lines=100000 bytes=60 journald_cpu_ms=540 wall_ms=832 grew_kib=16384
forward=no  lines=100000 bytes=60 journald_cpu_ms=250 wall_ms=554 grew_kib=16384
compress=no  lines=20000 bytes=1024 journald_cpu_ms=230 wall_ms=315 grew_kib=24576
compress=yes lines=20000 bytes=1024 journald_cpu_ms=270 wall_ms=341 grew_kib=8192
forward=yes lines=100000 bytes=60 journald_cpu_ms=540 wall_ms=766 grew_kib=16384
forward=no  lines=100000 bytes=60 journald_cpu_ms=250 wall_ms=504 grew_kib=16384
compress=no  lines=20000 bytes=1024 journald_cpu_ms=230 wall_ms=315 grew_kib=24576
compress=yes lines=20000 bytes=1024 journald_cpu_ms=260 wall_ms=340 grew_kib=8192
forward=yes lines=100000 bytes=60 journald_cpu_ms=540 wall_ms=765 grew_kib=16384
forward=no  lines=100000 bytes=60 journald_cpu_ms=240 wall_ms=510 grew_kib=16384
compress=no  lines=20000 bytes=1024 journald_cpu_ms=220 wall_ms=319 grew_kib=24576
compress=yes lines=20000 bytes=1024 journald_cpu_ms=270 wall_ms=346 grew_kib=8192
```

## Why forwarding costs this much

With forwarding on, journald turns every line into a syslog datagram — a
header, a time stamp, the identifier — and sends it to
`/run/systemd/journal/syslog`, which on this machine does not exist: nothing
listens, so each send fails, and the work before it was for nothing. The line
is in the journal either way. Turning it off costs nothing and takes half of
what journald does for each short line away; on a machine that logs a lot —
a router's DHCP and DNS, a busy service — that is processor time given back to
the work.

## Conclusion

- **`ForwardToSyslog=no`**, in the file that takes the place of Debian's: the
  rule says it (§12d), the CIS benchmark for Debian 13 asks it (6.1.1.1.4), and
  it halves journald's work for every line.
- **`Compress=yes`**, written rather than inherited (CIS 6.1.1.1.6): a sixth
  more processor time on lines long enough to be compressed — short ones are
  not — for a journal a third of the size, which on a machine without a pool is
  memory, and on one with a pool is room for three times as many days.
