# 0044 — atomos-dyndns: what it holds, what it costs at rest, how fast it follows

**Date:** 2026-10-18
**Question:** Cutting `atomos-dyndns` to atomos (§12e), a program of its own
(decision 0038). How much memory does it hold, does it cost anything while
the address stays as it is, and how long after the kernel announces a new
address is the record kept?
**Answer:** **1.3 MiB resident, one thread, no processor time and no wakeup
while nothing changes; a new address kept within 6 ms of the change**, and
kept once although the kernel announced two changes. Measuring it
found that the program learned no address at all in a network namespace of
its own: it found the interface's index under `/sys/class/net`, which shows
the network `/sys` was mounted in. It asks the kernel now.

---

## Input

The static program as it ships (`--release --target x86_64-unknown-linux-musl`,
fat LTO, stripped), told to keep `office.example.com` by dyndns2 at a provider
on the loopback that answers `good` to every update, the address its public
network's own: a dummy interface, `uplink`, with `203.0.113.7/24`.

## Hardware

An AMD Ryzen 7 PRO 8700G, Debian 13's kernel 6.12, with nothing else running.

## Method

In a user, mount and network namespace (`unshare --user --map-root-user
--mount --net`), `/etc` laid over with a directory that holds the settings;
the provider in Python's `http.server`; the program started, and read from
`/proc/<pid>/status` and `/proc/<pid>/stat` three seconds later; then the new
address added to `uplink` and the old one taken away — two announcements —
and the program read again; then twenty seconds with nothing changing, its
voluntary context switches counted before and after.

The run is a test now,
`namespace_changes_within_a_minute_are_kept_once_when_it_is_over`
(`crates/atomos-dyndns/tests/announced.rs`), in the `mechanism` stage — with a
minute between updates since (below).

## Raw numbers

| | |
| --- | --- |
| `VmRSS`, `VmHWM` at rest and after the change | 1296 kB, 1296 kB |
| Threads | 1 |
| `utime + stime`, the whole run | 0 ticks |
| Voluntary context switches in 20 s at rest | 0 |
| From the change to the record kept, five runs | 5.2, 5.2, 5.0, 5.6, 5.8 ms; resident 1276 to 1376 kB |
| Updates the provider was asked for | two: `203.0.113.7`, then `198.51.100.9` |

Each time is from just before the address was changed to the first time the
program's output was looked at, which already said the new address was kept:
an upper bound, set by the two `ip` commands and the look.

Before the fix, the same run: 732 kB resident, and `the public network has no
address yet` — the index looked up under the host's `/sys`, where there is no
`uplink`.

### And a flood

Then three thousand private addresses added to the interface and taken away
again in one `ip -batch` — six thousand announcements, more than the
program's netlink socket holds unread — and one change of the public address
after them. The program as it was read one announcement per wake and asked the
kernel for the interface's addresses each time; the socket overflowed, the
kernel said so (`ENOBUFS`), and the program took that for a failure and
stopped: `waiting for the kernel's addresses: No buffer space available`,
three runs of three. Now every announcement waiting is read with the first, a
lost one is taken for what it says — that something changed — and the change
after the flood is kept, the program still running.

### And a minute between updates

Since this measurement the program updates at most once a minute
(`SPACING`, what a record lives): an address kept within 6 ms of its change is
one that changed a minute or more after the last update, which is what an
address does. The test now changes the address, floods the interface and
changes it again within the minute after the first update; the provider is
asked twice — the address at the start, and the one the minute ended with —
the second 60.7 s after the first.

## What the numbers say

The program blocks in `recv` on the route netlink socket until the kernel
announces an address, or ten minutes pass: at rest it costs nothing to
schedule. The memory is what a static program with a TLS stack linked in
holds before it has made a connection; the dyndns2 request it made over plain
HTTP added nothing measurable. Two announcements for one change cost one
update, because the address is compared with the one last kept, and an
update for an address already kept is what a provider counts as abuse.

The index of the interface had been read from `/sys/class/net/<name>/ifindex`.
That file is the network namespace's that `/sys` was mounted in, not the
reader's: on the booted machine the two are the same, and the acceptance test
passed; in a namespace of its own the program saw an interface that was not
there. `SIOCGIFINDEX` on the netlink socket the program already holds asks the
network the program is in (netdevice(7): any socket answers it).

## Conclusion

Nothing to cut: no processor time at rest, a megabyte and a quarter, and the
record follows the address within milliseconds of the change — and through a
flood of announcements, which had stopped it. The
index is asked of the kernel; the namespace test keeps it so.
