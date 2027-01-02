# 0386 — What wakes an idle router after atomos-lease-names in Rust

**Date:** 2026-12-25
**Question:** `atomos-lease-names` became a program of its own in Rust (the
block leasenames), replacing the shell daemon that
[measurement 0166](0166-what-wakes-an-idle-router.md) made wait on Kea's
files. Measured by 0166's method, before and after on the router of the
long run: does the router age as fast on QEMU's virtual clock as before?
**Answer:** **Not answerable on develop `cdf07dda3a` by that method: the
long run ends in its first round, before and after alike, so it never
reaches the stretch 0166's pace is read over.** Both runs held the same 427
claims and lost the same 17, and in both the prober could ask nothing, so
the test stopped before its disturbance; the block changes none of it.
What can be read in both runs is the same: the first round answered at
1,220.3 s of the router's own time before and 1,190.4 s after. Read from the
two programs, not measured: idle, both wait for the kernel's notice of a
write to Kea's files and for nothing else. Each write had the shell daemon
start some fourteen processes (`date`, `awk`, `sort` three times, `comm`
twice, `cut`, `unbound-control` twice, `mv` twice). The program starts
none. The pace is left to the long run's next green run on develop
(below).

---

## Input

The router of `crates/atomos-cli/data/machines/behind` in the long run of
`crates/atomos-cli/tests/qemu.rs`,
`a_router_lives_some_eight_hours_on_the_virtual_clock_and_every_claim_holds`,
as 0166 ran it.

- **Before:** develop `cdf07dda3a` itself, archived by `git archive` into a
  directory of its own on the build machine, with a target directory of its
  own.
- **After:** the block leasenames on that base, as staged on 2026-12-25 in
  its first round of review.

## Hardware

Azure `Standard_D64alds_v7` build machines (AMD EPYC 9V45, Debian 13, QEMU
10.0), as 0166 used:

- before on atomos-build7;
- after on atomos-build19.

The router on TCG on one host thread, the prober on KVM, as the test sets
them.

## Method

0166's: the test as the release tier runs it.

- **After:** [as a QEMU test is run](README.md#running-a-records-commands),
  with `ATOMOS_TIER=release`.
- **Before:** the same command in a checkout of the base, after building
  its programs, debug and release:

```
cargo test --locked -p atomos-cli --features qemu --test qemu -- --exact a_router_lives_some_eight_hours_on_the_virtual_clock_and_every_claim_holds --nocapture
```

The pace (0166: the router's own seconds per host minute over the
disturbance) needs the run to reach its disturbance. Where it does not, the
claims of the first round are compared one by one: each line `✓` or `✗`
with its claim, sorted, and `diff`ed. The router's serial console says when
the round ended, by testd's summary line.

## Raw numbers

| | Before (`cdf07dda3a`) | After (leasenames) |
| --- | ---: | ---: |
| The test, wall time | 1,434.4 s | 1,340.5 s |
| Claims held / lost | 427 / 17 | 427 / 17 |
| testd's summary on the router | 277 answered, 17 failed, 26 elsewhere | 277 answered, 17 failed, 26 elsewhere |
| ... at the router's uptime | 1,220.3 s | 1,190.4 s |
| `atomos-lease-names` started at | 353.5 s | 332.8 s, ready, "the resolver answers the 0 names of the leases" |

The sorted claim lists differ in nothing. The 17 lost:

- `updates:units` and `updates:writer_clock`: the clock was not set within
  two minutes;
- `networks:up/uplink`, `networks:way_out/uplink`;
- `dns:reaches/9.9.9.9`, `dns:reaches/149.112.112.112`,
  `dns:refuses_rebinding`, `dns:answers_for_the_world`, `dns:validates`,
  `dns:refuses_forgeries`;
- `dns:threats/feodo`, `dns:threats/feodo/version`;
- `time:synchronised`;
- `firewall:blocked/feodo`, `firewall:blocked/drop`;
- `updates:floor`, `updates:recorded`.

Then the harness ended both runs:

```
error: the prober could ask nothing: ip -n probe1 route replace 198.18.0.0/24 via 192.168.31.1: Error: Nexthop has invalid gateway.
```

The same 17 and the same error were seen on this base by the block
programpolls (four runs, 2026-12-25), and the error by develop
`c533a1e053`'s full run of 2026-12-23. Most of the 17 follow from the uplink
having no global address in the router.

## What it means

- **The block costs the router nothing the long run can see today.** It
  holds and loses exactly what develop does, and its first round ends no
  later.
- **The idle wake-ups 0166 found are not brought back.** The program waits
  on inotify for Kea's files, on its control socket and on systemd's
  notices, with no timer
  ([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)).
  On every write of Kea's it starts no process, where the shell started
  some fourteen; on a router whose clients renew every minute, as the long
  run's prober does, that is the difference 0166 would see.
- **What wakes it, read from the program.** It watches Kea's whole state
  directory (inotify: modified, closed after writing, made, removed,
  renamed), so every write of Kea's there wakes it, not only the leases'.
  That means each lease line Kea adds and Kea's cleanup every
  `lfc-interval` (3,600 s) with its renames. Each wake-up reads what came
  and every file once, however many events it carries, and tells nothing
  where no name changed. An idle router whose clients renew nothing writes
  nothing there, and the program sleeps.
- **0166's pace is owed.** It cannot be read until the long run reaches its
  disturbance again. That needs the uplink addressed and the prober's route
  given, neither of which is this block's.

## What is not measured here

- The pace itself, before and after: by 0166's method when the long run is
  green on develop.
- The processes a write of Kea's starts were read from the two programs,
  not counted in the router.
