# 0499 -- The routed test's round, and a 16 GiB guest's memory beside another

**Date:** 2026-12-28
**Question:** The router of the QEMU test
`routed::a_router_serves_its_network_to_a_machine_on_it` said its summary
234 to 261 s into the 300 s it is given, and on a loaded build machine none
within it (train N, 2026-12-27: the router's kernel 13 to 15 s in clearing
its memory beside a second 16 GiB guest, against 3 s alone). Where does the
round's time go, which of it waits for nothing, and why does the memory take
that long -- is its size needed, and can the test's machine cut it?
**Answer:** **A minute of every round waited for nothing**: the router's
first round asked whether its bond had agreed with its partner while the
partner, the client, was started only after the router's summary, so
`networks:aggregated/private` failed and the round waited out its 60 s of
settling for it. Started once the router has said its final answer of
each claim that takes its networks down (the last, in every run here,
`ingress:bond_card/private`, 26 to 63 s in by its console), the client is
up before the router's other claims are done, and the claim holds in the
round (that start was this measurement's tree and was not laid: develop's
test defers the router's round until the client stands instead, roadmap
M0.541; see Input). On a quiet build machine (load under 0.15 a thread) the router's
summary came 121.4 to 128.9 s after its kernel started, against 181.0 to
206.9 s before -- within half the bound. At the build machines' usual load
(0.35 to 2.45 a thread at the run's start) it came 149 to 214 s alone after
the change, against 223 to 291 s and once none within the bound before; in five pairs of a before
and an after run started together on one machine, 155 to 245 s after,
where the before runs beside them said theirs at 217 and 246 s and three
times none within 300 s. The rest of the round is the product's: its
pass, with the first raise of the minimum version from the epoch inside it
(361 days, four programs a day on the machine's one processor;
`updates:floor` 18 to 47 s, a day longer each day), and the attack round of
decision 0152 (51 to 122 s after the change, from the fork bomb's start to
the summary; its fork bomb 12 to 65 s by the host's load).
**The memory's size is needed** (the Management Plane's floor of 16 GiB,
held at every start, decision 0099 as amended 2026-12-26), and **its time
is the host's**: the kernel clears all of it as it starts
(`init_on_free=1`), each first touch a page the build machine has to
reclaim from its page cache and, with transparent huge pages and
`defrag=madvise`, to compact for -- the host counted 11,076 direct
compaction stalls and 39,257 fallbacks to small pages over one such boot
-- through a nested hypervisor; on a quiet machine too (17.4 s to the
kernel's `Memory:` line at a load of 0.05 a thread). Taking the memory
before the machine starts (QEMU's `prealloc`) moves that work, it does not
remove it: with eight threads the router's memory was there 6.4 to 50.7 s
after QEMU started, with one thread 49.3 s, against 4.2 to 28.2 s without.
It was not adopted. Huge pages are what keep the clearing as fast as it
is -- without them it took 2.5 to 10.5 times as long -- so the cut is the
host's: a pool of huge pages set aside for guests (M0.593).

---

## Input

- **Before:** develop `3b033c2131a`, as the test was.
- **After:** the block routedheadroom on it: the client started once the
  router says `ingress:bond_card/private` (or its summary), the router's
  summary still waited for within 300 s of its start, the tolerance list
  `ROUTER_NOT_BUILT_YET` gone. Since its review (2026-12-28) the client
  waits for the router's final answer of each of its three claims that
  take its networks down -- `ingress:dhcp_restarted/guests`,
  `ingress:vlan_remade/guests`, `ingress:bond_card/private` -- or its
  summary: a claim that fails as it is first asked is said only after it
  is asked again in its round's settling time. In every run measured here
  all three held as first asked, `bond_card`'s line the last of them, so
  the two waits end at the same line. Two variants were measured on the way and are
  reported apart: the client started at `ingress:dhcp_restarted/guests`
  2 s earlier, with every machine's memory taken before it starts by eight
  threads (`a2`, `a3`, `p1-after` to `p3-after`) or by one (`a1`).
- **Not laid as measured** (2026-12-30): the block's start of the client
  did not reach develop. Its line had by then deferred the router's round
  until the client stands (roadmap M0.541), which removes the same minute
  another way: the client's round ends before the router's begins, and
  `networks:aggregated/private` is asked with its partner up. With it
  `ingress:bond_card` is gone (a bond's card judged by a unit of its own),
  and the test daemon's lines are judged from its transcript (roadmap
  M0.648), not from the console. The after figures here are of the
  block's tree; the round's time in the form develop has is not measured
  here.
- **The memory alone:** Debian's kernel `6.12.122+deb13-amd64` booted by
  QEMU with no root filesystem, `init_on_free=1 init_on_alloc=1` on its
  command line (and `page_alloc.shuffle=1` in the fourth series), 16 GiB
  and one processor, until it stops for want of a root: the kernel's lines
  `deferred pages initialised in` and `Memory:`, the time from QEMU's start
  to its end, and for the fourth series the kernel's `kvm-clock: using
  sched offset of N cycles` (nanoseconds: the time from the virtual
  machine's making to the kernel's start, firmware and any `prealloc`
  among it) and `/proc/vmstat`'s compaction and huge page counters around
  each boot.

## Hardware and software

The build machines `atomos-build2`, `-3`, `-5`, `-8`, `-12`, `-13`, `-18`,
`-19`, `-21`: Azure Standard_D64ads_v7, AMD EPYC 9V45, 64 threads, 251 GiB,
Debian 13 with `6.12.122+deb13-cloud-amd64`, QEMU 10.0.13, KVM nested under
Hyper-V. Transparent huge pages `always`, `defrag` `madvise`; 7 to 80 GiB
free before a boot of the memory series, most of the rest page cache. Load
a thread 0.00 to 2.45 at a test run's start (each run's start and end in
its row), 0.2 to 9 in the memory series; other lanes' builds and machines
ran beside all but the quiet runs.

## Command lines

The memory alone (`clearbench`, as it ran on the build machine; the
variants by their arguments):

```text
qemu-system-x86_64 -machine q35[,smm=on] -accel kvm -cpu host -nodefaults -no-user-config \
    [-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny] \
    -display none -no-reboot -serial file:<log> -kernel /boot/vmlinuz-6.12.122+deb13-amd64 \
    -append "console=ttyS0 init_on_free=1 init_on_alloc=1 [page_alloc.shuffle=1] panic=-1" \
    -smp 1 -m 16G                                                         # plain
    -smp 1 -m 16G -object memory-backend-ram,id=ram,size=16G,prealloc=on \
        [,prealloc-threads=8] -machine memory-backend=ram                 # taken first
    -smp 4 -m 16G                                                         # four processors
```

A pair is two started at once. The test, each run, from a checkout of
its tree, [as a QEMU test is run](README.md#running-a-records-commands):

```text
cargo test --locked -p atomos-cli --features qemu --test qemu -- \
    routed::a_router_serves_its_network_to_a_machine_on_it --exact --nocapture
```

alone on a build machine of the least load, or, for a pair, the before
and after trees at once on the same machine, each tree's block there
already built. Each run's load a thread at its start
and end is in its row.
Each machine's console was read back from the run's record
(`target/debug/qemu-records/.../consoles/`); the times below are the
router's kernel's, and "from QEMU's start" adds the kvm-clock offset.

## Raw numbers

### The memory alone

Pairs on `atomos-build19` (14 to 59 GiB free before a boot), alternating,
five rounds; seconds from QEMU's start to its end, and the kernel's
`Memory:` line:

| Variant | Alone | A pair, each | `Memory:` in a pair |
| --- | --- | --- | --- |
| plain | 2.4, 4.5, 3.3, 3.0, 3.3 | 31.5, 31.8, 6.9, 7.5, 17.0, 17.8, 12.8, 13.5, 7.4, 8.4 | 3.5 to 12.0 s |
| taken first, one thread | 3.1, 3.3, 60.3, 3.8, 3.7 | 9.1, 9.2, 6.1, 6.1, 30.2, 33.1, 10.7, 10.9, 7.7, 8.0 | 1.1 to 1.6 s |
| taken first, eight threads | 4.1, 2.9, 2.7, 2.7, 3.3 | 12.7, 15.1, 8.7, 8.8, 7.9, 8.9, 5.9, 8.5, 7.8, 8.4 | 1.1 to 1.6 s |

The same on `atomos-build8` (7 to 80 GiB free before a boot, its load
rising from 15 to 144), three rounds, pairs: plain 2.3, 2.4, 19.5, 20.1,
3.7, 3.8; one thread 12.3, 12.4, 13.6, 14.2, 95.0, 96.9; eight threads 39.1, 39.4, 38.7, 40.5, 66.8,
68.7; four processors 18.0, 18.8, 24.7, 24.8, 43.1, 43.2. On `atomos-build2`
the very first boot took 21.9 s (its deferred pages 9.5 s) and the next
ones 2.4 to 3.1 s, the memory the first had just given back.

On `atomos-build5` (load 135 rising to 583 over the series), alone, with
the test's `smm=on`, its system call filter and `page_alloc.shuffle=1`:

| Variant | From QEMU's start | Before the kernel | `Memory:` | Deferred pages |
| --- | --- | --- | --- | --- |
| plain | 45.1, 13.6, 15.6 s | 0.9, 0.2, 0.2 s | 16.4, 7.2, 6.7 s | 13.7, 5.5, 6.0 s |
| one thread | 51.8, 19.5, 5.7 s | 48.9, 16.8, 3.2 s | 1.5, 1.4, 1.4 s | 0.9, 0.8, 0.8 s |
| eight threads | 19.3, 14.0, 19.5 s | 16.6, 11.0, 16.1 s | 1.4, 1.6, 2.0 s | 0.9, 1.0, 1.3 s |

Over the first plain boot there the host counted (`/proc/vmstat`, every
process of the host's, not the guest's alone): `compact_stall` +11,076,
`compact_fail` +4,729, `thp_fault_alloc` +10,891, `thp_fault_fallback` +39,257, `allocstall_movable`
+1,587, `pgscan_direct` +1,284,382. Without `init_on_free` the deferred
pages took 24 to 32 ms (`atomos-build2`).

### Without huge pages

The fourth series' boot again on `atomos-build19` (load 65 to 170), four
rounds of one alone and a pair, plain against QEMU started with
transparent huge pages turned off for it and its threads alone
(`prctl(PR_SET_THP_DISABLE)` before its start, `THP_enabled: 0` in its
`/proc/<pid>/status`; nothing of the host changed), seconds to the
kernel's `Memory:` line and its deferred pages:

| Variant | `Memory:`, alone | `Memory:`, a pair | Deferred pages |
| --- | --- | --- | --- |
| plain | 24.2, 11.6, 8.8, 8.5 | 15.1, 15.6, 10.8, 11.4, 8.4, 8.7, 7.1, 7.6 | 6.4 to 16.5 s |
| no huge pages | 60.2, 65.4, 60.7, 58.5 | 58.6, 59.0, 63.0, 62.9, 63.3, 63.9, 74.9, 75.2 | 51.4 to 66.0 s |

### The test

Alone on a quiet machine (under 0.15 a thread), after the change and
before it:

| Run | Machine | Load a thread, start to end | Before the kernel + to `Memory:`, s | `updates:floor`, s | `networks:aggregated/private` | Fork bomb, s | Summary, s of the kernel (of QEMU) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A1 | build21 | 0.11 to 0.03 | 2.7 + 1.6 | 18.9 | held at 69.6 | 12.8 | 122.5 (125.2) |
| A4 | build21 | 0.06 to 0.02 | 2.6 + 1.6 | 23.8 | held at 75.4 | 12.6 | 128.9 (131.5) |
| A6 | build13 | 0.12 to 0.05 | 2.5 + 7.5 | 17.6 | held at 74.7 | 12.2 | 126.9 (129.4) |
| A7 | build21 | 0.00 to 0.02 | 2.8 + 1.6 | 18.8 | held at 69.5 | 11.7 | 121.4 (124.2) |
| A8 | build13 | 0.04 to 0.05 | 2.7 + 2.9 | 19.0 | held at 73.6 | 12.5 | 128.8 (131.5) |
| b7 | build21 | 0.02 to 0.03 | 2.8 + 1.6 | 18.8 | failed at 129.0 | 12.1 | 181.0 (183.7) |
| b8 | build13 | 0.05 to 0.05 | 2.6 + 17.4 | 17.6 | failed at 144.9 | 16.6 | 206.9 (209.6) |
| b9 | build13 | 0.04 to 0.05 | 3.0 + 6.0 | 21.5 | failed at 138.7 | 13.0 | 195.6 (198.6) |
| b10 | build21 | 0.00 to 0.01 | 2.7 + 1.6 | 17.6 | failed at 128.5 | 13.1 | 181.7 (184.4) |
| b11 | build13 | 0.03 to 0.11 | 2.6 + 1.8 | 18.8 | failed at 131.6 | 13.4 | 186.6 (189.2) |

Alone at the build machines' usual load, after and before:

| Run | Machine | Load a thread, start to end | Before the kernel + to `Memory:`, s | `updates:floor`, s | `networks:aggregated/private` | Fork bomb, s | Summary, s of the kernel (of QEMU) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A2 | build3 | 0.57 to 0.48 | 2.8 + 8.1 | 25.5 | held at 110.8 | 38.2 | 202.9 (205.7) |
| A3 | build8 | 0.53 to 1.21 | 2.7 + 4.1 | 20.8 | held at 91.3 | 14.2 | 149.4 (152.0) |
| A5 | build8 | 1.33 to 1.78 | 5.5 + 18.7 | 27.7 | held at 125.0 | 35.1 | 214.1 (219.6) |
| b1 | build12 | 0.55 to 3.24 | 3.6 + 7.0 | 46.9 | failed at 188.4 | 43.1 | 291.1 (294.7) |
| b2 | build12 | 2.45 to 1.71 | 4.7 + 6.6 | 30.7 | failed at 184.2 | 61.8 | **none within 300 s** (exit 101) |
| b3 | build18 | 0.47 to 0.54 | 4.4 + 2.2 | 25.2 | failed at 165.6 | 29.2 | 246.3 (250.7) |
| b4 | build3 | 0.42 to 0.58 | 5.0 + 11.6 | 26.7 | failed at 171.1 | 15.4 | 230.9 (235.9) |
| b5 | build8 | 1.01 to 1.31 | 2.9 + 15.2 | 20.9 | failed at 153.1 | 17.1 | 223.5 (226.3) |
| b6 | build19 | 0.35 to 1.02 | 6.4 + 12.2 | 28.4 | failed at 172.6 | 17.2 | 244.0 (250.5) |

In pairs, the after and the before run started together on one machine:

| Run | Machine | Load a thread, start to end | Before the kernel + to `Memory:`, s | `updates:floor`, s | `networks:aggregated/private` | Fork bomb, s | Summary, s of the kernel (of QEMU) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P1-after | build13 | 1.25 to 0.90 | 4.6 + 6.1 | 32.4 | held at 110.1 | 45.0 | 217.8 (222.4) |
| P1-before | build13 | 1.38 to 1.12 | 2.9 + 7.6 | 25.2 | failed at 150.2 | 12.9 | 216.9 (219.8) |
| P2-after | build18 | 1.57 to 0.80 | 4.9 + 7.3 | 24.8 | held at 95.6 | 14.5 | 165.4 (170.3) |
| P2-before | build18 | 1.71 to 1.39 | 4.7 + 12.6 | 27.9 | failed at 181.2 | 58.0 | **none within 300 s** (exit 101) |
| P3-after | build13 | 1.59 to 1.91 | 4.5 + 23.7 | 27.5 | held at 129.8 | 40.9 | 233.2 (237.7) |
| P3-before | build13 | 1.67 to 1.19 | 4.6 + 22.8 | 30.9 | failed at 189.7 | 37.0 | **none within 300 s** (exit 101) |
| P4-after | build3 | 1.15 to 1.11 | 3.1 + 9.2 | 22.3 | held at 90.2 | 15.3 | 154.8 (157.9) |
| P4-before | build3 | 0.82 to 1.11 | 3.7 + 6.3 | 20.1 | failed at 145.9 | 50.2 | 245.9 (249.6) |
| P5-after | build18 | 0.83 to 0.94 | 4.8 + 9.9 | 29.4 | held at 120.6 | 64.5 | 245.1 (250.0) |
| P5-before | build18 | 1.42 to 2.04 | 4.5 + 7.3 | 29.4 | failed at 187.8 | 37.8 | **none within 300 s** (exit 101) |

The variant with every machine's memory taken before it starts (one thread
in `a1`, eight in the others) and the client started at
`ingress:dhcp_restarted/guests`, alone and in pairs beside the before:

| Run | Machine | Load a thread, start to end | Before the kernel + to `Memory:`, s | `updates:floor`, s | `networks:aggregated/private` | Fork bomb, s | Summary, s of the kernel (of QEMU) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| a1 | build5 | 0.82 to 0.90 | 43.9 + 5.4 | 27.1 | held at 109.1 | 40.8 | 214.2 (258.1) |
| a2 | build2 | 0.58 to 1.22 | 4.7 + 1.7 | 28.7 | held at 108.5 | 82.9 | 251.3 (256.0) |
| a3 | build21 | 0.50 to 0.76 | 28.3 + 22.4 | 27.3 | held at 126.5 | 42.9 | 236.4 (264.7) |
| p1-after | build13 | 0.60 to 1.46 | 6.3 + 1.7 | 25.7 | held at 111.6 | 34.8 | 205.9 (212.2) |
| p1-before | build13 | 0.61 to 0.83 | 5.4 + 3.9 | 25.4 | failed at 165.5 | 31.9 | 252.9 (258.3) |
| p2-after | build13 | 0.65 to 1.24 | 15.0 + 2.0 | 29.1 | held at 110.1 | 76.9 | 249.4 (264.4) |
| p2-before | build13 | 0.72 to 1.54 | 4.5 + 7.7 | 28.4 | failed at 170.2 | 43.6 | 273.7 (278.2) |
| p3-after | build18 | 1.90 to 1.78 | 6.0 + 1.5 | 24.1 | held at 90.8 | 37.2 | 185.9 (191.9) |
| p3-before | build18 | 1.33 to 1.04 | 5.6 + 3.8 | 27.3 | failed at 167.3 | 14.8 | 247.5 (253.0) |

### The round claim by claim

What each claim of the router's first round took, by its own line's
`took=` (the test daemon's time between asking it and its answer), in a
quiet run after the change (`A7`, 442 claims, 111.1 s of them in a round
whose summary came at 121.4 s) and one before it (`b7`, 442 claims,
110.1 s; summary at 181.0 s, 60 s of it the settling wait, which no
claim's `took=` counts):

| Claim | `A7`, s | `b7`, s |
| --- | --- | --- |
| `updates:floor` | 18.8 | 18.8 |
| `exhaustion:memory_files` | 18.6 | 18.3 |
| `exhaustion:fork_bomb` | 11.7 | 12.1 |
| `exhaustion:memory_bomb` | 9.0 | 9.1 |
| `ingress:dhcp_restarted/guests` | 7.2 | 8.2 |
| `exhaustion:file_descriptors` | 5.1 | 5.1 |
| `exhaustion:log_flood` | 3.5 | 3.5 |
| `hardening:modules/needs_met` | 3.2 | 3.1 |
| `updates:clock_wait_unprivileged` | 2.9 | 2.9 |
| `ingress:verdicts` | 2.8 | 2.8 |
| `exhaustion:thread_bomb` | 2.6 | 2.6 |
| `hardening:stops_reach_their_services` | 2.4 | 2.4 |

By family in `A7`: the six attacks 50.5 s, the 39 claims of `updates`
28.4 s, the 27 of `ingress` 12.0 s, the 133 of `hardening` 10.2 s, and the
other 237 claims 10.0 s together. Repeated setup: the claims of the update
writer's sandbox (`updates:writer_unreached`, `_alone`, `_dev_read_only`,
`_clock`) and of the receiver's (`updates:receiver_powerless`,
`_unnetworked`, `_unix_alone`, `_sees_its_sockets`) each start the
sandbox's unit anew, 0.5 to 0.8 s each, 5.1 s together -- each in an
instance of its own, which its own breaker undoes one directive of
(`atomos_config::expectations::updates::pushed`), so that one start shared
among them would lose the breakers; no other claim was found to make what
a neighbour made before it.

## What it means

- **The minute the round waited for its bond's partner** is gone where the
  partner is started while the round runs: in every run after the change
  `networks:aggregated/private` held at the end of the round's pass (69.5
  to 129.8 s), in none before (it failed after the full settling time,
  128.5 to 189.7 s). On a quiet machine that is the whole difference, read
  from the router's console (the pass's last claim, `layers:tasks_from_the_start`,
  and the fork bomb's start, its line's time less what it took): the
  pass ended 68.5 to 74.4 s in after the change and 67.9 to 84.2 s
  in before it, the attack round took 50.6 to 53.9 s after and
  50.8 to 60.8 s before, and before, the 60 s of settling lay
  between the two.
- **Under load the pass and the attacks stretch, and differ by far more
  than the minute.** The fork bomb meets its bound in 12 to 17 s on a
  quiet machine and in 13 to 65 s on a loaded one, before and after alike
  (the pair `P1`: 45.0 s after, 12.9 s before, the minute saved spent
  there; `P4`: 15.3 s after, 50.2 s before). The client's round, now beside
  the router's attack round, was not seen to lengthen it beyond that
  spread.
- **What is left, and whose it is.** After the change the router's round
  is its pass, with the first raise of the minimum from the epoch inside it
  (`updates:floor` 18 to 47 s, a day longer each day), and the attack round
  of decision 0152. Each is worth more than the test can take off itself
  under load, and neither is a wait that holds nothing:
  - the attack round is the test's own to place: `routed.rs` hands the
    router `attacked()`, and `cut_off.rs` boots the same router with no
    client. Asked there, it leaves the routed round its pass alone, but it
    moves which test is the router's effect test of decision 0152 -- M0.591;
  - the raise is the product's: the floor counted from the epoch by one
    program rather than four a day (`atomos-update-raise.service`) --
    M0.592;
  - the memory's time is the build machines' -- M0.593, below.
- **A 16 GiB guest's memory comes from the host when it first touches it**,
  and the build machines give it slowly when their free memory is page
  cache: reclaimed, compacted for a huge page, and mapped through the
  nested hypervisor. Taking it before the machine starts runs that work on
  QEMU's threads before the firmware: by eight threads no slower alone on a
  host with room (by one, once 60.3 s),
  faster in the pairs on `atomos-build19`, much slower on `atomos-build8`
  and in the test on `atomos-build5` and `-21` (`a3`: 28.3 s before the
  kernel, and the kernel's clearing still 22.4 s -- why the guest still
  paid for pages QEMU had touched is not read here). It is not taken: no
  gain that holds. Huge pages are what keep it as fast as it is: without
  them the kernel's clearing took 2.5 to 10.5 times as long, round by round
  (58.5 to 75.2 s to its `Memory:` line against 7.1 to 24.2 s, "Without
  huge pages") -- plausibly each small page a fault of its own through
  the nested hypervisor, which is not read here. So the
  setting that cuts the cause is memory the host sets aside for guests as
  huge pages before they start -- a hugetlbfs pool, `vm.nr_hugepages`
  of 8,192 two-MiB pages for each 16 GiB guest at once, the machine's
  memory taken from it (`-object
  memory-backend-memfd,id=memory,size=16G,hugetlb=on,hugetlbsize=2M
  -machine memory-backend=memory`) -- no compaction and no small page at
  its first touch. Its gain is not measured here: the pool is laid by
  root on the build machine, which this measurement does not use (M0.593
  measures it first). `defrag` `defer+madvise` changes nothing for QEMU,
  which marks its guest's memory `MADV_HUGEPAGE` and so is compacted for
  as under `madvise`; `defer` or `never` would leave its first touch to
  small pages wherever none is free, the slow case above.
