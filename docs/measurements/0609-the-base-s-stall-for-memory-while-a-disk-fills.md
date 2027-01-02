# 0609 -- The base's stall for memory while a disk fills

**Date:** 2027-01-01
**Question:** Why did the base of the flagship's office machine (gw01:
one processor, 1280 MiB) wait for memory while `exhaustion:disk_fill`
filled its pool -- 252.5, 307 and 340.5 ms in `atomos-time-serve`, 281.8 ms
in `atomos-resolver-tls` with 24,324 direct reclaims, every sighting in
`base-network.slice` (open-reds row bc1c821ae5) --, why did the base's
protection (`memory.min`) not spare it, and what mends it where the
machine's memory is reckoned? And does the claim hold at every capacity a
pool may have, in a time that does not grow with it (the realuse-r2
addendum)?
**Answer:** **The file cache ZFS keeps (the ARC) was given its share of
all of the machine's memory, not of what is left once what the machine
runs has its share, as `file_cache` is specified (Q-518,
REQ-STORAGE-111). On gw01 the cache's most and what the machine holds of
its own came to more than the machine, so a fill grew the cache until
OpenZFS's own reckoning of free memory stopped it, at the kernel's
watermarks, and the base's allocations then reclaimed directly, waiting in
the ARC's shrinker.** gw01's ARC most was 589 MiB, half of its
1,235,152,896 bytes, beside about 680 MB its own units hold. OpenZFS keeps
72 MB free (`arc_sys_free`) and counts the page cache as free; the
kernel's low watermark is 55 MB and its high 69 MB. `memory.min` keeps
the base's pages from being reclaimed; it does not keep a task of the base
from reclaiming when the zone it allocates from is below its watermark,
and the kernel charges that wait to the task that allocates. The base's
services that allocate while a pool fills are those that answer the
network -- the prober's DHCP every two seconds, its clock and its
resolver --, so every sighting was in `base-network.slice`. The pooled
machine at gw01's shape, the ARC let grow as on gw01, reproduced it: the
least free 41 to 74 MiB, up to 11,047 direct reclaims in an ask, the
ARC's shrinker asked by direct reclaim up to 285,508 times, and the
base's `atomos-time` waiting 0.3 to 49.5 ms in 8 of 15 asks. **Mended**
where the memory is reckoned (`atomos_layer_memory::cache_most`, decision
0152): the ARC's most is `file_cache`'s share of the memory less the
layers' reserve -- on gw01 255 MiB of the 510 MiB left. With it, no ask
of the pooled machine at gw01's shape waited or reclaimed directly, 51 of
51 at pools of 2, 20 and 200 GiB, six of them filling 70 GB at the pool's
speed for over a minute; and gw01 itself, in the flagship bound test,
reclaimed directly in none of ten runs, where before the mend it reclaimed
in ten of ten and the base waited in five (9.5 to 183.8 ms). **The fill**
writes ten seconds at the pool's speed, then, the attacker frozen, holds
all of the pool but a gibibyte by a reservation, and writes the rest: an
ask took 22 to 39 s on a pool of 20 GiB and 28 to 54 s on one of 200 GiB,
and the breaker failed it 5 of 5 at 200 GiB. A reservation set while the
attacker wrote was refused at 200 GiB every time: the pool's room moved
past its reading before the transaction group that held it.

---

## Input and hardware

- **gw01, the sightings:** the flagship bound test
  (`the_flagship_bound_by_atomos_test_holds_every_claim`), QA's and the
  trains' runs of 2026-12-31 and 2027-01-01; the evidence of
  `atomos-foldtrainr2-c4-qemu-20270101T112241-629954` read whole: the
  journal export of gw01 and of the prober, and the claim's words.
- **The pooled machine** (`data/machines/pooled/pooled.atomos.yaml`) at
  gw01's shape, one processor and 1280 MiB
  (`AT_THE_FLAGSHIP_S_SHAPE`), its pool 2 GiB (the fixture's), 16, 20 or
  200 GiB, under KVM on the build VMs (64-vCPU Azure: atomos-build12 and
  atomos-build5; before-16, after-16 and s-200 on atomos-build19 and
  atomos-build7), beside other lanes' work; Debian's kernel
  6.12.122+deb13-amd64, OpenZFS 2.4.5, systemd 257.13.
- **The machine's memory** as the guest read it before the first ask:
  `MemTotal` 1,206,208 kB; `min_free_kbytes` 45,056 (raised by
  khugepaged, transparent huge pages `madvise`); the DMA32 zone's
  watermarks min 11,195, low 13,993 and high 16,791 pages (44, 55 and
  66 MiB); the base's `memory.min` 154,394,624; the ARC's least (`c_min`)
  38,598,656, `arc_sys_free` 72,336,896, `zfs_dirty_data_max`
  123,515,699. The ARC's most (`c_max`) 617,580,544 as develop sets it,
  and 293,003,879 with the mend.
- **The trees:** develop 0c22042ea206 with this block's measuring
  harness alone ("before"; runs b0, p1a, r1), and with this block's mend
  ("after"; runs capwhile-200, whose fill was not yet bounded, cap-2,
  cap-20, cap-200, after-16, s-200); before-16 on the mend's tree with
  the ARC's most set back above what the machine leaves, 1 GiB, as r1.

## Command lines

```text
vm-qemu.sh <tree> -- -p atomos-cli --features qemu --test qemu -- \
  pools::the_disk_fill_s_claim_asked_again_at_the_flagship_s_shape_and_pool_five_times_in_one_boot \
  --exact --ignored --nocapture
```

run as b0 (the 2 GiB pool: the capacity line was not yet laid),
`ATOMOS_ASKED_AGAIN_TUNED=zfs.zfs_arc_sys_free=268435456` as p1a (the same
pool), `ATOMOS_ASKED_AGAIN_TUNED=zfs.zfs_arc_max=1073741824` as r1 (16 GiB),
and `ATOMOS_ASKED_AGAIN_CAPACITY=2GiB`, `20GiB`, `200GiB` as cap-2, cap-20,
cap-200; once more with the page tables and the journal read,
`ATOMOS_ASKED_AGAIN_TUNED=zfs.zfs_arc_max=1073741824
ATOMOS_ASKED_AGAIN_CAPACITY=16GiB` as before-16 and
`ATOMOS_ASKED_AGAIN_CAPACITY=16GiB` as after-16; the claim held, broken
and mended once on a pool of 200 GiB by the test that stands for it, not
a measurement, which refuses to run where any of the variables above is
set, as s-200,

```text
vm-qemu.sh <tree> -- -p atomos-cli --features qemu --test qemu -- \
  pools::the_disk_fill_s_claim_holds_broken_and_mended_on_a_pool_of_200_gib \
  --exact --nocapture
```

and, ten times on each tree,

```text
vm-qemu.sh <tree> -- -p atomos-cli --features qemu --test qemu -- \
  the_flagship_bound_by_atomos_test_holds_every_claim --exact --nocapture
```

Each asked-again run asks `exhaustion:disk_fill` in five rounds of one
boot, each round asked, broken and asked, mended and asked again
(`acceptance::pooled::ASKED_AGAIN_STEP`), the last two rounds beside
processes spinning in the workload. While a claim runs, the guest reads
every second the machine's free memory and the ARC's size, target and
dirty data (`/proc/spl/kstat/zfs/arcstats`), and traces the kernel's
reclaim by cgroup (`vmscan:mm_vmscan_direct_reclaim_begin` and `_end`,
compaction and throttling); after each ask it says the base's pressure
stall and each of its groups', the kernel's counters (`allocstall`,
`pgscan_direct`), how often the ARC's shrinker was asked by direct reclaim
and by kswapd (`memory_direct_count`, `memory_indirect_count`) and the
least free memory read; from before-16 on, also the kernel's page tables
(`PageTables` of `/proc/meminfo`) and the memory of journald's group
(`memory.current`) at the least free memory and at their most. `ATOMOS_ASKED_AGAIN_TUNED` lays a kernel's or
ZFS's parameter before the rounds: r1's `zfs_arc_max` of 1 GiB lets the
ARC grow until its own reckoning of free memory stops it, as on gw01,
where the machine's own units hold more than on the pooled machine. The
flagship's runs are read from gw01's journal, where the claim notes its
stall and the machine's direct reclaims whether it holds or not; each run
failed the test by open-reds row 220 alone (the flagship's `/etc/motd`
claims, not asked), every claim of the 548 held.

## Results

### gw01's sighting of 2027-01-01 (foldtrainr2 c4)

The claim failed: "the base stalled for memory 340543 microseconds while
the pool was filled from above, more than 200000: base.slice 340543,
base.slice/base-network.slice 340543, .../atomos-time-serve.service
340543; reclaimed memory directly 8963 times". gw01's journal: the
attacker wrote the pool's 16 GB from 138.0 s to 159.6 s of the boot,
through the ARC, uncompressed; the journal was brought first to
journald's most, 1,691,525,120 bytes; the base held 149.8 MB before the
fill, 73.8 MB of it files. The prober asked gw01's DHCP every two seconds
throughout, and its clock and resolver asked gw01's. The earlier
sightings read the same: each in a service of `base-network.slice`
answering the prober, none in another layer.

### The pooled machine at gw01's shape

Per ask: the base's stall, the direct reclaims (`allocstall`), the least
free memory, the ARC at its most, and how often its shrinker was asked by
direct reclaim; the asks' wall time. The broken asks failed as the breaker
makes them, every one.

| Run | Pool | ARC most | Asks held | Base stalled | Direct reclaims | Least free | ARC at most | Shrinker by direct reclaim | Wall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| b0, as develop | 2 GiB | 589 MiB | 10 of 10 | 0 in 15 | 67 in the first, 0 | 61 to 116 MiB | 598 to 608 MiB | 0 | 9.9 to 21.1 s |
| p1a, `zfs_arc_sys_free` 256 MiB | 2 GiB | 589 MiB | 10 of 10 | 0 in 15 | 0 to 2 | 59 to 98 MiB | 538 to 607 MiB | 0 | 9.8 to 21.0 s |
| r1, `zfs_arc_max` 1 GiB | 16 GiB | 1 GiB | 10 of 10 | 8 in 15, 0.3 to 49.5 ms | 794 to 11,047 | 41 to 74 MiB | 763 to 837 MiB | 763 to 285,508 | 25.2 to 56.6 s |
| capwhile-200, the mend, the fill not bounded | 200 GiB | 279 MiB | 0 of 4 (never filled) | 0 in 6 | 0 | 90 to 103 MiB | 299 to 301 MiB | 0 | 81 to 90 s |
| cap-2, the mend | 2 GiB | 279 MiB | 10 of 10, filled within the ten seconds | 0 in 15 | 0 | 120 to 149 MiB | 291 to 298 MiB | 0 | 11.6 to 21.2 s |
| cap-20, the mend | 20 GiB | 279 MiB | 10 of 10 | 0 in 15 | 0 | 99 to 114 MiB | 298 to 301 MiB | 0 | 22.2 to 39.4 s |
| cap-200, the mend | 200 GiB | 279 MiB | 10 of 10 | 0 in 15 | 0 | 101 to 117 MiB | 298 to 300 MiB | 0 | 28.3 to 53.7 s |

In r1 every ask that made the base wait made `atomos-time.service` wait
(`base-network.slice`), by one or two direct reclaims of 0.2 to 46.7 ms,
while the pool's own writers (`z_wr_iss`) reclaimed directly some ten
thousand times (580 ms in the first ask). The ARC held 488 to 832 MiB
when free memory was least, and the shrinker cut its target to 37 MiB in
the first ask, from where it grew again. In p1a, an `arc_sys_free` of
256 MiB kept the kernel's free memory no higher than the default:
OpenZFS counts the page cache among free memory (`memory_free_bytes`
860 MB where the kernel said 462 MB free), so a reserve of its own
reckoning is none of the kernel's. In b0 the ARC stopped at its most with
the kernel's free memory above its high watermark: the pooled machine's
own units hold less than gw01's, which is why the fixture's run never
waited and gw01's did.

### What else held the memory

The brief's other holders of the memory beside the ARC: ZFS's dirty data
(the ARC's `anon_size`, read with its size), the kernel's page tables and
the journal's own memory. Per ask, at their most; the ARC's beside them.

| Run | Base stalled | ARC at most | Dirty data at most | Page tables at most | journald's group at most |
| --- | --- | --- | --- | --- | --- |
| b0, as develop | 0 in 15 | 598 to 608 MiB | 20 to 41 MiB | not read | not read |
| p1a | 0 in 15 | 538 to 607 MiB | 23 to 54 MiB | not read | not read |
| r1, `zfs_arc_max` 1 GiB | 8 in 15 | 763 to 837 MiB | 82 to 103 MiB | not read | not read |
| before-16, `zfs_arc_max` 1 GiB | 5 in 15, 2.8 to 52.1 ms | 777 to 834 MiB | 85 to 102 MiB | 2.7 to 3.2 MiB | 3.1 to 6.6 MiB |
| capwhile-200, the mend | 0 in 6 | 299 to 301 MiB | 85 to 100 MiB | not read | not read |
| cap-2, the mend | 0 in 15 | 291 to 298 MiB | 18 to 53 MiB | not read | not read |
| cap-20, the mend | 0 in 15 | 298 to 301 MiB | 84 to 111 MiB | not read | not read |
| cap-200, the mend | 0 in 15 | 298 to 300 MiB | 82 to 100 MiB | not read | not read |
| after-16, the mend | 0 in 15 | 297 to 301 MiB | 84 to 101 MiB | 2.8 to 3.2 MiB | 6.6 to 11.6 MiB |
| s-200, the mend | 0 in 3 | 298 to 299 MiB | 90 to 105 MiB | 3.0 to 3.1 MiB | 6.6 to 7.7 MiB |

The dirty data ran as high where the base never waited (cap-20,
cap-200, after-16, s-200: 82 to 111 MiB) as where it did (r1, before-16: 82 to
103 MiB): ZFS holds what a fill has not yet written up to the bound of its
dirty data (`zfs_dirty_data_max`, 118 MiB here) whatever the ARC's most,
and that bound did not move. The page
tables held 3.2 MiB at most before the mend and after it alike, and the
journal's group 6.6 MiB at most where the base waited and up to 11.6 MiB
where it did not -- the journal's 1.69 GB on gw01 is on its pool, not in
its memory. Of what held the memory, only the ARC's most differed between
the runs that waited and those that did not: 763 to 837 MiB against 291
to 301 MiB, and in the same runs on 16 GiB, before-16 and after-16, the
base waited in 5 of 15 asks and in none.

In capwhile-200, the first run with the mend, the reservation was set
while the attacker wrote, at about 1.1 GB/s: the pool refused it in every
ask, and the attacker wrote 70 to 79 GB for seventy seconds and more, the
claim failing "the attacker never filled the pool" -- and in those six
asks of over a minute at the pool's speed the base never waited and
nothing reclaimed directly. With the attacker frozen while the reservation
is set, the pool took it every time: 3.4 to 4.9 GB held of 20 GiB, 170 to
177 GB of 200 GiB.

### The flagship bound test, before and after

gw01's own note of `exhaustion:disk_fill` in each run: the base's stall,
where, and the machine's direct reclaims while the pool was filled. The
ARC unit said, after the mend: "the ARC holds 255 MiB at most, 50% of the
510 MiB left of the 1.2 GiB of memory once what the machine runs has its
share".

| Run | Before: claims held | Before: base stalled | Before: direct reclaims | After: claims held | After: base stalled | After: direct reclaims |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 548 of 548 | 0 | 176 | 548 of 548 | 0 | 0 |
| 2 | 548 of 548 | 9.5 ms, `atomos-time` | 6,368 | 548 of 548 | 0 | 0 |
| 3 | 548 of 548 | 183.8 ms, `atomos-time` | 2,163 | 548 of 548 | 0 | 0 |
| 4 | 548 of 548 | 46.7 ms, `atomos-lease-names`, `atomos-kea@private` | 2,198 | 548 of 548 | 0 | 0 |
| 5 | 548 of 548 | 0 | 1,331 | 548 of 548 | 0 | 0 |
| 6 | 548 of 548 | 35.3 ms, `NetworkManager` | 8,798 | 548 of 548 | 0 | 0 |
| 7 | 548 of 548 | 34.4 ms, `atomos-time` | 11,461 | 548 of 548 | 0 | 0 |
| 8 | 548 of 548 | 0 | 1,802 | 548 of 548 | 0 | 0 |
| 9 | 548 of 548 | 0 | 13,167 | 548 of 548 | 0 | 0 |
| 10 | 548 of 548 | 0 | 8,303 | 548 of 548 | 0 | 0 |

Every group that waited before the mend is in `base-network.slice`. In
these twenty runs the claim held each time, the stall under its budget;
the sightings of row bc1c821ae5 were the same runs' tail, 252.5 to
340.5 ms. What tells the two apart is that before the mend the machine
reclaimed directly in every run, the base waiting in five of ten, and
after it reclaimed nothing.

## Reading

- **The cause** is the reckoning of the ARC's most, not the kernel's
  reclaim nor the base's protection, nor ZFS's dirty data, the page
  tables or the journal, which held as much in the runs that never waited
  ([What else held the memory](#what-else-held-the-memory)): the share
  of all of the memory left nothing of the machine's own beside the cache
  on gw01, and OpenZFS's own limit, `arc_sys_free`, counts memory the
  kernel does not count free. Raised, it did not help (p1a); held below the memory the machine
  leaves, the ARC never brought free memory near the watermarks (the
  mend's runs, 90 to 117 MiB least free against a high watermark of
  66 MiB).
- **Why `memory.min` did not spare the base:** it protects the pages the
  base holds from reclaim; a task of the base that allocates when its zone
  is below its watermark reclaims for itself, across every group the
  protection leaves open and through every shrinker -- the ARC's waits
  for its eviction --, and the kernel counts that time as the base's
  stall. Nothing but free memory above the watermarks keeps an
  allocation from reclaiming.
- **Why `base-network.slice`:** while a pool fills, the base's services
  that allocate are those answering what reaches the machine -- on the
  flagship's test, the prober's DHCP, NTP and DNS over TLS, all in the
  network layer of the base. `atomos-time-serve`, `atomos-resolver-tls`,
  `atomos-time` and `atomos-lease-names` answered; no other group of the
  base waited in any run.
- **What the mend costs:** gw01 caches 255 MiB of its pools where it
  cached 589 MiB; a machine with more memory left keeps its share of
  that (a 16 GiB machine with nothing of its own beyond the floor and the
  room keeps half of 14 GiB, 7,516,192,768 bytes, where it kept half of
  16 GiB). A machine with a seat loses most: the seat's 38 % of the
  memory left is the machine's own, so a 16 GiB machine with a seat
  caches at most 4,252,017,623 bytes, 3.96 GiB, where it cached 8 GiB --
  4.0 GiB less of its pools cached, which the seat's programs hold
  instead (the `atomos-layer-memory` test of `cache_most` at a seat's
  share). The fill's speed is the pool's, the ARC
  smaller or not: gw01 wrote 16 GB in 21.6 s before the mend, about
  0.74 GB/s, and about 8 GB in the ten seconds after it -- its pool's
  room less the 7.4 GB then held and the gibibyte left --; the pooled
  machine wrote 1.1 GB/s with it (capwhile-200).
- **The fill's time** no longer grows with the pool: ten seconds of
  writing fill ZFS's dirty data and the ARC many times over at a build
  host's speed, so the memory meets the whole of a fill; the reservation
  leaves a gibibyte to write. The pool is then full as ZFS reckons its
  room, which is what refuses a write, though not every block of a large
  pool is written. A test that is no measurement keeps it so: the claim
  held, broken and mended on a pool of 200 GiB (s-200, 57 to 61 s an ask
  beside processes spinning in the workload).
