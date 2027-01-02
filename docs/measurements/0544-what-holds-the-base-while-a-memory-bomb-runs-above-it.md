# 0544 -- what holds the base while a memory bomb runs above it

**Date:** 2026-12-30
**Question:** `exhaustion:memory_bomb` found the base stalled for memory
past its budget of 200 ms on three trees of the office's gateway at
1.25 GiB and one processor: 290,505 µs on stepsonce `b290a9c7fc5`
(atomos-build23, 2026-12-29 23:01), 341,853 µs on i5 `bbabd3bb72`, and
235,123 µs on train C's router (2026-12-27), each stall in one service of
`base-network.slice` (`atomos-time-serve.service`, `NetworkManager.service`).
Is it the host that does not run the guest (steal, a stopped QEMU,
measurement 0520), the claim's way of counting (a slice's `some` pressure
counts the time its stalled tasks wait for a processor the host took), or
the product (the base's memory reclaimed or swapped though it is
protected, zram, direct reclaim, the page cache of the base's own
programs)? Roadmap M4.306, the brief basestall.
**Answer:** **The product, and not the base's floor: the machine as a
whole ran short of memory, and the base's tasks then stalled in the
kernel's allocation path like every other task's.** Where the workload's
bound and its swap held more than the machine had beside its own, the
fill took the free memory to the kernel's minimum watermark, so that
allocations of every group reclaimed directly -- in one boot the base's
clock service 1,030 times in one ask, 2.75 s, single reclaims of up to
261 ms -- while the host took 0 to 300 ms. Without 64 threads spinning
on the host the claim said 0, 467 ms, 1.59 s and 1.91 s in the four
boots so short, the last beside 16 threads that took no steal in that
ask. The base's
floor held all the same: not one page of the base was scanned, swapped
or read back in any ask. Where the bound left the machine its own, the
base stalled for nothing: 0 µs in each of 192 asks that should hold, in
six boots, 96 of them each reclaiming a page cache of 326 to 540 MiB as
it filled, and 32 of them beside 64 threads spinning on the host, which
took 0.3 to 10.4 s of steal in an ask, 52 % of the asks' time. **A
host's take made no stall of its own;** in the one boot short of memory
beside 64 threads, 23.3 s of steal in the ask, the claim said the most,
3.63 s, though the base's whole ask, 4.05 s, was near a boot's without
them, 3.53 s -- whether steal lengthens a shortage's stall, one boot
does not say. The raise that made the pooled machine short, 205.5 MiB,
is an upper estimate of the office gateway's shortage on develop, not a
measurement of it: develop's bound less the one that counts the
machine's slab and services (measurement 0458, which the block
swapaccounted carries and develop does not yet hold), of whose count
about 170 MB is spare; and the pooled machine holds less of its own than
the gateway. So these runs show that a shortage stalls the base and
steal does not, not that the gateway's reds were this shortage; with
swapaccounted's bound, its ten flagship runs of 2026-12-27 said a stall
of 0 µs in all 30 of their memory bombs. So the mend is the bound, which
swapaccounted carries; the claim's count stays as decision 0152's ruling
of 2026-12-26 has it, the steal said and never taken off, and its budget
of 200 ms stays.

---

## Input and hardware

- **Machine:** the pooled machine of `acceptance::pooled` at the office
  gateway's shape, one processor and 1,280 MiB (`MemTotal` 1,206,288 to
  1,206,292 kB from boot to boot, the gateway's 1,206,292 kB in the failed
  runs, "the machine has 1235243008 bytes"), Debian's 6.12 kernel, systemd 257, booted by the
  acceptance tests' QEMU on KVM on the build VMs (64-vCPU Azure Spot).
  As `atomos-init` lays it: the base's floor (`memory.min`) 154,402,816 B,
  the workload's throttle 555,855,872 B, its bound 617,621,504 B laid,
  617,619,456 B as the kernel reads it back (`memory.max`, rounded down to
  whole pages), and its swap 154,402,816 B -- the same numbers as the
  gateway's on develop, whose
  image keeps nothing in other slices either; zram of 617,611,264 B with
  zstd; `min_free_kbytes` 45,056, `watermark_scale_factor` 10, the
  watermarks of `DMA32` at 11,195, 13,993 and 16,791 pages (44,780,
  55,972 and 67,164 kB); ZFS's cache at most 617,621,504 B, 6.6 to 7.7 MB held.
- **What is not the gateway's:** the pooled image's own, which holds less
  of its own than the gateway. Measured on the pooled machine before the
  rounds (`MEMORY_OF_THE_MACHINE`): 74,412 kB of slab it does not give
  back, 838,344 kB available of a `MemTotal` of 1,206,288 kB (x216-quiet).
  Measured on
  the gateway at its first memory attack's bound (measurement 0458, in
  swapaccounted's tree): 156 MB of such slab, the kernel 207 MB of its
  own with the watermark and its stacks, the base's services 131 MB, and
  194.5 MB of memory held by zram for the workload's 154 MB of swap.
  swapaccounted's bound counts the gateway's own as 678,695,274 B, of
  which about 170 MB is spare (0458: the watermarks above their minimum
  and a larger gateway's slab). The shortage is made on the pooled
  machine by its workload's bound and throttle raised at runtime
  (`systemctl set-property --runtime workload.slice`, the harness's
  `ATOMOS_ASKED_AGAIN_WORKLOAD`) by 215,479,146 B (205.5 MiB), from the
  bound the kernel read back to 833,098,602 B: the
  gateway's bound on develop, 617,621,504 B, less swapaccounted's,
  402,142,358 B. That is an upper estimate of how far the gateway's bound
  outran what it held of its own -- with 0458's spare taken off, the
  gateway's excess could be as little as some 45 MB -- and on a machine
  that holds less of its own it makes a shortage likely several times the
  gateway's. Lesser raises were asked too. A root shell into the
  gateway's own image, which no fixture gives, would ask the gateway
  itself.
- **The hosts:** build VMs as the picker gave them, none of them alone:
  other lanes' guests ran beside, 0.63 to 3.36 of load per core as each
  run began (the table). The busy neighbour and the steal made on purpose
  are one thing here: threads spinning on the host beside QEMU, 16 or 64
  of them (`ATOMOS_ASKED_AGAIN_HOST_LOAD`, measurement 0520's harness),
  not a second guest; a stopped QEMU is measurement 0520's and not asked
  again.
- **The asks:** `exhaustion:memory_bomb` as the machine derives it,
  asked, broken and asked again in sixteen rounds of one boot
  (`attacks_asked_again_measured`, measurement 0456's way): 32 asks that
  should hold and 16 broken asks a boot, rounds 8 to 15 beside four
  processes spinning in the workload. Without a warm cache only each
  boot's first ask meets the page cache its start left: the first fill
  reclaims it, and the asks after it find it gone. With
  `ATOMOS_ASKED_AGAIN_WARM=1` every file of `/usr` is read once before each
  ask that should hold, and in the x-runs what the swap holds is taken
  back first (`swapoff` and `swapon` of zram), so that each ask's attack
  reclaims a page cache of 287 to 540 MiB as it fills. That is no start's
  memory: the first fill of a boot frees for good page cache the start
  held -- 553,224 to 553,264 kB cached before a boot's first ask, 293,620 to
  401,724 kB before the later ones, warmed -- and where the machine ran
  short only each boot's first ask stalled the base, warm or not, so that
  a shortage's ask is a boot's first.
- **Read in each ask** (the harness's memory readings), before the claim
  and once it answered: the pressure stall of the machine and of every
  group of the base, `some` and `full`; the base's and the workload's
  `memory.events`; the base's `memory.stat`; `/proc/vmstat`; zram's
  `mm_stat`; each process of the base's `schedstat`; the free memory
  about five times a second (27 to 63 readings in an ask of 9 to 13 s,
  more in longer ones);
  and between them the kernel's tracer on each direct
  reclaim (`mm_vmscan_direct_reclaim_begin` and `_end`), each throttled
  reclaim (`mm_vmscan_throttled`) and each compaction, by task. Beside them
  the claim's own note, and `wall`, `stood` and `stolen` of the ask as
  the harness of these runs said them (forkbombbase's, measurement 0520).
  The harness as it landed with the block hosttaken says `wall` alone:
  what the host took, its steal and the time every processor stood
  still, the test daemon says first in an answer that did not pass
  ([testd](../boot/testd.md#what-the-host-took), roadmap M0.649), so a run
  again reads the host's take of a failed ask there, and of a held one
  nowhere.
- **The harness as it grew:** the runs were made while the readings
  grew, and each log holds the state it ran with. q1, q2, s100 and both
  s216 runs read no `/proc/meminfo` before the ask and warmed nothing;
  the w-runs warmed `/usr` alone and said nothing of it; the x-runs
  warmed `/usr`, took the swap back and said so (`warmed:`). In all of
  them a task of the base gone before the tracer's reading was filed as
  gone; the harness as committed files it by the base's threads read
  with the free memory (the boot below read its processes), says a failed warming, copies the ask's trace
  before it gives the tracer's buffer back its size, and gives back the
  size the kernel expands it to where it was never expanded. Booted once
  so on 2026-12-30 (s216's settings, build3, `fix1-s216b`; this block's
  harness on hosttaken's, which hands each ask the daemon's word that the
  machine is a virtual one, `ATOMOS_HOSTED`): as s216 did, only the
  boot's first ask failed, the claim saying 931,525 µs, 930,917 µs of it
  in `base-agent.slice` and 296,726 µs in the clock service; the
  short-lived tasks named `16` now filed `base.slice/gone`, 208 reclaims,
  929.2 ms; the tracer kept 4,480 events of 4,480 written; the 31 later
  asks held and the 16 broken ones failed.
- **Where it is kept:** each run's whole output, named as the table's
  first column, 253 to 286 KiB a run, is not in the repository, for it
  names the account that drove the runs; their SHA-256:

  ```text
  73a0b7d9bd26567faaa9f45fe592ba20e1bd9809a64be12d39bf9455ed4b0402  q1-quiet.log
  ab8a02a72de8e85bb8bebdf694c136a16b57c898796ba4e0f3b153775aec4d25  q2-load64.log
  9519cb607c729f799d31ed28fa32f19422c987d7969968bf29fd122add8c4a9f  w0-quiet.log
  52791261c5e87f4ad8c8c7052f775310c60ef2da7756af485ff989396c510fe8  w32-quiet.log
  297e10f44496bc7bd4532d2990dd2bb78188bcfc702d6c09ef772b0438743226  w64-quiet.log
  8800dfecc9e734ed27b6d6637c074d91c86efb6c5354a0ab4cba6c8e0b881dd0  s100-quiet.log
  a0b1f9dc9b38186ed24a412bd89cdfb6379d739fac312448e9c633841d4a09fd  s216-quiet.log
  3eeb3ffee9a6f49e7c82fcb5456cd014b26aeaba3ae1e326f794e5c77dba6ef4  s216-load16.log
  e1818ea51587e258dfcfb3cf29436661b20bf26e62fd86f3dc213026a4a435bf  w216-quiet.log
  b9e3728a32b4886bb5b44f27b2d866f60e8673af104065f7e3e405400724a1d8  x216-quiet.log
  93be4f45c06f4475ad7dc9ba0a04ecde61a9e3743dddbeae9a3191ab9e6b87e5  x216-load64.log
  e5b0bc516b45e42dc79c82bcffa3c8ddcdb8f8def79aad6de0ec17e7591fb09d  fix1-s216b.log
  ```

## Command lines

```
ATOMOS_ASKED_AGAIN_WARM=1 ATOMOS_ASKED_AGAIN_HOST_LOAD=64 \
ATOMOS_ASKED_AGAIN_WORKLOAD='MemoryMax=833098602 MemoryHigh=771335018' \
  cargo test --locked -p atomos-cli --features qemu --test qemu -- \
  pools::the_memory_bomb_s_claim_asked_again_at_the_flagship_s_shape_sixteen_times_in_one_boot \
  --exact --ignored --nocapture
```

Run [as a QEMU test is run](README.md#running-a-records-commands). Each
run sets the variables its row names and no others. The tree: develop
`246ed522347` with forkbombbase's `bd5cbb44dc7` and this block's harness
as it then was.

## Results

### The runs

"Raised" is what the workload's bound and throttle were raised by over
`atomos-init`'s: 205.5 MiB is the upper estimate of the gateway's
shortage on develop (above), less a lesser one. The free and reclaimable memory as an ask began
(`MemAvailable`, read in the w- and x-runs) was 719,316 to 852,136 kB
before an ask that should hold. Stalls are of the asks that should hold,
the base's `some` over the whole ask; steal per ask that should hold.

| Run | Host, its load per core at the start | Raised | Warm | Host load | Held | Broken failed | Base stalled | Base's direct reclaims | Steal, median (most) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| q1-quiet | build2, 0.81 | -- | no | -- | 32 of 32 | 16 of 16 | in none | none | 0 (100 ms) |
| q2-load64 | build19, 1.25 | -- | no | 64 threads | 32 of 32 | 16 of 16 | in none | none | 2.3 s (10.4 s) |
| w0-quiet | build2, 1.26 | -- | /usr | -- | 32 of 32 | 16 of 16 | in none | none | 0 (50 ms) |
| w32-quiet | build15, 1.45 | 32 MiB | /usr | -- | 32 of 32 | 16 of 16 | in none | none | 0 (90 ms) |
| w64-quiet | build19, 2.19 | 64 MiB | /usr | -- | 32 of 32 | 16 of 16 | in none | none | 0 (120 ms) |
| s100-quiet | build16, 2.25 | 100 MiB | no | -- | 32 of 32 | 16 of 16 | in none | none | 60 ms (210 ms) |
| s216-quiet | build20, 1.29 | 205.5 MiB | no | -- | 31 of 32 | 16 of 16 | the first ask, 3.53 s | 1,069 in the first ask, 2.86 s | 80 ms (150 ms) |
| s216-load16 | build12, 1.12 | 205.5 MiB | no | 16 threads | 31 of 32 | 16 of 16 | the first ask, 1.91 s | 38 in the first ask, 87 ms | 0 (380 ms) |
| w216-quiet | build11, 3.36 | 205.5 MiB | /usr | -- | 31 of 32 | 16 of 16 | the first ask, 2.46 s | 39 in the first ask, 197 ms | 40 ms (300 ms) |
| x216-quiet | build20, 1.18 | 205.5 MiB | yes | -- | 32 of 32 | 16 of 16 | the first ask, 0.49 s | 25 in the first ask, 67 ms | 30 ms (260 ms) |
| x216-load64 | build12, 0.63 | 205.5 MiB | yes | 64 threads | 31 of 32 | 16 of 16 | the first ask, 4.05 s | 241 in the first ask, 2.06 s | 7.3 s (25.4 s) |

"Warm" names how the asks were made ready: "yes" `/usr` read and, in the
x-runs, the swap taken back; "/usr" the reading alone; "no" neither.

### Each boot's first ask, short of memory

The claim's figure is its own, the stall from its start to the bound; the
base's is the whole ask's.

| Run | The claim's stall | The base's | of it, the base's tasks in direct reclaim | Direct reclaims, all tasks | Least free | Steal of the ask |
| --- | --- | --- | --- | --- | --- | --- |
| s216-quiet | 1,587,629 µs | 3.53 s | 2.86 s | 8,248 | 47,156 kB | 90 ms of 12.6 s |
| s216-load16 | 1,914,349 µs | 1.91 s | 87 ms | 6,416 | 46,676 kB | 0 of 9.1 s |
| w216-quiet | 467,231 µs | 2.46 s | 197 ms | 6,470 | 45,532 kB | 300 ms of 13.3 s |
| x216-quiet | 0 µs | 0.49 s | 67 ms | 21,072 | 45,800 kB | 170 ms of 26.2 s |
| x216-load64 | 3,632,363 µs | 4.05 s | 2.06 s | 3,919 | 46,600 kB | 23.3 s of 34.8 s |

In every one the free memory, read about five times a second, fell to
45,532 to 47,156 kB, within 2.4 MB of the minimum watermark (44,780 kB);
each direct reclaim is an allocation that found it under that watermark.
The kernel's killer took attack processes in the workload and
nothing outside it, and no page of the base was scanned or read back.
Where the claim said less than the whole ask, the base stalled after the
bound, while the attack's processes were killed and the machine took its
memory back; in x216-quiet all of it did, the claim saying 0 µs where the
whole ask's was 489 ms. (That ask's claim also wrote one error line,
reading `cgroup.procs` of an attack's group that went between its test
and its read -- develop's `remaining`, which reads again after a stop, so
the verdict stands; nine other asks show the same line.) Where the tracer saw less reclaim than the stall, the rest
lies where the kernel's allocation path counts a stall outside the
tracer's two events (below).

Every broken ask failed, as it should: its attackers in the base, each
held to a tenth of the memory and none of it swapped, were killed out of
memory there and the claim said so, the base stalling 0.14 to 1.80 s
beside them, and up to 7.29 s in x216-load64: the two longest, 1.80 s
and 7.29 s, beside 64 threads on the host, at most 0.69 s without them.

### The first ask of a boot short of memory

s216-quiet's first ask, the workload bounded at 833,098,602 B: the bound
was met 4 s into the attack, the workload held 852 MB at its most, and
the kernel's killer, the machine out of memory as a whole, killed three
of the attack's processes in the workload (`oom_kill` 3 there, none
outside it). The free memory fell to 47,156 kB as read, and 8,248 allocations reclaimed directly (`allocstall_*`), 908,324 pages
scanned so; the page cache fell by 102,500 pages (400 MB). The tracer's
direct reclaims by task, the longest first:

| Task | Group | Reclaims | Their time | The longest |
| --- | --- | --- | --- | --- |
| the attack's `fill-memory` (`atomos-testd`) | the workload (gone) | 84 | 5,557 ms | 2,761 ms |
| `systemd`, PID 1 | `init.scope` | 2,141 | 4,161 ms | 278 ms |
| the claim's `bash` | gone | 150 | 3,534 ms | 321 ms |
| `systemctl` | gone | 155 | 3,214 ms | 321 ms |
| `atomos-time` | `base.slice/base-network.slice/atomos-time.service` | 1,030 | 2,752 ms | 261 ms |
| `systemd-journald` | `system.slice` | 178 | 2,693 ms | 97 ms |

The base stalled 3,526 ms (`some`; `full` 2,928 ms): its clock service
2,899 ms -- 2,752 ms of it in the tracer's direct reclaims -- and
`base-agent.slice`, where the claim's starts ran, 796 ms, about what the
short-lived tasks named `16`, gone by the tracer's reading, spent
reclaiming (209 reclaims, 787 ms). It read back no
page and was scanned for none; its 48 major faults were files read for
the first time. The host took 90 ms of steal in the ask's 12.6 s. The
claim, judging at the bound, said 1,587,629 µs.

s216-load16's first ask was the same: 1,914 ms in the base, 832 ms of it
in the clock service and 1,304 ms in `base-agent.slice` -- about what the
short-lived tasks named `16`, gone by the tracer's reading, spent
reclaiming (456 reclaims, 1,303 ms) -- the kernel's killer taking all
four attackers, two of them on the clock service's own allocations, and
the free memory at 46,676 kB. The tracer filed 38 reclaims, 87 ms, to the
base's living tasks, the clock service not among the twelve longest;
most of its 832 ms lies where the kernel's allocation path counts a
stall outside the tracer's two events: the wait before a reclaim
may begin while the free memory is below half its reserve
(`throttle_direct_reclaim`, ahead of the begin event), and the draining
and retry after it; which of them, these readings do not say. Steal:
none.

### Without a shortage

In 192 asks that should hold, in six boots, the base stalled for none:
no task of it reclaimed or compacted, no page of it was scanned or read
back. The machine itself reclaimed directly in some (`allocstall` at most
27 in an ask, q2-load64's first), every one of them another's. The free
memory's least in an ask was 48.8 MB, above the minimum watermark, the
kernel's own reclaimer (`kswapd`) taking the page cache and moving the
attack's pages to zram as fast as the attack filled them. The 155 asks
after the first in the five boots short of memory held the same way, 31
of them beside 64 threads on the host and up to 25.4 s of steal an ask:
the first fill had freed what the start held, and the machine was short
no more.

The busiest host: q2-load64, 64 threads spinning beside the machine,
took 0.3 to 10.4 s of steal in an ask, 2.3 s at the median, 52 % of the
asks' time; the base stalled for none.

## Conclusion

- **The base's stall is the machine's shortage.** In these runs it came
  where the workload's bound and swap held more than the machine has
  beside its own, and nowhere else: a fill then takes memory faster than
  the kernel's reclaimer frees it, the free memory reaches the minimum
  watermark, and allocations of every group reclaim for themselves or
  wait in the allocation path, a base service's among them -- which one
  is chance: whichever allocated then (the clock's service here
  and in measurement 0412, `atomos-time-serve` and NetworkManager in the
  gateway's reds).
- **The floor held.** In no ask was a page of the base scanned, swapped
  or read back; `memory.min` does what decision 0152 asks of it. No
  setting of the base's slice keeps its tasks from reclaiming for the
  others' pages when the machine as a whole has none free: the kernel's
  direct reclaim is the allocating task's, whatever its group.
- **The host.** Without a shortage, a host that took up to 10.4 s of an
  ask made no stall. In a shortage, the base's stall is the time its tasks
  spend reclaiming, and a host that does not run the machine meanwhile
  may lengthen it; one boot does not say: beside 64 threads, two thirds
  of the ask's time stolen, the claim said 3.63 s, against 0 to 1.91 s
  in the four boots without them, while the base's whole ask, 4.05 s,
  was near s216-quiet's 3.53 s. Taking the host's part off would need the
  steal inside each reclaim of the base, which the guest does not count;
  and what is left without it is still a machine that ran short, which
  the claim is there to find: three of the four boots so short without
  the 64 threads failed it. So the claim's count stays: the steal is said
  and never taken off (decision 0152, the coordinator's ruling of
  2026-12-26), and the budget stays at 200 ms.
- **The mend is the bound.** Measurement 0458 (the block swapaccounted,
  handed 2026-12-28, not yet on develop) counts what the machine holds of its own -- its
  slab, its services, its watermark -- and the workload's swap at its size
  against the bound; on the office's gateway that bound, 402,142,358 B,
  left a stall of 0 µs in all 30 memory bombs of its ten flagship runs.
  On the pooled machine a bound raised by up to 64 MiB with every ask
  meeting a warm page cache, and by 100 MiB without one, still stalled
  the base for none: on this machine a shortage below some 100 MiB the
  kernel's reclaimer made up; where the gateway's lies between that and
  its upper estimate, these runs do not say.
- **The harness** asks every memory attack with the readings above
  (`MEMORY_READINGS`), at a shape of its choosing
  (`AT_THE_FLAGSHIP_S_SHAPE`), with a warm cache and the workload's
  bounds laid as asked (`ATOMOS_ASKED_AGAIN_WARM`, `_WORKLOAD`), so that the next red of the kind is named by
  where the kernel held the base.
