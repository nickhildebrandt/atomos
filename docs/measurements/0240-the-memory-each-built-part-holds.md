# 0240 -- The memory each built part of a machine holds

**Date:** 2026-12-24; amended 2026-12-25 (the rest of a machine by its
memory, below), 2026-12-26 (a template's instances; the pooled machine
read on a start without the attack round, below), 2026-12-27 (a slot
written past the page cache, below) and 2027-01-01 (the keyring counted
by its parts, and its page cache, below)
**Question:** Until 2026-12-23 four parts atomos builds and ships counted
nothing in an image's hardware requirements, each waiting for "a
measurement" (decision 0099): the services of the networks a machine
serves, the packet filter, ZFS, and the journal, the vault and the
updater. The owner decided on 2026-12-23 that every makeshift in what
atomos ships goes (makeshift C1-08). Beside them a machine ran in a
gibibyte (Q-289), measured before any part counted its own, which held
the parts a second time; the coordinator ruled on 2026-12-23 at 23:10
that the rest of the machine is derived from the runs' own readouts
instead, and the parts added to it by the phases they peak in. What does
each part hold at most on a machine that runs it, and what does the rest
of the machine hold beside them, so that the requirements count each by
a measured number, and every acceptance run holds it to that number?
**Answer:** **Measured in the gateway's, the pooled, the vaulted and the
pushed acceptance runs: each part's units' peaks, and the rest of the
machine as the memory given less what is available and what the parts
hold -- each with a quarter to spare in whole mebibytes -- are what the
requirements now count, and every one of those runs holds each part it
shows, and the rest, to them.** The rest of the machine is the largest
number: 620.3 MiB on the gateway, 776 MiB counted, in place of the
gibibyte. Of the parts the keyring holds the most, 130.7 MiB, of it the
128 MiB its key derivation asks for (Argon2id, `m=128 MiB`, every vault
atomos makes), at a machine's start; the writer of a pushed version,
which now settles what it writes and drops it from the kernel's cache
every 8 MiB, holds 12.4 MiB beside the UKI it holds whole -- 35.2 MiB
with a test's UKI, where it held 223.8 MiB before -- after it. Everything
else is small: the XDP ingress program 22.7 MiB and 2.4 MiB for each
network it is attached to, Unbound 21.3 MiB, Kea 8.4 MiB for each network
it hands addresses out on, the updater 12.7 MiB, journald 11.4 MiB, the
threat feeds 8.5 MiB, nftables 6.0 MiB, a push 50.0 MiB -- one
publication and fifteen connections that never authenticate --, ZFS's
event daemon 5.4 MiB (all three amended 2026-12-26, below) and each
pool's creation and import 12.2 MiB, beside the ARC's floor, which
OpenZFS keeps of the whole: a 32nd, read back as `c_min` exactly what
the requirements derive.

---

## Input and hardware

- **Machines:** the acceptance tests' own, booted by `cargo test -p
  atomos-cli --features qemu --test qemu` through
  `~/tcc/atomos-coordination/vm-qemu.sh`, each under QEMU's `pc` with KVM,
  2048 MiB (2,147,483,648 bytes given, `MemTotal` 2,027,962,368), one
  processor, OVMF with Secure Boot enforced and swtpm: the gateway of
  `data/machines/gateway` with the prober on its four wires
  (`a_prober_asks_a_gateway_what_only_its_networks_can_answer`), the pooled
  machine of `data/machines/pooled`
  (`pools::a_machine_with_a_pool_loads_the_openzfs_its_build_signed`), the
  vaulted machine of `data/machines/vaulted` behind its provider
  (`vault_opened::a_virtual_machine_opens_its_vault_from_its_hypervisor`),
  and the machine `acceptance::slots` pushes a generation of versions to
  (`pushed::a_machine_a_generation_behind_is_pushed_each_barrier_and_each_proven_first`).
- **Hosts:** Azure build VMs `atomos-build3`, `-build10` and `-build13`,
  shared with other lanes' gates; three passes of the four runs on
  2026-12-24 -- the first from 00:22 to 01:01, the second from 01:05 to
  02:00, and the third with the numbers set. The first pass's pooled run
  did not build (the test changed under it as it started), and its pushed
  run was before the writer settled the UKI it stages: neither counts.
- **Image:** develop at `d338ac3132` (`refs/lanes/logoutrace-kn`) with
  this change, Debian trixie's kernel 6.12 and systemd 257.13, OpenZFS
  2.4.5.

## Method

Once a machine answered every claim -- the gateway once the prober asked
everything of its networks, handing addresses out and resolving names
through it -- the test tells its daemon `memory` on its line
(docs/boot/testd.md), and the daemon says:

- each unit systemd has loaded with its `MemoryPeak`, the most its control
  group held since the unit started -- a oneshot's too, which systemd keeps
  while the unit stays loaded -- and its `MemoryCurrent` (`systemctl show
  --all --property=Id,MemoryPeak,MemoryCurrent,ControlGroup -- '*.service'
  '*.slice' '*.scope'`; without `--all` a pattern lists the active units
  alone);
- for each unit whose control group holds anything, what of it the kernel
  cannot take back, read from the group's `memory.stat`: `anon`, `shmem`
  and `kernel` less `slab_reclaimable` -- its processes' memory, its
  shared memory and the kernel's objects for it, not its cache;
- each counter of OpenZFS's ARC (`/proc/spl/kstat/zfs/arcstats`);
- the kernel's `/proc/meminfo`, and what each cache of its slab allocator
  holds (`/proc/slabinfo`);
- the memory the machine was given: its online memory blocks under
  `/sys/devices/system/memory`, as the hardware is judged by them.

A unit of a machine rebooted before it could be asked -- the writer of a
pushed version, which the machine reboots after -- is read from the line
systemd writes as the unit stops, which a test image's journal forwards
to its console: `<unit>: Consumed 1.2s CPU time, 35.2M memory peak, ...`.
systemd cuts that number to a tenth, so the test reads it as the most it
stands for (35.2M as 35.3 MiB, rounded up to a byte). systemd writes the
line at its default level only where a unit used a second of processor
time, held 64 MiB, or read or wrote a mebibyte of a disk it counts; the
writer's units count theirs (`IOAccounting=yes`), so each push says its
line. Where a readout and a console both name a unit, the larger number
stands for it, and a template's instances stand for the slice systemd
keeps them in.

**A part** counts what the kernel charges to its units' control groups:
its processes' memory, the page cache of what they read and write, and
the kernel objects they made -- nftables' sets and the ingress program's
BPF maps, which the kernel charges to the process that made them. What a
part held is, for each of its units, the largest peak any run of passes
1 and 2 read of it, summed over its units, as if all held it at once; for
the writer, which runs for one slot and then the other's at the next
push, the larger of the two; for a part counted for each network or
pool, the run whose units held the most for each, divided by as many as
it had. So the number of a part is no one run's: a run's own sum is at
most it.

**The writer** holds the UKI it stages whole, to read the command line of
the very bytes it verified: what it holds of that follows from the image,
not from a measurement. Its number is its peak less the UKI of the run
that measured it, 23,877,992 bytes, and the requirements count the
image's own UKI beside its share (`Measured::share_with`).

**The rest of the machine** is read once, at the readout: the memory
given, less `MemAvailable`, less what every part that peaks while the
machine runs holds then that is not available -- its units' groups'
`anon`, `shmem` and `kernel` less `slab_reclaimable` -- and less as much
of the test's own daemon (`atomos.slice`), which no machine atomos ships
runs. A part that peaks in a phase of its own -- the keyring at the
start, a push after it -- stays in the rest with what it holds then. Its
number is the largest any machine showed.

**The margin.** Each part's share, and the rest's, is its number with a
quarter to spare, in whole mebibytes -- measurement 0193's margin over a
measured peak, without its rounding to a power of two -- the keyring's
key derivation and the writer's UKI exact, without one. A quarter because
the numbers move between runs of one machine and between machines of one
configuration: the rest of the gateway by 0.5 % between two passes (647.2
and 650.4 MB), a unit's peak by a few hundred kilobytes; and the shares
are summed and then asked for in quarters of a gibibyte (decision 0099),
which adds up to 256 MiB more to a machine's minimum, never less. A
smaller machine than these runs' holds less of the rest -- the kernel's
page tables of its memory (`struct page`, 1.6 % of it) and the reserves
it keeps for its watermarks grow with the memory -- so the rest measured
on 2 GiB stands for every smaller machine as well.

**Phases.** The parts add up where it is not known whether their peaks
meet. The keyring, whose key derivation ends before the network's
services start, and a push with its writer, which the machine runs only
after the start, never meet: the requirements count the more of the two
phases, not both (`Peaks`, `Phase`).

Every line is printed under `READ shares <machine>:`, and each part judged
under `READ shares <machine>: part`, with what it held and its share; the
rest with what it was read from. Each run names the parts its machine
runs, and fails where one of them showed no unit with a peak, or where a
part or the rest held more than its share.

## What each part held

In bytes; what the requirements count each part by is it with a quarter
to spare, in whole mebibytes.

| Part | Units | Held, in bytes | Share, in MiB | Counted | Machine |
| --- | --- | --- | --- | --- | --- |
| the rest of the machine | every unit no part names, and the kernel: its fixed part, the 650,407,576 bytes the gateway held on 2 GiB less a 39th of those 2 GiB (amended 2026-12-25, below) | 595,343,892 | 710, and a 39th of the memory, and 142 MiB from 2 GiB on, where a firmware may put memory above 4 GiB (not from QEMU's 2.75 GiB) | on every machine | gateway |
| Unbound | `unbound.service` | 22,360,064 | 27 | where the machine forwards or serves names | gateway |
| Kea | `system-atomos\x2dkea.slice` | 17,543,168 | 11 for each | for each of 2 networks it hands addresses out on | gateway |
| the leases' names | `atomos-lease-names.service` | 5,779,456 | 7 | where it hands addresses out | gateway |
| nftables | `nftables.service` | 6,316,032 | 8 | on every machine | gateway |
| the ingress program | `atomos-ingress.service`, `atomos-ingress-assessment.service` | 23,810,048 | 29 | on a machine with a network it is attached to | vaulted |
| the ingress program's attachments | `system-atomos\x2dingress.slice` | 2,465,792 | 3 for each | for each of 1 network it is attached to | vaulted |
| the ingress program's clients | `atomos-ingress-clients.service` | 2,572,288 | 4 | where it limits DHCP | gateway |
| the threat feeds | `atomos-feeds.service`, `atomos-feeds-load.service`, `atomos-feeds-sets.service` | 8,904,704 | 11 | where a feed is fetched | gateway |
| ZFS's event daemon | `zfs-zed.service` | 5,640,192 | 7 | on a machine with a pool | pooled (amended 2026-12-26, below) |
| a pool's creation and import | `atomos-pool-create-data.service`, `atomos-pool-import-data.service` | 12,763,136 | 16 for each | for each of 1 pool | pooled |
| the journal | `systemd-journald.service` | 11,972,608 | 15 | on every machine | pooled |
| the keyring | `atomos-keyring.service` | 144,150,528 | 137.47, its parts each as it is (amended 2027-01-01) | where a vault opens, at the start; 134,217,728 of it the key derivation's; never beside a push, which waits for the start to end: the larger of the two phases counts, not both | pushed, from its console |
| the updater | `atomos-update-floor.service`, `atomos-update-hardware.service`, `atomos-update-raise.service` | 21,307,392 | 26 | where a project publishes versions | vaulted, pooled, gateway; the hardware pushed (amended 2026-12-26, below); the floor and the raise in forty runs (amended 2026-12-27, below) |
| a push | `atomos-update-receive@`, `atomos-update-brake-clock.service`, `atomos-update-reboot.service`, `atomos-update-report@` | 52,440,269 | 63 | where administrators push versions, after the start, never beside the keyring's derivation: with the slot written, the larger of the two phases counts; one publication at a time, and beside it 15 connections that never authenticate, 2,723,840 each | pushed, pooled; the clocks, the report and the strangers pushed (amended 2026-12-26, below) |
| a slot written | `system-atomos\x2dupdate\x2dpush\x2da.slice`, `-b.slice` | 12,339,045 | 15 and the image's UKI | where administrators push versions, one slot at a time, after the start, never beside the keyring's derivation: with a push, the larger of the two phases counts | pushed, from its console; the slot past the page cache, a push written whole and one taken up (amended 2026-12-27, below) |

Each unit's peak, and the machine that showed it, where a part has more
than one: the ingress program 21,352,448 and 2,457,600 (vaulted); the
threat feeds' fetcher 3,534,848, loader 2,867,200 and sets 2,502,656
(gateway); a pool's creation 4,464,640 and import 8,298,496 (pooled);
the updater's floor 6,447,104 (vaulted), hardware 2,465,792 (pooled) and
raise 3,565,159 (gateway); a push's receiver 3,460,301 (pushed) and
reboot 2,097,152 (pooled). The writer of slot A and of slot B each held
36,909,876 with a UKI of 23,877,992 bytes.

The ARC, read on the pooled machine: `c_min` a 32nd of
`memory_all_bytes`, which the run holds to the floor the requirements
derive (`ARC_FLOOR`).

## The rest of the machine

| Machine | Pass | Given | Available | The parts while it runs | The test's own | The rest |
| --- | --- | --- | --- | --- | --- | --- |
| gateway | 1 | 2,147,483,648 | 1,458,507,776 | 31,532,576 | 10,218,248 | 647,225,048 |
| gateway | 2 | 2,147,483,648 | 1,455,288,320 | 31,416,312 | 10,371,440 | 650,407,576 |
| vaulted | 1 | 2,147,483,648 | 1,530,363,904 | 23,916,192 | 10,366,496 | 582,837,056 |
| vaulted | 2 | 2,147,483,648 | 1,528,143,872 | 23,953,648 | 10,349,888 | 585,036,240 |
| pooled | 2 | 2,147,483,648 | 1,644,167,168 | 3,724,768 | 10,161,920 | 489,429,792 |

What it is, by the kernel's account of the gateway (pass 2): 119.5 MB of
the 2 GiB given never reaches `MemTotal` -- the firmware's, the kernel's
image and its page tables of the memory; of `MemTotal`, `MemAvailable`
leaves out the reserves the kernel keeps free for its watermarks and the
part of its reclaimable caches it does not count; and the kernel holds
291.4 MiB as slab, 244.2 MiB of it it will not give back (`SUnreclaim`),
42.8 MiB of `vmalloc` and 23.4 MiB of shared memory. Of the 291.4 MiB
only 83.2 MiB is in a cache of the slab allocator (`/proc/slabinfo`: the
overlay's and squashfs's inodes, 11.6 MiB each, `kmalloc-4k` 9.9 MiB,
the radix tree's nodes 8.9 MiB and the dentries 8.7 MiB the largest);
the other 208.2 MiB are allocations too large for a cache, which the
kernel counts as unreclaimable slab and no readout here names. The
vaulted machine holds 163.9 MiB of them, the pooled, which serves no
network and runs no resolver, 28.7 MiB.

## What each run judged

Pass 3, from 02:27 to 03:17, with the code and the numbers as they stand.
A run counted for each of what it is counted by says how many after its
share. The vaulted run's one failure is no part's: the claim
`traffic:encrypted` of its `atomos test` part -- names of `example.com`
sent to 198.19.0.1 on tcp/53 in the clear -- which this change does not
touch; every part of it, and the rest, held within its share before it.

| Run | Exit | Parts judged, held of their share (bytes) |
| --- | --- | --- |
| gateway | 0 | the rest of the machine 651,860,632 of 813,694,976; Unbound 22,413,312 of 28,311,552; Kea 17,534,976 of 23,068,672 (2); the leases' names 5,738,496 of 7,340,032; nftables 6,328,320 of 8,388,608; the ingress program 23,793,664 of 30,408,704; the ingress program's attachments 6,037,504 of 12,582,912 (4); the ingress program's clients 2,576,384 of 4,194,304; the threat feeds 8,802,304 of 11,534,336; the journal 11,268,096 of 15,728,640; the keyring 137,027,584 of 138,412,032; the updater 12,457,575 of 15,728,640; a push 4,780,032 of 7,340,032; a slot written 2,617,344 of 37,746,536 |
| pooled | 0 | the rest of the machine 490,144,968 of 813,694,976; nftables 5,021,696 of 8,388,608; the ingress program 23,805,952 of 30,408,704; the ingress program's attachments 2,473,984 of 3,145,728; ZFS's event daemon 4,993,024 of 6,291,456; a pool's creation and import 13,037,568 of 16,777,216; the journal 11,931,648 of 15,728,640; the keyring 137,023,488 of 138,412,032; the updater 12,090,573 of 15,728,640; a push 4,784,128 of 7,340,032; a slot written 2,613,248 of 37,668,200 |
| vaulted | 101 | the rest of the machine 582,720,280 of 813,694,976; Unbound 22,200,320 of 28,311,552; nftables 5,844,992 of 8,388,608; the ingress program 23,818,240 of 30,408,704; the ingress program's attachments 2,490,368 of 3,145,728; the threat feeds 2,506,752 of 11,534,336; the journal 11,137,024 of 15,728,640; the keyring 137,027,584 of 138,412,032; the updater 12,465,767 of 15,728,640; a push 4,775,936 of 7,340,032; a slot written 2,625,536 of 37,702,504 |
| pushed | 0 | the keyring 137,048,884 of 138,412,032; the updater 3,460,301 of 15,728,640; a push 3,460,301 of 7,340,032; a slot written 37,014,733 of 40,655,208 |

## What it does not measure

- **A larger configuration.** Each part was measured with what these
  machines carry: two networks handed addresses, the two threat feeds of
  the test world (`feodo`, `drop`) in nftables' sets, a pool of 2 GiB with
  next to nothing in it. A machine with a hundred thousand entries in its
  feeds holds more in nftables' sets; the acceptance runs that carry such a
  configuration hold it to its share as soon as one is written.
- **What the kernel holds outside its caches.** The gateway's kernel held
  208.2 MiB, the vaulted's 163.9 MiB and the pooled's 28.7 MiB in
  allocations too large for a cache of its slab allocator, which it will
  not give back; it counts in the rest as it was read. Which of the gateway's parts makes the kernel hold it -- the
  networks it serves, the resolver, the threat feeds' sets -- these
  readouts cannot say, nor whether it grows with the time a machine runs:
  each run reads it once, after its claims.
- **Units no run has read.** The fallback for a boot that hangs never ran;
  the clocks a push reads and the report of a push ran on the pushed
  machine alone, below the console's mention, and were gone before a
  readout. Each counts in its part's share from the first run that reads
  it.
- **Parts built after these runs, still open.** atomos's own clock keeper,
  in chrony's place -- `atomos-time.service`, its steerer and its waiter on
  every machine, `atomos-time-retain-journal.service` and its timer, which
  keep the journal's records past a clock set forward, and
  `atomos-time-serve.service` where a machine serves the time -- and
  atomos's own metrics -- `atomos-node-metrics.service` and
  the brake's and the threat feeds' instances -- landed after the runs of
  2026-12-23. Until a run reads them they hold nothing of their own here:
  each counts in the rest as it was read, with chrony in it, which every
  acceptance run holds to its share; the next pass reads each as a part of
  its own.
- **A bound that depends on who reads first.** A part's peak counts the page
  cache of what it reads first (below, amended 2026-12-27), so it moves when
  another unit stops reading the same files before it: a bound that depends
  on the order of a start is no stable bound, a question put to coretech.

## Conclusion

Every part atomos builds counts in the requirements by what it was
measured to hold, the rest of the machine beside them as it was measured
-- nothing counted twice, nothing waits for a measurement
(`atomos_config::requirements::MEASURED`) -- and every one of these
acceptance runs reads it again and fails where a part or the rest held
more than its share, or a part its machine runs showed no unit. The one
wait left in the requirements is a part not built yet, on an open row of
the roadmap a test holds open. The raw readouts of every pass are kept
with the block's report (`requirementshares-captures`).

## Amended 2026-12-25: the rest of a machine by its memory

The vaulted machine, held to the Management Plane's floor of 16 GiB
(Q-513, Q-622) by its acceptance test, held 1,139,643,464 bytes of rest,
more than the 813,694,976 counted: the rest measured on 2 GiB stood for
every smaller machine (above), not for a larger one. The coordinator
ruled on 2026-12-25 that the rest is counted by the machine's memory: a
fixed part and a part for each gibibyte, the second reasoned from what
the kernel keeps, and measured on 2, 4 and 16 GiB, three runs each.

**Machines.** The vaulted machine of
`vault_opened::a_virtual_machine_opens_its_vault_from_its_hypervisor`,
its memory set to 2, 4 and 16 GiB, under QEMU's `q35` with KVM, one
processor, on atomos-build10, each run reading its rest as above and the
kernel's own account (`/proc/meminfo`, `/proc/zoneinfo`,
`/proc/vmallocinfo`, `/proc/slabinfo`, its boot log) over SSH.

| Machine | Run | Given | `MemTotal` | Available | The parts while it runs | The test's own | The rest |
| --- | --- | --- | --- | --- | --- | --- | --- |
| vaulted, 2 GiB | 1 | 2,147,483,648 | 2,027,958,272 | 1,507,373,056 | 23,986,320 | 10,242,496 | 605,881,776 |
| vaulted, 2 GiB | 2 | 2,147,483,648 | 2,027,958,272 | 1,508,020,224 | 23,935,936 | 10,229,296 | 605,298,192 |
| vaulted, 2 GiB | 3 | 2,147,483,648 | 2,027,958,272 | 1,506,480,128 | 23,979,168 | 10,226,080 | 606,798,272 |
| vaulted, 4 GiB | 1 | 4,294,967,296 | 4,070,850,560 | 3,454,115,840 | 24,083,984 | 10,238,160 | 806,529,312 |
| vaulted, 4 GiB | 2 | 4,294,967,296 | 4,070,850,560 | 3,454,275,584 | 23,957,328 | 10,222,616 | 806,511,768 |
| vaulted, 4 GiB | 3 | 4,294,967,296 | 4,070,838,272 | 3,447,611,392 | 23,963,696 | 10,222,088 | 813,170,120 |
| vaulted, 16 GiB | 1 | 17,179,869,184 | 16,735,543,296 | 16,011,350,016 | 23,985,088 | 10,222,016 | 1,134,312,064 |
| vaulted, 16 GiB | 2 | 17,179,869,184 | 16,735,543,296 | 16,010,313,728 | 24,107,520 | 10,240,208 | 1,135,207,728 |
| vaulted, 16 GiB | 3 | 17,179,869,184 | 16,735,531,008 | 16,006,713,344 | 23,964,608 | 10,224,152 | 1,138,967,080 |

**What it is made of.** The kernel's formula for `MemAvailable`
(`si_mem_available`), applied to each run's `/proc/meminfo` and
`/proc/zoneinfo`, gives the number the kernel said within 0.2 MiB, so
the rest divides without a remainder into what never reaches `MemTotal`
and what `MemAvailable` leaves out of it:

- *Before `MemTotal`*: 114.0, 213.7 and 423.7 MiB on 2, 4 and 16 GiB. Of
  each gibibyte the page structures (`struct page`, 64 bytes a 4 KiB
  page: 16 MiB) and the dentries' and inodes' hash tables (1 and 0.5
  MiB, as the boot log sizes them); between 4 and 16 GiB that is 210 of
  the 210 MiB it grows by. From 2 to 4 GiB the kernel's bounce buffers
  for devices that reach the lower 4 GiB alone (`swiotlb`, 64 MiB) come
  besides: the memory above 2 GiB lies above 4 GiB.
- *The reserves `MemAvailable` leaves out*: the zones' high marks and the
  reserve each lower zone keeps against those above it
  (`lowmem_reserve_ratio`, a 256th of the memory above: 4 MiB a
  gibibyte), 73.0, 113.6 and 160.7 MiB, and the low marks, 55.1, 82.6
  and 82.6 MiB. The marks are no property of the size: under transparent
  huge pages `min_free_kbytes` is a page block of 2 MiB for each of 11
  kinds of each zone, and the memory above 4 GiB makes a third zone, 22
  MiB more, kept to its high mark (1.5 times: 33 MiB) and left out to its
  low mark (1.25 times: 27.5 MiB).
- *What the kernel holds of `MemTotal`*: the slab it will not give back
  stays (207.2, 203.4 and 204.1 MiB, no property of the size), as do the
  anonymous memory (56.4 MiB) and the page tables. `vmalloc` grows: zram's
  table of a swap half the memory (24 bytes a 4 KiB page: 3 MiB a
  gibibyte; 5.7, 11.4 and 46.9 MiB) and the connection tracker's hash
  table (1.2 MiB a gibibyte from 4 GiB). Pages no counter names (each
  processor's lists of free pages of each zone) are 16.0, 31.1 and 35.1
  MiB: 15 MiB with the third zone, 0.3 MiB a gibibyte.

Nothing of it is a cache of a part's, more processors or a leak: one
processor in every run, the same units, the same parts within 0.2 MiB.

**The formula.** Of each gibibyte the rest holds 16 + 1.5 + 4 + 3 + 1.2
= 25.7 MiB, by the kernel's own sizes; the requirements count the next
whole part, a 39th of the memory (26.3 MiB a gibibyte,
`THE_REST_GROWS`), kept as a share of the whole as the ARC's floor is.
Fitted on 2 and 16 GiB beside the 26.0 MiB a gibibyte the runs grew by
from 4 to 16 GiB, the memory above 4 GiB holds 141.6 MiB more, 139.5 of
it named above (64 + 33 + 27.5 + 15); the requirements count 142 MiB
(`ABOVE_FOUR_GIB`) wherever a machine has more than 2 GiB
(`BELOW_FOUR_GIB`), from which on a firmware may put memory above 4 GiB
(QEMU's `q35` from 2.75 GiB). The fixed part is the gateway's rest on 2
GiB less a 39th of 2 GiB: 595,343,892 bytes, with the quarter to spare
above (`THE_REST`); the growth and the 142 MiB follow from the kernel's
sizes and are counted as they are, without one. Checked on 4 GiB, which
the fit did not read: the vaulted machine's fixed part (its mean on 2
GiB, 605,992,747, less a 39th of 2 GiB) and the two give 809,954,222
bytes, its runs held 808,737,067 on average, 813,170,120 at the most,
within 0.4 %; on 16 GiB 1,140,336,322 against 1,136,162,291 on average.

**The requirement holds itself.** More memory needs more rest: the
whole a machine needs is the least that leaves every part once every
share of it is kept, the rest's growth among the shares, and where that
whole has more than 2 GiB the same with 142 MiB more
(`requirements::held_whole`); a property test holds that the whole holds
what it keeps at every size to 64 GiB.

**What changes.** A machine's rest is counted 66 MiB lower for its fixed
part (710 MiB with the quarter in place of 776 MiB) and a 39th of its
memory higher: about the same on 2 GiB (762 MiB against 776), 957 MiB
on 4 GiB and 1,272 MiB on 16 GiB, which the acceptance runs hold it to.
Every minimum a build derives moves by what that does to its quarters of
a gibibyte; the changed figures are said in the block's report.


## Amended 2026-12-26: a template's instances counted by themselves

Every unit a program's manifest makes runs in its layer's slice (the
base's `base-network.slice`, `base-agent.slice`, ...; decision 0152), a
template's instances among them: systemd no longer keeps them in a slice
of the template's own, `system-atomos\x2dkea.slice` and the others the
table above names. The numbers stand, measured as they were; the parts
whose units the table names by such a slice -- Kea, the ingress program's
attachments, a push and a slot written -- are read by the template's
instances since (`atomos-kea@`, `atomos-ingress@`,
`atomos-update-receive@`, `atomos-update-reboot.service`,
`atomos-update-report@`, `atomos-update-push-a@` and `-b@`), summed as the
slice summed them, or the largest where they run in turn.

An instance that ended was unloaded with its peak, which its slice kept
before. Where systemd says the peak on the console as the unit stops,
that stands for it, as for every unit (`consumed`); systemd 257 says it
of few: of every unit that stopped on the vaulted machine in the run of
2026-12-26, the updater's raise alone, on the console and in the journal
alike. The vaulted machine's receiver, started by a probe of its port
and ended at once, says none, and the vaulted machine and the gateway,
which nobody pushes a version, no longer count a push among their parts:
a push is judged where one is made, on the pushed machine.

## Amended 2026-12-26: every part of the updater says what its unit held

**The gap.** On the pushed machine, which reboots after each push, no
readout can ask a unit: what a unit held is known only where it is said
on the console as it ends. systemd says its line there at its default
level only where a unit used more than a second of processor time, held
64 MiB, or read or wrote a mebibyte of a disk it counts (systemd 257,
`MENTIONWORTHY_*` in `src/core/unit.c`); below that at debug level,
which no console shows. How often it said it on the pushed machine's
console, in the last ten effect stages whose consoles were kept, QA's of
2026-12-26 from 01:54 to 05:38:

| Unit | Said | Where it said it |
| --- | --- | --- |
| the keyring | in all ten, at both boots | its key derivation alone takes 128 MiB |
| the updater's raise | in all ten, once each | 8.8 to 10.8 s of processor time, the TPM's tries; less on a faster TPM |
| the writer of a slot | 18 of the 20 pushes | holding 37 to 229 MiB, its disk counted; in one effect neither push's writer said it |
| a push's receiver | 12 of the 20 pushes | 1.0 to 1.5 s of processor time, at the edge: both pushes' in 4 effects, neither's in 2 |
| the floor, the hardware, the clocks a push reads, the report | in none | below every threshold |

The method's "each push says its line" of the writer therefore held in
nine effects of ten, and the pushed run had stopped requiring a push at
all. A check that looks where systemd happens to speak is a gap.

**What changed.** Every part of the updater a unit starts reads its
group's `memory.peak` as it ends and says it, whatever it exits with:
`atomos-update: <unit> held at most <bytes> bytes`, at the priority a
test image's console shows (`atomos_peer::peak`; the program's table in
`atomos_update::program`). The number is the group's high-water mark
since systemd made it -- every command of the unit until then, its page
cache and the kernel's objects for it, the number systemd's `MemoryPeak`
is read from. The acceptance runs read these lines beside systemd's
(`as_they_stopped`), the largest standing for a unit. The keyring stays
read by systemd's line, which its derivation makes systemd say on every
machine that opens a vault -- a constant assertion in the runs' reader
holds the derivation above systemd's 64 MiB --; it ends only as the
machine stops, where no line of its own would be said.

**A template's instances, counted once.** Each instance of the receiver
and of the report serves one connection, and a publication makes one at
a time -- it asks for the report, then pushes (decision 0098): a part
counted once takes a template's largest instance beside its other units,
in place of the sum the amendment of 2026-12-25 above names
(`Measured::units`).

**One publication at a time.** The receiver's socket admits 16
connections at once, 4 from one address, and a second administrator's
publication could run beside the first. It cannot since (decision 0098,
amended 2026-12-26, the coordinator's ruling on this block's review): a
connection the receiver admitted is carried only under the machine's one
lock of a publication, and a second one admitted meanwhile is refused at
once, told who began the one under way. What comes before a handshake
stays bounded by the socket alone, so that no stranger's connection keeps
an administrator out -- and is counted: a push holds one publication and
fifteen connections that never authenticate. Such a receiver -- a
stranger's certificate refused at the handshake, a client that sent plain
text -- held 2,719,744 and 2,637,824 bytes, then 2,723,840 and
2,641,920, in two runs of the pushed test that makes both
(`a_client_without_an_administrator_s_certificate_...`), which holds each
to the largest and a quarter since; the largest counts for each of the
fifteen. The pushed run that makes two publications at once
(`two_publications_at_once_...`) holds the one taken, and the receiver of
the one refused, to a push's share.

**What the runs read.** The pushed run three times on 2026-12-26, on
atomos-build5, every receiver of every run saying its line: 7, 6 and 7
receivers -- each boot's report and push --, 5, 4 and 5 reports. The
pushed runs since require it of every unit they judge that systemd
started (`pushed::each_instance_said_what_it_held`), and the line is an entry
of the journal's catalogue, `unit-memory-peak`, its bytes the field
`ATOMOS_MEMORY_PEAK` (decision 0256). The brake's metrics, which
`atomos-node` asks for every minute and no share holds, say none.

| Unit | Run 1 | Run 2 | Run 3 |
| --- | --- | --- | --- |
| a receiver, the largest | 2,981,888 | 2,748,416 | 2,985,984 |
| the clocks a push reads, the largest | 3,297,280 | 3,399,680 | 3,362,816 |
| a report, the largest | 2,588,672 | 2,600,960 | 2,625,536 |
| the floor | 7,004,160 | 7,172,096 | 7,127,040 |
| the hardware, the largest | 2,502,656 | 2,527,232 | 2,506,752 |
| the raise, by its own line | 3,309,568 | 3,313,664 | 3,444,736 |
| a slot written, the larger (with a UKI of 24,691,560) | 39,043,072 | 39,026,688 | 39,063,552 |

The receivers of a report hold the most, 2.7 to 3.0 MB; those of a push
2.5 to 2.7 MB. The reboot's unit runs no command and no process: no run
reads it.

**A push's number.** The clocks and the report, which no run had read
(above, "Units no run has read"), count from these runs: a push holds
the receiver's 3,460,301 and the reboot's 2,097,152 as before, the
clocks' 3,399,680 and the report's 2,625,536, 11,582,669 bytes for its
one publication, and fifteen strangers' 2,723,840 each beside it,
52,440,269 bytes, counted by 63 MiB in place of 7 MiB. The push's phase,
with a slot written, stays below the keyring's start on a machine that
opens a vault while the UKI is under 53 MiB; where none opens, it grows
by 56 MiB. The pushed run holds every part it runs to its share again
-- the keyring, the updater, a push and a slot written --, fails one
that showed no unit, and fails, naming it, a unit of the updater, a push
or a slot written that systemd started and that said no line -- but the
reboot, which runs no process, and the fallback, which no push starts.
A part a unit starts that finds itself in no group of its unit's own
says so as a warning, never nothing.

**What it still does not read.** The clocks a push reads are read as far
as their unit's shell asks the brake (`atomos-update brake anchor`):
what the TPM's tools it runs after that hold is not, until the shell
goes (makeshift `UpdateBrakeClock`, roadmap M18.4) and the unit is a
part of the updater's own.

**The updater's number.** The floor read up to 7,172,096 bytes and the
hardware 2,527,232, above the 6,447,104 and 2,465,792 of the runs of
2026-12-23 they were counted by; the raise's own line read at most
3,444,736, below its 3,565,159. The updater holds the floor's and the
hardware's of these runs and the raise's of 2026-12-23, 13,264,487
bytes, and is counted by 16 MiB in place of 15.

## Amended 2026-12-26: the pooled machine read on a start without the attack round

From 2026-12-25 on, the pooled run read journald at 21.0 to 21.3 MB, where
it had read 11.9 to 12.0, and ZFS's event daemon at up to 6.7 MB. The
journal had not grown. Since `138a60913f` every start of a test machine had
asked the exhaustion attacks, and since the round's amendment of decision
0152 (2026-12-25) this test is the server's effect test of them. Both trees
of the passes above, develop at `d338ac3132` among them, are older than
either. The readout came after the round. On `fe56331966` the test also read
journald's group and journal (two runs, `atomos-build2`):

- the group's `memory.peak`, 21,045,248 and 21,049,344 bytes. Of it,
  `file` was 18,788,352 (the active file cache; 2,367,488 of it mapped and
  1,519,616 dirty), `anon` 1,454,080 and `kernel` 520,192;
- the journal held 56,838 entries, 55,000 of them `atomos-flood` at
  priority 7, 27,500 from each unit of `exhaustion:log_flood`. That is as
  many as journald's limit for a unit let through: 10,000 lines in 30
  seconds by default, which journald raises by the free space it sees, and
  atomos sets neither;
- the system journal's first file filled its 16 MiB with them and was
  archived. Its pages stay in the cache charged to journald's group:
  journald writes through `mmap`, and the kernel charges a page to the group
  that first touched it.

This measurement counts a part's file cache with its processes' memory
(Method, above), but on a start that carries no load a test made: what the
round's flood leaves is a workload's logging, which the round makes on
purpose. A machine whose workload logs at that rate reads journald above
its share by such a cache. The kernel takes that cache back when memory is
short; journald's unit has no bound of its own for it to meet (atomos sets
no `MemoryMax=` or `MemoryHigh=` for it). Under the flood the group was
never pressed (`memory.events` all 0, `pgscan` 0), the base stalled for
memory 0 microseconds, and the base's twenty lines arrived within 2 seconds.

The attack round is now asked, in full, in a test of its own:
`pools::a_machine_with_a_pool_keeps_its_base_serving_through_the_attack_round`.
The pooled machine is read in
`pools::a_machine_with_a_pool_loads_the_openzfs_its_build_signed` on an
ordinary start, as every machine here is read: once it answered every claim.
Every readout now holds its start to that: each attack said to be the
round's, none made (`every_attack_left_to_its_round`). With that change:

| Tree | VM | the journal, bytes | ZFS's event daemon, bytes |
| --- | --- | --- | --- |
| `fe56331966` | `atomos-build2` | 11,599,872 | 5,640,192 |
| `eb4ab69122` | `atomos-build8` | 11,603,968 | 5,132,288 |
| `eb4ab69122` | `atomos-build15` | 11,698,176 | 5,197,824 |

The journal stays counted by the 11,972,608 bytes of the passes above, 15
MiB, still the most a run without the round read. ZFS's event daemon read
0.6 to 1.1 MB more than in those passes (4,558,848 to 4,993,024 bytes),
without the round as well. What it holds more is not measured here. It is
counted by the most of these three, 5,640,192 bytes, 7 MiB with the quarter
to spare. Whether the round raised its 6.7 MB reading is not measured
either.

What the split costs and gains in time: the round took 23.8 s of the pooled
start (97.4 s to 121.2 s of the boot on `fe56331966`). The measured test
ran in 206 and 219 s without it (`atomos-build15`, `-build8`) and in 296 s
with it (`atomos-build2`). The two tests together ran in 392 s on
`atomos-build2`, one after the other. The suite spends about 95 s more
machine time for a second build and boot, and the longer of the two tests
ends about 80 s sooner where they run beside each other.

## Amended 2026-12-27: the floor reads the TPM tools' libraries first

Since the build makes the image's caches and lays the stamps
`/etc/.updated` and `/var/.updated` ([the image's
caches](../build/image-caches.md)), systemd skips `ldconfig.service`,
`systemd-journal-catalog-update.service` and `systemd-update-done.service` at
a start, and the floor held about twice what it held before.

**The runs.** The four runs of the method above -- the gateway, the pooled
machine, the vaulted machine and the pushed one -- ten boots of each on each
of two trees: `7587a13e42` without the stamps, and `064bb6b5b3`, the same
with the stamps, run beside each other on eleven build VMs
(`atomos-build3`, `-build5`, `-build8`, `-build11`, `-build13` to
`-build16`, `-build18`, `-build20` and `-build21`). The gateway's run failed before its readout in
some boots on both trees (the daemon's summary counted 8 claims elsewhere):
in 1 of 10 without the stamps, and in 5 of 15 with them, five boots more
run for it: 9 readouts without the stamps, 10 with them. One of the five
was a lost VM (a Spot eviction); in every other the prober's summary line
had the kernel's `8021q` message glued onto its end, so the test did not
find its last count -- the same on both trees, nothing of the stamps on its
path. Its carrier is claimsport, which gives the daemon's answers a line of
their own; until it lands it is a known chance red: "the daemon did not
report", or a count that does not parse, with a kernel line glued to
`TESTD summary`. Bytes, the median and the range
of the boots:

| Machine | Given | The machine's memory in use, without | with | The rest, without | with |
| --- | --- | --- | --- | --- | --- |
| gateway | 17,179,869,184 | 1,227,489,280 (1,222,660,096 to 1,229,037,568) | 1,227,251,712 (1,222,148,096 to 1,228,406,784) | 1,185,296,880 (1,180,409,936 to 1,186,537,704) | 1,185,008,136 (1,179,972,200 to 1,186,215,656) |
| vaulted | 17,179,869,184 | 1,187,627,008 (1,175,605,248 to 1,205,272,576) | 1,182,515,200 (1,179,078,656 to 1,187,983,360) | 1,152,734,980 (1,140,860,064 to 1,170,494,880) | 1,147,763,568 (1,144,364,488 to 1,153,281,240) |
| pooled | 2,147,483,648 | 506,773,504 (504,127,488 to 511,041,536) | 505,395,200 (503,832,576 to 507,179,008) | 492,102,240 (489,451,584 to 496,354,312) | 490,725,572 (489,152,240 to 492,494,608) |

The machine's memory in use is the memory given less what the kernel said
was available. With the stamps its median is lower on all three machines:
by 237,568 bytes on the gateway, 5.1 MB on the vaulted machine and 1.4 MB
on the pooled one, each within the spread of the boots. The medians do not
show the machine holding more with the stamps.

| Unit | Machine | Without the stamps, median (largest) | With them, median (largest) |
| --- | --- | --- | --- |
| the floor | gateway | 6,438,912 (6,447,104) | 14,231,552 (14,241,792) |
| the floor | vaulted | 6,438,912 (6,455,296) | 14,233,600 (14,249,984) |
| the floor | pooled | 6,158,336 (6,168,576) | 12,333,056 (12,341,248) |
| the floor | pushed | 6,453,248 (6,463,488) | 14,219,264 (14,229,504) |
| the hardware | all four | 2,457,600 to 2,535,424 | 2,457,600 to 2,527,232 |
| the raise | gateway | 4,521,984 (4,526,080) | 4,521,984 (4,530,176) |
| the raise | vaulted | 4,517,888 (4,530,176) | 4,511,744 (4,526,080) |
| the raise | pooled | 4,386,816 (4,395,008) | 4,384,768 (4,390,912) |
| the raise | pushed | 4,235,264 (4,243,456) | 4,237,312 (4,243,456) |

**Why.** A part's number is its group's high-water mark, the page cache of
what it reads first among it (above, amended 2026-12-26). Where
`ldconfig.service` ran at a start, it read the libraries before any other
unit did, and their page cache was charged to its group, which no part
names. Without it, the floor's TPM tools are the first to read their
libraries -- libtss2's, libcrypto's and the libraries libcurl brings -- and
their page cache counts in the floor. The proof, on `bb6edb2177` with the
stamps: a unit ordered before the floor, in a group of its own and never
committed, read the 24,150,456 bytes of the libraries `/usr/bin/tpm2` loads
and of libtss2's TCTI modules first; the floor then held 3,821,568 bytes in
place of 14,229,504, less than without the stamps, since that unit read the
files whole where ldconfig reads parts of them.

**The raise.** systemd's `MemoryPeak` read the raise at up to 4,530,176
bytes on both trees: above the 3,565,159 of 2026-12-23 it was counted by,
the stamps or not. It counts by the largest.

**The updater's number.** The floor's 14,249,984, the hardware's 2,527,232
as before and the raise's 4,530,176: 21,307,392 bytes, counted by 26 MiB
in place of 16. It raises the least memory of three machines by 256 MiB each,
all at a 64 MiB UKI: `data/machines/placed` from 1,024 to 1,280 MiB,
`examples/ci/runner` from 1,024 to 1,280 MiB and `examples/office/gw01` from
1,280 to 1,536 MiB. The reason is the floor's: the first reader's bill of the
TPM tools' libraries moves onto it, and a share counts a part's peak whole.
The machine as a whole holds no more (the medians above); the raise's
figure alone moves no machine.

**The rest's number.** The gateway on 16 GiB confirms the rest's three
parts: its largest rest of these boots, 1,186,215,656 bytes, less a 39th of
the 16 GiB, 440,509,467, and less the 142 MiB above 4 GiB, 148,897,792,
leaves 596,808,397 -- counted by 1,333,896,219 against the 1,186,215,656
measured, a reading 0.25 % above the constant of 595,343,892, which the
share's quarter covers; the constant stays.

## Amended 2026-12-27: a slot written past the page cache

The writer now writes the free slot's partitions, and reads them back,
past the kernel's page cache (`O_DIRECT`,
[measurement 0371](0371-the-update-s-slot-in-the-page-cache.md),
decision 0067 as amended 2026-12-25), where it settled them and dropped
them from the cache every 8 MiB before; a beginning a cut push left is read
back past the cache the same way. The UKI it stages on the ESP, a file on
FAT, is settled and forgotten every 8 MiB as before. So the writer's peak
changes, and a slot written is measured again, in both of its phases: a
push written whole, and one taken up where a cut push left it.

**The runs.** The three pushed runs that make a writer's every phase:
`pushed::a_machine_a_generation_behind_is_pushed_each_barrier_and_each_marked_good_first`,
two pushes written whole;
`pushed::a_push_whose_line_is_cut_in_its_system_is_taken_up_and_the_rest_alone_carried`,
a push cut in its system and the next one taking it up, its rest and the
UKI written; and
`pushed::a_rest_changed_under_the_same_name_is_refused_never_stitched_and_written_whole_after`,
a push cut, one taken up whose rest is refused before its UKI, and one
written whole. Twice on the tree with the change (`9b86ad5c44`, on
`atomos-build14` from 07:59 and `atomos-build15` from 08:41), and once,
the first and the third run, on the tree before it (`0c72adf2c9`, on
`atomos-build5` from 08:31), each writer read by the larger of its own line
and systemd's (above, amended 2026-12-26), with a UKI of 26,248,552 or
26,249,064 bytes. Bytes:

| Writer | Settled every 8 MiB, before | Past the cache |
| --- | --- | --- |
| cut in its system, no UKI staged | 11,534,336 | 3,984,589 (all four) |
| taken up, its rest refused, no UKI staged | 12,478,055 | 3,984,589 (both) |
| taken up, its rest and the UKI written | not run | 37,539,021 and 38,587,597 |
| written whole, the UKI with it | 40,265,319 to 40,475,034 (three) | 37,539,021 to 38,273,024 (six) |

The lines the writers said themselves read 3,956,736 to 3,969,024 bytes
for each writer past the cache that staged no UKI; systemd says the same
3.8M of each, which the runs read as the most it stands for.

**Why.** A writer's number is its group's high-water mark, which counts the
page cache of what it writes and reads (above, amended 2026-12-26). Written
past the cache, the slot's partitions leave none in it: a writer that
staged no UKI held its program, its buffers and its connection alone,
about 4.0 MB, where it held 11.5 to 12.5 MB with a piece of 8 MiB settled
or read back at a time. A writer that stages the UKI holds the UKI whole
in its memory, and a piece of up to 8 MiB of it in the cache as it is
settled and read back: that phase is the peak, 2.2 to 2.7 MB below the
writer's before -- what of the slot's pieces the cache still held as the
UKI came, as far as these runs can tell (inferred: no run read the
writer's `memory.stat`).

**The number of a slot written.** The largest less its UKI: the writer
that took a system up and wrote its rest and the UKI, 38,587,597 less
26,248,552, 12,339,045 bytes, counted by 15 MiB and the image's UKI in
place of 16. The runs before held at most 14,226,482 beside their UKI,
within the 16 MiB they were counted by and above the 13,031,884 of
2026-12-24.

**Joined with the floor read first** (the amendment above, measured after
these runs): the two change two parts of the updater apart. Its floor, its
hardware and its raise are counted by the 21,307,392 bytes measured there
(26 MiB), and a slot written by the 12,339,045 bytes measured here (15 MiB)
beside the image's UKI; neither run reads the other's part, and the figure
each part is counted by is the one measured last of it.

## Amended 2027-01-01: the keyring counted by its parts

The keyring held more than its share of 132 MiB in four runs on three trees:
- 138,461,184 bytes on b9511ece0e5;
- 138,432,512 on 3ee34bd7e3f;
- 138,444,800 on lj-cut8-m 3dcc5e3a935;
- 138,432,512 on 695cd572984, a tree that had stayed within its share in two other runs.

Two runs of one tree were 135,168 bytes apart. In three runs of each of two trees the peak moved by 61,440 and 69,632 bytes, while the group's file pages stood still byte for byte (below, what the kernel can take back): the spread is not in them, and what it is in was not measured.

**How it was read.** The keyring logged its own `/proc/self` just before and just after OpenSSL's Argon2id (scratch, runs krkdf-695-1353 and krkdf-3ee-1353). After the vault opened, a root login read its group's `memory.stat` (runs kr-695-1317, kr-b95-1317 and kr-3ee-1325). Each was a QEMU start of `vault_opened::a_virtual_machine_opens_its_vault_from_its_hypervisor`.

**What the keyring holds** (kB, the two trees' runs):

| | 695cd572984 | 3ee34bd7e3f |
| --- | --- | --- |
| Before the derivation: RSS | 8,108 | 8,212 |
| Of it, file pages | 7,108 | 7,208 |
| Of it, anonymous | 1,000 | 1,004 |
| After the derivation: VmHWM | 139,900 | 139,872 |

- Of the file pages, its program was 1,364–1,456 kB, libcrypto 3,800–3,844, libc 1,476–1,508, libssl 324 and the TSS2 libraries 372.
- Of the anonymous memory, the heap was 152 kB. The rest is the libraries' private data.
- Beside the derivation's 128 MiB, the high-water mark leaves 8,800 to 8,828 kB.
- The derivation's lanes ran as OpenSSL's threads and were joined: the process had one thread before and after.
- The group's kernel memory once the vault is open was 561,152 to 565,248 bytes: slab, page tables and stacks.
- The group's `memory.peak` was 4.1 MiB above the derivation's memory, where the process's own pages came to 8.6 MiB. The rest was charged to other services first.

**What the kernel can take back.** At the readout, once the derivation's memory is given back, its group's file pages were clean, none dirty and none under writeback (`memory.stat`), and every one of them, mapped or not, was on the kernel's lists of pages to reclaim (the pages `/proc/kpagecgroup` charges to its group, by their flags in `/proc/kpageflags`: 1,925,120 bytes of file pages on those lists on 695cd572984 and 1,998,848 on 1c56c9074cb, as many as `memory.stat`'s file pages, one page of them shared memory, which only swap takes); `memory.stat` calls 16,384 to 20,480 bytes of the group unevictable. The kernel takes such pages back under pressure before it refuses one, its program's text among them, read again as it runs. What it cannot give back at the readout is its anonymous and shared memory and the kernel's for it, but the kernel's reclaimable slab. Whether any of its pages could be given back at the derivation's moment was not measured. Every acceptance run says both at its readout, part by part (`READ shares <machine>: part <part> holds <bytes> at the readout, ...: ... it cannot give back ..., ... the kernel can take back ...`).

**The count.** The keyring is now counted by the worst case of its parts, each as it is and without a quarter to spare. The table is `requirements::KEYRING_PARTS`:

| Part | Bytes | Source |
| --- | --- | --- |
| the key derivation's memory | 134,217,728 | `Cost::DEFAULT`, m=128 MiB |
| the key derivation's page tables | 262,144 | 8 bytes for each page of 4 KiB |
| the kernel stacks of its lanes' threads | 65,536 | 16 KiB (x86-64's `THREAD_SIZE`) for each of 4 lanes |
| every page it maps, each first touched by it | 9,039,872 | VmHWM 139,900 kB less the derivation's 131,072 kB, the most of the runs |
| the kernel's beside | 565,248 | the group's `memory.stat`, the most of the runs |
| **the keyring** | **144,150,528** | |

This counts every page it maps as if no other service had touched one first: it counts each in full, whichever service the kernel charges it to. A library update shows in the pages' row, and a cost changed in the formulas' rows.

**What it can give back, by tree.** What the kernel can take back of the keyring's group at the readout -- its `memory.current` less what it cannot give back: its file pages and its reclaimable slab -- follows the size of its program. Other units run the same program -- `atomos-keyring opened`, `kept` and `early` --, and a page is charged to the first that touches it; on the vaulted machine its group's mapped file pages were, in each of six runs, its program's mapped pages less 53,248 bytes, and it held 394 to 402 of its program's 423 pages mapped on 1c56c9074cb. This measurement's runs of 2026-12-24 read 1,236,432 bytes in each of three (pass1 to pass3, vaulted); the trees since, their programs built again (release profile, stripped; trees before 2026-12-31 no longer build on the build VMs), each read in the vaulted run of `vault_opened::a_virtual_machine_opens_its_vault_from_its_hypervisor`:

| Tree | Its program, built again | What the kernel can take back | The difference |
| --- | --- | --- | --- |
| 3bf724a9e80 | 1,522,280 | 1,837,504 | 315,224 |
| 0997f033626 | 1,588,176 | 1,915,920 | 327,744 |
| cd96701f4ba | 1,655,296 | 1,984,048 | 328,752 |
| 7b51f0c9407 | 1,701,280 | 2,018,320 | 317,040 |
| 695cd572984 | 1,701,456 | 2,017,408 to 2,018,320 | 315,952 to 316,864 |
| 1c56c9074cb | 1,732,592 | 2,090,304 to 2,091,216 | 357,712 to 358,624 |

- The runs of the first four trees: T6 (atomos-build22), C5 and C7f (atomos-build9) and C6f (atomos-build23) of 2026-12-31, kept with their logs. The image's own program is 3,216 and 3,160 bytes shorter than the one built again on 695cd572984 (1,698,240) and 1c56c9074cb (1,729,432).
- Its file pages were the same in every run of one tree: 1,925,120 bytes in each of three runs of 695cd572984 and 1,998,848 in each of three of 1c56c9074cb; what the kernel can take back moved within 912 bytes, its reclaimable slab. So the rise of 73,728 bytes from the one tree to the other is the same in each pair of runs: the image's program grew by 31,192 bytes, and what it read by `read` by 22,420 (`rchar` of its `/proc/<pid>/io`, 628,039 to 650,459). Together these are 53,612 bytes, or 57,344 in whole pages; the other 16,384 to 20,116 bytes of the rise were not named.
- Pages charged to it that nothing of it maps -- 368,640 to 397,312 bytes on 695cd572984, 405,504 to 438,272 on 1c56c9074cb -- stand in no part above, and `cachestat(2)` of the files it maps or may read named none of them.
- From this measurement's runs of 2026-12-24 to 1c56c9074cb its peak rose by 1,339,392 to 1,413,120 bytes (137,023,488 to 137,027,584; 138,366,976 to 138,436,608): what the kernel can take back by 853,872 to 854,784 bytes, what it cannot give back by 211,088 to 230,656 (2,085,424 to 2,093,616; 2,304,704 to 2,316,080), and the rest, 270,336 to 335,872 bytes, is what it held by the derivation's moment rather than after it (its peak less its `memory.current` at the readout: 133,697,536 to 133,701,632 bytes on 2026-12-24, 133,971,968 to 134,033,408 on 1c56c9074cb).
- How it was read: a probe of the test daemon, never committed, said the group's `memory.stat`, its process's `smaps` and `io`, the flags of every page charged to it and `cachestat(2)` of its files at that readout, three times on each of 695cd572984 and 1c56c9074cb (keyringshare, 2027-01-01).
