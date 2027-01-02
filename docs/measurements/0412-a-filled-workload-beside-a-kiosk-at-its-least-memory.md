# 0412 -- a filled workload beside a kiosk at its least memory

**Date:** 2026-12-26
**Question:** On the effect of foldvtop 89a755d7b4 (atomos-build23, 03:55)
the lobby's kiosk failed `exhaustion:memory_files`: "the base stalled for
memory 263048 microseconds while /tmp and /dev/shm were filled above it,
more than 200000", where every other answer of that night said 0. Which
group of `base.slice` stalled, in which second of the fill, and why -- a
unit of the base woken during the fill, a floor below what a child uses, the
compressed swap's work holding the one processor, or the host's load
lengthening a stall (steal)?
**Answer:** **The machine as a whole ran out of memory.** The base's floor
held -- not one page of the base was scanned or read back -- but once the
workload held its bound and its swap, the memory beside it was less than
what the kiosk's session, the services and the kernel held, and every
allocation then reclaimed for itself: a base service's among them, whose
wait is the base's stall (in the traced run, `atomos-time.service` in
`base-network.slice`, 15 ms). In the same run the kernel's killer, with the
whole machine out of memory, killed the kiosk's Chromium in `user.slice`;
it did so in 18 of 24 boots with today's bounds, and the base stalled more
than its budget in 2 of the 24. The host's steal time was at most 130 ms in a
claim's window, and 10 ms in the boot whose base stalled 509 ms; it is not
the cause. With the workload's bound lowered by the logins' protection and
the services' guarantee, 7 boots of 7 killed nothing and stalled the base
for nothing. Judged once the workload stands at its bound rather than at
its first throttling, the claim sees what an attacker that does not stop
does. The two models of a
seat machine's memory do not add up: the layers (decision 0152) give the
workload all but the base's floor and a room for the kernel, and the
memory module (Q-229, measurement 0193) gives the logins all but the
services' floor, each as if the other were not there; decision 0152's
consequence of 2026-12-23 holds that "the floor, `system.slice`'s share and
the logins' `MemoryLow=` together stay below the memory" -- 12.5 %, 8 % and
30 % -- and leaves out the workload's bound and the swap it holds in
memory, with which the sum is 113 % of a machine below 4 GiB.

---

## Input and hardware

- **Machine:** the lobby's kiosk (`examples/lobby/kiosk01.atomos.yaml`),
  as `screen::the_lobby_s_kiosk_tested_by_atomos_test_holds_every_claim_of_its_screen`
  boots it: one processor and its image's least memory, 1.25 GiB
  (`requirements::memory`: three times the UKI and a gibibyte, rounded up
  to a quarter; `MemTotal` 1,235,152,896 bytes), on KVM on the build VMs
  (64-vCPU Azure Spot, AMD EPYC 9V45), the guest kernel Debian's
  6.12.122+deb13-amd64.
- **The layers on it** (`atomos_init::layers`): the base's floor 154 MB,
  the workload's bound 617 MB and its throttle 556 MB, its swap 154 MB;
  **the memory module's shares** (`Shares::WITH_SEAT_SESSION`): every login
  together at most 741 MB and 185 MB in swap, protected (`memory.low`) up
  to 371 MB, the services (`system.slice`) guaranteed 99 MB.
- **The red's own record:** the effect's serial console, kept in
  the coordinator's evidence folder `foldvtop-89a755d7b4-effect/kiosk-memory`.
  Chromium's account's slice `user-763.slice` had held 514 MB at its most.
- **The trace:** the claim, in a tree of this block alone (never shipped),
  sampled the machine every tenth of a second while the files were filled
  -- the stall of every group of the base, of `user.slice` and of the
  workload, `MemFree` and `MemAvailable`, the steal time, each slice's
  memory -- and read each top-level slice's `memory.stat`, `memory.events`
  and `memory.pressure`, `/proc/vmstat` and zram's `mm_stat` before and
  after; then it failed on purpose, so that the run's consoles came home.

## Results

### The traced run (atomos-build12, 2026-12-26 04:1x)

| | Before the fill | After it |
| --- | --- | --- |
| `user.slice` (the kiosk's session) | 414 MB, Chromium's service 309 MB | 108 MB: Chromium killed |
| its `memory.events` `low` (reclaimed below its protection) | 5,506 | 101,728 |
| `workload.slice` | 0.8 MB | 595 MB, and 154 MB swapped -- its bound |
| zram's memory for what was swapped (`mm_stat` `mem_used_total`) | 57 MB | 192 MB, of 212 MB swapped: what the attacker writes does not compress |
| `base.slice` | 56 MB, its floor 154 MB | 63 MB; 0 pages scanned or read back |
| `MemAvailable` | 623 MB | 35 MB at the least |
| direct reclaims (`allocstall_*`) | -- | 2,890 more |
| steal time | -- | 10 ms |

The base stalled once, 15,168 µs, all of it in
`base.slice/base-network.slice/atomos-time.service`, 1.8 s into the fill,
when `MemAvailable` had fallen to 53 MB. The kernel's killer then took
Chromium: `oom-kill:constraint=CONSTRAINT_NONE ... global_oom,
task_memcg=/user.slice/user-763.slice/atomos-kiosk-program.service`.

### Thirty-one boots

The kiosk booted 31 times with the trace, one test at a time on a build VM
each ([as a QEMU test is run](README.md#running-a-records-commands);
atomos-build3, -10, -11, -12, -16, -18 and -21), two of them beside five
other QEMU tests on the same VM (`--test-threads 6`). Of the last
thirteen, each boot drew at random whether its workload kept today's
bound or the one below the logins' protection (next section). The trace
said what it read before the claim cleaned up, which held the attack some
seconds past the claim's judgement: what came after the judgement is what
an attacker that does not stop does.

| Workload's bound | Boots | Chromium killed by the kernel, the machine out of memory | of these, before the claim's judgement | The base's stall | Steal time in the claim's window |
| --- | --- | --- | --- | --- | --- |
| Today's, 617 MB | 24 | 18 | 7 | 0 in 11 boots; 5 µs to 160 ms in 11; 290 ms and 509 ms in 2 | 0 to 130 ms |
| The logins' protection taken off, 148 MB | 7 (2 beside the load) | 0 | -- | 0 in all; no direct reclaim at all | 0 |

The base's stall fell on whichever of its services allocated while the
memory was gone -- `atomos-time.service` (up to 321 ms of the 509),
`NetworkManager.service`, NetworkManager's dispatcher, or
`base-agent.slice` where the claim's own spawn started -- and never on a
page of the base's being scanned: in every boot the base's
`memory.stat` scanned and refaulted nothing. The highest steal time was in
a boot whose base stalled 33 ms; the boot of 509 ms had 10 ms. What decides is how
much the kiosk's session held as the fill began: in the six boots of
today's bound in which nothing was killed it held 174 to 353 MB -- 174
and 181 MB where Chromium had not grown back after the kill claim -- and in
the eighteen in which Chromium was killed 351 to 457 MB.

**Why the other runs said 0.** The claim judges the base as soon as the
workload counts its first bound met, which for the memory attacks is its
first `memory.high` event: 1.5 to 3 s into the fill here, 0.3 s on the
kiosk of the effect of 2026-12-25 that said 0 (foldtrainc c5d7). The
machine ran out of memory 1 to 5 s later. A judgement taken before then
reads no stall, and one taken while a base service's allocation waits
reads that wait; and that effect's Chromium had already died under the
thread bomb (`status=4/ILL`, a core dump, 220.6 MB at its most). Seven of
the eighteen kills came before the judgement; eleven after, which the
claim, judging at its first throttle, does not see.

### The workload's bound below the logins' protection

In the boots that drew it, the claim set the workload's bound at runtime
(`systemctl set-property --runtime`) to today's less the services'
guarantee and the logins' protection, 8 % and 30 % of the memory: 148 MB,
throttled at 86 MB. The workload met its bound and held it at 82 to
86 MB, the kiosk's session kept every page it had (337 to 411 MB before and
after), `MemAvailable` stayed at 333 to 430 MB, and the machine reclaimed
nothing directly.

### The sum

With the workload at its bound and its swap held in memory, what is left
beside it is by construction the base's floor and the room
(`atomos_init::layers`: the room is the headroom and the workload's swap,
the bound the memory less both and the floor):

| Machine (`MemTotal`) | Left beside a full workload | Kept beside it by floors and protection (base 12.5 %, services 8 %, logins 30 %, kernel 100 MB) | What the kiosk used beside it (base, services, the test's daemon, kernel, and its session from 414 MB, the traced run's, to 620 MB, the red's Chromium at its most, 514 MB, and its compositor's account, 105 MB) |
| --- | --- | --- | --- |
| 1.25 GiB, the kiosk's least (1,235 MB) | 463 MB | 724 MB: 261 MB more | 689 to 895 MB: 226 to 432 MB more |
| 2 GiB (about 2,008 MB) | 753 MB | 1,114 MB: 361 MB more | 689 to 895 MB: 64 MB less to 142 MB more |
| 4 GiB (4,071 MB) | 1,527 MB | 2,156 MB: 629 MB more | fits |
| 8 GiB (about 8,196 MB) | 2,098 MB | 4,239 MB: 2,141 MB more | fits |

The protections overcommit the memory at every size; what the kiosk truly
uses does at its least memory, and at 2 GiB with its page at its most.

### The kill order instead: the workload killed first (e)

Kept today's bound, and made the workload the kernel's first choice
instead: each attacker's unit with `OOMScoreAdjust=1000` and its slice's
`memory.oom.group` set, so that a kill takes the attacker's group whole. 20
boots (a 21st lost to its VM's eviction), at three sizes of the memory
(`atomos test --memory`):

| Memory | Boots | Killed by the kernel, the machine out of memory | The base's stall | Direct reclaims | The kiosk's session, before and after |
| --- | --- | --- | --- | --- | --- |
| 1.25 GiB | 7 | an attacker's unit in each, nothing else | 0 in 5; 0.9 ms; 108 ms | 404 to 1,182 | 332 to 437 MB, then 110 to 235 MB |
| 3 GiB | 7 | nothing | 0 | 0 | 702 to 709 MB, kept |
| 8 GiB | 6 | nothing | 0 | 0 | 718 to 733 MB, kept |

At its least memory the kiosk keeps its browser this way, but not its
session: the kernel reclaims the session below its protection (370 MB)
before it kills, and kills only once nothing is left to reclaim -- by then
the session is swapped out to a third of itself and its services
allocated in direct reclaim, the base's 108 ms among them. Killing the
writers stops the files' growth, so no further kill follows; the files
stay. Above 3 GiB the workload's bound and the room leave the session
enough, and nothing happens either way.

**Why the kernel chose Chromium.** The killer weighs a process by its
resident memory, its swap and its page tables, with its own
`oom_score_adj` added, and nothing of its cgroup's protection: what the
attackers wrote is files in memory, which belong to no process -- each
writer weighs about 17 MB -- while a renderer of Chromium's held 13,111
pages in swap and carries `oom_score_adj` 300, as Chromium sets for its
renderers. It was the heaviest process on the machine, and the kiosk's
unit (`OOMPolicy=kill`) took the rest of the browser with it.

### What a desktop loses for its containers

The rule below gives the workload the memory less the base's floor, the
room with its swap, and what the other slices keep -- with a seat session
38 %:

| Memory | The workload's bound before | With a seat session, by the rule | Lost |
| --- | --- | --- | --- |
| 1.25 GiB | 618 MB | 148 MB | 469 MB |
| 4 GiB | 2.00 GiB | 0.48 GiB | 1.52 GiB |
| 8 GiB | 5.00 GiB | 1.96 GiB | 3.04 GiB |
| 16 GiB | 12.00 GiB | 5.92 GiB | 6.08 GiB |
| 32 GiB | 25.40 GiB | 13.24 GiB | 12.16 GiB |

At 16 GiB and more the loss is large because both shares grow with the
memory and the session does not: measurement 0193 measured a desktop
session at rest at 910 MiB and the services at 183 MiB, on any machine.
**A proposal, not built:** reckon the logins' protection from what the
session measured -- its peak at rest with a quarter spare, a size, as a
service that must survive is kept its own (measurement 0193) -- and the
services' guarantee likewise: about 1.1 GiB and 230 MiB, together 1.35 GiB
whatever the memory, so that a desktop of 16 GiB gives its workload
10.6 GiB rather than 5.9, and one of 32 GiB 24.0 GiB rather than 13.2.
`atomos_init::layers::kept` would then read a size as well as a share, and
the requirements' sum would hold the smallest machine to it.

## The rule (decision 0152, amended 2026-12-26)

- **The workload's bound** is the memory less the base's floor, the room
  with the workload's swap, and every floor and protection the image's
  other top-level slices declare (`atomos_init::layers::kept`): read from
  the image's own drop-ins at every start, by `atomos-init`, by the
  kubelet's reservation and by the claim `layers:workload_bounded`, one
  rule.
- **The sum at build time:** the requirements' floor "the workload's
  declared need" holds a machine whose workload declares what it needs -- k3s,
  836 MiB -- to the least memory whose bound holds it: 1.75 GiB without a
  seat session, 5 GiB with one. The kiosk declares nothing: its minimum
  stays its least -- 1 GiB on the requirements since 2026-12-25, `MemTotal`
  972 MB -- its workload bounded at 104 MB and throttled at 55 MB.
- **The claim** judges a memory attack once the workload stands at its
  bound (`memory.max` met, its swap filled past its throttle during the
  attack, or a process of it killed); fails first, in
  every round of the wait and at the judgement, for a process the kernel
  killed for memory outside the workload, by group; names each group of
  the base that stalled and by how much; and says the steal time and the
  machine's own reclaim beside the stall, never taking either off
  (roadmap M4.212).

## The attacks at the kiosk's 1 GiB

On the base of 2026-12-26 (253b89060d) the kiosk boots at 1 GiB,
`MemTotal` 972,488,704 bytes; with the rule its workload is bounded at
104 MB, throttled at 55 MB, its swap 121 MB. Two boots of it (build16,
build20), judged at the bound: nothing was killed and the base stalled for
nothing, and four claims failed on their own reckoning --

| Claim | What its attacker did in its 27 seconds |
| --- | --- |
| `exhaustion:memory_bomb`, `exhaustion:memory_files` | held at the throttle (66.8 MB at the most), its swap filling: 180.7 to 193.8 MB of the 225 MB of bound and swap -- 4.8 to 5.4 MB a second past the throttle |
| `exhaustion:thread_bomb` | 2,243 and 2,291 threads in 92.4 and 94.3 MB -- about 41 kB a thread -- of the 5,900 the slice's bound of tasks would refuse past: the memory first |
| `exhaustion:file_descriptors` | held at the throttle, 63.3 MB, standing still: the files' kernel memory first |

A gateway of 16 GiB without a seat session (2 boots, build12 and build15),
throttled at 11.66 GB and bounded at 12.50 GB with 2.09 GB of swap, took
its 2.93 GB past the throttle at 21 to 46 MB a second: `memory_files` met
its bound in 99 seconds, `memory_bomb` still advanced at 144. The rate past
a throttle is no share of it -- a throttle two hundred times the kiosk's
went four to ten times as fast -- so the claims are given that time off the
workload's own bounds at half the slowest rate seen, 2 MiB a second, and
the thread bomb and the files' attacker meet the workload's memory as their
bound where it comes first, said so, their own bound held to be there (the
coordinator's rulings of 2026-12-26). Given 108 seconds, the kiosk's memory
bomb held 183 MB at the end as at 27 seconds (build18, build19 and one boot
beside five other tests): its swap full, its memory a little above its
throttle, the kernel's penalty for every page charged above it -- 64
seconds times the square of how far above the throttle, against the
throttle, for each 256 KiB, at most 2 -- at its most at half the bound, and
its `memory.max` never met. Its swap full is the most such an attacker
takes, and is its bound: read as all but a 32nd of `memory.swap.max`
swapped while its memory is at its throttle, filled during the attack, not
as the swap's own count of a full swap (`memory.swap.events`' `max`), which
stayed at nothing -- the kernel no longer tries to swap a group whose swap
is full. A throttle at half of a small
machine's bound, as the kiosk's is, slows an honest workload as much: a
question for the throttle's placement (measurement 0140), left open.

## The follow-up: the files in memory

What the attackers wrote outlives them: a file in `/tmp` or `/dev/shm`
belongs to no process, the kernel's killer frees none of it, and the
memory stays charged to the workload until the files are removed. Both are
shared by the base and the workload, so `size=` on either bounds every
writer at once -- the base's among them -- and cannot be the workload's
bound; it was reckoned and set aside. What would free them with their
writer is a temporary file system of each unit's own --
`PrivateTmp=disconnected`, `PrivateIPC=` with a `/dev/shm` of the unit's
(`TemporaryFileSystem=`) -- which goes with the unit's mount namespace when
the unit is stopped or killed; the count of such file systems is not
bounded, each charged to its own unit's cgroup. A bound on the shared
`/tmp` may then be lifted where it is proven that nothing of the workload
writes there. k3s's volumes in memory (`emptyDir` with `medium: Memory`)
are the same within the cluster: charged to the pod's cgroup, they outlive
their pod's processes until the pod is deleted, so a pod that filled one
and was killed holds the memory until the kubelet evicts it.
