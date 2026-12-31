# 0152 -- Every machine's services stand in layers, and the base never starves for what runs above it

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-20: the layer isolation as
researched -- the base's floor of memory and the workload's throttle, derived
per machine, the same rule on every machine, and the kill test on every image
-- with the most protection on every other resource that a measurement shows
helps, by the owner's voice (~23:24); no rule for a router or any other role
(~24:12); exhaustion attacks a part of the risk analysis and the penetration
tests, for all of atomos (~23:30). The slices' names, the floor's and the
room's shares, the placement (by name until the amendment below), the claims' budgets and the catalogue's
first rows the builder's, within it · **Amended 2026-12-23** (block
layersintake2, archreview-r9 A-1 and r10 R10-5): §2 -- a unit's layer is a
typed field of the unit builder, said where the unit is written, not a table
of names; §5 -- one rule sizes every slice's memory, this decision's and
Q-229's (measurement 0193) together; §7 -- NetworkManager's drop-in that
ordered it after the keyring, the form the upward edge took once the unit
builder wrote it, is gone with the edge · **Amended 2026-12-26** (block
memorystall, measurement 0412, the coordinator's rulings of that day): §5 --
the workload's bound leaves room for every floor and protection the image's
other slices keep, read from the image's own drop-ins, and the build's
requirements hold a workload that declares what it needs to the least
memory whose bound holds it; the attack round -- a memory attack judged once
the workload stands at its bound, a kill outside the workload its first
failure · **Amended 2026-12-26** (block breakwaits, measurement 0432, the
coordinator's ruling of that day): §4 -- the workload's tasks a number of
the machine's, as many processes as half of its throttle holds, and the
kernel's `pid_max` set on its command line, and the build refusing a
workload whose units' declared ceilings of tasks do not fit it at the
image's least memory; the attack round -- an attack
whose units outlive their kill fails by their names, and the attacks after
it are not judged, never a pass · **Amended 2026-12-26** (block
vaultdegraded, Q-499, the coordinator's ruling of 2026-12-26): §7 -- a
vault that does not open fails the vault's gate, `atomos-vault-opened.service`,
not the keyring's unit, and a change of the machine's measured Secure Boot
state fails nothing · **Amended 2026-12-27** (block foldtraind,
QA's effect of a474931de2, the coordinator's ruling of 08:15): the attack
round -- one way freezes and thaws a unit for every claim, and every freeze
is thawed whichever step failed · **Amended 2026-12-27** (block
swapaccounted, [measurement
0458](../measurements/0458-what-a-machine-holds-of-its-own-beside-its-workload.md),
the coordinator's rulings of that day): §4, §5 -- the workload's bound
leaves the greater of the floor, the room and the other slices' share
and what the machine holds of its own as measured, beside its swap
whole; every image held to a least memory where that leaves a bound and
a throttle a unit starts under; the claim `layers:workload_unpressed`,
judging the workload's kills for its memory alone; the kernel's order of
the killed, the workload's first and the base's last
(`OOMScoreAdjust=`), and the claim `layers:killed_in_order` · **Amended
2026-12-28** (block stormqueues, measurement 0491): §3 -- the service
manager's scope, `init.scope`, at the base's share of a busy processor;
§6 -- neither `system.slice` at it nor `PrivatePIDs=`; §8 --
`layers:manager_share` ·
**Amended 2026-12-28** (block podtasks,
measurement 0488, the coordinator's brief of 2026-12-26): §4 -- on a member
of a site's cluster the workload's tasks are divided as its memory is: the
kubelet keeps an eighth of the bound for k3s from the pods, bounds each pod
at a quarter of what is left and runs no more pods than k3s's eighth
carries (fix round 1, the coordinator's rulings of that day); a pod
refused at its bound is said by name ·
**Amended 2026-12-29** (block forkbombbase,
measurement 0520, the coordinator's ruling (B) on its review): the
attack round -- on a virtual machine, the base's start and the
attacker's stillness are given their twenty seconds in the time the
machine ran, a standstill its host made taken off and said; on a
machine's own hardware the clock counts · **Amended 2026-12-29** (block
hosttaken, roadmap M0.649, and the coordinator's rulings of 2026-12-30
on its review): the attack round -- what the host took is said by the
test daemon, first in every answer that did not pass; whether a machine
is a virtual one is the daemon's one judgement, handed to the claims,
which note a standstill in its words ·
**Amended 2026-12-28** (block haltseen, roadmap M22.726, the coordinator's
ruling of 2026-12-28, and its ruling (b') of 2026-12-29): §2 -- the unit a
shutdown waits for, `atomos-consoles-halted.service`, in systemd's own
`system.slice`, whose stop no shutdown queues · **Amended 2026-12-30**
(block unitwalls2, roadmap M4.9, the coordinator's ruling of 2026-12-30 14:45): §2 -- with it the
loader of its enforced `AppArmor` profile, which it requires ·
**Amended 2026-12-30** (block oneprofileloader, the coordinator's ruling of
2026-12-30 on simpler-r31 E2 and his note of 21:5x on its review, finding
3): §2 -- the one loader of the enforced AppArmor profiles,
`atomos-apparmor-profiles.service`, is placed by this block in the clock's
layer (`base.slice`), early: the enforced units of the storage and trust
layers start after it, and one unit cannot stand in each of their layers
as the loaders of one profile each did, so it stands in the lowest, below
both; the placement is interim: the coordinator's addendum of
2026-12-30 14:45 (the loader is never stopped ahead of a start a halt has
queued) is unitwalls2's, and whichever of the two blocks is laid second
makes the loader awaited at the halt (`AtShutdown::Awaited`, in
`system.slice`, without `Conflicts=shutdown.target`) and adds the halting
claim ·
**Amended 2026-12-31** (block podtasks, its run on the smallest member):
§4 -- the pods' group holds no more tasks than half of the memory the
kubelet leaves the pods holds of a fork bomb's processes, the rest kept
beside k3s's own · **Amended 2026-12-31** (oneprofileloader's halt, laid
with unitwalls2, the second of the two, by train foldtrainb39; the
coordinator's ruling of 2026-12-30 14:45 and his note of 21:5x): §2 --
the one loader takes the place of the loader of
`atomos-consoles-halted.service`'s profile and is waited for by a
shutdown (`AtShutdown::Awaited`) on every machine that enforces a
profile: in systemd's own `system.slice`, beside no layer and without
`Conflicts=shutdown.target`, so that a halt never stops it ahead of the
consoles' unit's start it has queued; weighed to the kernel's killer as
the clock's layer, which ends the interim placement above; the halting
desktop's QEMU claims hold that it finishes before the consoles' unit ·
**Amended 2026-12-31** (block workloadweight, [measurement
0500](../measurements/0500-a-group-of-its-own-for-each-workload-unit.md),
the coordinator's ruling of 2026-12-29 on roadmap M4.271, (A)): §2 --
every unit placed in the workload says, beside its slice, a share of the
processors of its own, systemd's default, so that each is weighed in a
group of its own; §3 -- why; §8 -- `layers:workload_units_weighed` ·
**Amended 2026-12-31** (block
keyringend, roadmap M7.34, the coordinator's ruling on speed-r15 D-1 (a) of
that day): §7 -- the keyring's end after its start said, critical, by the
unit its own starts as it fails, and nothing else started or done; the SSH
host key agent's key kept across its own restarts in its unit's store ·
**Amended 2026-12-30** (block unsealeddegraded, citing Q-499 as the
coordinator's decisions-r3 R3-3 reads it, with attack-r20-1 and -2 and the
ruling R28-9 point 1): §7 and its Consequences -- the early key fails as
the vault's gate does and never halts, for any cause; of what keeps its
state on a dataset a key opens, Kea and the threat feeds' fetcher run on in
memory for that start and everything else is skipped where its dataset is
not mounted (the coordinator's ruling of 2026-12-30 22:13); the boot's
security barrier still halts ·
**Amended 2026-12-30** (block slicesizing, archreview-r43 R43-4 and
r64 R64-11, after the block layersgenerator): §5 -- the floor and the
workload's bounds are laid by a systemd generator of atomos's own,
`atomos-layers-generator`, at every start and every reload, not by PID 1,
which keeps no part of them; their arithmetic is written once, in the
leaf on nothing of the workspace, `atomos-layer-memory`, with the readers
of what the other slices keep and what the machine holds of its own,
which the generator, the build's requirements, the kubelet's reservation and the
claims' constants read; bounds it cannot lay are said at the kernel's error
level and the generator fails, which systemd says; §8 --
`layers:laid_at_every_reload` ·
**Amends:** [0031](0031-the-vault-opened-at-boot.md)'s halt (the part of
roadmap M7.34 and Q-499 that replaced it: on every machine, not only one that
serves networks), [0067](0067-atomos-writes-its-own-updates.md)'s trial for
the keyring (its failure starts the fallback rather than stopping the
machine) · **Amended by:** the owner's decision D-20261226-1715 (2026-12-26
17:15: no text login on any console, so §7 orders the keyring before no
login prompt);
[0464](0464-when-memory-runs-out-the-system-and-running-work-are-kept.md)
(2026-12-31: §4's band-wide `MemoryHigh=` goes, the services above their
declared need held instead, item 7; §5's session parts at `-999` and the
kernel's order by state inside a band, item 6; both laid with the memory
steward's hold, never before it) · **Paragraphs:** §7, §12 · roadmap
M4.85, M4.86, M4.87, M4.88, M4.89, M7.34, M5.120 ·
[layers](../modules/layers.md),
[the catalogue](../boot/exhaustion-attacks.md),
[measurement 0140](../measurements/0140-what-protects-the-base.md)

## Context

A machine provides things at different heights: its clock and its storage,
its network -- routing, the firewall, DHCP, DNS, the clock it serves -- its
keys, the agent that looks after it, and above all of them its workload:
the operator's services, a kiosk, and k3s, databases and the Management
Plane as they come. The owner's principle of 2026-12-20 (F11 generalised,
R-101): what a machine provides at a lower layer never depends on what runs
above it, on every machine alike -- a router may host the plane, and its
routing never notices the plane fail.

The research of the dependency model (§4) found that nothing on `develop`
kept to it:

- no unit had a slice of its own or any protection: the operator's services
  and a kiosk ran in `system.slice` beside Kea and Unbound, without a
  ceiling;
- **the network waited for the vault**: `atomos-keyring.service` was ordered
  `Before=NetworkManager.service network-pre.target`, with
  `TimeoutStartSec=infinity` for a person at the console and
  `FailureAction=halt` -- a machine whose vault did not open stopped routing,
  and one whose passphrase nobody typed had no network;
- no test killed the upper layer to see the lower one serve.

Measured on a build VM (the research's `cgroup-isolation.md`): a workload
pushing a machine past its memory made a DNS server in the base lose 5--13
thousand queries a minute; a floor of memory for the base and a throttle for
the workload made the same attack invisible. CPU weights, `Nice=` and a
real-time policy changed nothing for it -- a DNS server that waits on
memory, not on a processor; a base service busy on the processors kept a
third of its pace beside a busy workload at equal shares and all of it at
1000 to 100 (measurement 0140).

## Decision

1. **Six layers, each a slice.** Clock (`base.slice`), storage
   (`base-storage.slice`), network (`base-network.slice`), trust
   (`base-trust.slice`), agent (`base-agent.slice`) and workload
   (`workload.slice`). A dash in a slice's name is a step down systemd's tree,
   so every base layer's slice is a child of `base.slice`, and what protects
   the base is said once, on it. The layers are the research's, folded to the
   slices that differ in what they are given: its sub-layers (boot trust
   below storage, keyed datasets above the vault) are an order of starting,
   which the units say, not a difference of protection.
2. **A unit is placed where it is written, by a typed layer**
   (`atomos_config::layers::Layer`): the unit builder's `Service` carries its
   layer and says `Slice=` its layer's slice, a package's daemon the unit
   module confines names its layer in the same description (`Daemon`), and a
   package's service run as shipped is placed by the one drop-in that says
   nothing but its place (`systemd::place`). There is no other way to name a
   slice. *(Amended 2026-12-31, measurement 0500.)* In the workload a unit's
   place is its slice and a processor's weight of systemd's default,
   `CPUWeight=100`, so that each unit there is a group of its own; both are
   said by one function of the layer (`Layer::placement`), which the unit
   builder's `Service`, the confined `Daemon` and `systemd::place` write
   through one writer (`systemd::placed`, and `systemd::placed_within` where a
   template's instances held together run in a slice of their own below the
   layer's), and which the layers' and the attacks' claims give every unit
   they start in the workload. A base unit says no weight: the base's slices
   share as systemd's default does, and so does a unit a shutdown waits for,
   below no layer in systemd's own `system.slice`. **A unit nobody declared is
   in the workload**: protection is a privilege, and a privilege is declared,
   as a capability is -- an operator's service is above the base by default. A
   test holds every service of every golden case to the layer this decision
   assigns it (the table in `crates/atomos-modules/tests/layers.rs`, its
   oracle written from this paragraph and the layers' list in §1), so that a
   unit of atomos's left undeclared is seen, rather than placed below the
   floor it serves.
   *(Amended 2026-12-23: first written as a table of names in
   `atomos_config::layers` that the renderer looked a unit's name up in --
   a second statement of what the unit's own description now says, and one
   a renamed unit fell out of silently.)* *(Amended 2026-12-28: one unit
   stands below no layer, in systemd's own `system.slice`, which systemd
   never stops: `atomos-consoles-halted.service`, which a shutdown waits
   for (`systemd::AtShutdown::Awaited`; decision 0269 point 3 as amended
   that day), the unit a unit whose failure halts the machine starts as it
   fails -- the consoles' unit of every other failure,
   `atomos-consoles.service`, stays in its layer and ends at a shutdown
   (the coordinator's ruling (b') of 2026-12-29). Every layer's slice conflicts with `shutdown.target` and a unit
   requires its slice (systemd 257, `src/core/slice.c` and
   `src/core/unit.c`), so that the halt's stop of the workload's slice
   cancelled the start of the consoles the halt was to wait for -- seen in
   the first QEMU run of roadmap M22.726. The builder says it from the
   unit's description, refuses `Awaited` for any unit but that one, and
   the test's oracle names the unit. Not the owner's: the coordinator's
   ruling of 2026-12-28.)* *(Amended 2026-12-30, block unitwalls2: with it
   the loader of its `AppArmor` profile, enforced,
   `atomos-profile@atomos-consoles-halted.service`, which the unit
   requires -- a stop of the loader a shutdown queued would stop the unit
   with it; a profile's loader is ended or waited for as the service it
   loads for is (roadmap M4.9). The builder refuses `Awaited` for any other
   unit, and the oracle names both. Confirmed by the coordinator's ruling of 2026-12-30 14:45 on the
   block's review, which also waived its rule of 11:45 -- no further name
   in `ENFORCED` before one loader serves every enforced profile -- for
   this one unit: its loader never runs at a start, and that rule is about
   the start's cost.)* *(Amended 2026-12-31, oneprofileloader's halt: the
   one loader of every enforced profile, `atomos-apparmor-profiles.service`,
   takes that loader's place, and is waited for in the same way on every
   machine that enforces a profile -- in `system.slice`, without
   `Conflicts=shutdown.target` -- since the consoles' unit wants it and
   starts after it; weighed to the kernel's killer as the clock's layer.
   The builder refuses `Awaited` for any unit but the two, and the oracle
   names both. The coordinator's ruling of 2026-12-30 14:45, its addendum:
   the one loader is never stopped ahead of a start a halt has queued, and
   a halting QEMU claim holds it.)*
3. **The base keeps a floor of memory** (`MemoryMin=`): an eighth of the
   memory, at least 128 MiB, at most 1 GiB, never more than a quarter. Not
   `MemoryLow=`, which held only while the swap had room, and the workload
   filled it wherever its swap was not bounded. A floor the base does not
   use is not taken from anybody: the kernel protects only what the base
   holds, up to it. And it is ahead of the workload on a busy processor,
   `CPUWeight=` 1000 to 100; so is the service manager, PID 1, whose scope
   `init.scope` takes the base's share by a drop-in: every unit's start,
   the base's own among them, goes through it, and a fork bomb above leaves
   it every orphan to reap. *(Amended 2026-12-28, measurement 0491: at
   systemd's default, beside the workload, PID 1 waited a median 5.9 s of
   each minute's storm for a processor, at the base's share 1.6 s, on the
   built image too. The base's starts followed less firmly: past 2 s 19 of
   228 became 15 of 348 (p = 0.04), past 5 s 4 became 1 (p = 0.08), each
   guest's first storm left out; the built image had 6 of 335 past 5 s,
   and 2 storms of 36 failed whole in the test console's lock. The base
   itself ran as much. `system.slice` stays at the default (§6).)*
   *(Amended 2026-12-31, measurement 0500.)* Inside the workload every
   unit has an equal share in a group of its own, from its executor's first
   instruction (PID 1 spawns it into its group by `CLONE_INTO_CGROUP`): one
   unit's tasks no longer take another's turn, and a unit's start is not
   queued behind a storm's tasks. A weight on any loaded unit of the slice
   has systemd enable the processor's controller in the slice's
   `cgroup.subtree_control`; without one the controller was off, every
   workload task was scheduled in the slice's one group, and the console's
   lock was held by a workload unit's executor, runnable and unrun among
   the bomb's twenty thousand tasks (measurement 0484). Weighed, 338 of 339
   asks held and no workload task was read in a terminal's code; the bomb
   meets its bound later, the base waits no more. A cluster's member had
   the controller on already, k3s's unit delegating it (decision 0148); its
   delegated group's children stay the kubelet's to weigh, below k3s's one
   share. What it does not end: a lock held by a storm's own task, which
   shares its unit's group -- the shared libraries' `i_mmap_rwsem` a fork, an
   mmap and an exit take (breakwaits; roadmap M4.222) -- and M4.266.
4. **The workload is bounded, throttled, its swap bounded and its tasks
   counted**: `MemoryMax=` the memory less the floor and the room kept (a
   twentieth, at least a gibibyte or a quarter of the memory, whichever is
   less) and what the image's other slices keep (§5 as amended 2026-12-26),
   or what the machine holds of its own where that is more (§5 as amended
   2026-12-27), and less the workload's swap whole -- a workload
   choosing what does not compress makes the compressed swap hold all of
   it in the memory, so the bound leaves it at its size, not at the third
   the measurement's data compressed to; `MemoryHigh=` a twentieth of the memory below it, the
   protection that decided every measured cell; `MemorySwapMax=` an eighth of
   the memory, a quarter of the compressed swap an image keeps in half of it
   -- the kernel charges no slice for what that holds, and unbounded the
   workload filled it every time; `TasksMax=` *(amended 2026-12-26, first
   80 % of the kernel's tasks)* as many processes as half of `MemoryHigh=`
   holds, each at 280 KiB, what one process of a fork bomb was measured to
   hold, and one at the least, as systemd reads 0 as no bound
   ([measurement 0432](../measurements/0432-the-cost-of-a-process-and-the-workload-s-task-bound.md)).
   At 80 % -- 101,752 tasks on 16 GiB, as systemd made the slice again --
   a fork bomb's processes sat above the throttle, did not die for minutes
   once killed, and PID 1, ending them one at a time with a line on the
   console each, let the watchdog reset the machine; half the throttle
   leaves the other half for what runs beside the bomb. Tighter on every
   machine: 20,971 on 16 GiB, 163 on a 1.25 GiB machine with a seat (7,146
   before). The shares systemd keeps -- every unit's `DefaultTasksMax=`
   15 %, a person's slice's 33 % -- are of one figure from the start:
   every image's kernel command line sets `sysctl.kernel.pid_max=4194304`,
   which the kernel applies before its first program, where systemd's own
   `50-pid-max.conf` raised it only after systemd had made its first
   groups, so that on 16 GiB a unit started early held 4,915 tasks against
   a later one's 19,078. The claim `layers:tasks_from_the_start` holds
   what lasts the whole boot -- the word on the command line, the
   kernel's silence about it, its present value, and systemd's file
   setting the same -- since the kernel applies the word before PID 1 and
   systemd works every share out anew from it at each group it makes;
   no unit's own bound is its witness, which any claim that starts the
   unit again takes away (A's effect of 2026-12-26: the journal started
   again failed it in every later round). It does not prove that an
   early unit really had the bound: no round reads a group early enough.
   The test daemon reads the journal's bound as it starts, before any
   reload, and a QEMU test of 8 GiB holds it at the default (roadmap
   M4.231). The build holds the workload's own units to the
   bound at the image's least memory: the ceilings they declare --
   `TasksMax=`, times what a socket of a template accepts at once or the
   instances the image starts -- summed must fit, or the build is
   refused, naming each unit and the memory at which they fit
   (`workload-tasks-beyond-its-bound`; the coordinator's ruling of
   2026-12-26: the rule is that the sum fits). A unit that declares no
   ceiling -- an operator's service, k3s -- is never counted or refused,
   and shares what is left. *(Amended 2026-12-28, block podtasks.)* **On a member
   of a site's cluster the tasks are divided as the memory is.** k3s and
   every pod share the workload's slice and its bound, and k3s sets no
   bound of its own; without one, a pod could take every task of the
   others and of k3s, whose Go runtime ends where it cannot start a
   thread. So `atomos-node cluster-join` gives the kubelet at every start,
   from the same `atomos_init::layers::of`: `system-reserved`'s `pid` the
   kernel's tasks, as the kubelet counts its capacity, less the workload's
   bound; `kube-reserved`'s `pid` an eighth of the bound, one at the
   least, as k3s's own -- a share, not a count, as what k3s holds grows
   with the pods it runs, a shim of containerd's for each in k3s's own
   group, and the pods a machine runs with its memory
   ([measurement 0488](../measurements/0488-k3s-s-own-tasks-and-a-pod-held-to-its-bound.md));
   so that the pods' group holds the workload's bound less k3s's own, and
   no more than half of the memory the kubelet leaves the pods holds of a
   fork bomb's processes, the rest kept beside k3s's own in
   `kube-reserved`'s `pid` -- on the smallest member k3s's own memory leaves
   the pods so little that a bomb filling the bound would meet the
   kernel's killer first (amended 2026-12-31, block podtasks; on that
   member, as `pods_bombed` read it, the pods' group's memory is
   205,357,056 bytes and holds 358 tasks, a pod 89) --; and
   `pod-max-pids` a quarter of that, one at the least: two pods at their
   bounds at once leave the others half of it. *The tightest margin is an
   estimate, named as one, until a member's margin is measured with a
   database cluster on it (roadmap M5.292):* a database's pod -- PostgreSQL with 100
   connections, about 150 tasks (the coordinator's estimate of
   2026-12-28) -- is more than the smallest member's pod bound of 89, a
   margin below one, and the 200 MiB its pods are given hold neither its
   tasks nor its memory (a database cluster's recommended memory); the
   operators and the ingress are not estimated. So `atomos validate` says
   for each member from what size it holds what stands on it, and from
   what size twice (M5.288), and the member's recommended memory follows
   it (M5.289). As k3s's own grows with the
   pods it runs, 27 tasks alone and 13 more for each at their peaks
   (measurement 0488, with either of the kubelet's drivers of groups),
   `max-pods` is as many pods as k3s's eighth carries beside its 27, and the kubelet's own 110 at the most, from the same
   function: a voter is never lost to its own pods. A pod refused at its
   bound is said by name the first time the watch finds it refused -- its namespace and its name, from the
   names of its containers' logs the kubelet writes -- in the journal (`pod-tasks-bounded`)
   by `atomos-node cluster-tasks`, which watches the pods' groups from the
   agent's layer of the base, and judged by the runtime catalogue's entry
   `pod-tasks-at-bound`, for `atomos status` once it reads a member. The claim `k3s:pods_tasks` asks
   the running kubelet. The bound half the room above
   the throttle, as first set, let a workload holding the kernel's memory in
   sockets run the whole machine out of memory in two runs of three.

   *Amended 2026-12-31* by [decision
   0464](0464-when-memory-runs-out-the-system-and-running-work-are-kept.md)
   item 7: the band-wide `MemoryHigh=`, which holds every service at once,
   goes; the services above their declared need are held instead, the
   largest overshoot first, laid with the memory steward's hold and never
   before it. `TasksMax=` keeps its present figure: as many processes as
   half of what the bound less a twentieth of the memory holds, at 280 KiB
   a process, so that the fork bomb's bound (measurement 0432, above) does
   not move with the throttle.
5. **Derived per machine, at every start, with no field** -- and **one rule
   for every slice's memory** *(amended 2026-12-23)*: each slice is given a
   share of the memory the machine has, worked out on the machine as it
   starts and never at build time. Which slice gets which:

   | Slice | Given | By |
   | --- | --- | --- |
   | `base.slice` | the floor, `MemoryMin=` | this decision |
   | `workload.slice` | the bound, the throttle and the swap | this decision |
   | `user.slice`, each login's scope, each account's slice | their bounds; with a desktop session the logins' `MemoryLow=` | Q-229, measurement 0193 |
   | `system.slice` (a desktop session's machine) | `MemoryMin=` | Q-229, measurement 0193 |
   | a service that must survive | `MemoryMin=` of its own, a size | measurement 0193 |

   A share that is a fixed part of the memory is said as systemd's
   percentage, which systemd works out as it loads the slice; a share with
   a least and a most, or made of other shares -- the base's floor, the
   workload's bounds -- `atomos-layers-generator` works out before systemd
   loads a unit, as below *(amended 2026-12-30; first `atomos-init`, before
   systemd started)*. A service's own guarantee does not grow with the machine and is
   a size. Every one of them is written by the unit module's drop-ins, the
   one place a drop-in is written, through the one writer of a unit's file:
   `systemd::bound` for the shares systemd works out (Q-229),
   `systemd::carried` for the two drop-ins `atomos-layers-generator` fills
   for this decision, each setting with its value left out; and the
   generator writes no unit's text of its own. What a
   person's session runs in is logind's, not a layer: a login's processes,
   a desktop session's and a kiosk's among them, run in their session's
   scope under `user.slice` (Q-154), bounded by Q-229's shares and below no
   floor, whatever slice the unit that started the session stands in; the
   base's floor holds against them as against the workload.

   *(Amended 2026-12-26, measurement 0412.)* **The workload's bound leaves
   room for what the other slices keep.** A protection the workload's bound
   does not leave room for is none: on the lobby's kiosk at its least
   memory, 1.25 GiB, a workload that filled its bound of 618 MB ran the
   machine out of memory, and the kernel's killer -- which weighs a
   process's memory, not its slice's protection -- took the browser in 18
   boots of 24, the base's services stalling in direct reclaim, up to
   509 ms. The floor, `system.slice`'s 8 % and the logins' 30 % added to the
   workload's bound and the swap it holds in memory came to 113 % of the
   memory. So the rule is one, read
   from what the image's own slices declare: for each top-level slice beside
   `base.slice` and `workload.slice`, the greater of its `MemoryMin=` and its
   `MemoryLow=` -- a whole percentage, as the unit module writes them,
   the last drop-in in systemd's order saying each -- all of them added
   (`atomos_layer_memory::kept`), and the workload's bound is the memory
   less the floor, the room and that (`atomos_layer_memory::of`). An image with a
   seat session keeps 38 %; one without keeps nothing, and its bounds are
   what they were. A share that is no percentage, or shares above the whole,
   leave the layers unlaid and said, which the claims find. The kubelet
   reserves what the bound does not give the pods by the same reading, and
   the claim `layers:workload_bounded` works the same bound out on the
   machine. With the rule, the kiosk's workload is bounded at 148 MB: in 7
   boots of 7 nothing was killed, the base stalled for none and reclaimed
   nothing directly. **The sum at build time:** the requirements' floor
   "the workload's declared need" (`atomos_config::requirements`) holds a machine
   whose workload declares what it needs -- k3s on a member of a cluster,
   836 MiB as measured -- to the least memory whose bound, by this rule,
   holds it: 1.75 GiB without a seat session, 5 GiB with one. A workload
   that declares nothing, a kiosk's and a desktop's, raises no minimum: the
   kiosk's stays its least, 1 GiB since the requirements of 2026-12-25
   (`MemTotal` 972 MB), its workload bounded at 104 MB and throttled at
   55 MB.

   | Memory | The workload's bound before | With a seat session, now | Lost to the logins and the services |
   | --- | --- | --- | --- |
   | 1 GiB (the kiosk's least; `MemTotal` 972 MB) | 474 MB | 104 MB | 370 MB |
   | 1.25 GiB (the kiosk's least as measured) | 618 MB | 148 MB | 469 MB |
   | 4 GiB | 2.00 GiB | 0.48 GiB | 1.52 GiB |
   | 8 GiB | 5.00 GiB | 1.96 GiB | 3.04 GiB |
   | 16 GiB | 12.00 GiB | 5.92 GiB | 6.08 GiB |
   | 32 GiB | 25.40 GiB | 13.24 GiB | 12.16 GiB |

   What a desktop loses for its containers grows with its memory, as the
   two shares do; a protection reckoned from what the session measured
   rather than a share of the memory is proposed in measurement 0412, not
   decided.

   *(Amended 2026-12-27, block swapaccounted, [measurement
   0458](../measurements/0458-what-a-machine-holds-of-its-own-beside-its-workload.md).)*
   **The workload's bound leaves the machine what it holds of its own.** On
   the flagship router, 1.25 GiB, the bound of 618 MB and the swap of
   154 MB it holds in memory at its worst left 463 MB for the floor and the
   room, and the machine's own -- its services, systemd, the kernel's slab
   it will not give back (156 MB, flat from the start to the end of the
   breaking boot) and its watermark -- held more: a workload that filled
   its bound with files in `/tmp` and `/dev/shm`, which no process owns,
   ran the machine out of memory, and the kernel's killer, which weighs a
   process and not its slice, took Unbound, Kea and the test daemon after
   sixteen of the workload's (train C's and `develop`'s breaking boots
   alike). The sum is the first wall: what no process owns, no order of
   the killed frees, so the sum must hold. The order of the killed is the
   second: where the sum was counted short -- it is a model, with about
   170 MB to spare, measured on one image -- the kernel, weighing a
   process by its size alone, would take a base service larger than the
   workload's processes, Unbound's cache, before them. So the bound is the memory less the greater of
   the floor, the room and what the image's other slices keep together, and
   what the machine holds of its own -- and less the workload's swap whole:
   the floor, the room and the slices' share protect what the machine's own
   hold, so the greater counts, not both. What the machine holds of its own
   is the requirements' measured model of it (measurement 0240):
   the rest of the machine, every part that peaks while it runs, the shares
   of the memory they keep, what the rest holds above 2 GiB, less what the
   kernel keeps before `MemTotal` -- at the numbers measured, without the
   quarter the hardware minimum spares (the coordinator's ruling of
   2026-12-27: the quarter is the minimum's alone, against the spread
   between runs; the watermarks above their minimum and the slab of the
   2 GiB machine it was measured on stay counted, about 170 MB to spare
   against what the flagship held). The build writes it into the image
   (`/usr/lib/atomos/layers/own-memory`), and the layers' generator
   (`atomos-init` until 2026-12-30), the claim
   `layers:workload_bounded`, the kubelet's reservation and the
   requirements reckon it within a machine's `MemTotal` by one rule,
   which a test holds to the byte. Every image is held to a least memory
   on which this leaves its workload a bound, at it and at every size
   above it, the step past 2 GiB too; a workload that declares what it
   needs (k3s) to one where the bound holds it -- both read at `MemTotal`,
   as the generator reads it, which first moved a seat member's least from
   5 to 5.25 GiB -- and to one where the workload's throttle starts a
   unit, not a bound alone: a bound under a twentieth of the memory is
   `MemoryHigh=0`, under which not even the claims' stand-in starts, and
   under a throttle of 1 MiB systemd 257 started no unit within 40 s, under
   2 MiB each in 0.055 s at most (build3, 2026-12-27), so the throttle is
   held to twice that, 4 MiB. And
   the claim `layers:workload_unpressed` holds the workload to being killed
   for its memory nowhere outside an attack, so that a bound too small for
   a machine's real workload is a red, not a pass; its throttle and its
   bound met there are said with their figures and not judged -- reclaim
   is the throttle doing its work, and a file server's page cache crosses
   it alone (the coordinator's ruling of 2026-12-27).

   **The kernel kills the workload's first and the base's last**
   *(the coordinator's ruling of 2026-12-27)*. Every unit of a layer of the
   base carries `OOMScoreAdjust=-999` and every declared unit of the
   workload `OOMScoreAdjust=500`, said beside its `Slice=` wherever a
   unit's layer is said, unless its program says a weight of its own on
   its layer's side of -999: a console's holder, a desktop's, a kiosk's or
   the login screen's, immune by decision 0293; a desktop session's
   compositor and the login screen's at 0, below a
   person's apps (the coordinator's ruling of 2026-12-24); k3s's agent at
   -998, below. systemd's own units, a person's apps (200, measurement
   0193) and PID 1 stay as systemd and the kernel have them. -999 is the
   least weight that still lets the kernel kill a process -- -1000 is
   immune -- so a base service that grows without end is still taken once
   nothing else is left. The kernel scores a process by its size and adds
   a thousandth of the memory and swap for each step of weight: the
   workload's 500 puts it 1.5 times the memory ahead of the base, which no
   size overturns; Kubernetes' own weights stand one and two steps above
   the base -- its agent's -998, a pod of the Guaranteed class's -997, the
   Burstable's 3 to 999 and the best-effort's 1000 above them -- so that
   there size decides, by that much in the base's favour, and of the same
   size a pod goes before its agent and the agent before the base. k3s's
   agent, whose kubelet and kube-proxy, in one process, set its weight
   themselves -- -999 by default, which tied it with the base in a guest
   -- is given -998 by their `oom-score-adj`, from one constant beside the
   base's; its unit says -998 too, as containerd, which k3s starts before
   they weigh it, kept the unit's 500 in a guest, before every pod. That a
   cluster's pods weigh above its agent is claimed once a cluster runs pods
   in a test (roadmap M4.253, carried by M5.9's image pull).
   The claim `layers:killed_in_order` reads every running process of a
   service of the base at -999 or below and every one in the workload's
   slice above it -- which carries the order of the real layers -- and
   makes the kernel pick what to kill for the whole machine's memory
   (`sysrq`'s `f`, the global killer's own pick with no allocation behind
   it, so that the test kills nothing beyond its first pick): the kernel's
   line since the pick names the stand-in as the process it killed, the
   workload's `oom_kill` grows, the base's does not. It proves the pick
   among the processes there, not that a real shortage's memory comes
   free in time nor that a second pick follows the same order. Its
   stand-in in the workload carries the most weight, 1000, not the
   workload's 500: at 500 a larger process of the workload's -- containerd
   was at 500 before its unit said -998 -- or a browser's renderer under
   `user.slice` at 300 would be taken before a stand-in that holds
   nothing, and the claim would kill what the machine runs; a larger
   process at 1000 -- a best-effort pod -- would still be, which M4.253
   meets.

   *Amended 2026-12-31* by [decision
   0464](0464-when-memory-runs-out-the-system-and-running-work-are-kept.md)
   item 6, amending the ruling of 2026-12-24 above: a desktop session's
   compositor and the session's other parts move from 0 to the system's
   -999, laid with the memory steward's hold and never before it; inside a
   band at its bound the weights follow the programs' state.

   | Machine (example) | Memory | Its own within `MemTotal` | The bound before | Now |
   | --- | --- | --- | --- | --- |
   | the office's router `gw01`, the flagship | 1.25 GiB | 679 MB | 618 MB | 402 MB |
   | the studio's router | 1.25 GiB | 690 MB | 618 MB | 391 MB |
   | the CI runner | 1.25 GiB | 602 MB | 618 MB | 479 MB |
   | the office's router `gw01` | 1 GiB | 668 MB | 473 MB | 182 MB |
   | a kiosk or a desktop with a seat session | 1 and 1.25 GiB | 565, 567 MB | 104, 148 MB | 104, 148 MB |
   | any of them | 16 GiB | 1.3--1.5 GB | 12.50 GB | 12.50 GB |

   No reference project declares a workload of its own on a small machine
   but k3s, so none is refused or raised by it; the flagship's workload
   holds the claims' stand-in alone, 0.2 MB.

   The floor and the workload's bounds *(amended 2026-12-30, block
   slicesizing)*: how much memory a machine has only the machine knows,
   so a systemd generator of atomos's own, `atomos-layers-generator`, works
   the floor, the bound, the throttle, the swap and the tasks out of
   `MemTotal` as `sysinfo(2)` counts it -- the one reader the ARC's most
   (decision 0054) and the connection table (measurement 0097) are sized by
   --, what the image's other slices keep and what the machine holds of its
   own as the image carries it, and lays them over the two slices for that boot, at every start and
   every reload, in the directory systemd hands its generators,
   `/run/systemd/generator`. Nothing of it has to come before the real
   init, and a generator is where systemd's own design puts work done
   before the units load: the ARC's most and the connection table's size
   left PID 1 for units of their own, and a version on trial's drop-ins for
   a generator, on 2026-12-23 (docs/boot/atomos-init.md, "What PID 1
   does"). Bounds it cannot lay -- the memory not said, a text the image
   carries missing or not filled, a share no share, what the machine holds
   of its own unread -- are said at the
   kernel's error level, which the console shows, and the generator exits
   1, which systemd says too; the slices start without them, and the claims
   find it: no machine runs without its shares unsaid. A reload empties
   that directory and runs the generator again over the same image: were a
   slice's drop-in under `/etc` changed since the start to keep a size, it
   lays nothing, and the slices stand without the start's bounds until a
   reload that lays them, said at the error level as at a start (the build
   writes no such drop-in, and nothing of atomos does at run time). Laid
   among the generators' drop-ins, below `/etc` and `/run/systemd/system`,
   the two are read before any drop-in of a later name there -- as the
   claims' breakers are -- and one of their own name under `/etc` would
   take their place; the build writes none. The arithmetic is
   written once, in a leaf on nothing of the workspace,
   `atomos-layer-memory`: the generator, the build's
   requirements, the kubelet's reservation and the claims' constants read
   it, and none of them links PID 1 or the generator's program for it
   (CONTRIBUTING §5d rule 4). The claims work the same numbers out on the
   machine with the shell's arithmetic, as their oracle, and a test runs
   that arithmetic beside the generator's for machines of every size, to
   the byte. Until 2026-12-30 `atomos-init` worked them out of
   `/proc/meminfo` and laid them under `/run/systemd/system` before systemd
   started, "as it does the ARC's share and the connection table's" -- both
   of which had left PID 1 on 2026-12-23; the placement was the
   builder's (the status line above), and moved with them.
6. **What a measurement did not show to help is not taken**
   ([measurement 0140](../measurements/0140-what-protects-the-base.md)): no
   control of a group's IO -- ZFS writes from its own threads, so none acts
   on the pool every machine keeps its state on, and atomos keeps it on no
   other block file system, where BFQ or io.cost would; no limit of
   journald's as a protection -- it stayed at a whole processor under every
   limit, and the base's lines reached it all the same; not `PrivateTmp=`,
   on the same file system it protects nothing. ZFS's room for the base's
   datasets is decision 0094's reservations, already on every pool, which
   kept the base writing with the pool filled; the workload gets no quota of
   its own, since a reservation is what keeps the base's room whatever fills
   the rest. *(Amended 2026-12-28, measurement 0491: nor `system.slice` at
   the base's share of a busy processor -- the bus daemon in it waited
   under a second of each minute's fork bomb either way, and journald in it
   under a flood of lines would take as much as the base; nor
   `PrivatePIDs=` on the workload's units, which kept the bomb's orphans
   from PID 1 and left the base's starts no faster.)*
7. **The keyring is above the network, and nothing below it waits for it.**
   Its unit is ordered before nothing the network is up by; NetworkManager
   asks it as its secret agent, and a connection that needs a secret comes
   up once the agent is there. The keyring starts after the system bus, the
   one way NetworkManager reaches it, and so stops before the bus does
   (M4.142): an order on what is below it, none on what is above. Where it asks a person, the console is its
   while it asks: ~~the login prompts on the console wait for it
   (`getty-pre.target`, systemd's place for what uses the console before
   them), and so does~~ **amended 2026-12-27** (nologinserial; the owner's
   D-20261226-1715: no text login on any console, so no prompt to order
   before) the agent that forwards questions to every login waits for it,
   which stops the console's agent as it starts -- with the network no
   longer waiting, logins were allowed before anyone typed, and the first
   QEMU run of this decision lost the question so. A vault that does not open fails the unit -- what needs a secret
   does not start, the rest runs on, the reason on the console -- and starts
   `atomos-update-fallback.service`, which starts a version on trial again
   (decision 0067) and does nothing on a version marked good. A person at
   the console may still take any time: only what needs a secret waits.
   ~~The early key's halt stays (below).~~ **amended 2026-12-30** (below).
   *(Amended 2026-12-26, block
   vaultdegraded, Q-499 and roadmap M7.34, by the coordinator's ruling of
   2026-12-26 on its port: a vault that does not open no longer fails the
   keyring's unit. The keyring stays up, answers "not opened" and says the
   finding `vault-not-opened` with its cause and the way back at every
   start; the vault's gate, `atomos-vault-opened.service`, is the one rule
   by which exactly the units that need a secret stay down, and it fails in
   the keyring's place and starts `atomos-update-fallback.service`. Where the
   cause is the machine's measured Secure Boot state -- another PCR 7 than
   the seal was made for, never the version's doing -- the gate ends with
   69, declared its success, nothing fails and a version on trial is marked
   good, atomos Setup's `recover-vault` reached from it. Why: a keyring that
   fails cannot answer the units that ask it, and only the gate tells the
   version's causes from the machine's. The order above stands whole, and
   the early key's halt with it, but for the measured state's 69.)*
   *(Noted 2026-12-30, block routerfirst, the coordinator's K3 of
   2026-12-30 (rulings-1230-0620) and his ruling (C) of 14:55, and
   D-20261230-0055; this paragraph stays as written (rulings-1230-0036):
   the keyring answers in two halves -- the vault the image carries from
   its start, NetworkManager's secrets as soon as the bus is there, and the
   device vault's only once it is placed, at the first question of
   `atomos-device-vault-record.service` or the device vault's gate, which
   systemd starts once the job of the device vault's mount has ended (the
   pool's dataset mounted, or its import failed); where its pool did not
   appear the device vault is refused as not open, never made in memory.
   The keyring's unit waits for no mount of the device vault, and nothing
   of the network waits for its device vault but a router pair's Kea,
   given the certificate kept before from it. It still follows systemd's
   tmpfiles, which make the bus's directory and run after the local
   filesystems, a pool's among them: NetworkManager, the bus and hostnamed
   stay where they are until atomos's own network manager replaces them
   (roadmap M21.27), and the keyring's order after the bus falls away with
   them; where the TPM opens the vault it still opens it before
   `sysinit.target`, in PCR 11's window, and an early unit of the
   keyring's is earlywindow's.)*

   *(Amended 2026-12-31, block keyringend, roadmap M7.34, by the
   coordinator's ruling on speed-r15 D-1 (a) of that day: the keyring's end
   after its start -- killed, or ended otherwise than by the stop it says
   itself -- is said once, critical, on the console and in the journal,
   naming the runtime catalogue's `unit-failed` and the units that do not
   start again, by `atomos-keyring-ended.service`, which the keyring's unit
   starts as it fails (`OnFailure=`); that unit has no socket, no device,
   no credential and no vault, and nothing else is started or done
   (`FailureAction=` stays empty). The keyring is not started again: what
   holds a secret already keeps it, and the way back is the machine's next
   start. Where the device vault keeps the SSH host key, its agent keeps the
   key across its own restarts in its unit's descriptor store, so that a
   restart asks no keyring and root's logins go on. Why: a keyring killed
   left nothing said, and a host key agent killed after it failed at every
   restart and took the machine's logins with it (speed-r15, measured on
   the hypervisor's way; speed-r16-3 on the TPM's).)*
   *(Amended 2026-12-30, block unsealeddegraded, citing Q-499 -- "when the
   vault or the TPM does not unseal, the verified image keeps running
   without secrets ... and a loud alarm is raised; this replaces decision
   0031's halt" -- as the coordinator's decisions-r3 R3-3 reads it: the
   early key's halt goes, for every cause. The early unit,
   `atomos-early-unlock.service`, and the unit that loads its key,
   `atomos-early-key.service`, fail as the vault's gate does: a version on
   trial falls back (`OnFailure=` the updater's fallback, decision 0067:
   a try counted off and the machine started again, until no version on
   the ESP has a try left), and one that already ran well runs on in Q-499's
   degraded mode, the alarm on the console and in the journal; where the
   machine's measured Secure Boot state keeps the key shut, the early unit
   says it is ready and ends with 69, declared its success -- said ready
   first, since systemd fails a notify unit `protocol` whose process ends
   before it said so, which halted the machine (attack-r20-1, measured on
   systemd 257). The early key's datasets stay unmounted: each dataset's
   mount is conditioned on the start of the act that loads its key and
   requires its success, so that a skipped act leaves the mount skipped --
   never mounted, never failed -- and what keeps its state there is
   skipped where its dataset is not mounted, by the unit module's one rule
   (`ConditionPathIsMountPoint=`; the coordinator's ruling of 2026-12-30
   22:13), but Kea and the threat feeds' fetcher, which start on what lies
   beneath, the root's writable layer, which is memory, their leases and
   zones kept there for that start alone, as the clock's and the timers'
   records are. The journal stays where journald keeps it before
   it is moved onto the disk, in `/run` under `RuntimeMaxUse=`:
   `systemd-journal-flush.service` asks whether the journal's directory is
   a mount point. That was this paragraph's reason to halt -- journald
   writing beneath the unmounted dataset -- and it is answered so, by
   systemd's own means. A dataset put plain under such a dataset's name is
   never mounted: the import proves every dataset of an encrypted pool
   before anything of it is mounted (REQ-ZFS-22).)*
8. **Claims on every image**: `layers:floor`, `layers:workload_bounded`,
   `layers:laid_at_every_reload` (amended 2026-12-30: the generator lays
   them again at every reload, which empties its directory),
   `layers:manager_share` (amended 2026-12-28, measurement 0491),
   `layers:workload_units_weighed` (amended 2026-12-31, measurement 0500),
   `layers:tasks_from_the_start` and `layers:workload_unpressed`
   *(amended 2026-12-27)* (L2), `layers:killed_in_order` *(amended
   2026-12-27)* and `layers:lower_layers_serve` (L3) -- the workload frozen, killed
   and stopped, with a stand-in of the claim's own so that an empty workload
   is asked too, and the base serving throughout: the same runs of its
   services, a process started in it each time, its stall for memory and the
   pages it read back within budgets, the ruleset, rules, routes and links the
   same after. *(Amended 2026-12-25, block landmends: what the base set,
   named by the base itself, never by a list of what is foreign -- its own
   table of the ruleset, `inet atomos`, the one the firewall's file
   declares; the policy rules its NetworkManager profiles declare and the
   kernel's own; and of each link a profile names, its state, addresses and
   routes. The workload's tables, links and routes are the workload's to
   make and take away: k3s's network policy controller deletes its tables
   at each start and flannel its link, and the claim, asked three seconds
   into one, read `kube-router-filter-ipv4` on one line and `flannel-wg`
   with its routes on another before the kill and none after.)*
9. **Exhaustion attacks are a kind of test of their own**
   ([the catalogue](../boot/exhaustion-attacks.md)): a fork bomb, threads
   held up to the workload's bound of tasks, a memory bomb of what does not
   compress, files opened without end, the journal flooded, `/tmp` and
   `/dev/shm` filled, and the pool filled, each run from the workload against
   every image, each claiming the base kept serving and the attacker met its
   bound; each broken by its bound taken away. That the base can still write
   to `/tmp` and `/dev/shm`, which it shares with the workload, is noted and
   not held until each layer has its own (M4.89). The journal's flood has no
   bound that spares the base -- journald's limits for a unit spared it no
   processor (measurement 0140) -- so it claims what does: the base's lines
   arrive, on time, and is broken by the base's own lines lost.

**The attack round** *(amended 2026-12-25)*. The exhaustion attacks are a
kind of test of their own, and so is every claim that freezes, kills or
starves the workload to prove the base keeps serving --
`layers:lower_layers_serve`, `k3s:below_the_base`: each is of the claim's
kind `attack`, by what it does, never by a list of names, so that the next
of its sort lands in the round too. They are asked in a round of their own
where a start asks for it -- `atomos test`'s whole run, after the other
claims and before the breaking run, and one effect test each of a router, a
server and a desktop -- each attack once the machine is back as it was
before the round (its workload's units running again, k3s ready where it
runs) and waited for to be back after it, a machine that does not come back
that attack's failure. An ordinary
start of a test machine makes none and says each `elsewhere`, the round's.
No claim, bound or breaker goes. Asked at every start until then, they took
17 to 50 seconds of each and its memory -- the kernel killed a desktop's
Calculator -- and the kill claim stopped a desktop's session and a
cluster's k3s, which the tests beside them met (the effect run of
2026-12-25). The kill claim starts again every service of the workload that
ran, started or waited for its restart as it began, not only those it found
running: k3s, killed by the attack before and waiting for its restart, was
stopped with the workload and never started again. *(Amended 2026-12-26,
measurement 0412.)* An attack on the memory -- `exhaustion:memory_bomb`,
`exhaustion:memory_files` -- is judged once the workload stands at its
bound, its `memory.max` met, its swap filled during the attack while its
memory is at its throttle, or a process of it killed for memory, not at its
first throttling: judged there, 0.3 to 3 seconds into the fill, the kiosk's
base said no stall while the machine ran out of memory 1 to 5 seconds
later. While an attack is waited for to meet its bound, a process the
kernel killed for memory outside the workload fails the claim first of
all, by group, and
the judgement asks again before it ends; the base's stall is said by its
groups, beside the steal time the host took and the machine's direct
reclaim, measured in the guest and never taken out by a larger budget.
**The steal time is said and never taken off** (the coordinator's ruling
of 2026-12-26 on the review's finding 2, (a)): the guest counts it over the
whole machine and the whole window (`/proc/stat`), so none of it can be
given to the seconds the base stalled, and a base that stalled while its
host was busy stalled all the same; and measurement 0412 refuted it as the
cause, at most 130 ms of steal beside stalls of up to 263 ms that the
machine running out of its memory explained.
*(Amended 2026-12-29, block forkbombbase, measurement 0520.)* **A
standstill the host made is taken off the start's and the stillness's
twenty seconds on a virtual machine, and on hardware the clock counts.**
The base's start and the attacker's stillness are each a span of twenty
seconds the base is judged by, and a host that did not run its guest at
all took that span from the base's processors, not from its service: in
the keeper's breaking run of 2026-12-29 the guest's one processor stood
still 40 seconds inside PID 1's write to the serial line, the two guests
of the same test beside it, which ran no attack, 31 and 38 seconds in the
same minute, and the base's start failed with 19.6 of its twenty seconds
gone so. Steal time does not show such a standstill -- a QEMU stopped for
25 seconds left at most 1.2 s of it -- so the claim reads it as the
kernel's own record: the time the clock advanced that every processor's
accounting (`/proc/stat`) lacks, steal among it, and only where every
processor lacked it, as an idle processor stopped is accounted idle. That
reading cannot tell a host's standstill from a guest's own processor held
from its timer with its interrupts off, and on a machine's own hardware
there is no host: there the clock counts, so that a base stalled by its
own kernel or its firmware fails as it always did. Whether the machine is
a virtual one is the test daemon's one judgement, by every sign the
machine gives -- the processor's `hypervisor` flag, the firmware's maker,
`/sys/hypervisor` -- which it hands each command it runs as
`ATOMOS_HOSTED` (the coordinator's ruling 2 (a) of 2026-12-30 on
hosttaken's review: the claim read the flag alone, so a guest without it
was judged on the clock while the daemon said its standstill first, and
a claim not told fails saying so). The time taken off is said wherever it
reached a second -- in a hold as in a red -- so that a hold beside a
standstill reads as one, in the daemon's own words for what the host took
and then how much of it the twenty seconds do not count. The steal time
is said by the test daemon, below, no longer by the claim. The claims'
other spans -- the attacker's outer bound, its units' `RuntimeMaxSec=`,
the sixty seconds an attack's units are given to end -- stay on the clock
(roadmap M4.300).
*(Amended 2026-12-29, block hosttaken, roadmap M0.649.)* **What the host
took is said by the test daemon, not by the claim.** A claim said its
steal of its own window, in its own words, after its reason, where the
reason survived the answer's cut; a claim of another module said none, and
the stood-still time no claim said unless it was taken off. The test daemon
now reads both -- the steal and the time every processor stood still,
from `/proc/stat` and the monotonic clock just before and just after each
ask -- and says them first in every answer on a virtual machine that did
not pass, failed or not judged (the coordinator's ruling 4 of 2026-12-30),
in one form and never cut, the claim's reason after them -- whole, but
for a flood of a command's output, of which the first and the last 4 KiB
are said and the bytes between counted (ruling 3 (a))
([testd](../boot/testd.md#what-the-host-took)); the claims' own lines for
it go. The ruling stands: what the host took is said and never taken off,
here of the whole ask. The standstill taken off the start's and the
stillness's twenty seconds is the claim's judgement, above, and stays the
claim's, noted where it reached a second, in the daemon's words.
An attacker is given, beside its time to the throttle, the time the
workload's `memory.max` above its `memory.high` and its `memory.swap.max`
take at 2 MiB a second, half the slowest seen past a throttle -- read off
the workload's own bounds: the kiosk's 1 GiB gives 81 seconds, a gateway's
16 GiB 1,396. **Its outer bound lies below the test's wait for every
answer** (the coordinator's ruling of 2026-12-26 on the review's finding 1,
(a)): of the 600 seconds `atomos test` waits for an image's answers, the
other claims are given 300 -- the gateway's, the largest set, took 182 to
208 beside its slowest attack -- so an attack's claim is given 300 in all,
its timeout, and its attacker is waited for at most 250 while it advances,
fifty more judging the base. An attacker its machine cannot bring to its
bound within that, still advancing, fails the claim saying so -- not
brought to its bound within what the test's wait leaves it, and how long
the machine would take at the slowest rates seen: a red of its own kind,
never a pass, and never the test's wait running out instead. The 600
seconds stay.
*(Amended 2026-12-26, block breakwaits.)* **An attack whose units outlive
their kill is its own failure, and nothing after it is judged.** The
claim's cleanup kills every group of its attack and waits for systemd's
stop of its units, which ends once their groups are empty, as long as a
unit is given past its kill -- sixty seconds, twice the longest a bomb's
processes were seen to take to be gone -- and fails naming each unit and
group still there; the test daemon reads the groups once the claim
answered and fails it, naming each unit whose group still holds a
process, whatever the claim could still say -- a claim its own time ended
among them. Every attack after it is not
made, and its answer is `unjudged`: an attack beside the last one's
leftovers proves nothing of either, and saying it failed would blame it
for what it never met. Not judged is a verdict of its own on the daemon's
line and in `atomos test`'s summary, and never a pass: a round with one,
and a run, did not pass.
Where the workload's memory holds the thread bomb or the files' attacker
back before its own bound -- the kiosk's 104 MB, less than 5,900 threads or
half a million files cost -- that is the bound met, named in the claim's
line, and the slice's `pids.max` or the attacker's `LimitNOFILE` is held to
be there, so that each breaker still turns the claim red; the effect's
router of 16 GiB meets both attackers' own bounds, which a test holds on
its figures.
*(Amended 2026-12-27, block foldtraind.)* **Every freeze is thawed, and
one way freezes.** systemd 257 cancels a freeze whose group's events come
while it is under way -- `systemctl freeze` fails, "Freeze operation
aborted", and systemd says the unit running -- yet the kernel's freeze of
the group stays written, and a thaw asked of a unit systemd says running
writes nothing. On 2026-12-27 a cluster member's
`layers:lower_layers_serve` met that cancelled freeze of `workload.slice`
in the breaking boot of QA's effect of a474931de2, failed, and left k3s
frozen for twelve minutes: its etcd took connections and answered none,
and nineteen claims broken after it failed for it, while the claim that
caused it, which had not held there, was said nowhere. So both claims
that freeze -- the kill claim and `k3s:below_the_base` -- freeze and thaw
by one shared way: a freeze asked until systemd says the unit frozen, ten
times at most, failing with the last freezer state and `cgroup.freeze` it
read; a thaw that, where the kernel still holds the freeze written while
systemd says the unit running, freezes the unit and thaws it again through
systemd, never writing systemd's groups itself; and each claim's every end
thaws what it froze and fails while its freeze is still written. A claim
that does not hold as the breaking boot answers it is a red of its own in
`atomos test`, first in its report.

## Consequences

- **A question for the owner:** the base's writes share the pool's throttle
  of dirty data with the workload's -- a workload writing hard held the
  base's synchronous writes to two or three a second under every setting
  (measurement 0140) -- so the base's state wants a pool or a device of its
  own, or the throttle lowered for all (to about 21 a second at 128 MiB).
- **What the decision leaves open, each a row:** the floor is a share of
  the memory, not the base's own measure -- each image's stage 3 holds its
  base to it under every attack, by the pages read back, and a per-image
  floor from the base's measured working set needs the project model of the
  dependency research (DM-d); the units' graph checked for upward edges at
  build time (DM-e, a claim `layers:no_upward_edge` with it); the network's
  floods and the parser bombs (M4.89).
- **Upward edges still on `develop`, named:** a router pair member's Kea is
  ordered `After=atomos-keyring.service` (decision 0128): its DHCP waits for
  the keyring's start, and so for a passphrase nobody typed -- the keyring
  should start it again once it can give it its certificate, rather than be
  waited for (M7.34). chrony's NTS `Requires=atomos-keyring.service`, which
  the time lane replaces with its own daemon (R-110).
- ~~**The early key still halts.** A key that does not open leaves the
  encrypted journal's dataset unmounted, and journald would write beneath
  it; halting there is storage's own failure, not an upper layer's (M7.34
  decides its degraded start).~~ **Amended 2026-12-30** (block
  unsealeddegraded, citing Q-499): **the early key halts nothing.** A key
  that does not open, for any cause -- another TPM, a seal missing or
  unreadable, one made for another image, the image's PCR key or signature
  unfit, a passphrase refused -- fails as the vault's gate does, and its
  datasets stay unmounted while the journal stays in memory (§7 as amended
  2026-12-30); the measured state's change ends with 69, failing nothing.
- **The barrier and the early key differ** *(2026-12-30)*. Decision 0065's
  barrier, `systemd-pcrphase-sysinit.service` with `FailureAction=halt`
  (the owner's D-20261227-1936-2: no second try), halts where `sysinit`
  cannot be measured into PCR 11 -- a TPM that is there and does not
  answer at all among the causes, the chip of that decision's example:
  then the moment the image's signed PCR policy opens in stays open while
  the network comes up, and whatever runs after could open the seal. The
  early key's failure is a refusal by a TPM that answered, or a key that
  is not there to open: the seal stays closed, nothing of the vault is
  open, and the machine runs on without its secrets (Q-499). The one halts
  for the seal's sake; the other holds the seal shut and keeps the base
  running.
- **Q-229's guarantees and the base's floor, side by side** *(2026-12-23)*:
  on a machine with a desktop session, `system.slice` is guaranteed its
  share and each service that must survive its size (measurement 0193);
  NetworkManager and chrony, two of those, stand in the network's layer, so
  their own guarantee holds inside `base-network.slice`, which the base's
  floor protects (`memory_recursiveprot`), and `system.slice`'s share is
  left to what stays in it -- the journal, logind and the consoles. The
  floor, `system.slice`'s share and the logins' `MemoryLow=` together stay
  below the memory on every machine the image starts on: an eighth (at most
  1 GiB), 8 % and 30 %. *(Corrected 2026-12-26: together with the
  workload's bound they did not -- 113 % on the kiosk's 1.25 GiB, and the
  kernel killed the kiosk's browser for it (measurement 0412); the bound
  leaves room for them since, §5.)*
- **A session's processes leave the unit that started them** (Q-154): a
  kiosk's browser and a desktop session's compositor are started by units
  in the workload, and logind moves them into their session's scope under
  `user.slice` as they log in, where Q-229's bounds hold them. Their
  devices are held by the mount namespace they keep (`kiosk:devices`), not
  by the unit's cgroup they leave; the workload's slice holds what stays in
  the unit, which for a session is nothing once it runs.
- **systemd's own services stay in `system.slice`**, beside the base and
  below no floor: journald, udevd, logind and the bus hold little, and the
  workload's throttle keeps the machine from the pressure that would reach
  them.
- **The temporary file systems are shared**: a stateless machine's writable
  layer, `/tmp` and `/dev/shm` are each a tmpfs of half the memory that the
  base and the workload share, which the workload fills before its bound on
  a machine of more than about 2.7 GiB, and the base is refused there
  (measurement 0140). `TemporaryFileSystem=/tmp` for the base's units was
  the measured remedy for `/tmp`; with a layer's own tmpfs for the rest, it
  is the catalogue's next row inside the machine (M4.89).
- **k3s** runs its pods under `workload.slice` once it is built, as the
  research's `kubepods` beneath the workload, with its kernel-wide settings
  owned by the base (the research's §4.2).

## Alternatives not taken

- **A layer derived from the graph's depth:** every edge would then point
  down by construction, and the rule would say nothing (Parnas).
- **A rule per role** -- a router's isolation, a server's: the owner ruled it
  out (~24:12); roles permute into combinations nobody tests.
- **Protection by default, limits declared:** a unit nobody placed would be
  protected, and the base's floor shared by whatever an operator declares.
- **`MemoryLow=` for the base:** measured to protect nothing where the only
  memory left to reclaim is the workload's, and with swap only while the
  swap had room.
- **The workload kept out of swap** (`MemorySwapMax=0`, as first written):
  it bounds as well, and leaves the compressed swap the base's alone -- a
  quarter of it lets the workload's cold pages go there, as the measurement
  recommended, and the room keeps all of it, compressible or not.
- **The floor as a constant per image:** a machine of 1 GiB and one of
  256 GiB are the same image.
