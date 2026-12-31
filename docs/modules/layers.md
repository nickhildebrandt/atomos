# layers

## Summary

Every machine's services stand in layers, and a lower layer never depends on,
and never starves for, what runs above it
([decision 0152](../decisions/0152-layer-isolation.md)). The rule is the same
on every machine: a router, a server, a desktop and a kiosk differ in what
their layers hold, never in the rule. A machine with nothing above its base
has an empty workload slice, and the claims ask its base all the same.

| Layer | What stands in it | Its slice |
| --- | --- | --- |
| Clock | the clock the machine keeps before any network: the hypervisor's, read where the machine is a guest | `base.slice` |
| Storage | the pools, their import, their keys -- the early key's among them -- what looks after them, a restore before the datasets mount | `base-storage.slice` |
| Network | the firewall and its sets, NetworkManager, the supplicant, the XDP ingress program, Kea, Unbound and the names of the leases, the reflector of multicast DNS and SSDP between a router's networks, chrony | `base-network.slice` |
| Trust | the keyring and the unit that says its end, the serial line's password agent, the SSH host key's agent, the signer that uses the TPM's keys | `base-trust.slice` |
| Agent | sshd, the journal's sealing and shipping, the metrics' shipping and the providers it asks for readings, the machine's health -- the grant of realtime scheduling among it, whose canary guards the processors against realtime threads --, its power service, its updates, its backups, its domain, the threat feeds' fetcher, a cluster member's watch of its pods' tasks | `base-agent.slice` |
| Workload | everything else: the operator's services, a kiosk, and k3s, databases and the plane as they come | `workload.slice` |

systemd reads a dash in a slice's name as a step down its tree, so every base
layer's slice is a child of `base.slice`, and what protects the base is said
once, on it.

**A unit is placed where it is written, by a typed layer**
(`atomos_config::layers::Layer`): the [unit module](systemd-unit.md)'s
`Service` carries its `layer` (`Service::in_layer`) and says its layer's
placement (`Layer::placement`, written by `systemd::placed` and
`systemd::placed_within`): `Slice=` its layer's slice and, in the workload,
`CPUWeight=100`, a share of the workload's processors of its own; a
package's daemon it confines names its layer in its `Daemon`; and a
package's service run as shipped -- sshd, nftables, NetworkManager's wait --
is placed by a drop-in that says nothing but its layer's placement,
`40-atomos-layer.conf` (`systemd::place`, a `Changed` of `layer` alone,
written by `systemd::change`). There is no other way to name a slice: a
template whose instances are held together to one bound -- the update
receiver's, decision 0098's total -- runs them in a slice of their own below
its layer's, `<layer>-<template>.slice` (a dash is a step down systemd's
tree), named by the unit builder from the layer and the template, so that
the bound holds them and the layer's protection still does; each instance
there is weighed as every unit of its layer is. A unit a shutdown waits for
stands below no layer, in systemd's own `system.slice`, and says no share of
the processors. A unit nobody declared -- an operator's service -- is in the
workload: protection is a privilege, and a privilege is declared, as a
capability is.

**The kernel kills the workload's first and the base's last** (decision
0152 §5 as amended 2026-12-27): wherever a unit's layer is said, beside its
`Slice=`, so is how the kernel weighs its processes when it picks what to
kill for the machine's memory (`Layer::oom_score_adjust`):
`OOMScoreAdjust=-999` for every layer of the base -- the least weight that
still lets a process be killed, -1000 being immune -- and
`OOMScoreAdjust=500` for the workload's, above the 200 a person's apps
carry. The kernel adds a thousandth of the memory to a process's size for
each step: 500 puts the workload 1.5 times the memory ahead of the base;
Kubernetes' -997 for a pod of the Guaranteed class and the -998 its agent
is given (`AGENT_OOM_SCORE_ADJUST`, by the kubelet's and kube-proxy's
`oom-score-adj` and k3s's unit) stand two and one steps above, where size
decides, by that much in the base's favour. A program that says a weight
of its own keeps it, on its layer's side of -999: a console's holder, a
desktop's, a kiosk's or the login screen's, out of the killer's reach
(decision 0293); a desktop session's compositor and the login screen's at
0; k3s at -998. systemd's own units,
a person's session and PID 1 stay as systemd and the kernel have them. The
bound is the first wall, so that what no process owns never runs the
machine short; this order is the second, where the machine's own were
counted short.

**One rule sizes every slice's memory** (decision 0152 §5, with Q-229): a
share of the memory the machine has, worked out on it at each start -- a
fixed share by systemd from the percentage the [memory](memory.md) module
says for `user.slice`, the logins and, with a desktop session,
`system.slice`; a share with a least and a most by
`atomos-layers-generator`, for the base's floor and the workload's bounds
below. A session's processes -- a
kiosk's, a desktop session's -- run in their session's scope under
`user.slice`, held by the memory module's shares, whatever slice the unit
that started them stands in.

**What serves a person's session from the system is placed by what it does,
not by whom it serves.** The grant of realtime scheduling stands in the
agent's layer: its canary guards the machine's processors against realtime
threads, and in the workload a fork bomb there kept it unheard past its
750 ms in 10 of 20 storms, demoting the person's sound with no
realtime thread at fault
([measurement 0424](../measurements/0424-the-realtime-grant-s-canary-beside-a-fork-bomb.md)).
The session's own unit, the unit that finds what it draws with, the person's
search feed, the broker that wakes the machine for a person's alarm and the
unit that puts the consoles back on the screen stand in the workload, as
every unit nobody placed does: the session's units are started from the
workload and run its person's processes, the consoles' unit runs only where
the boot failed, and the wake broker is proposed for the agent's layer
(roadmap M22.461). The scan service stands in the workload too: it serves
the desktop's apps a person scans with, started by its socket for them and
ended a minute after their last call (no image carries it yet). The
metrics' shipper and the providers it asks stand in the agent's layer
beside the journal's shipper: the machine's readings are to go out while
the workload is flooded.

**What protects the base**, measured
([measurement 0140](../measurements/0140-what-protects-the-base.md)):

| Where | What | Why |
| --- | --- | --- |
| `base.slice` | `MemoryMin=` its floor: an eighth of the memory, at least 128 MiB, at most 1 GiB, never more than a quarter | The kernel never reclaims the base below it. Without it, a workload filling the memory made a DNS server read its own pages back over a thousand times a minute and lose answers; `MemoryLow=` held only while the swap had room |
| `base.slice` | `CPUWeight=1000`, against the workload's 100 | A base service busy on the processors kept a third of its pace beside a busy workload at equal shares, and all of it at 1000 to 100 |
| `init.scope` | `CPUWeight=1000`, the base's, by a drop-in over the scope systemd keeps PID 1 in | Every unit's start, the base's own among them, goes through PID 1, and a fork bomb above leaves it every orphan to reap: at systemd's default, beside the workload, PID 1 waited a median 5.9 s of each minute's storm for a processor, at the base's share 1.6 s, on the built image too. The base's starts followed less firmly: past 2 s 19 of 228 became 15 of 348 (p = 0.04), past 5 s 4 became 1 (p = 0.08), each guest's first storm left out; the built image had 6 of 335 past 5 s, and 2 storms of 36 failed whole in the test console's lock. The base itself ran as much, its tasks waiting 0.1 to 0.4 s a minute more at the median and far less at the worst ([measurement 0491](../measurements/0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares.md)) |
| each unit of `workload.slice` | `CPUWeight=100`, systemd's default, said beside its `Slice=` by the one writer of a unit's place (`Layer::placement`), which enables the processor's controller below the slice | Each unit is weighed in a group of its own from its executor's first instruction: one unit's hundred tasks no longer outweigh another's one, and a starting unit's executor is one group among a handful, not one task among a fork bomb's twenty thousand -- the holder of the console's lock measurement 0484 read, runnable and unrun. Weighed, 338 of 339 asks of the fork bomb held and no workload task was read in a terminal's code ([measurement 0500](../measurements/0500-a-group-of-its-own-for-each-workload-unit.md)) |
| `workload.slice` | `MemoryMax=` the memory less the greater of two -- the floor, the room kept (a twentieth, at least a gibibyte or a quarter, whichever is less) and what the image's other top-level slices keep (for each, the greater of its `MemoryMin=` and `MemoryLow=` as its own drop-ins say them, 38 % with a seat session's logins and services, nothing without), or what the machine holds of its own -- and less the workload's swap at its size, as an attacker's may not compress | Where the kernel kills, it kills inside the workload. With the floor and the room alone, the flagship router's own -- its services, the kernel's slab and its watermark -- held more than they left, and a workload that filled its bound with files no process owns had the kernel's killer take Unbound, Kea and the test daemon ([measurement 0458](../measurements/0458-what-a-machine-holds-of-its-own-beside-its-workload.md)). Half the room higher, a workload holding the kernel's memory in sockets ran the machine out of it in two runs of three; with no room for the logins' protection, a kiosk of 1.25 GiB whose workload filled its bound lost its browser to the kernel's killer in 18 boots of 24 ([measurement 0412](../measurements/0412-a-filled-workload-beside-a-kiosk-at-its-least-memory.md)) |
| `workload.slice` | `MemoryHigh=` a twentieth of the memory below `MemoryMax=` | The decisive one: the workload is reclaimed and slowed before anything is killed -- in every measured cell with it, the base lost nothing, and the machine killed nothing outside the workload |
| `workload.slice` | `MemorySwapMax=` an eighth of the memory, a quarter of the compressed swap | The kernel charges no slice for what the compressed swap holds; unbounded, the workload filled it every time, and its files in memory were bounded by nothing |
| `workload.slice` | `TasksMax=` as many processes as half of `MemoryHigh=` holds, each at 280 KiB, what one process of a fork bomb was measured to hold ([measurement 0432](../measurements/0432-the-cost-of-a-process-and-the-workload-s-task-bound.md)); one at the least, as systemd reads 0 as no bound | Without a bound, a thread bomb of ten units took every thread, and systemd failed 73 of 74 starts of a base unit. At 80 % of the kernel's tasks -- 101,752 on 16 GiB -- a fork bomb's 21,000 processes sat above the throttle, did not die for minutes after they were killed, and PID 1, ending them one at a time with a line each on the console, let the watchdog reset the machine; within half the throttle they die at once |

What the machine holds of its own is the requirements' measured model of
it, at the numbers measured without the quarter the hardware minimum
spares: the rest of the machine, every part that peaks while it runs, the
shares of the memory they keep, and what the rest holds above 2 GiB, less
what the kernel keeps before `MemTotal`
(`atomos_config::requirements::own`). The build writes it into the image,
`/usr/lib/atomos/layers/own-memory`, a line for each number, and the
layers' generator reads it at every start and every reload and reckons it within the machine's `MemTotal`
(`atomos_layer_memory::Own::within`), as the claim, the kubelet's
reservation and the requirements do. Every image is held to a least
memory on which this leaves its workload a bound, at it and above it. On
the flagship router, 1.25 GiB, the machine holds 679 MB of its own and
the workload's bound is 402 MB; with a seat session the slices' 38 % is
the greater, and its bounds are what they were.

The memory is the machine's: `atomos-layers-generator`, a systemd generator
this module places on every image (`/etc/systemd/system-generators`), works
the five numbers out of `MemTotal` -- as `sysinfo(2)` counts it, the one
reader the ARC's most and the connection table are sized by -- what the
image's other slices keep and what the machine holds of its own, at every
start and every reload, before systemd loads a unit, in one function, and
lays them over the two slices for that boot in the directory systemd hands
its generators, `/run/systemd/generator/base.slice.d/50-atomos-memory.conf`
and `workload.slice.d/50-atomos-memory.conf`, saying them in the
kernel's log. It reads the memory then alone: a machine whose memory
changes while it runs -- a hypervisor's balloon taking it back -- keeps
the bounds of its last start or reload until the next one, and nothing of
atomos sizes them anew in between (speed-r8, 2026-12-30: a server of
16 GiB ballooned to 1 GiB kept `base.slice`'s floor of 1 GiB and
`workload.slice`'s throttle of 11.66 GB). Where it cannot -- the memory not said, a text the image
carries missing or not filled, a share no share, what the machine holds of
its own unread -- it says why at the
kernel's error level, which the console shows, and exits 1, which systemd
says too: the slices start without their bounds, and the claims below
fail. The same function, in the leaf the generator lays it by
(`atomos-layer-memory`), is the build's reckoning of a
workload's need and the kubelet's reservation on a cluster's member: one
arithmetic, nothing of it in PID 1 ([atomos-init](../boot/atomos-init.md)).

The workload's tasks on machines of each size, with no slice beside the
base and the workload keeping memory and nothing of the machine's own
beyond the floor and the room, and with a seat session's 38 %
(its logins' protection and its services' floor):

| Memory | Throttle | Tasks | Throttle, seat | Tasks, seat |
| --- | --- | --- | --- | --- |
| 1 GiB | 0.48 GB | 842 | 0.08 GB | 131 |
| 1.25 GiB | 0.60 GB | 1,053 | 0.09 GB | 163 |
| 2 GiB | 0.97 GB | 1,685 | 0.15 GB | 262 |
| 4 GiB | 1.93 GB | 3,370 | 0.30 GB | 524 |
| 8 GiB | 4.94 GB | 8,613 | 1.68 GB | 2,921 |
| 16 GiB | 12.03 GB | 20,971 | 5.50 GB | 9,586 |
| 64 GiB | 52.18 GB | 91,001 | 26.07 GB | 45,463 |

The build holds the units of the workload to it at the image's least
memory: their declared ceilings -- `TasksMax=`, times what a socket of a
template accepts at once or the instances the image starts -- summed must
fit, or the build is refused, naming each unit, the bound and the memory at
which the sum fits
([`workload-tasks-beyond-its-bound`](../warnings/workload-tasks-beyond-its-bound.md)).
A shipped desktop's 264 -- the search feed's 64 connections of one task,
the scanner daemon's 194, the clock's 4 and the wake broker's 2 -- fit
in the 988 its least memory, 5 GiB, holds at the
`MemTotal` such a machine reads; a unit with no
ceiling, an operator's service, k3s, or `atomos-drawing` -- whose tasks are
Mesa's, and iris's shader compilers grow with the processors without a cap
(roadmap M4.229) -- is named as sharing what is left.

A ceiling also holds the start of its unit. Before the program runs,
systemd's executor -- which becomes the program -- forks a helper into the
unit's group beside itself for an execution directory, `PrivateUsers=`,
`PrivatePIDs=` or a credential, and ends it before it goes on; under
`PAMName=` PAM's own process stays beside the program. A unit whose
`TasksMax=` is below those tasks fails at every start, before its program
runs, whatever slice it is in, and the build is refused
([`unit-tasks-below-its-start`](../warnings/unit-tasks-below-its-start.md)).
BlueZ's bluetoothd, while atomos shipped it, ran as one task but held two
at its start: at `TasksMax=1` each start failed with "Failed to set up
special execution directory in /var/lib: Resource temporarily unavailable"
and systemd started it again, without end.

Tighter than the 80 % of the kernel's tasks it replaces, on every machine:
on 16 GiB 20,971 against 101,752, on 1.25 GiB with a
seat 163 against 7,146. A workload that reaches it is refused a fork
(`EAGAIN`), and the slice's `pids.events` counts it.

Every unit's `DefaultTasksMax=` 15 % and logind's 33 % of a person's slice
stay systemd's shares, worked out as systemd makes each group, of the
lesser of `kernel.threads-max` and `kernel.pid_max` less one. So every
image's kernel command line sets `sysctl.kernel.pid_max=4194304`, which
the kernel applies before it starts the first program: raised only by
systemd's own `50-pid-max.conf`, as `systemd-sysctl` runs after the first
groups are made, a kiosk of 16 GiB bounded its journal at 4,915 tasks from
boot, against 19,078 once systemd made it again; set first, the later
figure from the start, at boot, after a reload and after a group is made
again alike (6 GiB: 6,997; at about 4 GiB and less, whose `threads-max` is
below the kernel's first `pid_max`, unchanged, so that the groups prove
nothing there and the command line is the claim). The claim
`layers:tasks_from_the_start` holds what lasts the whole boot -- the word,
the kernel's silence about it, its present value, systemd's file -- and no
unit's bound, which another claim may make anew by starting the unit
again. It does not prove that an early unit really had the bound: no
round reads a group early enough, as the test daemon's own reloads come
first and the next start after a reload makes every sibling's bound anew.
The test daemon reads the journal's bound as it starts, before any reload,
and the QEMU test `plane_floor` holds it at the default on 8 GiB (roadmap
M4.231). The value is that
file's, which still sets it again; the kernel's own scaling of `pid_max`
by processors (at least 1,024 a processor) stays below it, and what reads
`pid_max` later -- the kubelet -- reads the same figure as before.

What was measured and **not** kept: no control of a group's IO, as none
acts on ZFS, which writes from its own threads, and atomos keeps its state on
no other block file system; journald's rate limits, which spared journald no
processor and which the base's lines did not need; `PrivateTmp=`, on the same
file system as what it would protect; and `MemoryLow=`. Nor, under a fork
bomb ([measurement 0491](../measurements/0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares.md)),
`system.slice` at the base's share of a busy processor -- the bus daemon in
it waited under a second a minute either way, and journald in it under a
flood of lines would take as much as the base -- nor `PrivatePIDs=` on the
workload's units, which kept the bomb's orphans from PID 1 and left the
base's starts no faster.
[Measurement 0140](../measurements/0140-what-protects-the-base.md) says why
each, and what is left open: the base's writes held by the pool's throttle
behind a workload writing hard, and the temporary file systems the layers
share (roadmap M4.89).

## Parameters

None. The rule is the same on every machine (§11b), and nothing about it is
a field.

## Prerequisites

None: the module writes two slices and needs nothing in the image.

## Declared ports

None.

## Hardening

Not a daemon: the slices are what the rest is bounded by.

## Tests

| Claim | Level | What is asked | Breaker |
| --- | --- | --- | --- |
| `layers:floor` | L2 | `base.slice`'s `memory.min` is the floor worked out of `MemTotal`, to the page, and its `cpu.weight` 1000 | A runtime drop-in read after the generator's, `MemoryMin=0` |
| `layers:workload_bounded` | L2 | `workload.slice`'s `memory.high`, `memory.max` and `memory.swap.max` are the ones worked out -- what the image's other slices keep read from their drop-ins under `/etc/systemd/system` as the generator reads them -- `pids.max` the tasks half of its throttle holds, and its `cpu.weight` 100 -- with a stand-in running there, as systemd makes a slice's group only while something does | A runtime drop-in read after the generator's, `MemoryHigh=infinity` |
| `layers:laid_at_every_reload` | L2 | After a reload of systemd's units, which empties the generators' directory, `base.slice` and `workload.slice` load the generator's drop-ins from `/run/systemd/generator` again, with the floor, the throttle, the bound, the swap and the tasks the layers' one arithmetic works out of `MemTotal` and the image, as the generator does. Reloaded, read and judged by the test daemon itself, of systemd's manager, never a shell's words (the kind `slices-laid-at-reload`, [the test daemon](../boot/testd.md)) | The generator masked by a link to `/dev/null` in `/run/systemd/system-generators` for the reload the claim asks |
| `layers:manager_share` | L2 | `init.scope`'s `cpu.weight` is the base's 1000: the service manager, PID 1, through which every unit's start goes and to which a fork bomb above leaves its orphans to reap, stands beside the base on a busy processor ([measurement 0491](../measurements/0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares.md)) | A runtime drop-in read after the image's, `CPUWeight=100`, systemd's default and the workload's |
| `layers:workload_units_weighed` | L2 | `workload.slice`'s `cgroup.subtree_control` holds `cpu`, and every service of a unit file in `workload.slice` or a slice beneath it that runs, starts or waits for its restart (a transient unit is none), and the claim's stand-in placed as every workload unit is (`Layer::placement`), says `CPUWeight=100` and its group's `cpu.weight` is 100: each unit of the workload is weighed in a group of its own, so that one unit's tasks never take another's turn ([measurement 0500](../measurements/0500-a-group-of-its-own-for-each-workload-unit.md)). Asked by the test daemon itself, of systemd's manager and the groups' files, never a shell's words (the kind `slice-units-hold`, [the test daemon](../boot/testd.md)) | A runtime drop-in over every service, `service.d/`, read after each unit's own, saying `CPUWeight=` empty: systemd's "not set" |
| `layers:tasks_from_the_start` | L2 | The kernel was started with `sysctl.kernel.pid_max=4194304`, the value systemd's own `/usr/lib/sysctl.d/50-pid-max.conf` sets, and its lines of this boot hold none of its refusals of the word (`process_sysctl_arg`'s), and the kernel holds that value now: what lasts the whole boot, as the kernel sets the word before the first program and systemd works out every unit's share anew from it. No unit's bound is its witness, as another claim may start a unit again; it does not prove that an early unit really had the bound, which the test daemon's reading as it starts does, held by the QEMU test `plane_floor` (roadmap M4.231) | The kernel's line bound over by a copy whose `sysctl.kernel.pid_max=` says 32768 |
| `layers:workload_unpressed` | L2 | With the stand-in started, `workload.slice`'s `memory.events` `oom` and `oom_kill` are neither more than the last attack left them at as its cleanup ended it, or than nothing before the first (a slice stopped and made again counts anew): the workload was killed for its memory nowhere outside an attack; its `high` and `max` more are said with their figures and not judged (decision 0152 §5 as amended 2026-12-27) | A unit of the workload bounded at a page (`MemoryMax=4096`), whose start the kernel refuses for its memory, `oom` one more; taken away, it records the counts, as an attack's cleanup does |
| `layers:killed_in_order` | L3 | Read off the processes running: every process of a service of the base weighs -999 or less to the kernel's killer, every process in the workload's slice -- a cluster's pods and agent too -- more; and, a stand-in of the workload's running at 1000 -- the most, so that the pick takes nothing the machine runs, a best-effort pod at 1000 and larger aside (roadmap M4.253) -- the kernel's own pick of what to kill for the whole machine's memory (`sysrq`'s `f`) takes the stand-in itself, as the kernel's `Killed process` line names it, counted in the workload's `oom_kill` and nothing in the base's (decision 0152 §5 as amended 2026-12-27). It proves the pick among the processes there, not that a real shortage's memory comes free in time nor that a second pick follows the same order | A process of the base's made the heaviest there is (`oom_score_adj` 1000), which the claim finds before it asks the kernel; mended by its own weight, recorded by the breaker, given back |
| `layers:lower_layers_serve` | L3 | The workload frozen, killed with `SIGKILL` and stopped, a stand-in started there so that an empty workload is asked too: each time a process started in the base within twenty seconds; every service running in the base before is the same run after, ended well; nothing outside the workload killed for want of memory (each top-level group's `memory.events` `oom_kill`), the failure naming each group; the base stalled for memory under its budget, said with each of its groups that stalled, the steal time and the machine's own reclaim beside it, and read back under 256 pages; what the base set of the network, named by the base itself, the same before and after: its table of the ruleset (`nft -s -t list table inet atomos`, the one table the firewall's file declares), the policy rules its NetworkManager profiles declare and the kernel's own, and of each link a profile names (`interface-name=`, or `parent=` for what a VLAN or a PPPoE session rides on) its state, addresses and routes of every table, of both families, a lifetime the kernel counts down left out -- never what is foreign: the workload's own tables, links and routes, such as those k3s's network policy controller and flannel take away and make again at each start, are the workload's; and the workload's services started again | The base's sentinel made `PartOf=workload.slice`, which stops it with the workload |

and the [catalogue of exhaustion attacks](../boot/exhaustion-attacks.md),
a kind of test of its own, `exhaustion:*`, made about every image.

`systemd_reads_the_layers_slices_and_the_bounds_the_generator_lays_over_them`
is the oracle: systemd, in test mode, reads the two slices the module writes
with the bounds the generator lays over them for machines of 1, 4 and 64 GiB,
and a service placed in `base-network.slice`.
`every_service_says_the_slice_of_the_layer_decision_0152_assigns_it` holds
every service of every golden case -- a unit atomos writes, a package's
daemon it confines, and a package's unit only placed, sshd and nftables in a
`40-atomos-layer.conf` of their own -- to the one `Slice=` of the layer the
decision assigns it, by an oracle written from the decision, and in the
workload to `CPUWeight=100`, in the base to none -- the services a shutdown
waits for, `atomos-consoles-halted.service` and the loader of its `AppArmor`
profile, to systemd's own `system.slice` and no `CPUWeight=` (§2 as amended
2026-12-28, and for the loader 2026-12-30, the coordinator's ruling of
2026-12-30 14:45; the weights 2026-12-31) -- and every layer to a service
some case places in it; the keyring's and the updater's own tests hold
theirs; and
`the_claims_work_out_on_any_machine_what_the_generator_lays_over_the_slices`
runs the claims' arithmetic beside the generator's, to the byte;
`the_image_s_texts_are_filled_with_decision_0152_s_numbers_on_and_beside_each_turn`
holds the numbers the texts every image carries are filled with -- on each
memory where one of the decision's rules turns and 40 bytes either side --
to the decision's table, worded turn by turn apart from `atomos-layer-memory`'s
clamps; `the_image_s_texts_filled_at_each_boundary_of_the_memory_stay_as_recorded`
keeps the filled texts whole as a regression record
(`tests/golden/layers/laid-at-each-boundary.txt`); and the generator's own
tests hold what it lays, where, and each failure to its error and its exit.

## Pitfalls

- **A unit atomos writes in the base declares its layer** where it is
  written; left undeclared, it is in the workload, and the golden cases'
  test fails for it, naming the unit and the layer the decision gives it --
  where the test's oracle, the decision's table, has its row: a new base
  unit is a new row there too.
- **Only what is in a slice is protected.** systemd's own services --
  journald, udevd, logind, the bus -- stay in `system.slice`, beside the base
  and unprotected by its floor; what they hold is small, and the workload's
  throttle keeps the machine from the pressure that would reach them.
- **The floor is a share of the memory, not the base's own measure.** Each
  image's stage 3 holds the base to it under every attack of the catalogue --
  the pages it read back are counted -- so a base that outgrew its floor
  fails a claim rather than refaulting unseen.

**There is no block to turn it off or size it**, and writing one is an
unknown field:

```yaml refused syntax
# gw01.atomos.yaml
layers:
  floor: 2G
```

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

## See also

- [decision 0152](../decisions/0152-layer-isolation.md) -- the rule, its
  layers, and what it replaced
- [measurement 0140](../measurements/0140-what-protects-the-base.md) -- what
  protects the base, and what did not
- [memory](memory.md) -- every login bounded in `user.slice`
- [the catalogue of exhaustion attacks](../boot/exhaustion-attacks.md)
