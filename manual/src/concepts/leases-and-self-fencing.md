---
type: explanation
area: storage
---

# Leases, self-fencing and generations

A volume atomos replicates must never be written by two machines, through
every partition, pause, hang, clock fault and lost answer -- and a machine
whose network merely falters must not cause a failover. atomos holds both
with three mechanisms that
[Quorum, consensus and split brain](../foundations/availability/quorum-and-consensus.md)
explains in general: a lease that says who may write, a holder that stops
itself before its lease may have run out, and a generation that every copy
holds each holder to. This page explains how atomos combines them, with the
numbers it uses, and what is proved and what is not.

The rules are built, as a library that decides and does nothing, and
proved by a model check. The node agent on each machine that carries them
out, `atomos-holder`, and the agreement between sites are planned.

## One Lease per workload, held by the machine

Each workload with a class-C volume has one Kubernetes Lease, which covers
all of its volumes, so that they fail over together. The Lease is held by
`atomos-holder`, a service on every machine, never by the workload: the
agent is what can make a dataset writable, so it is what must hold the
right to, and the workload holds no credential for Kubernetes' API.

Every change of the Lease is a compare-and-swap: a write that names the
version of the record it read, and fails where another write came first.
Two machines that try to take a volume at the same moment cannot both
succeed.

## The generation

The Lease counts its holders in `leaseTransitions`. An admission policy in
Kubernetes' API makes that count a **fencing token**: on every write, it
may rise by exactly one when the holder changes, and not otherwise, and
the new holder must be one of the volume's machines. The API server itself
then refuses a count that goes backwards, and a machine that holds no copy
cannot take the Lease.

The generation is a pair: the site's token, which rises with every switch
between sites, and that count, compared in that order. Every
snapshot carries it, written `<site>.<in-site>`, as the dataset property
`atomos:generation`. A copy refuses to pull from a holder that lists a
lower generation than one it has seen, so a former holder's snapshots can
never reach a copy, whatever it believes.

## The holder's belief, on the boot clock

The holder renews the Lease every **five seconds**. After each renewal
that succeeds, it believes it holds the volume for the Lease's **fifteen
seconds**, less a margin for clocks that run slow, less a second for its
own stop: 13.985 seconds, counted from the moment it sent the renewal, not
the moment the answer came. Every time is read from `CLOCK_BOOTTIME`, the
clock that counts since the machine started, through a suspend too, and
that no time server steps: a wall clock stepped by an hour changes
nothing.

{{#diagram leases-and-self-fencing}}

When the belief would run out without a newer renewal -- the machine cut
off, the API unanswered -- the holder **fences itself**, and it does so
early: a whole watchdog interval before the belief ends. A renewal that
fails is retried at the next; an outage of the API of up to 6.985 seconds
passes unnoticed, and a longer one stops the workload until the agent can
confirm the Lease again, when it starts the workload where it was.

1. It stops the workload's processes at once, by their control group's
   `cgroup.kill`, and confirms within half a watchdog interval that the
   group is empty.
2. It **quiesces** the volume: sets its datasets read-only and snapshots
   what was written since the newest snapshot, tagged with its generation.
3. Where the stop is not confirmed in time -- a process stuck in the
   kernel -- it resets the machine.

## The watchdog over the agent

An agent that hangs cannot fence itself, so systemd watches it, with a
watchdog interval of two seconds. The agent checks its decisions at least
twice an interval, and reports to the watchdog only while its belief lasts
at least a whole interval more. A hung agent is therefore killed, with
`SIGKILL`, no later than its belief ends, and the program its unit runs
after it stops every workload the agent started. The agent, started anew,
quiesces the volume as its first step, before it reads the Lease. A healthy
agent has fenced itself before the watchdog's time comes, so the watchdog
never kills it. A hung kernel is reset by the machine's hardware
watchdog. Where a machine has none, the kernel's software watchdog stands
in, which a kernel hung hard enough may not fire: such a machine is named
at build.

## Taking over

A copy takes the volume over only when four things hold at once:

- **Kubernetes declared the holder's machine lost.** The Lease alone never
  starts a failover: a transient outage of the API that delays a renewal
  would otherwise turn into a failover that loses data.
- **The copy itself saw the record unchanged** for 16.015 seconds on its
  own boot clock: the Lease's fifteen seconds, with a margin for a clock
  that runs fast and a second more.
- **No other machine reports a newer copy** than its own, in answer to a
  question the copy asks once the first two hold.
- **Its compare-and-swap succeeds**, naming it and raising the generation
  by one.

The holder's belief ends before the copy's wait does, by almost a second
of real time, the successor's margin, whatever their clocks do while each
runs within a thousand parts per million of real time. A record that no
holder ever took is taken without the verdict and the wait.

### Which read must be fresh

The first two conditions may rest on what the agent's watch of Kubernetes
delivered, however late. A record read late is caught by the
compare-and-swap, which fails where the record changed since; a verdict
read late is still a verdict on that record. The third is of another
kind: it is an absence -- *no* machine has a newer copy -- and an absence
seen once is not an absence later. A watch that stopped while the newest
copy's machine was cut off would show its silence for as long as it stayed
stopped, while that machine came back and said otherwise, and nothing the
copy writes would catch it. So the copy weighs the copies only as the
machines answer a question it asks once the first two conditions hold:
each machine's own word on its pool, heard within a watchdog interval of
asking, and its compare-and-swap goes out as it hears them. Raft, the
consensus algorithm etcd runs, serves a read the same way, only after a
round of answers to a question sent after the read arrived. A machine
silent when asked is silent to the takeover, the loss the caveat
[A copy that lags may take over further behind](replication-and-failover.md)
describes.

An answer is also a promise, as a vote is in Raft. Between the answers and
the moment the takeover lands, the former holder may still hand out its
final snapshot; a machine that took it would be ahead of what it answered,
and the takeover would land behind it. So a machine that answers takes
nothing from that holder for a watchdog interval after its answer,
stretched a little for clocks that run fast or slow, and stops whatever it
was taking from it before it answers. The copy that asked serves only if
its takeover's answer came back within a watchdog interval of its
question. A takeover whose answer came later, or not at all, is treated as
a restart is, below. A machine that has just started, and so has forgotten
what it answered, takes nothing from anyone for the same time.

### Confirmed before it serves

An agent that finds the Lease naming it -- at start, or after it took it
-- first asks the machines for their copies, as a takeover does. Where its
own is the newest, it writes the record once more and promotes the volume
only on that answer: it loads the volume's key, sets the datasets
writable, mounts them and releases the workload to its machine. Where
another machine's copy is newer, it serves nothing and releases the Lease
to nobody, for the newest copy to take at once. An answer that leaves less
than a watchdog interval of belief -- the machine frozen between the write
and its answer -- promotes nothing. Every write carries the time of the
renewal, so that no write leaves the record as it was: a record written
unchanged would answer with its old version, which a successor would not
see as a renewal.

### Nothing mounted at boot

A class-C dataset is never mounted when a machine starts, and a virtual
machine's disk is not even a device, until the agent has confirmed the
Lease. A machine that returns after a failover finds the Lease naming
another holder, or a higher generation than it recorded, and becomes a
copy, keeping its divergent data aside, as
[Replication and failover](replication-and-failover.md) explains.

### Where the workload may start

The workload's pod is held back from scheduling by a gate,
`atomos.dev/holder`, until the holder's agent narrows it to its own machine
and removes the gate. The volume can be staged on a machine only while that
machine's agent holds the Lease: the last check on the machine itself. A
lost holder's pod object, which would keep a virtual machine from being
started elsewhere, is deleted by the successor once it holds the Lease,
which proves that the old holder has stopped.

## Between sites: a site's standing

A Lease lives in one site's Kubernetes, and a cluster never spans sites,
so the Lease cannot decide between sites. From three sites on, a **site's
standing** does: a lease that the majority of the sites grants to the
active site and renews. Each site runs one acceptor, which keeps its grant
as a Lease in its own Kubernetes; no site can take the standing alone, and
a site that restarts its acceptor still knows whom it granted. The
majority's signed grant to a new site is the switch's certificate: its
token raises the site part of every generation, and it is what the other
sites release their parts of the failed site's restore key against. A
site that loses the majority stops its movable services when its standing
runs out, by the same self-fence as a holder.

With two sites there is no majority. An administrator switches by command,
with four eyes where the project has several administrators, and the
command says it cannot check that the other site is off. A project of two
sites that wants the switch made by itself adds a third, which may be
small but is an ordinary site, with a cluster of its own: atomos offers no
member that only votes.

The site's standing is planned; until it is built, the site part of every
generation is nought.

## What is proved

The rules are proved by a model check that runs the shipped decision
functions on three machines, with systemd's watchdog over every agent,
under every single fault -- a partition, a frozen machine, a hung agent, a
lagging copy, lost answers, a silent kubelet, stale reads, a stepped wall
clock -- starting at each of eight moments and lasting every span, at every
combination of clock rates at the bound of drift, every pair of faults on
a coarser grid, and every drain. It holds nine properties, among them one
writer at every moment -- but for a machine resumed from a freeze, while
its workload is being stopped in the moment it resumed -- no takeover of a
holder not declared lost, no older copy promoted, a drain that loses
nothing and a token that only rises. Seventeen mutants, each with one rule
removed, each break the property that rule protects. Beside the grid it
runs schedules of up to four faults drawn by seed; they found the newest
copy taken over behind when it was weighed from a stopped watch, which the
fresh question of [Which read must be fresh](#which-read-must-be-fresh)
mends, and the rules then held through four million of them.

What the check does not prove is stated with it. Its time moves in ticks:
a write is applied at the end of one and seen by the others at the next,
a delay on the safe side of both formulas, so the holder's formula and
the successor's are shown needed together, not each alone; each is held
to its reasoning by a test of its own. A model whose events fall between
ticks is a later level of it, with the site's standing. And it checks the
rules at a scale it can explore, a Lease of six seconds and a drift of
five per cent; the real values are measured by the acceptance tests.

The research behind the rules measured a prototype of them against a real
Kubernetes and etcd, in 324 fault-injection runs: no two holders at once
inside the bounds, and a wall clock stepped by an hour without effect. A
variant measured on the wall clock instead ran two holders at once after
a step of an hour.

## Caveats

- **A frozen machine writes for a moment.** A machine frozen whole --
  paused, stalled -- longer than its belief runs its workload for a moment
  after it resumes, until its agent's first check stops it. The
  generation keeps those writes out of every copy, but a client that saw
  them acknowledged there loses them. The research measured one to four
  such writes.
- **A paused virtual machine may not see the pause.** A hypervisor that
  pauses a virtual machine may restore its clock on resume, so that the
  boot clock shows no time passed and the agent believes on. Whether a
  holder may be such a machine, or how the agent tells a pause, is
  measured and decided by the acceptance tests on virtual machines.
- **Without the cluster's quorum, nothing moves.** When a site's
  Kubernetes loses its majority, no Lease can be renewed or taken: every
  holder fences itself and no copy can take over, so every class-C
  workload of the site stops, as a database's isolated primary stops.
  This is inherent in a lease without a witness, and
  [Planned operations and outages](planned-operations-and-outages.md)
  says what follows.
- **The bounds are assumptions.** The rules hold while each clock runs
  within a thousand parts per million of real time and a fence lands
  within its margin. That the stop lands within the margin on real
  machines is measured by the acceptance tests.

## Related

- [Replication and failover](replication-and-failover.md)
- [Planned operations and outages](planned-operations-and-outages.md)
- [Quorum, consensus and split brain](../foundations/availability/quorum-and-consensus.md)
- [Secret sharing and thresholds](../foundations/cryptography/secret-sharing.md)
