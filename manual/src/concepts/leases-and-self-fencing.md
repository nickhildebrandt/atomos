---
type: explanation
area: storage
---

# Leases, self-fencing and generations

A volume atomos replicates must never be written by two servers, through
every partition, pause, hang, clock fault and lost answer -- and a server
whose network merely falters must not cause a failover. atomos holds both
with three mechanisms that
[Quorum, consensus and split brain](../foundations/availability/quorum-and-consensus.md)
explains in general: a lease that says who may write, a holder that stops
itself before its lease may have run out, and a generation that every copy
holds each holder to. This page explains how atomos combines them, with the
numbers it uses, and what is proved and what is not.

The rules are built, as a library that decides and does nothing, and
proved by a model check. The node agent on each server that carries them
out, `atomos-holder`, holds the Leases, stops a workload under its
watchdog and fences; what it does with a volume -- the seal, the
promotion, a takeover with copies -- and the agreement between sites are
planned. Until the seal is built, the agent holds no workload whose pod
claims a volume.

## One Lease per workload, held by the server

Each workload with a class-C volume has one Kubernetes Lease, which covers
all of its volumes, so that they fail over together. The Lease is held by
`atomos-holder`, a service on every server, never by the workload: the
agent is what can make a dataset writable, so it is what must hold the
right to, and the workload holds no credential for Kubernetes' API.

Every change of the Lease is a compare-and-swap: a write that names the
version of the record it read, and fails where another write came first.
Two servers that try to take a volume at the same moment cannot both
succeed.

Each server's agent is a user of its own in Kubernetes,
`atomos:holder:<server>`, by a client certificate the cluster's
authority issues it at every boot. A server's own credentials cannot
serve, as Kubernetes holds them to the server's own node, never a workload's
Lease or a pod not yet bound to it.

## The generation

The Lease counts its holders in `leaseTransitions`. An admission policy in
Kubernetes' API makes that count a **fencing token**: on every write, it
may rise by exactly one when the holder changes, and not otherwise, and
the new holder must be one of the volume's machines, which only the
storage driver's controller names. An agent may write a Lease only as its
holder or as the server taking it. The API server itself then refuses a
count that goes backwards, and a server that holds no copy cannot take the
Lease.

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
clock that counts since the server started, through a suspend too, and
that no time server steps: a wall clock stepped by an hour changes
nothing.

{{#diagram leases-and-self-fencing}}

When the belief would run out without a newer renewal -- the server cut
off, the API unanswered -- the holder **fences itself**, and it does so
early: a whole watchdog interval before the belief ends. A renewal that
fails is retried at the next; an outage of the API of up to 6.985 seconds
passes unnoticed, and a longer one stops the workload until the agent can
confirm the Lease again, when it starts the workload where it was.

1. It stops the workload's processes at once: it freezes their control
   group, so that a container Kubernetes starts again starts frozen,
   kills it with `cgroup.kill`, and confirms within half a watchdog
   interval that the group is empty -- and in any case before the belief
   ends, the deadline the agent hands the stop, whatever held the stop's
   start back. A workload whose control group Kubernetes has not made yet
   is not there yet, never stopped: the agent keeps it recorded and stops
   it again at every check, until the API says it is gone or bound to
   another server.
2. It **seals** the volume: sets its datasets read-only and snapshots what
   was written since the newest snapshot, tagged with its generation.
3. Where the stop is not confirmed in time -- a process stuck in the
   kernel -- it resets the machine.

## The watchdog over the agent

An agent that hangs cannot fence itself, so systemd watches it, with a
watchdog interval of two seconds. The agent checks its decisions at least
twice an interval, and reports to the watchdog only while its belief lasts
at least a whole interval more. A hung agent is therefore killed, with
`SIGKILL`, no later than its belief ends, and the program its unit runs
after it stops every workload the agent started. The agent, started anew,
seals the volume as its first step, before it reads the Lease. A healthy
agent has fenced itself before the watchdog's time comes, so the watchdog
never kills it. The agent's records of what it started outlast it: where
the stop could not be carried out, the agent started anew stops each
workload again; a stop that fails -- it could not start, ran out of
time, or its reset was refused -- resets the machine itself; and the stop
is there while the machine shuts down, as the agent is stopped before
it. A hung kernel is reset by the machine's hardware watchdog. On a
virtual machine whose hypervisor gives it none, the kernel's software
watchdog, `softdog`, stands in, loaded at boot; a kernel hung hard
enough may not fire it, as Proxmox's documentation says of its own use
of it, so a virtual server that holds guarded workloads is better given
an emulated one -- QEMU's `i6300esb`. A physical server without one
keeps none. The stop runs as a process of its own, without the network,
which alone may write the pods' control groups and reset the machine;
the agent that talks to Kubernetes holds no privilege at all.

## Taking over

A copy takes the volume over only when four things hold at once:

- **Kubernetes declared the holder's server lost.** The Lease alone never
  starts a failover: a transient outage of the API that delays a renewal
  would otherwise turn into a failover that loses data.
- **The copy itself saw the record unchanged** for 16.015 seconds on its
  own boot clock: the Lease's fifteen seconds, with a margin for a clock
  that runs fast and a second more.
- **No other server reports a newer copy** than its own.
- **Its compare-and-swap succeeds**, naming it and raising the generation
  by one.

The holder's belief ends before the copy's wait does, by almost a second
of real time, the successor's margin, whatever their clocks do while each
runs within a thousand parts per million of real time. A record that no
holder ever took is taken without the verdict and the wait.

### Confirmed before it serves

An agent that finds the Lease naming it -- at start, or after it took it
-- writes the record once more and promotes the volume only on that
answer: it loads the volume's key, sets the datasets writable, mounts them
and releases the workload to its server. An answer that leaves less than a
watchdog interval of belief -- the machine frozen between the write and
its answer -- promotes nothing. Every write carries the time of the
renewal, so that no write leaves the record as it was: a record written
unchanged would answer with its old version, which a successor would not
see as a renewal.

### Nothing mounted at boot

A class-C dataset is never mounted when a server starts, and a virtual
machine's disk is not even a device, until the agent has confirmed the
Lease. A server that returns after a failover finds the Lease naming
another holder, or a higher generation than it recorded, and becomes a
copy, keeping its divergent data aside, as
[Replication and failover](replication-and-failover.md) explains.

### Where the workload may start

The workload's pod is held back from scheduling by a gate,
`atomos.dev/holder`, until the holder's agent narrows it to its own server
and removes the gate. The volume can be staged on a server only while that
server's agent holds the Lease: the last check on the server itself. A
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
removed, each break the property that rule protects.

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
