---
type: explanation
---

# Quorum, consensus and split brain

A replicated service needs exactly one machine in charge: one primary that
accepts writes, one holder of a volume, one router that answers for an
address. When machines can fail and messages can be lost, deciding which
one that is turns out to be the hardest problem of distributed computing.
This page explains *split brain*, what goes wrong when two machines both
believe they are in charge, how a *majority quorum* prevents it, how the
Raft algorithm builds agreement on it, why a cluster needs three machines
and not two, and how leases and fencing keep a machine that was cut off
from doing harm.

This page builds on [Availability and failure domains](availability-and-failure-domains.md)
and [Synchronous and asynchronous replication](replication.md).

## The problem

Two servers, A and B, share a service. A serves; B watches A's heartbeat.
The heartbeats stop. B cannot know why:

- A has crashed, and B should take over.
- The network between them has failed, A is running and serving its
  clients, and if B takes over, two servers serve.
- A is paused -- a long garbage collection, a virtual machine stopped by
  its host, a disk that hangs for thirty seconds -- and resumes a moment
  later, believing nothing happened.

From B's side, all three look the same: silence. If B waits, a crash
becomes an outage. If B takes over, a partition or a pause becomes
**split brain**: two machines that each accept writes, hand out addresses
or write one disk, each unaware of the other. For a stateless service that
costs little. For data it is a disaster: two histories, each with writes
clients were told succeeded, that no tool can merge automatically.

There is a theoretical floor under this. Fischer, Lynch and Paterson proved
in 1985 that in a system where messages can be delayed without bound, no
deterministic algorithm can guarantee that machines reach agreement if even
one of them may crash. Practical systems get around the result by using
timeouts: they may wait, or refuse, for a while, but they never decide
wrongly.

## The majority

The remedy is to let no machine decide alone. A group of *n* machines
agrees that a decision needs a **quorum**: a majority, more than half of
them, which for *n* machines is `floor(n / 2) + 1`. Any two majorities of
the same group share at least one machine. So two conflicting decisions
cannot both get a majority: the machine they share would have to vote for
both, and it votes only once.

When the network splits, at most one side holds a majority. That side
carries on; the other side knows it is in the minority and stops. Nobody
needs to know whether the others crashed or were cut off.

{{#diagram quorum-and-consensus-partition}}

How many failures a group survives follows from the arithmetic:

| Machines | Majority | Failures it survives |
| --- | --- | --- |
| 1 | 1 | 0 |
| 2 | 2 | 0 |
| 3 | 2 | 1 |
| 4 | 3 | 1 |
| 5 | 3 | 2 |
| 7 | 4 | 3 |

Two machines are no better than one: if either is lost, the other is not a
majority and must stop. A fourth machine adds nothing over three, and a
cluster split two against two has no majority on either side. So clusters
come in odd numbers, and **three is the smallest that survives the loss of
one machine**. To survive *f* failures, a group needs `2f + 1` machines.

### Witnesses

Some systems let a third machine vote without holding data: a *witness*,
also called an arbiter or tie-breaker. It is cheap, and it gives two data
machines a majority. It also adds a failure domain that holds no copy, and
a configuration in which one surviving data machine and the witness carry
on with the only copy there is. Whether a witness is worth that is a design
choice; atomos has made it against witnesses.

## Raft

A majority answers who may decide. A *consensus algorithm* turns that into
a log of decisions that every machine agrees on, in the same order. Leslie
Lamport's Paxos (1989, published 1998) was the first proven one and is
famously hard to understand. Diego Ongaro and John Ousterhout designed Raft
(2014) to be understandable, and it is what etcd, and therefore
Kubernetes, uses.

{{#diagram quorum-and-consensus}}

Raft works in three parts:

1. **Leader election.** Every machine is a *follower*, a *candidate* or the
   *leader*. Time is divided into numbered **terms**. A follower that hears
   nothing from a leader for a random *election timeout* -- 150 to 300
   milliseconds in the paper -- becomes a candidate, starts a new term and
   asks the others for their votes. Each machine votes once per term. A
   candidate with a majority becomes leader. The random timeouts make it
   likely that one candidate starts before the others and wins.
2. **Log replication.** The leader takes every request, appends it to its
   log, and sends it to the followers. An entry is **committed** once a
   majority holds it; only then is it applied and its client answered.
   Since every committed entry is on a majority, and every future leader
   needs a majority's votes, every future leader meets at least one
   machine that holds it.
3. **Safety.** A machine votes only for a candidate whose log is at least
   as up to date as its own. So a leader is always elected with every
   committed entry, and never overwrites one.

A leader from an old term that comes back after a partition sees a higher
term in the first message it receives and steps down at once. The term
number is what makes the old leader harmless.

## Leases and fencing

Consensus decides who leads. The machine that leads still has to *know* it
leads at the moment it acts, and a machine that was paused or cut off may
act on a belief that stopped being true while it was away.

A **lease** is a right that expires: the holder may act until a given time,
and must renew the lease before then. Another machine may take over only
once the lease has run out. That turns the question "is the holder alive?"
into a question of time, and requires that clocks run at nearly the same
rate. They do not need to agree on the time of day; a lease is measured as
a duration on each machine's own clock, with a margin for drift.

A lease alone is not enough, because a holder can be paused after it
checked its lease and before it acts. Two protections close that gap:

- **Fencing tokens.** Each new holder gets a number greater than any
  before: a term, an epoch, a *generation*. Everything the holder writes
  carries the number, and storage refuses a write with a number lower than
  one it has already seen. An old holder that wakes up cannot write
  anything that counts.
- **Self-fencing.** A holder that cannot renew stops its own work before
  its lease runs out, and a *watchdog* -- a timer that restarts or kills
  the process, or the machine, unless it is reset in time -- stops it if
  it hangs and cannot stop itself.

The classical alternative is to switch the other machine off by its power
supply or its management controller, which clusters call *STONITH*, for
"shoot the other node in the head." It works only where such a controller exists and
answers, and it fails exactly when the network to it fails.

## Caveats

- **The minority stops.** A cluster that loses its majority accepts no
  writes, even though machines are up and could serve. This is the price
  of never splitting, and it cannot be engineered away.
- **Two sites cannot decide alone.** Two sites, like two machines, have no
  majority when they lose each other. Deciding automatically takes three,
  or a person.
- **Consensus is slow by nature.** Every committed entry needs a round trip
  to a majority and a write to disk on each. etcd is known to suffer on
  slow disks and on links with high latency, and a cluster spread over
  distant sites makes every decision slow.
- **Crash faults only.** Raft and Paxos assume that machines fail by
  stopping, not by lying. A machine taken over by an attacker can break
  them. Algorithms that tolerate lying machines, *Byzantine* fault
  tolerance, need `3f + 1` machines and are rarely used inside one
  organisation.
- **Clocks matter after all.** Leases assume bounded drift and a clock
  that keeps counting through a suspend. A virtual machine whose host
  pauses it may see no time pass and hold a lease it lost long ago.
- **Membership changes are dangerous.** Adding or removing a machine
  changes what a majority is, and doing it carelessly can create two
  majorities for a moment. Raft has a defined procedure for it.

## Where atomos uses it

- A k3s cluster always keeps its state in embedded etcd, which uses Raft,
  and has one server or at least three, never two and never a witness.
  This part is planned.
- A volume atomos copies has exactly one home, named in its record,
  which a compare-and-swap writes; a planned move releases the old home
  before the new one takes it, and every snapshot carries the generation,
  the fencing token that counts the volume's homes. After an unplanned
  loss nothing takes the volume over by itself: a person decides, as
  [Copies and the planned move](../../concepts/copies-and-the-planned-move.md)
  explains.
- Between sites, atomos acts by itself wherever a majority of the sites
  remains: the stores' writer and every workload of the project whose data
  is in its PostgreSQL or S3 move to the majority by themselves, while a
  workload on ordinary storage, and every site's own workload, starts
  elsewhere only after one administrator declares its site out of service.
  Three sites with one lost keep a majority; two sites with one lost, and
  four with two lost, keep none, and there one administrator's declaration
  decides, after which what replicates itself heals by itself. The sites
  agree through an etcd group of atomos's own, one member per site. This
  part is planned.
- A router pair has two members and therefore no majority, so the standby
  takes over DHCP only when clients go unanswered, as
  [Router pairs](../../concepts/router-pairs.md) explains.

## Specifications

- [Ongaro and Ousterhout, 2014](https://raft.github.io/raft.pdf), *In search
  of an understandable consensus algorithm*, USENIX Annual Technical
  Conference
- [Lamport, 2001](https://lamport.azurewebsites.net/pubs/paxos-simple.pdf),
  *Paxos made simple*
- [Fischer, Lynch and Paterson, 1985](https://doi.org/10.1145/3149.214121),
  *Impossibility of distributed consensus with one faulty process*,
  Journal of the ACM 32 (2)
- [etcd documentation](https://etcd.io/docs/), the key-value store
  Kubernetes keeps its state in
- [Kubernetes, Leases](https://kubernetes.io/docs/concepts/architecture/leases/),
  the lease object holders renew

## Related

- [Synchronous and asynchronous replication](replication.md), what a
  holder sends its replicas
- [Virtual addresses and VRRP](virtual-addresses-and-vrrp.md), a protocol
  of two machines with no quorum
- [Containers and Kubernetes](containers-and-kubernetes.md), which rests
  on etcd
- [Secret sharing and thresholds](../cryptography/secret-sharing.md),
  thresholds applied to keys
