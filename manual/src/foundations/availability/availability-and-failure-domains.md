---
type: explanation
---

# Availability and failure domains

Every part of a computer fails sooner or later, and a service that runs on
one part stops with it. Availability is the share of time a service does
its job, and the way to raise it is redundancy: a second part that takes
over. This page explains what an availability figure means in minutes,
how the availability of parts combines, why redundancy helps only where
failures are independent, and how the idea of a *failure domain* says where
they are not.

This page builds on [Hosts, interfaces and layers](../networking/hosts-interfaces-and-layers.md)
and [Disks, partitions and filesystems](../storage/disks-and-filesystems.md).

## What availability measures

The availability of a service is the fraction of a period in which it was
up, as its users see it:

```text
availability = time up / (time up + time down)
```

Over a long run, the same figure follows from two averages: the mean time
between failures, MTBF, and the mean time to repair, MTTR.

```text
availability = MTBF / (MTBF + MTTR)
```

The second form shows the two levers. A part can fail less often, which
makes MTBF longer, or a failure can be over sooner, which makes MTTR
shorter. Redundancy works on the second lever: the service fails as often
as before at the level of its parts, but a spare takes over in seconds
instead of the hours a repair takes.

Availability figures are usually written as *nines*, and each nine more
divides the permitted downtime by ten:

| Availability | Down per year | Down per 30-day month |
| --- | --- | --- |
| 99 % (two nines) | 3.65 days | 7.2 hours |
| 99.9 % (three nines) | 8.77 hours | 43.2 minutes |
| 99.99 % (four nines) | 52.6 minutes | 4.3 minutes |
| 99.999 % (five nines) | 5.26 minutes | 26 seconds |

A single restart of a machine takes a few minutes, so four nines leave room
for about one unplanned restart a year, and five nines for none that a
person has to notice. A figure of five nines is therefore a statement that
no failure ever waits for a person: something must detect it and act on it
automatically, within seconds.

How often does hardware fail? One large study of over 100,000 servers in
data centres found that about 8 % of servers had at least one hardware
fault a year, most of them disks (Vishwanath and Nagappan, 2010). A
company with ten servers can expect one of them to fail in most years.

## How parts combine

A service usually needs several parts at once: a power supply, a disk, a
network card, a switch port, a router, the software. If it needs all of
them, they are in *series*, and their availabilities multiply:

```text
A(series) = A1 x A2 x ... x An
```

Ten parts of 99.9 % each, all needed, give 99.0 %: a chain is weaker than
its weakest link, and every link counts.

If the service needs only one of two parts, they are in *parallel*, and it
fails only when both have failed at the same time. With independent
failures:

```text
A(parallel) = 1 - (1 - A1) x (1 - A2)
```

Two machines of 99 % each, either of which suffices, give 99.99 %: two
nines become four. This is the whole promise of redundancy, and it rests
on one word in the formula's condition, *independent*.

{{#diagram availability-and-failure-domains-combined}}

## Failure domains

Two machines that share a power feed both stop when the feed fails. Two
disks bought in the same batch, written in the same pattern, wear out in
the same month. Two routers running the same software meet the same bug
on the same packet. Failures like these are *correlated*, and the parallel
formula, which assumes independence, overstates the availability by orders
of magnitude.

A **failure domain** is a set of parts that one fault can take down
together. Failure domains nest:

- a **disk**, inside
- a **machine**, with its power supply, memory and network cards, inside
- a **rack** or room, with its power feed, its cooling and its switch,
  inside
- a **site**, with its building, its uplinks to the internet and its
  people, inside
- a **region**, with its power grid, its floods and its laws.

{{#diagram availability-and-failure-domains}}

Redundancy only protects against a failure if the copies sit in different
domains at the level of that failure. A mirror of two disks in one machine
survives a lost disk and nothing larger. Two machines in one rack survive a
lost machine, but not a failed power feed. A second site survives a fire,
and is the only thing that does.

Not every failure domain is physical. Software is a failure domain: two
replicas of the same version fail on the same input. A configuration
pushed to every machine at once is one, which is why changes are rolled
out in steps. People are one: an administrator who runs the wrong command
on the cluster, rather than on one machine, takes down all of it. The
discipline of availability is to know which domains a service spans and
which it does not.

## Detection and takeover

Redundancy has two halves. Something must notice that a part has failed,
and something must move the work to the spare. Both take time, and both
can be wrong.

- **Detection** is almost always a missing heartbeat: a part that sends
  "I am alive" at a fixed interval and is declared dead when several in a
  row are missing. A shorter interval detects faster and mistakes a busy
  part for a dead one more often.
- **Takeover** moves whatever clients use to reach the service: an
  address, as [Virtual addresses and VRRP](virtual-addresses-and-vrrp.md)
  explains, or the right to write the data, as
  [Quorum, consensus and split brain](quorum-and-consensus.md) explains.

A part that is cut off rather than dead is the hard case. It may still be
running, and may still believe it is in charge. If the spare takes over
too, two machines serve at once -- the condition called *split brain* --
and a service that keeps data can write two different histories. Every
design for availability is, at heart, a design for this case.

## Kinds of redundancy

Systems arrange their spares in a few standard ways:

- **Active and passive**, also called *hot standby*: one part serves, the
  other waits with everything ready and takes over on failure. Simple, and
  half the hardware idles.
- **Active and active**: every part serves a share of the load, and the
  others absorb the share of one that fails. No hardware idles, but each
  part must have room for the extra load, and the parts must agree on
  shared state.
- **N+1**: as many parts as the load needs, and one more. A failure of one
  costs nothing; a failure of two costs capacity.
- **Stateless replicas**: copies of a service that keep nothing between
  requests can be added, removed and replaced freely. Keeping state out of
  a service is the cheapest availability there is, and why atomos keeps
  its systems image-based.

Planned downtime counts too. A service that has to stop for every update
loses more time to updates than to failures. Two system slots, of which an
update writes the one not running, turn an update into a restart, and a
second machine turns the restart into nothing.

## Caveats

- **Availability is not durability.** A service can be up and serve data
  that was silently lost, and a service can be down while every byte is
  safe. Redundancy for availability is no backup: a deletion or a
  corruption reaches every copy.
- **Independence is an assumption, and usually optimistic.** The formula
  for parallel parts gives the best case. Shared power, shared software,
  shared configuration and shared people make real failures far more
  correlated than the formula assumes.
- **Redundancy adds parts, and parts fail.** Every heartbeat, every
  failover mechanism and every replication link is new software that can
  fail, and a failover that fires when nothing was wrong is an outage of
  its own. Many large outages are caused by the mechanism meant to prevent
  them.
- **Nines are measured somewhere.** A machine that is up while its only
  uplink is down is unavailable to every user. An honest figure is
  measured from where the users are, over a period long enough to hold a
  few failures.
- **A spare that is never used is a spare that may not work.** A takeover
  that has not been exercised recently is a hope, not a mechanism.

## Where atomos uses it

- A router pair puts two routers in separate failure domains behind one
  address, so that clients keep their router, resolver and clock when one
  member fails, as [Router pairs](../../concepts/router-pairs.md) explains.
- Every atomos machine writes an update into the system slot it is not
  running and falls back by itself to the version before, so that an
  update costs a restart and a failed update costs another, as
  [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  describes.
- An atomos system is image-based and keeps its state apart, which makes
  machines replaceable rather than repaired, as
  [Image-based and stateless](../../concepts/image-based-and-stateless.md)
  explains.
- Volumes that do not replicate themselves are copied by atomos to another
  machine of their site and to other sites, as
  [Copies and the planned move](../../concepts/copies-and-the-planned-move.md)
  explains.
- A project's rooms, and its sites outside them, are its failure domains.
  How many independent power feeds supply a room, how many power supplies
  of its own a machine draws through, each on another feed, and how many
  independent switches a machine's bonded sockets reach, are facts the
  project states, and one is assumed where it states none. Where machines
  others depend on share one feed, or reach their networks through one switch, the risk
  analysis raises one finding for the room or the site --
  `single-power-feed` or `single-switch` -- naming every such machine,
  which the build waits on until a second feed or switch is stated or the
  project acknowledges it with a reason. It does so only where the
  project's size makes the risk severe: a household or a small office,
  which waits out a cut of its power anyway, is never told.

## Specifications

- [IEC 60050-192](https://www.electropedia.org/iev/iev.nsf/index?openform&part=192),
  *International Electrotechnical Vocabulary, Part 192, Dependability*,
  which defines availability, reliability, MTBF and MTTR
- [Gray and Siewiorek, 1991](https://doi.org/10.1109/2.84898),
  *High-availability computer systems*, IEEE Computer 24 (9)
- [Vishwanath and Nagappan, 2010](https://doi.org/10.1145/1807128.1807161),
  *Characterizing cloud computing hardware reliability*, the first ACM
  symposium on cloud computing

## Related

- [Virtual addresses and VRRP](virtual-addresses-and-vrrp.md), how an
  address moves to the spare
- [Synchronous and asynchronous replication](replication.md), how the data
  reaches the spare
- [Quorum, consensus and split brain](quorum-and-consensus.md), how the
  spare knows it may take over
- [Continuity objectives](continuity-objectives.md), how much downtime and
  loss a business can bear
- [Redundancy and parity](../storage/redundancy-and-parity.md), redundancy
  within one machine's disks
