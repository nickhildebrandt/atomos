---
type: explanation
area: storage
---

# High availability in the app

atomos makes a service highly available where the service itself can be:
in the app, never beneath it in a shared or mirrored disk. Machines
and the workloads on them are interchangeable, and the state that must
survive a lost machine lives in services that keep their own copies on
several machines -- PostgreSQL, Valkey and atomos's own S3 store. Virtual
machines follow the same rules as containers. This page explains that
model, what it gives, what it costs, and the replicated disks that atomos
deliberately does not offer.

The model is decided and mostly planned. What is built is the part that
decides what a copy of a volume atomos copies pulls, and each step of a
planned move of it, described in
[Copies and the planned move](copies-and-the-planned-move.md); the
cluster it runs in, the platform services and the virtual-machine sets
follow as their rows on the roadmap.

## Compute that can be replaced, state that copies itself

The large clouds build their highly available services the same way:
the machines that compute are disposable, an instance lost is an instance
replaced, and the state lives in data services that replicate themselves
-- a managed database with its own synchronous replicas, an object store
with copies in several zones. atomos brings that model onto the machines
of a project:

- **The database** is PostgreSQL run by CloudNativePG, one cluster per
  service, its replicas written quorum-synchronously, so that an
  acknowledged transaction survives a lost machine. CloudNativePG fails
  over by itself and fences a primary that is cut off.
- **The key-value store** is Valkey; a store that must not lose its keys
  has replicas and Sentinel, which promotes a replica when the primary is
  lost. An isolated primary refuses writes by Valkey's own
  `min-replicas-to-write`: it accepts a write only while enough replicas
  answer it, which a primary cut off from them never has.
- **Files** go into atomos's own S3 store, which spreads each object over
  several machines, so that a lost machine costs no object, and keeps its
  index in the workload's PostgreSQL.
- **The workloads** are stateless: they read their configuration from the
  image and the project, keep their state in those services, and may be
  stopped, replaced and started on another machine at any time.

{{#diagram high-availability-in-the-app}}

A failure therefore has one owner. The app that keeps the data
also decides when a copy takes over, with what it knows of its own data:
a database knows which replica has every committed transaction; a block
device beneath it knows only blocks.

## Three kinds of workload

A workload is a set of replicas of one image, and what atomos does when a
machine is lost follows from which kind of set it is. The kind is a
consequence of what the project writes, never a field of its own, and
`atomos validate` prints it with the line it follows from.

- **Interchangeable replicas** -- a web tier, workers -- are alike. A lost
  machine's replicas are started again elsewhere; for a moment there may be
  one more than written, which an image that may run several times
  tolerates by definition. Their number follows the load between the
  fewest and the most the project writes, `minimum_replicas` and
  `maximum_replicas`, and the autoscaler of Kubernetes adds replicas as
  their processor and memory use rise and gives them back slowly as it
  falls -- once the metrics server that measures them runs, which comes
  with the cluster's images -- and starts none the machines have no room
  for beside what each keeps for itself. Only interchangeable replicas get
  more: a workload that keeps its state on a volume runs once, and either
  bound beside its volume is refused (decision 0431).
- **Ordinal members** each carry a fact of their own: an address on a
  network, a member's name in an app's cluster, a database
  instance. They never move by themselves. The survivors of their
  app carry the service, and a member returns with its machine.
- **Single-active** workloads must never run twice at once: a scheduler,
  a job runner without locking of its own. A workload of one replica is
  single-active unless its module or the project says otherwise. It holds
  a Kubernetes Lease and stops itself when it can no longer renew it --
  atomos's own services through their own leader election, a foreign
  image through its own. A foreign image without leader election of its
  own is not kept from running twice while a machine is cut off: atomos
  generates no lease guard for it.

Routing stands outside this model. What a machine needs to run its
networks -- its DHCP, its resolver and its clock -- never depends on the
cluster, a database or any other machine, and two machines that run one
network act as one by themselves, as [Router pairs](router-pairs.md)
explains.

## Virtual machines are treated like pods

A virtual machine atomos runs in its cluster is a workload like any
other, written in the same way; only its image differs: an atomos machine
of the project, built and signed as every machine is, where a container
names an image by its digest.

- **Replaced, not repaired.** An update starts instances of the new image
  and stops the old ones under the workload's disruption budget, as a
  container's update does. Nothing is updated inside a running instance.
- **Stateless instances.** An instance holds no vault and no durable
  state of its own: its identity is a key born in its virtual TPM at each
  start and certified by the machine it runs on, its journal is shipped
  as it is written, and its disk beyond the signed image is an overlay
  that vanishes with it -- unless the project gives a single instance an acknowledged
  volume of its own, which atomos copies as a volume that does not
  replicate itself.
- **Live migration only for a single replica.** A set of two or more is
  served better by replacement: a drain cost two failed probes in 2,394 in
  the research, while a live migration broke new connections for about
  three seconds as the address changed. Only a single replica without a volume
  is live-migrated when its machine is drained.

On a hypervisor atomos does not run -- Proxmox VE, VMware -- an atomos
virtual machine is an ordinary machine with its own disk, vault and
backups, and none of this applies.

## What a lost machine costs

Kubernetes declares a machine lost when it has not heard from it for about
fifty seconds, its default, which atomos keeps. atomos's workloads tolerate
a machine that is not ready for thirty seconds rather than Kubernetes'
five minutes, so that a lost machine's replacements start about eighty-five
seconds after it fails; a network interruption shorter than that moves
nothing. A workload that keeps its state on a volume atomos copies is not
started elsewhere at all: it waits for its machine, or for an
administrator who starts it from a copy, as
[Copies and the planned move](copies-and-the-planned-move.md) explains.
The research measured the rest end to end on a three-machine cluster:

| Kind | What happens | Measured |
| --- | --- | --- |
| Interchangeable replicas | with three replicas, about a third of new connections fail until the lost machine's endpoints are withdrawn, with two about half; replacements start | endpoints withdrawn 45 to 57 seconds after the machine failed; a replacement pod ready after 88, a virtual machine running after 91 |
| Single-active | the Lease runs out long before the replacement starts, which then takes it | as for interchangeable replicas |
| Ordinal member | waits for its machine; its app's survivors serve | none: the member does not move |
| A single instance with a volume atomos copies | waits for its machine, or for an administrator's declaration that starts it from a copy | none: nothing moves by itself |
| Database | CloudNativePG promotes a synchronous replica | measured at the acceptance on virtual machines |
| S3 store | serves from the surviving machines; writes wait while its PostgreSQL fails over | measured at the acceptance on virtual machines |

## What atomos deliberately does not offer

The large clouds also sell the other answer: a block disk replicated
beneath the machine -- Google's regional persistent disk, Azure's
zone-redundant disk, Amazon's block volume mirrored across zones. An app
that cannot cluster gets a disk that survives the loss of a zone, and
nothing in the app changes. The on-premises virtualization platforms
build their high availability the same way, on shared or replicated block
storage. Proxmox VE also offers the precedent that atomos follows for an
app that cannot cluster: its storage replication copies a virtual
machine's ZFS volumes to another machine by asynchronous ZFS sends, every
fifteen minutes by default, with the loss it states.

atomos does not, and the decision is deliberate:

- **A replicated disk cannot know the app's state.** It copies blocks in
  the order they arrive. A write the app has not yet flushed is on neither
  copy, so after a failover the app finds its disk as after a power cut,
  and Google itself says that its regional disks do not protect against an
  app's own corruption. A database's or an object store's own replication
  knows what a transaction is.
- **Two machines may believe they own one disk.** A disk mirrored under an
  app that does not expect it needs fencing -- a third party that
  switches the old machine off by its power supply or its management
  controller before the new one writes. atomos needs no such third party:
  no disk is shared, nothing is started elsewhere after a loss without a
  person's declaration, and a volume atomos copies has one home, which a
  planned move releases before the next takes it, every copy holding each
  to its generation, as
  [Copies and the planned move](copies-and-the-planned-move.md)
  explains.
- **Every write pays for it, in every app.** A replicated block layer
  puts a network round trip under every write of every workload, the
  databases' included, which replicate themselves already: two
  replications of one piece of data, which atomos never makes.
- **It is a second storage system to run.** One technology for all data,
  ZFS, one way to back it up and one way to encrypt it is less to secure,
  upgrade and understand.

The price is stated openly. For an app that cannot cluster, a disk
replicated synchronously would lose less than atomos's copies do: nothing
acknowledged, where a copy made every few minutes loses what was written
since. atomos accepts that loss for the preceding reasons, and states it for
each such app, as [Copies and the planned move](copies-and-the-planned-move.md)
tabulates; an app that may lose nothing belongs on a service that
replicates itself synchronously.

The candidates were each weighed and rejected:

| Rejected | What it is | Why not |
| --- | --- | --- |
| Ceph | a distributed block, file and object store | dropped as a whole: its daemons, quorum and memory on every machine, a second encryption beside ZFS's, and replication beneath apps that replicate themselves |
| DRBD and LINSTOR | a block device mirrored between two machines | a replicated block layer; fencing needed against two primaries |
| Longhorn | replicated block volumes for Kubernetes | a replicated block layer of its own beside ZFS |
| GlusterFS | a distributed file system | a replicated file layer beneath apps that do not expect one, with the same need for fencing |
| NFS | one server's file system shared over the network | not highly available itself: its server is the single point of failure, and apps that share it from several replicas see coherency faults |
| A block layer on the S3 store | disks built from objects | a replicated block layer by another name, every block read and written over the network to a store made for whole objects |

What atomos offers instead for an app that cannot cluster is
described in [Data classes and the workload-state rule](data-classes.md):
it runs once, and atomos copies its volume to other machines by ZFS
snapshots, with a stated loss.

## Caveats

- **Apps that cannot cluster pay a price.** Forgejo, Immich,
  Paperless-ngx, Jellyfin, Home Assistant and Dovecot keep their data in
  a local file system and run once. When their machine is lost they wait
  until it returns or an administrator starts them from a copy, which is
  made every few minutes and so lacks what was written since it arrived;
  maintenance pauses them while their volume moves.
- **A volume cannot be larger than one machine's pool**, and there is no
  file system shared by several replicas. Large data belongs in the S3
  store, which spreads over machines.
- **A lost machine is noticed after about fifty seconds**, Kubernetes'
  default. That sets the floor of every recovery that waits for
  Kubernetes, the database's included. atomos does not lower it: a shorter
  time would declare healthy machines lost under load, and upstream chose
  the default for that reason.
- **The stateless model is new on premises.** No on-premises
  virtualization platform keeps its workloads stateless and puts their
  high availability in self-replicating platform services alone; their
  high availability rests on shared or replicated storage, or, in Proxmox
  VE's case, on ZFS copies beneath the virtual machine. atomos's acceptance
  tests break machines, networks and clocks on purpose to show that the
  model holds.

## Related

- [Data classes and the workload-state rule](data-classes.md)
- [Copies and the planned move](copies-and-the-planned-move.md)
- [Planned operations and outages](planned-operations-and-outages.md)
- [Availability and failure domains](../foundations/availability/availability-and-failure-domains.md)
- [Containers and Kubernetes](../foundations/availability/containers-and-kubernetes.md)
- [Virtual machines](../foundations/availability/virtual-machines.md)
