---
type: explanation
area: storage
---

# Data classes and the workload-state rule

Every piece of data a project keeps belongs to one class, and its class
decides the one way it is copied between machines. Nothing is copied twice,
and nothing durable is kept where no class covers it: a workload may write
only to scratch, to a platform service, or to a volume the project has
acknowledged. This page explains the classes, the one path of each, the
workload-state rule and its one acknowledged exception.

The classes and the rule are decided. The derivation of a volume's class,
the rule's check in `atomos validate` and the storage classes are planned.

## Six classes, one path each

| Class | What it holds | Copied between machines by | Copied to another site by | Backed up by |
| --- | --- | --- | --- | --- |
| A. Platform services that replicate themselves | PostgreSQL, the S3 store, Valkey that keeps its keys, etcd, atomos Identity, the metrics and logs stores | the service itself: synchronous replicas, objects spread over machines, consensus | a PostgreSQL replica cluster at the standby site, the S3 store's own replication, and an asynchronous Valkey replica promoted at the switch; etcd never, since a cluster never spans sites | the service's own way: PostgreSQL's write-ahead log and base backups, raw sends of the S3 store's datasets, etcd's snapshot |
| B. A project's own app that replicates itself | OpenSearch, ClickHouse, the members of an app cluster that a reviewed module declares; a foreign image with several replicas, each owning a volume | the app itself, each replica on a volume of its own | the app itself, or nothing | a raw send from each replica's machine, or from one replica the module names |
| C. A volume that does not replicate itself | Forgejo's repositories, Immich's library, a virtual machine's disk | **atomos**: incremental raw ZFS sends to the volume's other machines in the site | **atomos**: the same, to the volume's machine at the standby site | a raw send from the volume's current home |
| D. Stateless workloads | web tiers, workers, schedulers | nothing: there is nothing to copy | nothing | nothing |
| E. A machine's own state | its journal, its device vault, the threat feeds it fetched | never | never | by its kind, as [Backups](backups.md) explains |
| F. Scratch | caches, indexes, temporary files, an evicting Valkey store | never | never | never |

{{#diagram data-classes}}

The class follows from the data, not from the program that keeps it.
A Valkey store that evicts is a cache whose data can be rebuilt: it is
scratch, and never copied to another site. A Valkey store that keeps its
keys holds data that cannot be rebuilt: it is class A, and reaches the
standby site by its own replication, a replica there that follows
asynchronously and is promoted when the site switches. Both are planned,
with the platform services.

Class C is the only class atomos copies itself, and so the only class with
a storage class of its own in Kubernetes, `atomos-replicated`: a ZFS
dataset, or a ZFS volume for a virtual machine's disk, with copies on the
machines the project names for it. Every other volume is `atomos-local`, one
dataset on one machine. Which one a volume gets is a consequence, never a
field: a volume of a self-replicating service, or of a member of an
app cluster, is `atomos-local`; every other volume is
`atomos-replicated`. No line of a project can put a database on
`atomos-replicated`, so no data is replicated twice by construction, not
by a check that might be forgotten.

### Pool redundancy is not a second replication

A machine's pool keeps its own redundancy, a mirror or RAID-Z, beneath a
class-C volume and its copies. The two protect against different
failures: the pool against a lost disk, with nothing moved and no loss;
the copy on another machine against a lost machine, started by an
administrator's declaration and losing what was written since the copy
arrived. Without the pool's redundancy, every failed disk would become a
lost machine whose workload waits for a person. `atomos
validate` prints what a volume occupies in all: its size, times its
pool's factor, times its copies, and the hubs' backups.

## The workload-state rule

**Persistent workload state is forbidden by default, in containers and
virtual machines alike.** A workload may write to three kinds of place:

- **Scratch**: a path that may vanish at any restart, replacement or move
  -- in memory by default, or on disk with a size. Disk scratch is a ZFS
  dataset of the replica's own, held to its size and encrypted with a key
  that exists only in memory, so that a reboot erases it; it is destroyed
  with the replica and never backed up. A search index rebuilt from the
  database, thumbnails and build caches belong there.
- **A platform service**: a database, a key-value store, a bucket of the
  S3 store, the mail relay. A workload's logs are never written to its
  disk; they are collected from its output and shipped.
- **An acknowledged volume**, below.

Every other path a workload writes that would survive a restart -- a
volume, a path of the machine's own, a writable root file system, a
virtual machine's disk beyond the overlay that vanishes with it -- is
refused by `atomos validate` at its line. The check is project-wide: the
workloads of atomos's own modules pass the same check as a project's own.
At run time, a container's root file system is read-only and a virtual
machine's root is the image's, verified by dm-verity, with an overlay that
lives as long as the instance; a write anywhere else fails.

About half of thirty popular self-hosted apps run entirely on a
database, a key-value store and the S3 store. atomos's modules make each
app they bring as stateless as it allows: PostgreSQL in place of
SQLite, files in the S3 store.

## The acknowledged exception

Some apps cannot keep their data anywhere but a local file system, among
them Forgejo and Gitea, Immich, Paperless-ngx, Jellyfin, Home Assistant,
Dovecot, the Odoo file store. For them, a volume is allowed as an
acknowledged weakening:

- **The warning `local-state`** names the volume and its cost: the
  workload that mounts it runs once; when its machine is lost it waits
  until the machine returns or an administrator starts it from a copy,
  losing what was written since that copy arrived; and maintenance pauses
  the workload while its volume moves.
- **The acknowledgement names the volume** and says why, as every
  acknowledgement in atomos does.
- **The workload runs as one replica.** Replicas sharing one such volume
  are refused: two machines can never write one volume.
- **atomos copies the volume**, as class C, to the machines the project
  lists for it, and moves it without loss when the move is planned. When
  its machine is lost, nothing starts it elsewhere by itself: one
  administrator's declaration starts it from a copy, as
  [Copies and the planned move](copies-and-the-planned-move.md) explains.
- **A volume whose list names one machine alone in a site of three or
  more** has no copy in its site: a further weakening,
  `local-state-single-copy`, which names the line that adds a second
  machine.

A warning appears only where its cost is provable. A reviewed module that
declares its app replicates itself gets a volume for each replica
and no warning: that is class B. A foreign image with several replicas,
each owning a volume, is class B too, each volume `atomos-local`, and
gets neither a warning nor a hint, because atomos cannot prove anything
about its replication either way; whether it works is
shown by a test that stops a replica and checks that the data is complete.

## Caveats

- **The rule moves work into the modules.** An app atomos brings
  must be configured to keep its state in the platform services, which
  some allow only at their first installation. Nextcloud can put its files
  in object storage only from the start.
- **A delay before data reaches the platform is a window of loss.**
  Synapse writes media to its file system first; until it reaches the S3
  store, it is in scratch.
- **Class B rests on the app.** atomos takes a reviewed module's
  word that its app replicates itself correctly, and tests it at
  the acceptance; it cannot see inside.

## Related

- [High availability in the app](high-availability-in-the-app.md)
- [Copies and the planned move](copies-and-the-planned-move.md)
- [Backups](backups.md)
- [Image-based and stateless](image-based-and-stateless.md)
- [Snapshots, send and receive](../foundations/storage/snapshots-and-replication.md)
- [Redundancy and parity](../foundations/storage/redundancy-and-parity.md)
