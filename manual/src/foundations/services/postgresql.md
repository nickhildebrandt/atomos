---
type: explanation
---

# PostgreSQL and the write-ahead log

A database has to keep a promise a file system does not make: once it says
that a change is stored, the change survives a crash, a power cut or the
loss of a disk, and nobody ever sees half of it. PostgreSQL keeps that
promise with one mechanism, the write-ahead log, WAL, on which its crash
recovery, its backups and its replication all rest. This page explains what
a transaction guarantees, how the log makes the guarantee hold, how the same
log feeds a standby on another machine, synchronously or not, and how a
client proves who it is.

This page builds on [Disks, partitions and filesystems](../storage/disks-and-filesystems.md)
and [Synchronous and asynchronous replication](../availability/replication.md).

## Relational databases and transactions

PostgreSQL is a relational database: it keeps data in tables of rows, and
programs ask for it and change it in SQL, the language ISO/IEC 9075
standardises. It began in 1986 as POSTGRES at the University of California,
Berkeley, and is developed in the open by a community; a new major version
comes every year and is supported for five.

Every change happens inside a *transaction*, which gives four guarantees,
named ACID:

- **Atomicity.** A transaction happens whole or not at all. A transfer
  that takes money from one account and gives it to another never does only
  the first.
- **Consistency.** Every rule the database declares, such as a unique key
  or a reference between tables, holds after every transaction.
- **Isolation.** Transactions that run at the same time do not see each
  other's unfinished changes. PostgreSQL does this by *multi-version
  concurrency control*, MVCC: a change writes a new version of a row, and
  each transaction sees the versions that were committed when it began. A
  reader never waits for a writer.
- **Durability.** Once the database answers that a transaction committed,
  it stays committed, whatever happens next.

Durability is the expensive one, and the write-ahead log is how PostgreSQL
pays for it.

## The write-ahead log

{{#diagram write-ahead-log}}

The data files of a database are large and changed in scattered places.
Writing every changed page to disk before every commit would be slow, and a
crash in the middle of writing would leave pages half old and half new. So
PostgreSQL writes a change twice, in an order that makes a crash harmless.

1. **Into the log first.** Every change is described as a *WAL record* and
   appended to the log, in order. At commit, the log up to the transaction's
   commit record is written and *flushed*: the operating system is told to
   put it on stable storage, and PostgreSQL waits until it has.
2. **Commit is answered.** Only then does the client hear that the
   transaction committed.
3. **Into the data files later.** The changed pages stay in memory and are
   written to the data files at leisure. At a *checkpoint*, every few
   minutes, all pages changed so far are written, and the log before that
   point is no longer needed for recovery.

After a crash, PostgreSQL reads the log from the last checkpoint and replays
every record: *redo*. Whatever the data files missed, the log has. Writing
the log is fast, because it is appended in one place, and that is the trick:
one sequential write per commit instead of many scattered ones.

A page torn by a crash in the middle of its write could not be repaired by
replaying a small change onto it. PostgreSQL therefore writes the whole page
into the log the first time it changes after a checkpoint, *full-page
writes*, and replays from that copy.

The log is stored as a sequence of files called *segments*, 16 MiB each by
default, named by their position. Each record has a *log sequence number*,
LSN, its byte position in the endless log, by which every part of the
system says how far it has come.

## Checksums

The log protects against a crash, not against a disk that returns wrong
data. *Data checksums* add a checksum to every page of the data files, which
PostgreSQL checks whenever it reads the page, so that silent corruption is
found instead of passed on to a client or a standby. Since PostgreSQL 18, a
new database cluster has them by default.

## Archiving and recovery to a point in time

The same log makes backups exact. A *base backup* is a copy of the data
files, taken while the database runs. *WAL archiving* copies every finished
segment to a safe place. Together they let a database be restored to any
moment after the base backup: copy back the files, replay the archived log
up to the moment wanted, for example to just before a table was dropped by
mistake, and stop. This is *point-in-time recovery*.

How much a lost database loses depends on how often segments reach the
archive: a segment is archived when it is full, or when a timeout forces a
switch.

## Streaming replication

A *standby* is a second server that receives the primary's log as it is
written, over a network connection, and replays it continuously. It is a
copy, at most a little behind, and it can answer queries that only read.
If the primary fails, the standby is *promoted* and takes over.

How far behind it may be is the central choice, set by
`synchronous_commit` on the primary:

| Setting | The commit is answered when the log is | Lost if the primary fails |
| --- | --- | --- |
| `off` | in the primary's memory | the last fraction of a second, even without a failover |
| `local` | flushed on the primary | what the standby had not received |
| `remote_write` | flushed on the primary and written, not flushed, on the standby | only if both fail at once |
| `on` | flushed on the primary and on the standby | nothing committed |
| `remote_apply` | flushed on both and replayed on the standby | nothing; a read on the standby sees it at once |

The standbys a commit waits for are named in `synchronous_standby_names`.
With several standbys, a *quorum* can be asked for: `ANY 1 (b, c)` lets a
commit wait for whichever of two standbys answers first, so that one slow
or failed standby does not hold the primary up.

{{#diagram write-ahead-log-synchronous}}

## Authentication

Before a client may run a query, the server decides who it is and what it
may do, by the rules of `pg_hba.conf`, read top to bottom, each naming a
connection type, a database, a role, an address range and a *method*:

- `scram-sha-256` proves a password without sending it, and the server
  keeps only a salted, iterated hash of it;
- `cert` takes a client certificate from the TLS connection, checks it
  against the CA the server trusts, and maps its name to a role;
- `peer` takes the user of a local socket from the operating system.

What a role may do is granted per database, schema, table and column. A
service that owns one database and nothing else, and logs in by a
certificate it cannot type wrong or leak in a configuration file, is the
least privilege PostgreSQL can express.

## Caveats

- **A synchronous standby can stop the primary.** If the commit waits for a
  standby that is gone, every write waits. A quorum of several standbys
  keeps the wait from hanging on one of them.
- **Asynchronous replication loses the newest commits** on a failover, and
  the client was told they were stored.
- **Replication copies mistakes.** A table dropped on the primary is
  dropped on every standby within milliseconds. A standby is not a backup;
  only an archive with point-in-time recovery undoes a mistake.
- **Two primaries ruin both.** A standby promoted while the old primary
  still takes writes creates two histories that cannot be merged. Promotion
  needs a single decision, which [Quorum, consensus and split brain](../availability/quorum-and-consensus.md)
  explains.
- **Major versions need an upgrade step.** The data files of one major
  version are not those of the next; they are converted by `pg_upgrade` or
  dumped and loaded.
- **Old row versions accumulate.** MVCC leaves dead versions of rows, which
  *vacuum* has to clear, and transaction numbers wrap around after about
  two billion transactions if vacuum falls behind.
- **Flushing must mean flushing.** The guarantee rests on the disk keeping
  what it said it kept. A disk cache without power protection that
  acknowledges early breaks durability without any error.

## Where atomos uses it

- PostgreSQL is planned to run on atomos only through CloudNativePG, an
  operator in the cluster's Kubernetes that manages a primary and its
  standbys, with one database cluster per service or per group of
  services that must stay consistent with each other.
- From three machines on, each cluster is to have three instances on
  different machines, with quorum synchronous replication, data checksums
  on, and the log archived to the backup hub, as
  [Copies and the planned move](../../concepts/copies-and-the-planned-move.md)
  and [Backups](../../concepts/backups.md) describe for the volumes around
  it.
- Each service is to log in to its own database with its own least-privilege
  role by a client certificate from atomos's CA, never by a password, and
  connections are to prefer the hybrid post-quantum key agreement.

## Specifications

- [PostgreSQL, wal](https://www.postgresql.org/docs/current/wal.html),
  *Reliability and the Write-Ahead Log*, the PostgreSQL documentation
- [PostgreSQL, high-availability](https://www.postgresql.org/docs/current/high-availability.html),
  *High Availability, Load Balancing, and Replication*, the PostgreSQL
  documentation
- [PostgreSQL, continuous-archiving](https://www.postgresql.org/docs/current/continuous-archiving.html),
  *Continuous Archiving and Point-in-Time Recovery*, the PostgreSQL
  documentation
- [PostgreSQL, client-authentication](https://www.postgresql.org/docs/current/client-authentication.html),
  *Client Authentication*, the PostgreSQL documentation
- [RFC 5802](https://www.rfc-editor.org/rfc/rfc5802), *Salted Challenge
  Response Authentication Mechanism (SCRAM)*, and
  [RFC 7677](https://www.rfc-editor.org/rfc/rfc7677), its SHA-256 variant
- [ISO/IEC 9075](https://www.iso.org/standard/76583.html), the SQL standard

## Related

- [Synchronous and asynchronous replication](../availability/replication.md),
  the trade-off in general
- [Quorum, consensus and split brain](../availability/quorum-and-consensus.md),
  who may be primary
- [Continuity objectives](../availability/continuity-objectives.md), what a
  failover may lose and how long it may take
- [Certificates and TLS](../cryptography/certificates-and-tls.md), the
  certificates services log in with
