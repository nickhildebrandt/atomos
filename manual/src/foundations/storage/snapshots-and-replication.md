---
type: explanation
---

# Snapshots, send and receive

Data has to be kept as it was at a moment -- before an update, before a
mistake, before an attack -- and it has to be copied to another machine
without copying all of it every time. In ZFS both follow from copy-on-write:
a snapshot costs nothing to take, and the difference between two snapshots
is known without reading the data. This page explains snapshots, clones and
bookmarks, how a snapshot or the difference between two becomes a stream
that another pool receives, what a raw stream of an encrypted dataset
carries, and where these mechanisms stop being enough.

This page builds on [ZFS pools and datasets](zfs.md).

## Snapshots

{{#diagram snapshots-and-replication}}

Because ZFS never overwrites a block in use, the blocks of a dataset as it
was a minute ago are all still on disk, until ZFS frees them. A *snapshot*,
written `tank/db@monday`, is nothing more than ZFS's promise not to free
them: it keeps the root of the dataset's tree as it stood at that moment,
and every block reachable from it stays.

- **Taking one is instant** and writes almost nothing, whatever the size of
  the dataset. Taking one of many datasets at once, in one command, gives
  them all the same moment, which matters where several services' data
  belong together.
- **It costs space only as the dataset changes.** A block the live dataset
  replaces stays allocated for the snapshot. A dataset rewritten entirely
  each day therefore costs its own size again for each daily snapshot kept.
  ZFS shows this as each snapshot's `used` and as the dataset's
  `usedbysnapshots`.
- **It is read-only**, and can be read in place, below the dataset's
  `.zfs/snapshot` directory or by mounting it.
- **A rollback** returns the dataset to its newest snapshot and discards
  everything after it. Returning to an older one destroys the snapshots in
  between.
- **A clone** is a writable dataset that starts as a snapshot and shares
  its blocks, so that a copy of a large dataset for a test costs only what
  the test changes.
- **A hold** is a named tag on a snapshot that keeps it from being
  destroyed until the tag is released, whoever asks.

Every block records the *transaction group* in which it was written, its
*birth time*. That number is what makes the rest of this page cheap: the
blocks that changed between two snapshots are exactly those born after the
first one, and ZFS finds them by walking the tree and skipping every
subtree whose pointer says it is older.

## Bookmarks

A snapshot keeps its data. Sometimes only its moment is needed: the
machine that sent its data elsewhere wants to remember what it sent, so
that next time it sends only what is new, without keeping the old blocks
on its own disks. A *bookmark*, written `tank/db#monday`, keeps exactly
that: the snapshot's identity and its birth time, and no data. A bookmark
can be the starting point of an incremental stream, never a source of
files.

Every snapshot and bookmark also carries a *GUID*, a random 64-bit number
ZFS gives it when it is taken and that a stream carries along. Two pools
recognise the same snapshot by it, whatever each calls it.

## Send and receive

{{#diagram snapshots-and-replication-send}}

`zfs send` turns a snapshot into a *stream*: a sequence of records that
another pool turns back into the same dataset with `zfs receive`. The
stream can travel through a pipe, a network connection or a file.

- A **full stream** carries every block of one snapshot.
- An **incremental stream** carries what changed from an earlier snapshot,
  or bookmark, to a later one: with `-i` the difference between two, with
  `-I` every snapshot in between as well. The receiver must hold the
  earlier snapshot, by its GUID, unchanged since; otherwise it refuses.
- **`receive -F`** first rolls the receiving dataset back to the common
  snapshot, discarding what was written on the receiving side and any
  snapshots the sender no longer has. It makes replication convenient and
  makes the receiver obey the sender's history, deletions included.
- A **resumable receive** keeps a token of where an interrupted stream
  stopped, so that the sender can continue from there.

Because ZFS knows which blocks are new by their birth time, an incremental
send of a dataset of several terabytes in which a few megabytes changed
reads and sends a few megabytes. Tools that compare files, such as rsync,
have to read both sides in full to find the same difference.

### Raw streams of encrypted datasets

An encrypted dataset can be sent two ways. A normal send decrypts each
block on the sender and sends it in the clear, so the receiver must
encrypt it again with a key of its own. A *raw* send, `zfs send -w`,
sends the blocks exactly as they lie on disk: encrypted, with their
authentication codes. The receiver stores them as they are and never holds
the key.

A raw stream therefore lets an untrusted machine keep, check and thin a
copy without being able to read it: the receiver can verify each block's
checksum, scrub it and destroy old snapshots, all without the key, because
ZFS checksums the ciphertext. Only the owner of the key can read the data
again. [Encryption at rest](encryption-at-rest.md) explains what a raw
stream still leaves visible.

## Replication and backup

Send and receive serve two purposes that look alike and are not:

- **Replication** keeps a second copy of a dataset close to current on
  another machine, so that work can continue there when the first machine
  fails. It sends often, every few minutes, and the copy follows the
  original, deletions included. It protects against a machine failing.
- **Backup** keeps copies from the past that nothing done on the original
  can change. The copy holds snapshots the original may have thinned, and
  a deletion or an encryption by ransomware on the original never reaches
  them. It protects against what happens to the data, not only to the
  machine.

The same send serves both; what decides which it is, is who controls the
copy. A copy the original machine can roll back, with `-F` or with its own
credentials on the receiver, is a replica, not a backup. A copy the
receiver *pulls*, never rolled back, and keeps under holds, is a backup.

## Caveats

- **A snapshot on the same pool is no backup.** It survives a deleted file,
  not a lost pool, a stolen machine or an intruder with the rights to
  destroy snapshots.
- **Snapshots hold space.** Space a deletion seems to free stays used while
  a snapshot refers to it; a pool can fill with snapshots nobody looks at.
- **A broken chain means a full send.** If the sender destroys the last
  snapshot both sides share and kept no bookmark of it, the next stream
  must be full.
- **A stream is not an archive format.** Keeping streams as files means
  trusting that every byte of them survives and that a future ZFS still
  reads them; a received dataset is checked by scrubs, a file of a stream
  only when it is finally received.
- **Receiving parses what the sender wrote.** `zfs receive` runs in the
  kernel, and a crafted stream reaches its parser. A receiver should take
  streams only from senders it has reason to trust as far as that.
- **The GUID and the name are the sender's word.** A raw stream's
  encrypted contents are authenticated; its snapshot names and GUIDs are
  not, so a dishonest holder of copies can pass an old snapshot off under a
  new name unless the data itself says when it was taken.
- **Both ends need compatible versions.** A raw stream is OpenZFS's own
  format, and a receiver on an older release may not understand features a
  newer sender used.

## Where atomos uses it

- A machine's backups are raw sends of its pools' snapshots, pulled by its
  site's backup hub, received without `-F`, kept under holds and continued
  from bookmarks; the hub never holds a key, and every dataset carries a
  marker of the moment it was taken, as [Backups](../../concepts/backups.md)
  explains, together with the way back.
- A volume that does not replicate itself -- a single-instance service's local
  volume, a virtual machine's disk -- is to be replicated by atomos with a
  snapshot every 15 minutes and incremental raw sends pulled from its home,
  the one machine its record names, as [Copies and the planned move](../../concepts/copies-and-the-planned-move.md)
  describes (planned).
- Databases replicate at their own level instead and get local snapshots
  only, never a ZFS replication of their own.

## Specifications

- [OpenZFS manual, `zfs-snapshot(8)`](https://openzfs.github.io/openzfs-docs/man/master/8/zfs-snapshot.8.html)
- [OpenZFS manual, `zfs-bookmark(8)`](https://openzfs.github.io/openzfs-docs/man/master/8/zfs-bookmark.8.html)
- [OpenZFS manual, `zfs-send(8)`](https://openzfs.github.io/openzfs-docs/man/master/8/zfs-send.8.html)
  and [`zfs-receive(8)`](https://openzfs.github.io/openzfs-docs/man/master/8/zfs-receive.8.html)
- [OpenZFS manual, `zfs-hold(8)`](https://openzfs.github.io/openzfs-docs/man/master/8/zfs-hold.8.html)

## Related

- [ZFS pools and datasets](zfs.md), the copy-on-write that snapshots rest
  on
- [Encryption at rest](encryption-at-rest.md), what a raw stream protects
  and what it shows
- [Synchronous and asynchronous replication](../availability/replication.md),
  what an asynchronous copy can lose
- [Continuity objectives](../availability/continuity-objectives.md), how
  often to snapshot and how long to keep
