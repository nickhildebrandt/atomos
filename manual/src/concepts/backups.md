---
type: explanation
area: storage
---

# Backups

atomos backs a machine's pools up by ZFS raw sends, pulled by the backup hub
of its site. The hub keeps a copy of every pool and can read none of them:
what it receives is the pool's own ciphertext, and the key that opens it
never leaves the machine. This page explains how that works, why the hub
needs no key, and what it costs.

## The flow at a glance

Each machine snapshots its pools on its own. The hub asks each machine for
what it lacks and keeps it; a machine that needs its data again asks the hub
for its own and opens it with its own key.

{{#diagram backups}}

## The hub

A pool with `holds: [backups]` makes its machine the backup hub of its site.
The hub pulls every single machine of the site that has a pool and reaches
it on a network both share at a fixed address. It never pulls itself, and a
site has one hub. The project says how often and how long, once for all:
`backup.every`, a whole number of days, one recommended, and the backups'
period in its `retention`, `backups`, ninety days recommended -- beside the
periods of the classes of data, as one place says every period the
project keeps anything for. Both are written wherever a pool holds the
backups, and atomos proposes the lines where one is missing.

Every pool of a machine the hub pulls must be encrypted. atomos refuses the
configuration otherwise, because ZFS sends a dataset that is not encrypted only in
the clear, and the hub would hold the data itself.

## Snapshots, at one moment

On each machine, one `zfs snapshot` takes every dataset of a pool its
backup sends at once, so that each service's data is as it stood together
with every other's. Each snapshot is bookmarked, and signed with a key of
the machine's own over the machine's name, the snapshot's and its GUID --
ZFS's own number for it --
so that the machine can know its own snapshots again where it lost
everything else. The machine keeps its snapshots for two weeks and the
bookmarks, which hold no data, for as long as a hub keeps a backup at the
most.

## Raw sends, pulled

The hub connects to the machine's backup endpoint, an SSH server of the
backup's own on port 2022, with a key of its own and from its own address
alone. The endpoint runs one program, which answers two requests: the list
of the backup's snapshots, and one snapshot as a raw stream, whole or from an
earlier snapshot or bookmark. A raw stream, `zfs send -w`, is the blocks as
they lie on the disk, encrypted and authenticated with the dataset's key.
The endpoint's account holds ZFS's delegated power `send:encrypted` and no
other way of sending: the kernel itself refuses a stream in the clear,
whatever the hub asks.

The hub receives each stream into a dataset of its own with `zfs receive`,
never with `-F`, so a machine can add to its history and never roll it back.
It checks that each snapshot it received is the one the machine listed, by
its GUID, and keeps its newest snapshot of each dataset under a hold. A hub
that was away, or a machine that thinned the snapshot the hub last had,
continues from the bookmark of it. A machine that holds neither -- a pool
made anew, a restore -- begins a new *generation* on the hub, sent whole;
the old one is kept as long as any backup is, and thinned away after.

The hub goes on by the **order the machine took its snapshots in**, never
by their names. A snapshot is named for the moment the machine's clock
said, and a clock can stand anywhere until the machine's time service sets
it -- a battery gone flat, a machine that started with no time source -- or
be set by whoever controls the machine. So the hub finds the snapshot it
last received among the machine's bookmarks, which keep that order, and
takes every one taken after it; the newest generation is the one it began
last. A name a clock gave twice is received once and the second said as an
error, and a name from the future is received all the same and said as a
warning, by the hub's own trusted time. The machine says, as it takes them,
when its snapshots are named by a clock its time service does not trust.

The hub thins by its own clock, never the machine's: a backup received
longer ago than the project keeps is destroyed, never the newest. Each
machine's part of the hub's pool is held to a quota, its share of nine
tenths of the pool, so that one machine sending without end fills its own
share and no other's.

Every part runs as an account of its own, given exactly its powers over ZFS
by `zfs allow`: sending on the machine, snapshotting there; on the hub,
receiving -- one account for each machine, which reaches that machine's part
alone -- and thinning. None of them is root. The one unit of root's that
grants those powers as the machine starts reaches no network.

## Why the hub needs no key

ZFS encrypts each block and its metadata with the dataset's key and keeps a
message authentication code with it. A raw send carries those blocks as they
are, so receiving, holding, thinning by `zfs destroy` and scrubbing need no
key, because ZFS checks a block's checksum without decrypting it. The hub scrubs its
pool every month, as every pool. The key comes into play only on the machine,
when it opens what it fetched back.

## What a compromised hub can and cannot do

Someone who controls the hub can:

- Destroy or withhold the backups it holds, and stop pulling.
- See what ZFS keeps in the clear about each dataset: its name and its
  snapshots' -- and so when each was taken -- their sizes and how much
  changed between two, their GUIDs and the machine's signatures over them,
  and how they are encrypted (the algorithm and the key's format).
- See what a raw stream leaves in the clear for the receiver to place each
  block: how many objects -- files and directories -- a dataset holds, how
  large each is, to the block, and between two snapshots which of them
  changed and where. File names, directories' contents, every file's data
  and the files' attributes are encrypted.
- Send a machine something other than its backup when it fetches one back.

They cannot read a backup, or reach the machine's data: the hub's key lets
it ask a machine's endpoint for raw sends of the backup's snapshots, and
nothing else. A stream altered on its way is refused by `zfs receive`, and a
block altered where the hub keeps it fails its authentication code when the
machine reads it with its key.

They cannot hand back an older backup **as** a newer one. A snapshot's
name, and the GUID a raw stream carries, are the hub's word, which no
authentication code covers: a hub can rename its copy of Monday's snapshot
to Tuesday's, or write Tuesday's GUID into its stream. So the machine writes
a **moment marker** into each dataset as it takes the snapshot --
`atomos-backup <machine> <pool>/<dataset>@<snapshot>`, in
`.atomos-backup/moment` below where the dataset is mounted. The marker is
part of the encrypted data, under the same authentication codes, which the
hub cannot forge without the key; the check reads it with the pool's key
and refuses a backup whose marker names another moment than the one asked.

What they **can** still do is **withhold**: keep the newest backups back and
offer the older ones as all there is. A restore of `newest` then takes the
machine's own newest that the hub admits to, and says, at the warning level,
each later one the machine took that the hub does not offer; the check says
how many snapshots behind the machine's own newest the backup is, from the
machine's bookmarks. A pool made anew has no bookmarks left to compare: its
restore of `newest` takes the last backup the hub received and says it is
unconfirmed by the machine. What the restore replaced is kept
until it is confirmed, so nothing written since is lost.
A second copy at another site, which atomos does not build yet, is what
survives a hub that is lost or turned.

The machine trusts the hub's streams as far as the kernel's `zfs receive`
parses them; atomos runs no validator of its own in front of it. A hub that
sends a crafted stream reaches the kernel's parser of a machine that fetches
from it, which is the risk this design accepts.

## Restoring

A restore is ordered by the operator and carried out by the machine:
`atomos restore` writes the order beside the machine's keys, as
`restore.order` in the machine's keys directory, and the machine's next
image carries it -- built by `atomos build` and put on the machine by
`atomos publish` or `atomos install`. The order is exactly as authentic as
the image -- signed and checked as an update is -- and no other way into
the machine is opened for it.

An order names a moment at which the hub holds a backup of every dataset
of the pool; the machine refuses a moment it does not, and says the moments
the hub holds. A new order for a pool replaces the one before it. A restore
waits while what an earlier restore replaced is still kept, unconfirmed.

{{#diagram restore}}

As the machine starts with the order, it fetches the pool's backups from the
hub, all of one moment: the one the order names (`--at`), or its own newest
at which the hub holds every dataset -- by the order the machine took its
snapshots in, as its own bookmarks keep it, never by their names, which are
what its clock said. Where it took later ones that the hub does not hold, it
says so, names them, and restores the newest the hub holds; `atomos restore
--at` names another moment. It checks each, as root and with no network,
beside the pool: that it is encrypted under a key of its own, as every
dataset of a pool the hub pulls is; that it is a snapshot this machine
took -- one a bookmark of its own has the GUID of, or, on a pool made anew,
one its own signature holds; and that every file reads with the pool's key,
which verifies every block's authentication code. Then it starts again.
Early in that start, before the pool's key is loaded or anything of the pool
is mounted, it puts each fetched dataset in the place of the live one, which
it keeps aside, never mounted, as `<pool>/atomos-replaced`. Only once every
dataset is in place does it record the restore done, and only after that
does it clear the notes it worked from: a restore cut short by a stop or a
power cut is finished at the next start, from wherever it was, and one cut
after its record is not carried out twice -- what it had not cleared yet is
never taken for an order still to carry out.

What a restore replaced is kept until the operator confirms the restore,
with `atomos restore --confirm` in a later image; nothing else destroys it.
A pool lost with its disks is restored the same way once it is made anew on
the installation that made the backup. A machine installed anew is another
installation: ordered to restore a backup of the one before it, it fetches
it, its check refuses it, and nothing the machine holds is replaced or kept
aside (below).

## Which key opens a backup

A machine's pools are encrypted with keys derived from one key that atomos
Setup makes for that installation, whichever way its vault opens -- by its
TPM, by a passphrase or by the hypervisor. A backup is a raw send: the hub
receives each dataset still encrypted and never holds a key. So a backup
opens with the key of the installation that made it, and that key lies on
the machine's own disks, on each EFI System Partition of its boot set:

- **kept for the way its vault opens** -- sealed to its TPM, or wrapped
  under the key its passphrase or the hypervisor's credential gives --
  which the machine opens at every start;
- **escrowed to the project's recovery key**, in the file `escrow` beside
  the seal, where the project has a recovery key: what that key opens where
  the TPM that sealed the installation's key is gone -- a new mainboard, a
  cleared TPM.

A machine installed anew has a key of its own and opens none of the backups
of the installation before it, and the backups of a machine lost with its
disks open with nothing. Installing anew over a disk replaces its escrow:
keep the disk of an installation that is replaced, unwritten, and the
project's recovery key, for as long as its backups are needed.

## Limits

- **One ZFS release on both ends.** A raw stream is OpenZFS's own format;
  every atomos image carries the same release, but a hub and a machine on
  different releases may not understand each other's streams.
- **A pull cut short starts that step again.** atomos uses no resumable
  receive: a resume token is one more input a hub would have to trust.
- **A pull refused is made at the next timer.** A machine accepts five new
  backup connections at once from its hub and one more every two seconds. A
  pull makes one, so only pulls started by hand in quick succession meet the
  limit: that pull fails, `atomos-backup-pull-<machine>.service` stands
  failed until the next one, and what the hub holds stays.
- **Classes are not pulled.** A machine of a class has no fixed address
  for the hub to reach.
- **The datasets of the early key** that are backed up -- the journal and,
  on a member of a cluster, k3s's data -- are never put back: a pool made
  anew holds them made anew.
- **A machine's own state is never backed up.** What its own services keep
  -- the time its clock was last synchronised, Bluetooth bonds, the
  scanners' pins, the leases -- and its device vault never leave it: a
  machine that took them back from a copy would roll back its counters and
  its seals, and a machine made anew makes its own. What a pool sends is
  what the configuration declares on it, what the project's services keep,
  the journal and k3s's data. Of what an earlier atomos sent of that state,
  a hub thins the older backups by `retention.backups` but keeps the newest of
  each; the machine's own earlier snapshots of it stay where they are.
  The hub judges a machine's backups current by what the machine says it
  sends at each pull, says what it keeps of anything else without counting
  it as a backup that stopped, and says in its journal, once, each dataset
  a machine no longer lists: a machine taken over cannot end its backups
  unseen.
- **A restore takes two starts of the machine**, and a third image to give
  back the room what it replaced takes.

## Related

- [Trust and keys](trust-and-keys.md)
- [Add a ZFS pool](../guides/storage/add-a-zfs-pool.md)
- [Expectations and claims](expectations-and-claims.md)
