# zfs-device-open

**ZFS's device stays open to every account where the backup acts on the
pools.** · Category: security · Kind: [operational](README.md#four-kinds)
-- said at every build, never acknowledged: it is about what atomos builds
for a machine with a backup, not about what the configuration describes.

## What it says

This machine has a pool and a backup: it is pulled by its hub, or it is a
hub. `/dev/zfs`, ZFS's one device, stays as OpenZFS's own rule of `udev`
leaves it, open to every account (`0666`), where on every other machine
with a pool atomos's rule makes it root's alone (`0600 root:root`; roadmap
M19.76). The claim `storage:zfs_device` says the same on the running
machine, as not built.

## Why it warns

The kernel judges an act on a pool that a process asks through the
device by the process's capabilities, and an act ZFS delegates --
`snapshot`, `send`, `hold`, `rollback`, `destroy` -- by the grants stored
on the dataset. Those grants lie outside the dataset's encryption: whoever
holds the disk sets one without any key (attack-r35-1, proven on the
OpenZFS atomos ships). With the device open, every account of the machine
can use such a grant once the machine runs: a grant to everybody of
`snapshot` and `send`, planted while the machine was off, lets any account
take a snapshot of every dataset whose key is loaded and send it in the
clear -- every person's files and every system log, past every file's
permissions.

The backup's accounts -- the endpoint's, the snapshot's, the restore's,
the thinning's and, on a hub, one receiving account for each machine it
pulls -- act on the pools as themselves, through the delegations the
backup grants them (roadmap M10.24), and can use them only through the
device. Made root's alone, it would stop every backup. So on a machine
with a backup, atomos lays no rule of its own, and says so here.

It is operational, not held: nothing in the configuration describes the
device's mode, and nothing an administrator writes there can change it
but the backup itself -- an acknowledgement would answer nothing, and
would be refused once 00-backupzfsright takes the case away. Decision 0154
holds a security finding about the configuration until it is
acknowledged; this one is about what atomos builds, as
[`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md) is about the
wiring.

## What to do

Nothing in the configuration: this ends when the backup's accounts act on
the pools through a service of root's that grants each act by a declared
right, never through the device (00-backupzfsright), and every machine
with a pool has the device root's alone. Until then, keep the accounts of a
machine with a backup to the backup's own and its administrators'.
