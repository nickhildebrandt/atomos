# 0362 -- Files reads earlier versions from the snapshot directory itself

**Date:** 2026-12-25 · **Status:** accepted (the owner, 2026-12-18: Files
shows and brings back earlier versions from the machine's own ZFS
snapshots, "a confined service or the snapshot directory itself --
measure which, take the simpler that holds"; the choice the block
fileversions', as the brief gives it) · **Paragraphs:** §3, §5, §12 ·
rulebook R18.9 · roadmap M22.23, M6.27, M22.3 · **Builds on:**
[0058](0058-the-backup-role.md) and Q-454 (the
backup's snapshots, `atomos-YYYYMMDDTHHMMSSZ`, kept 14 days on a
machine whose backup goes to a hub), [0140](0140-long-work-is-one-kit-operation-and-writes-outlive-the-window.md)
(Files's writes are kit operations that never replace),
[0296](0296-files-is-the-one-place-for-work-on-a-person-s-files.md)
(Files is the one place for work on a person's files)

## Context

Where a machine's backup goes to a hub, the backup snapshots every
dataset of its pools and keeps each snapshot on the machine for two weeks
(Q-454, `LOCAL_KEEP_DAYS`); a machine without a hub takes none (Q-697). The
owner asked that Files show those as a file's earlier versions and bring
one back: by day and time with its size, opened read-only as any file,
restored beside the file or put in its place with the file kept in the
trash, a deleted file found through its folder. The boundaries: only the
dataset's owner reads its snapshots, read-only, by the rights the file had
when it was kept; no new privilege in Files; an encrypted home only while
unlocked; no second restore executor.

ZFS shows each snapshot of a mounted dataset at
`<mount point>/.zfs/snapshot/<name>/`, a directory the kernel module
mounts read-only as it is looked up (an automount, by the kernel's
usermode helper) and unmounts when idle. Every file in it carries the
owner and mode it had at the snapshot. An encrypted dataset's snapshots
mount only while its key is loaded.

How others do it:

- **OpenSolaris's Time Slider** (GNOME 2.24's Nautilus on ZFS) read the
  same `.zfs/snapshot` directory from the file manager's own process,
  with the person's rights: no service, no privilege.
- **TrueNAS and Samba** (`vfs_shadow_copy_zfs`, `shadow_copy2`) hand ZFS
  snapshots to Windows's *Previous Versions* by reading `.zfs/snapshot`
  as the connected user; Windows's own *Previous Versions* reads Volume
  Shadow Copies through the system's service, as the user.
- **macOS's Time Machine** browses its local snapshots through `backupd`
  and a privileged mount, as its snapshots are not reachable otherwise.
- **Snapper** on Btrfs (openSUSE) lists snapshots through `snapperd`, a
  D-Bus service running as root, because Btrfs snapshots are subvolumes
  a person cannot mount.

ZFS is Time Slider's case, not Time Machine's or Snapper's: the snapshot
directory is the person's to read already, with the kernel judging every
file by the rights it was kept with.

## Decision

1. **Files reads the snapshots itself**, from the dataset's
   `.zfs/snapshot`, in its own process with the person's rights alone
   (`atomos-files-model`'s `versions`). No service of atomos's, no D-Bus
   interface, no helper, no capability: the simpler of the two the
   owner named holds, so the confined service is not built. The booted
   desktop's QEMU case measures it in the app's own unit, as every app
   runs (`a_person_s_earlier_versions_are_read_from_her_home_s_snapshots_and_restored_in_files`).
   Measured 2026-12-25 in that case, one run under QEMU on a build VM:
   Files, in `app-de.ts13.atomos.Files.service`, listed the file's version
   from `.zfs/snapshot` and restored it by the keys a person presses; ada's
   first look into a snapshot, which mounts it (`data/ada@atomos-...`,
   `zfs`, `ro`), took 12.5 ms and the next 3.3 ms -- a single sample, said
   for the record and judged by nothing; a file closed to her when it was
   kept stayed closed in the snapshot; another account read nothing of it;
   and ZFS refused to destroy a snapshot a process held open ("dataset is
   busy") and destroyed it once closed.
2. **Offered to the dataset's owner alone.** A place's dataset is the
   mount the kernel answers for it (`statx`'s mount ID, looked up in the
   mount table), a ZFS file system and not itself a snapshot; versions
   are offered where its mount point is the person's. Anyone else's
   snapshots are the kernel's to refuse, and Files does not offer them.
3. **By the rights of then.** A version is read with the rights its file
   had when it was kept: one the person could not read then
   (`faccessat` with the real IDs) is counted, said, and not listed. A
   snapshot is read-only by its file system; nothing Files does writes
   into one, nor into the directory of snapshots, where a folder made or
   renamed would be a snapshot made or renamed by whoever ZFS lets. A
   path that reaches out of the snapshot through a folder that was a link
   then is no version: what it reaches is the present, or another
   dataset.
4. **A version is a file.** Opened, it opens as any file, read-only by
   its file system; a folder's version is browsed with writing actions
   off. The dataset's root is browsed alone, as it has no folder of the
   dataset's to be copied back into. **Restore** copies it by the kit's operation (0140) beside the
   file, by the copy's naming rule, or under its own name where the file
   is gone; **Replace** puts the file in the trash first, then copies the
   version to its name -- two undo records, the copy undone first.
   Replace is offered for a file's version alone, and only where the file
   now lies on the home trash's file system, which keeps no file of
   another (a folder of the person's that is a dataset of its own is
   one): a folder's version is restored, never put in the folder's place,
   since a copy stopped half-way would leave half a folder there. Files
   copies files; it never
   rolls a dataset back and calls no restore of the backup's, so there is
   no second restore executor.
5. **One grammar for the snapshot's name.** `atomos-backup-moment`, a leaf
   crate with no dependency of atomos's, reads `atomos-<moment>` for the
   build side's backup and Files alike (CONTRIBUTING.md §5: the target
   side does not depend on `atomos-config`); the retention is the
   backup's one fact, `LOCAL_KEEP_DAYS` (14 days today), and Files says
   since when versions are kept from the oldest snapshot there is, not
   from a figure of its own. Where the backup's keeping is chosen is
   still open: [decision 0160](0160-three-retention-classes.md)'s
   amendment leaves the backup's `keep` to roadmap M3.180, and the
   manual's "two weeks" (`manual/src/desktop/files.md`, Earlier versions)
   follows the figure; a change of either changes both texts.
6. **Bounded and off the main thread**: at most 4,096 snapshots and
   100,000 entries of a folder read; a snapshot thinned while it is
   listed is absent, one open while it is thinned is busy to ZFS and
   stays until a later run of the backup.

## Consequences

- A machine takes local snapshots only where its backup goes to a hub
  (`backup.to` and a vault); a machine without one offers no versions,
  and Files says only that none are kept so far, promising no backup.
  Whether every machine with a pool should take and thin local
  snapshots of a person's datasets for versions alone is put to the
  owner as [Q-697](../QUESTIONS.md), recommended so, as the owner's
  premise of 2026-12-18 assumes.
- A pool dataset declared at a person's home is root's today: the rule
  that gives a home to its person at every start (`HOMES_OWNED`) covers
  the `mounts` a machine finds, not its pool's datasets. Its versions are
  offered to nobody until M6.27's home datasets are their person's; the
  booted case gives the dataset to its person as that rule does.
- The apps' confinement (M22.3) must leave a home dataset's
  `.zfs/snapshot` reachable, its automount included; a mount namespace
  that hides it ends this feature, and its QEMU case says so.
- An encrypted home (M6.27) shows its versions only while unlocked, which
  ZFS guarantees; its QEMU case comes with M6.27.
- A version is found by path: a file renamed or moved since is found
  under its former name, through its folder. Following an object across
  renames would need ZFS's object numbers, which `zfs diff` alone reads,
  as root.

## Amendment (2026-12-26, block homedataset): a home dataset is its person's

The second consequence above no longer holds for a pool that is not
encrypted. A dataset a pool declares at a person's home -- or at a
directory above it, as one at `/home` holds every home -- is given to
its person, `0700`, at every start once the local filesystems are
mounted, by the rule that gave a home a mount holds to its person
(`HOMES_OWNED`, now written for both from `Config::held_homes`); its
claim `storage:home/home/<person>` asks it hers. So its versions are
offered to her, and the booted case gives her nothing by hand. A
dataset of an encrypted pool is mounted once the vault gives the pool
its key, after the start's rules are applied: its home is still root's,
which the claim says on the booted machine and `atomos validate` holds
as the finding `unbuilt-encrypted-home`, until the home is given to its
person after the key (roadmap M6.39's open item, a block of its own).
