# 0029 — A btrfs writer of our own, for a virtual machine's pools

**Date:** 2026-10-11 · **Status:** superseded by
[0054](0054-zfs-the-one-filesystem.md) (Q-367, Q-370, 2026-12-12): pools are
ZFS, created on the machine at its first start · **Questions:** Q-114, Q-118
· **Superseded by:** [0054](0054-zfs-the-one-filesystem.md)

## Context

A virtual machine's pools are made by the build, on the partitions its disk
has for them (Q-114): there is no installer for a VM, and nothing that runs on
a machine ever decides that a disk looks empty and formats it. `mkfs.btrfs`
would make them, and makes a different filesystem every time — it draws the
chunk tree's UUID and every subvolume's at random and stamps the clock into the
trees, and does not read `SOURCE_DATE_EPOCH`. Two runs differ in 2032 bytes,
and §13 asks for the same bytes from the same configuration.

## Decision

**atomos writes the empty filesystem itself**, as it already writes squashfs,
FAT, GPT, qcow2, VMDK and VHD (the owner, Q-118, way a): the superblock and its
copies, and one leaf for each tree — `atomos_image::btrfs`. Not a driver and
not a rewrite of what `mkfs.btrfs` made: once the machine runs, the kernel's own
btrfs has the filesystem, without any restriction.

**What it writes is the state `mkfs.btrfs --rootdir` from btrfs-progs 6.14
leaves**, for a root directory holding one directory per subvolume: the same
three chunks at the same places, the same trees in the same blocks with the
same generations, the same items with the same values — the traces of its own
transactions included: the backup roots of its last four commits, and the
free-space entries of the two temporary chunks it makes first and drops again.
Measured, that state depends on two things only: the size, through the
metadata chunk's length, and the number of subvolumes, which adds a block each
and moves the UUID tree behind them. What the configuration decides is the
rest: every UUID — derived from the build's name, the pool's and the
subvolume's, version 8 as RFC 9562 has a name-based UUID — the one time
everything is stamped with, which is the epoch as in the squashfs, the label,
which is the pool's name, and the subvolumes' names, in the order they are
declared.

**Held to the real thing, exactly.** The oracle
(`mkfs_btrfs_makes_the_filesystem_the_writer_makes`) runs `mkfs.btrfs` as root
in a user namespace of its own over sizes from 128 MiB to 300 GiB and zero to
sixteen subvolumes with names up to 64 characters, gives the writer the UUIDs
`mkfs.btrfs` drew, and requires `btrfs check` to find nothing, `btrfs
inspect-internal dump-tree` and `dump-super` to print the same line for line
but for the times, and every byte btrfs reads to be the same — with each time
the writer's where `mkfs.btrfs` wrote one and nought where it wrote nought.
Should a later btrfs-progs lay a filesystem out otherwise, this is where it
shows. The writer is fuzzed (`write_btrfs`), and the acceptance test boots a VM
from its disk, mounts the pool's subvolume, shuts the machine down by its power
button and requires `btrfs check` to find the pool whole and a generation past
the one it was made in.

**What nothing reads is not reproduced.** A leaf's free space between its item
headers and its items, and the superblock past its system chunk array, are
zeroes here; in what `mkfs.btrfs` writes they hold what its deleted items left.

**Bounds, refused rather than approximated.** The layout is the one
`mkfs.btrfs` makes while every tree is a single leaf; past that it splits them,
which this does not reproduce. So a VM's pool has at most sixteen subvolumes,
which with names as long as the schema allows still fits one leaf, and the
check step refuses more. And a VM's pool is not encrypted: a key the build
encrypted it with would be a key the build keeps; the hypervisor encrypts the
disk.

## Alternatives

- **`mkfs.btrfs` in the sandbox, its UUIDs and times patched afterwards.** The
  owner ruled out a rewrite: patching a filesystem means owning its checksums
  and its trees anyway, without owning how they were made.
- **A layout of our own design that btrfs accepts.** Simpler to write, and
  nothing to compare it with but `btrfs check` — which passes filesystems the
  kernel later trips over. Being `mkfs.btrfs`'s state makes the strongest
  comparison possible.
- **Leaving the pools unmade**, as before. A VM's persistence would be nothing
  but a partition.
