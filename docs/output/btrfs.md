# A Btrfs stand-in

What `atomos test` writes onto a disk it stands in for a file system a
machine mounts by its label or its UUID (M3.24): an empty btrfs filesystem,
the label, a subvolume for each one the mounts name. Until decision 0054 it
was what the build wrote onto a virtual machine's partition for each of its
pools (Q-114); a pool is ZFS's now, created on the machine at its first start
(Q-370), and this writer goes with the last Btrfs a machine mounts (M19.12). The reasoning is
[decision 0029](../decisions/0029-a-btrfs-writer-of-our-own.md); this is what is
on the partition.

| | |
| --- | --- |
| Features | crc32c checksums, 16 KiB nodes, 4 KiB sectors; mixed backreferences, big metadata, extended inode references, skinny metadata, no holes; a free-space tree |
| Chunks | Data, single: 8 MiB at 13 MiB. System, duplicated: 8 MiB at 21 MiB and 29 MiB. Metadata, duplicated: logically at 29 MiB, its two copies from 37 MiB |
| The metadata chunk | 256 MiB (1 GiB past 50 GiB of device); where that is more than a tenth of the device, half of that tenth, to 64 KiB, and at least 32 MiB |
| Trees | Root, chunk, extent, device, the top level, checksum, UUID, free space, data relocation, and one per subvolume — each one leaf |
| Superblock | At 64 KiB, and copies at 64 MiB and 256 GiB where the partition reaches |
| Subvolumes | Ids from 256 in the order the configuration declares them, each an empty directory under the top level, named as declared; on the first pool of a machine that keeps a device vault, `atomos-keyring` after them ([decision 0033](../decisions/0033-the-runtime-vault.md)) |
| Owners | Every directory root's, `0755`, as `mkfs.btrfs` makes them; the top level or a subvolume that is a person's home theirs and their group's, by the ids the image gives them, with the home's mode, `0700`, as its maker makes it; any other mode a directory is given is refused if it has bits above `07777` ([storage](../modules/storage.md#a-persons-home-is-given-its-owner-by-what-makes-it)) |
| Identifiers | Every UUID derived from the build's name, the pool's and the subvolume's: the same configuration is the same filesystem, byte for byte (§13) |
| Times | The epoch, as every file in the image |

It is the state `mkfs.btrfs --rootdir` from btrfs-progs 6.14 leaves for such a
directory — chunks, block positions, generations and items — and the oracle
holds it to that, line for line and byte for byte but for the times
([the decision](../decisions/0029-a-btrfs-writer-of-our-own.md#decision)).

At boot the kernel finds it by its label and mounts each subvolume where the
configuration says, through the [`storage`](../modules/storage.md) module's
mount units, as it mounts an installed machine's pools.

Two disks built from one configuration hold the same filesystem, UUIDs and
all, as two copies of one disk would — which is §13 and is harmless to the
machines, each of which sees only its own disk. A host that attaches both at
once sees one filesystem twice; give the second machine a name of its own, and
its pools are another filesystem.
