# A virtual machine's pool

What the build writes onto a partition of a virtual machine's disk for each of
its pools (Q-114): an empty btrfs filesystem, the pool's name as its label, a
subvolume for each of the pool's subvolumes. The reasoning is
[decision 0029](../decisions/0029-a-btrfs-writer-of-our-own.md); this is what is
on the partition.

| | |
| --- | --- |
| Features | crc32c checksums, 16 KiB nodes, 4 KiB sectors; mixed backreferences, big metadata, extended inode references, skinny metadata, no holes; a free-space tree |
| Chunks | Data, single: 8 MiB at 13 MiB. System, duplicated: 8 MiB at 21 MiB and 29 MiB. Metadata, duplicated: logically at 29 MiB, its two copies from 37 MiB |
| The metadata chunk | 256 MiB (1 GiB past 50 GiB of device); where that is more than a tenth of the device, half of that tenth, to 64 KiB, and at least 32 MiB |
| Trees | Root, chunk, extent, device, the top level, checksum, UUID, free space, data relocation, and one per subvolume — each one leaf |
| Superblock | At 64 KiB, and copies at 64 MiB and 256 GiB where the partition reaches |
| Subvolumes | Ids from 256 in the order the configuration declares them, each an empty directory under the top level, named as declared; on the first pool of a machine that keeps a runtime vault, `atomos-keyring` after them ([decision 0033](../decisions/0033-the-runtime-vault.md)) |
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
