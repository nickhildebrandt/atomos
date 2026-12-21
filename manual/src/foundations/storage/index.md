---
type: overview
---

# Storage and data

How data is kept and kept safe, from the blocks of one disk to a copy on
another machine: partitions and filesystems, redundancy and parity, ZFS and
its snapshots, encryption at rest, compression and the health of a disk.
Each page explains the technology from the ground up, says openly where it
falls short, and names the parts of atomos that use it.

| Page | What it explains |
| --- | --- |
| [Disks, partitions and filesystems](disks-and-filesystems.md) | how a disk's numbered blocks become the files a program opens, and one tree from many filesystems |
| [Redundancy and parity](redundancy-and-parity.md) | mirrors and RAID-Z, what each costs, the window of a rebuild, and why redundancy is no backup |
| [ZFS pools and datasets](zfs.md) | pools of virtual devices, copy-on-write, a checksum for every block, datasets and their caches |
| [Snapshots, send and receive](snapshots-and-replication.md) | moments kept for nothing, bookmarks, incremental and raw streams, replication against backup |
| [Encryption at rest](encryption-at-rest.md) | the layers a disk can be encrypted at, ZFS's keys, where a key comes from, and what stays visible |
| [Compression and memory](compression.md) | how lossless compression works, zstd and LZ4, squashfs, compression in ZFS and zram |
| [Disk health and SMART](disk-health.md) | what disks report about themselves, self-tests, what checksums add, and how little it predicts |
