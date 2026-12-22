# 0130 -- A virtual machine's disk written by the installer: time, file and host disk per format

**Date:** 2026-12-20
**Question:** [Decision 0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md)
moves a virtual machine's disk from the build to `atomos installer write`,
which holds the build to its record and the db certificate, lays the disk
out in memory and writes it in the format the file's ending names. What
does one write cost -- the command's time, the file's size, what it takes
of the host's disk -- for each format, and does the sector size change it?
**Answer:** **Under 0.7 s a disk, the whole command; 0.1 s to 0.3 s of it
the format's writer.** For the example runner (a 2 GiB pool, a disk of
19.5 GiB to the machine): qcow2 219.8 MiB in the file and 230 MB on the
host, 0.41 s; VMDK 217.5 MiB and 228 MB, 0.65 s; VHD and raw 19.5 GiB in
the file -- a fixed VHD and a raw disk describe every byte -- and 325 MB on
the host, their holes kept, 0.39 s each. The sector size changes nothing
measurable: in 4096-byte sectors the qcow2 is 219.9 MiB, the VMDK 217.5 MiB,
each writer's time the same tenth of a second. Writing a disk is not where
a delivery's time goes; the build is.

## Input

The example virtual machine `examples/ci/runner.atomos.yaml` as it ships --
one pool, `data`, of 2 GiB -- built by the QEMU test
`a_virtual_machine_s_disk_the_installer_wrote_in_each_format_boots`, and
its disk written from that build by the shipped `atomos installer write`
into `runner.qcow2`, `runner.vmdk`, `runner.vhd` and `runner.img`, in
512-byte sectors; and by
`a_virtual_machine_s_disk_of_4096_byte_sectors_in_each_format_boots` in
4096-byte sectors (`--sector-size 4096`). The tree is the one decision 0141
was built in, on top of d050844b8, before a disk's size was rounded up to
whole mebibytes -- a change of less than a mebibyte to the machine and of
nothing in the file.

## Hardware

The Azure build VM `atomos-build3`: 64 vCPUs of an AMD EPYC 9V45, 251 GiB of
memory, the test's directory `/var/tmp` on XFS over the local NVMe RAID
(md127). Nothing else ran on it (load 0.01 per core when the run began).

## Method

The test times each `atomos installer write` from the command's start to
its exit (`std::time::Instant` around the process), prints the summary the
installer says -- the format, the sectors, the disk's size to the machine
and in the file, and `Took`, the format writer's time from the laid-out
disk to the synced file -- and the file's allocated blocks
(`st_blocks * 512`), what it takes of the host's disk. One run of each
test, 2026-12-20; every disk then read back by `qemu-img check` and
`qemu-img compare` against the qcow2 and booted, so each number is of a
disk that starts. (Since Q-543 each write draws its members' GUIDs, so the
tests read each disk back by `qemu-img convert` to a raw disk that atomos
reads alike, not by comparing the formats with each other; the writers
measured are the same.)

## Raw numbers

512-byte sectors (`vm: atomos-build3`):

| File | Command | `Took` | In the file | On the host |
| --- | --- | --- | --- | --- |
| `runner.qcow2` | 407 ms | 0.1 s | 219.8 MiB | 230,490,112 bytes |
| `runner.vmdk` | 654 ms | 0.3 s | 217.5 MiB | 228,085,760 bytes |
| `runner.vhd` | 388 ms | 0.1 s | 19.5 GiB | 324,579,328 bytes |
| `runner.img` | 390 ms | 0.1 s | 19.5 GiB | 324,575,232 bytes |

4096-byte sectors, as the installer said them (the command's time and the
host's blocks were not printed in that run):

| File | `Took` | In the file |
| --- | --- | --- |
| `runner.qcow2` | 0.1 s | 219.9 MiB |
| `runner.vmdk` | 0.3 s | 217.5 MiB |
| `runner.vhd` | 0.1 s | 19.5 GiB |
| `runner.img` | 0.1 s | 19.5 GiB |

The disk is 19.5 GiB to the machine in both sizes: the 20 GB a disk of
atomos's is held to (decision 0099), the pool's partition within it.

## What it means

- The command is dominated by holding the build -- reading and hashing the
  system against the record, the UKI against the db certificate -- and
  laying the disk out in memory; the format's writer is a tenth of a
  second, the VMDK's three, as it deflates its grains.
- A fixed VHD and a raw disk are their full size by length, and their
  holes are kept: on the host they take 325 MB here, against the qcow2's
  230 MB. A file system that keeps no holes, or a copy that does not, takes
  the 19.5 GiB.

  **Superseded 2026-12-22 by
  [measurement 0205](0205-a-raw-disk-takes-what-it-holds.md):** the
  explanation given here -- that the raw writer writes every extent whole
  where the qcow2 writer skips all-zero clusters -- was wrong. The raw file
  held 231,882,752 bytes of data, the same as the qcow2. The other 92.7 MB
  was space XFS reserved past the file's end while the extents were
  written, left inside the file when the writer lengthened it afterwards.
  The writer now sets the length first, and the raw disk takes what it
  holds: 231,882,752 bytes.
- The sector size is a parameter of the layout alone (decision 0133): the
  same bytes in other places, the same cost.

## Limits

One run of each, on one machine: the times are an order of magnitude, not
a distribution. The VM's system is the runner's, about 200 MiB; a desktop's
system of a few GiB is laid out in memory the same way, and its cost grows
with it (decision 0141's caveat) -- not measured here.
