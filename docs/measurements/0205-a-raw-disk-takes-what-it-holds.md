# 0205 -- A raw disk takes what it holds: the file system's reservation past a file's end

**Date:** 2026-12-22
**Question:** [Measurement 0130](0130-a-virtual-machine-s-disk-written-by-the-installer.md)
found the example virtual machine's raw disk taking 325 MB of the host's
disk, against 230 MB for the same disk as a qcow2, and explained the
difference by the writers. Since roadmap M11.12 (Q-427,
[decision 0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md)
as amended) the raw disk is the only delivery, so its cost on the host is
every machine's. What does the file really hold, what does it take, and
where does the difference come from?
**Answer:** **The file held 231,882,752 bytes and took 324,575,232: the
92.7 MB between them was space XFS had reserved past the file's end while
the extents were written, and left allocated inside the file once the
writer lengthened it.** The writer that makes the file its disk's length
first and writes the extents into it after (`atomos_image::raw::write`
since M11.12) has no end to write past. Its file takes 231,882,752 bytes,
exactly what it holds, in 512-byte sectors, and 232,005,632 in 4096-byte
sectors. That is 1.1 % of the 20,940,062,720-byte disk, and 2.2 MB more
than the build's own files.

## Input

The example virtual machine `examples/ci/runner.atomos.yaml` as it ships
(one pool, `data`, of 2 GiB). It was built by the QEMU tests
`a_virtual_machine_s_raw_disk_the_installer_wrote_boots` (512-byte sectors)
and `a_virtual_machine_s_raw_disk_of_4096_byte_sectors_boots`
(`--sector-size 4096`), and its disk was written by the shipped
`atomos installer write runner.img runner` into `runner.img`, beside
`runner.vmdk`.

The tree was the M11.12 block (`feat/vmrawonly`, on 73472ece6). It was
measured twice:
- **Before:** with `raw::write` as it was. It sought to each extent and
  wrote it, then called `set_len` to the disk's length.
- **After:** with `set_len` called first.

The build's files the disk holds:

| File | Bytes |
| --- | --- |
| UKI | 20,723,984 |
| Boot loader | 125,712 |
| System | 205,582,336 |
| Verity partition | 3,272,704 |
| **Together** | **229,704,736** |

## Hardware

Both VMs run kernel 6.12.122+deb13-cloud-amd64 and have 64 vCPUs of an AMD
EPYC 9V45. On each, the test's directory `/var/tmp` is XFS on the local
NVMe RAID (`/dev/md127`).

| VM | Memory | Runs |
| --- | --- | --- |
| `atomos-build` | 125 GiB | 512-byte sectors, before and after |
| `atomos-build13` | 251 GiB | 4096-byte sectors, after |

## Method

- **What the test prints.** It takes the file's length and its allocated
  blocks (`st_blocks * 512`, what it takes of the host's disk) after the
  installer has synced the file and exited.
- **What the file holds.** For the "before" file, kept by the failed run,
  the data ranges were read with `lseek(SEEK_DATA)` and `lseek(SEEK_HOLE)`
  on the VM, run in the lane's unit on the build machine:

  ```
  python3 -I -c '
  import os
  f=os.open("/var/tmp/atomos-qemu-971f6c-vm-disk-raw/runner.img",os.O_RDONLY)
  end=os.fstat(f).st_size; at=0; tot=0
  while at<end:
      try: d=os.lseek(f,at,os.SEEK_DATA)
      except OSError: break
      h=os.lseek(f,d,os.SEEK_HOLE); tot+=h-d
      print(f"data {d:>14} .. {h:>14}  {h-d:>12}  MiB@{d>>20}")
      at=h
  print("total data", tot, "st_blocks*512", os.fstat(f).st_blocks*512)'
  ```

- **The bound.** After the fix, the same QEMU claim holds the file to the
  build's files plus 16 MiB.
- **One run of each.** Each disk was then read through its descriptor by
  `qemu-img` and booted.

## Raw numbers

The "before" file's data, by `SEEK_DATA`/`SEEK_HOLE` (512-byte sectors):

| From byte | To byte | Bytes | What lies there |
| --- | --- | --- | --- |
| 0 | 20,480 | 20,480 | the protective MBR and the GUID partition table |
| 1,048,576 | 24,035,328 | 22,986,752 | the ESP: its FATs, the UKI, the boot loader, the members list |
| 1,074,790,400 | 1,280,372,736 | 205,582,336 | slot A: the system |
| 9,664,724,992 | 9,667,997,696 | 3,272,704 | its verity partition |
| 20,940,042,240 | 20,940,062,720 | 20,480 | the backup partition table |
| | | **231,882,752** | data, in all |

`st_blocks * 512` was 324,575,232.

| Sectors | Writer | Command | Allocated | Data |
| --- | --- | --- | --- | --- |
| 512 | before | 463 ms | 324,575,232 | 231,882,752 |
| 512 | after | 501 ms | 231,882,752 | (equal: the file was not kept) |
| 4096 | after | 414 ms | 232,005,632 | (not kept) |

[Measurement 0130](0130-a-virtual-machine-s-disk-written-by-the-installer.md)'s
raw and VHD files, written the "before" way on another VM of the same
kind, took 324,575,232 and 324,579,328 bytes.

## What it means

- **The writer's data was never the difference.** The data the "before"
  file holds is the disk's extents exactly: the build's files and 2.2 MB of
  tables and FAT. The qcow2 of 0130 holds the same, in clusters. What 0130
  read as the raw writer writing "every extent whole" was allocated space
  that holds no data.
- **Where the 92.7 MB came from.** XFS reserves space past a file's end
  when the file is extended by writes, expecting more writes there (its
  speculative preallocation). It frees that reservation when the file is
  closed, but only while the reservation lies past the end. The "before"
  writer extended the file with every extent it wrote at the end, and then
  lengthened the file past the last reservation, which put that
  reservation inside the file. Space inside a file is not freed. It reads
  as zeroes, so `SEEK_DATA` counts it as a hole, yet it is allocated.
  Setting the length first leaves no write that extends the file, and the
  allocation equals the data, which the "after" runs show.
- **What is not shown.** The reservation's extents were not mapped one by
  one: `xfs_bmap` and `filefrag` are not on the build VMs. The mechanism is
  inferred from the equality after the change, and from XFS's documented
  behaviour.
- **The crate's own test is no measure of it.**
  `a_raw_disk_s_file_takes_only_what_its_extents_hold` writes a 64 MiB disk
  of three small extents. Any reservation that small a disk could leave is
  within the test's slack, so the test held its bound either way. The QEMU
  claim, whose disk is 19.5 GiB with a 205 MB extent, is the measure.
- **The sector size changes it by 120 KiB.** In 4096-byte sectors the
  tables and the FAT are laid out at other sizes.

## Limits

- One run of each, on two VMs of one kind, on XFS alone. ext4, Btrfs and
  ZFS hosts were not measured.
- The "after" files were deleted by their passing tests, so their data was
  not mapped. Their allocation is the same figure as the "before" file's
  data, to the byte.
