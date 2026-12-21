# 0153 — A Windows-style UDF disc, read-only, by the kernel and by udisks

**Date:** 2026-12-21
**Question:** Decision 0203 takes UDF off the blocklist and has it mounted
read-only. The claim `hardening:filesystems/udf_read_only` proves that on a
booted machine with an image the test daemon writes itself
(`crates/atomos-testd/src/disc/image.rs`): UDF 1.02 behind an ISO 9660
bridge, laid out as Windows' installation media are. Is that image one
that readers other than atomos's own take for such a disc, and does
Debian 13's kernel do with it what the claim says -- refuse it read and
written, mount it read-only, and read every file back, past 4 GiB? And
does udisks 2.10.1 itself, given the hardening module's
`/etc/udisks2/mount_options.conf`, mount every UDF read-only and refuse
`rw` -- found as UDF, and found as another filesystem with `udf` named --
while FAT keeps `rw`; and what does it do without the file?
**Answer:** **Yes, on every reader asked.** `blkid` finds UDF 1.02 and its
label; 7-Zip 25.01 lists it without a warning and extracts `autorun.inf`
as written and `sources/install.wim` at 5,368,700,928 bytes; read as ISO
9660, by 7-Zip and by xorriso, it holds the note alone. Debian 13's kernel
refuses `mount -w` with util-linux's "write-protected but explicit
read-write mode requested" (exit 32), mounts it with `mount -r` as `udf`,
`ro`, and every file reads back: the note absent, `autorun.inf` as
written, `install.wim` of its length, nought in its first block and its
last block, past 4 GiB, as written. Unmounted cleanly. **And udisks does
what the file says, which without it it does not.** With the file every
UDF mount is `ro`, every `-o rw` is refused with udisks's own ``Mount
option `rw' is not allowed`` -- on the Windows-style image, on a writable
UDF of `mkudffs`, and on that writable UDF found as ISO 9660 and as FAT and
mounted with `-t udf` -- and FAT is mounted read and written, by default and
when asked. Without the file a writable UDF is mounted **read and
written**, by default, when asked, and through a forced type on a medium
found as ISO 9660 or FAT: the gap the `found:udf` lines close.

---

## Input and hardware

- The image: `image::windows_style()`, written as a sparse file of 5 GiB
  and a few dozen sectors written (`Image::write_to`), on 2026-12-21,
  before the root directory's link count was corrected from 1 to 2 (the
  independent review's finding; ECMA-167 4/14.9.6). Nothing below reads
  the link count; the booted claim asks the corrected image.
- 7-Zip 25.01, twice: the workstation's, and the pinned oracle
  environment's (decision 0077).
- `blkid` and `mount` of util-linux 2.41.5 and xorriso 1.5.6, Debian 13.
- The kernel: an Azure build VM, Debian 13, Linux 6.12.122+deb13-cloud,
  as root.
- udisks 2.10.1's `src/udiskslinuxmountoptions.c`,
  `src/udiskslinuxfilesystem.c` and `data/builtin_mount_options.conf`, read
  for the merging rule the module's test models; and udisks 2.10.1 itself,
  Debian 13's `udisks2 2.10.1-12.1+deb13u2` with its libraries and
  `udftools 2.3-2`, unpacked (`dpkg-deb -x`), not installed, on an Azure
  build VM, Linux 6.12.122+deb13-cloud.
- The module's `mount_options.conf` as the build writes it (the golden
  `crates/atomos-modules/tests/golden/hardening/office-gateway.txt`).

## Method

1. `blkid -p` on the image file.
2. `7z l` and `7z x` on it; `7z l -t iso` for the ISO 9660 view; xorriso
   `-indev ... -ls`.
3. On the VM: the image attached through `mount -o loop`, first
   `mount -w -t udf`, then `mount -r -t udf`; `/proc/self/mountinfo` read;
   the files compared byte for byte; `umount`; `dmesg` read.

## Results

| Reader | What it said |
|---|---|
| `blkid -p` | `TYPE="udf"`, `VERSION="1.02"`, `LABEL="ATOMOS_UDF_DISC"` |
| 7-Zip 25.01 (both) | no warning; `autorun.inf`, `sources/install.wim` 5368700928 bytes; extracted as written |
| 7-Zip, `-t iso`; xorriso | `README.TXT` alone |
| `mount -w -t udf -o loop` | refused, exit 32: write-protected but explicit read-write mode requested |
| `mount -r -t udf -o loop` | mounted, `udf`, `ro,relatime` |
| the files | `README.TXT` absent; `autorun.inf` as written; `install.wim` 5368700928 bytes, first block nought, last block as written |
| `umount` | exit 0 |
| `dmesg` | the driver's block-size scan at 512 and 1024 bytes, then the mount at 2048 |

The kernel's refusal is fs/udf's own (`udf_check_partition_desc`,
`-EACCES` for a partition whose access type is read-only and a mount not
read-only); libmount turns it into the message above where `rw` was asked
for explicitly, and falls back to read-only where it was not.

### udisks

Run as root in a mount namespace of its own (`unshare --mount
--propagation private`), so that nothing outside it changed: overlays on
`/etc`, `/run` and `/var/lib`, a tmpfs on `/media`, a D-Bus bus of its own
(`dbus-daemon --config-file`, `DBUS_SYSTEM_BUS_ADDRESS`), and `udisksd`
from the unpacked package. With no polkit on that bus udisks authorises
root alone (`check_authorization_no_polkit`), which leaves its mount
options as they are for every caller. Each image attached by `losetup`,
`udisksctl mount -b` asked with and without `-o rw` and `-t udf`,
`findmnt` read, unmounted; once with the module's file in
`/etc/udisks2/mount_options.conf`, once with none.

The images: the Windows-style image; a writable UDF 2.01 of `mkudffs
--media-type=hd --blocksize=2048` (64 MiB); that writable UDF with the
Windows-style image's sectors 16 to 20 written over its own (ISO 9660's
descriptors, then UDF's recognition sequence, as a bridge disc has them)
and its anchor at sector 256 zeroed, which `blkid` then finds as
`iso9660`; the writable UDF with a FAT file system's first 32 KiB written
over UDF's reserved area and the anchor at 256 zeroed, found as `vfat`;
and that FAT file system alone. The kernel finds UDF's anchor at the last
sector of the last two.

| Image (found as) | Asked | With the file | udisks's built-in lists alone |
|---|---|---|---|
| Windows-style (`udf`) | mount | `udf`, `ro` | `udf`, `ro` |
| Windows-style (`udf`) | `-o rw` | refused: ``Mount option `rw' is not allowed`` | refused by the kernel: write-protected |
| `mkudffs` (`udf`) | mount | `udf`, `ro` | `udf`, **`rw`** |
| `mkudffs` (`udf`) | `-o rw` | refused: not allowed | `udf`, **`rw`** |
| `mkudffs` as a bridge (`iso9660`) | `-t udf` | `udf`, `ro` | `udf`, **`rw`** |
| `mkudffs` as a bridge (`iso9660`) | `-t udf -o rw` | refused: not allowed | `udf`, **`rw`** |
| `mkudffs` under FAT (`vfat`) | `-t udf` | `udf`, `ro` | `udf`, **`rw`** |
| `mkudffs` under FAT (`vfat`) | `-t udf -o rw` | refused: not allowed | `udf`, **`rw`** |
| `mkudffs` under FAT (`vfat`) | mount | `vfat`, `rw` | `vfat`, `rw` |
| FAT (`vfat`) | `-o rw` | `vfat`, `rw` | `vfat`, `rw` |
| Windows-style, anchor at 256 zeroed (`iso9660`), mounted as ISO 9660 | `-o rw` | refused: not allowed | refused by the kernel: write-protected |

udisks logged ``Using overridden mount options:
uid=$UID,gid=$GID,iocharset=utf8,ro`` at each UDF mount with the file. Two
attempts proved nothing of UDF and are left out of the table: the
Windows-style image with its partition's access type made overwritable
stayed write-protected to the kernel (the table's last row is that image,
mounted as the ISO 9660 it was found as), and a variant whose ISO 9660 descriptors were
zeroed lost UDF's recognition sequence with them, so the kernel did not
take it for UDF at all.

## What it means

The image the claim writes is a UDF disc to readers that are not atomos's,
so the claim measures the kernel's driver on what a person's media look
like, not on a shape only atomos's reader accepts. And the udisks file is
what keeps a writable UDF read-only: udisks's own lists mount one read and
written, by default and through a forced type, and the module's file
refuses every such path the measurement tried. A 7-Zip oracle test of
the image is written and held back until its line in the oracle groups
lands (roadmap M4.90).
