# 0203 -- UDF, loaded and mounted read-only on every machine

**Date:** 2026-12-21 · **Status:** amended; accepted 2026-12-20 by the owner's voice
(about 22:32, refined about 22:34), built 2026-12-21 (roadmap M4.90) ·
**Amends:** Q-064 and Q-074's blocklist (UDF leaves it) · **Q-row:** Q-636 ·
**Paragraphs:** §12, §7 · **Amended by:**
[0293](0293-the-graphics-device-s-five-rules.md) (`/etc/udev/rules.d` a
place the hardening lives, for the graphics cards)

## Context

Every image blocked `udf` with the old and exotic filesystems (Q-064,
Q-074): `install udf /bin/false`, and since the owner's decision of
2026-12-20 the module was not shipped at all. A DVD, a Blu-ray disc and a
Windows installation medium did not open: Windows' ISOs hold their files in
UDF alone, behind an ISO 9660 volume whose only file is a note saying so,
and an ISO 9660 extent cannot hold `install.wim`'s 4 GiB and more.

The owner, 2026-12-20 about 22:32 (R-108): one uniform rule, no roles --
UDF and HFS+ come off the blocklist on every machine and are mounted
read-only only; the kernel loads them only when somebody mounts such a
medium, so where nobody mounts removable media nothing changes; FireWire
audio stays off everywhere. Refined about 22:34: **HFS+ stays blocked**;
only UDF comes off, uniformly and read-only. The caveat given to him:
read-only removes the write path's bugs, not those of parsing metadata,
which a crafted medium reaches when it is mounted. Narrowed on review
(2026-12-21, the coordinator; the owner told in the morning list): it is
mounted only when the person opens it, never by an automount -- below.

## Decision

**UDF leaves the blocklist**, and with it the list dpkg keeps out of the
kernel's package (`atomos_modules::blocklist`). Its two dependencies,
`cdrom` and `crc-itu-t`, were never blocked. HFS, HFS+ and FireWire,
its audio drivers among them, stay blocked and unshipped.

**udisks mounts UDF read-only, and refuses `rw`.** The hardening module
writes `/etc/udisks2/mount_options.conf` on every machine, as it writes the
blocklist, whether or not udisks is there. udisks (2.10) puts a
filesystem's defaults before what a caller asks for and lets the mount have
only what the merged allow list holds, the `[defaults]` group's merged into
every filesystem's, so a UDF list alone could not keep `rw` from UDF. The
file takes `rw` out of `[defaults]`, gives it back in the list of each
filesystem a person writes to, each list udisks's own with `rw` added, and
makes `ro` UDF's default. A caller may name the type itself, and udisks
then reads the lists of `found:named`; UDF's are laid under each of the 46
other signatures libblkid reports for a filesystem, so no path through
udisks mounts UDF read and written. A filesystem whose list does not get
`rw` back keeps being mounted as the kernel mounts it by default; only a
caller's explicit `rw` is refused there too. The file is a place the
hardening lives: no `files` copy reaches it.

**A UDF medium is mounted only by an act of the person, in an unlocked
session, never by an automount.** A disc put into a drive the machine has
is no new device, so Q-594's hold on new devices does not stop it, and a
volume monitor that mounted what it saw would hand any disc to UDF's
reading code with nobody asking. No image ships an automounter today; the
desktop's Files is held to the rule -- mount what the person opens, never
pass udisks a type of its own -- by M22.123 with M22.23, and proved when it
is built.

**The kernel refuses a read-only medium read and written.** A partition
whose access type is read-only -- a pressed disc's, an ISO file's -- is
mounted read-only and refused read and written (`-EACCES`), whoever asks.
That is the kernel's own rule, not atomos's, and the claim holds it.

**Proven on the machine.** `hardening:filesystems/udf_read_only` has the
test daemon write an image laid out as Windows' installation media are
(UDF 1.02 behind an ISO 9660 bridge, an `install.wim` of 5 GiB less 8 KiB
in six extents, sparse) and mount it through a loop device: refused read
and written as write-protected, mounted read-only as `udf`, every file read
back, nothing left mounted. The image was also mounted by Debian 13's
kernel (6.12) on a build VM by hand and read by blkid and by 7-Zip 25.01
without an error, and udisks 2.10.1 itself was asked to mount it, a
writable UDF, and that UDF found as ISO 9660 and as FAT and named `udf`,
with the file and without it: with it every UDF mount is `ro` and every
`rw` refused; without it the writable UDF is mounted read and written, by
default and by a forced type ([measurement 0153](../measurements/0153-a-windows-style-udf-disc-read-only.md)).
`hardening:filesystems/udisks_udf_read_only` holds the file whole: one text
in `atomos-config` for the module that writes it and the claim.

## Alternatives

- **Per role** (a desktop mounts UDF, a server does not): the owner ruled
  it out -- the roles were "only mental examples"; one rule for every
  machine.
- **`udf_allow` without `rw` alone**: does not work, because udisks merges
  `[defaults]`'s `rw` into every filesystem's list.
- **A per-device udev rule** (`UDISKS_MOUNT_OPTIONS_*` where
  `ID_FS_TYPE=udf`): keyed to blkid's signature of the medium, not to the
  driver mounted, and a rule in a directory no hardening place guards.
- **A BPF LSM refusing a read-write UDF superblock to root as well**: root
  mounts what it likes on every Linux, the kernel's own read-only rule
  covers the media UDF is used for, and the program, its loader and the
  kernel's `lsm=` would be a mechanism of their own for one filesystem.
- **A reader in user space instead of the kernel's driver** (the Archive
  Manager's, M12.31): it reads an ISO without mounting it, and comes as
  planned; a disc in a drive and an ISO opened in Files are mounts.

## Consequences

- A DVD, a Blu-ray disc and a Windows ISO open on every machine, read-only.
- Which media reach udisks is not decided here: a USB stick in an unlocked
  session opens through the confined reader and is never a kernel mount
  (Q-594, M4.84), a UDF-formatted one included, once that is built. This
  decision is for optical discs and ISO files.
- A crafted medium reaches UDF's reading code when the person opens it,
  as the owner was told; never its writing code through udisks, and never
  by an automount.
- What remains for the desktop's access to udisks (M22.123, with M22.23):
  Files never passes a type of its own, so a medium is mounted as what it
  was found to be. A udev rule setting `UDISKS_MOUNT_OPTIONS_*` overrides
  the file; `/etc/udev/rules.d` is not yet a place the hardening lives
  (decision 0293 made it one, for the graphics cards). No
  module installs udisks yet; a `packages` list may.
- Root mounts a medium with an overwritable UDF partition read and
  written: root is not a person a medium deceives.
