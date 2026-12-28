# 0141 -- A virtual machine's disk is the installer's, written in its hypervisor's sectors as the one raw image

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-20: every
delivery laid out by the installer for its target, a virtual machine's disk
among them, and the build's own disk layout removed, by the owner's voice;
the command (`atomos installer write <file> <machine>`), the format told by
the file's ending and `outputs` removed with no former spelling the
builder's, within it; the members' GUIDs drawn by the installer at writing,
by the owner's voice of 2026-12-20 (Q-543 (b): "Installations need no
reproducibility; builds keep it"); the format part brought on 2026-12-22 to
the owner's Q-427, Q-425 and R-53 (roadmap M11.12; archreview-r2 F13, r9
R9-13) -- one sparse raw image for every hypervisor and a flat VMDK
descriptor beside it, the per-hypervisor writers removed (see the amendment
below) · **Amends:**
[0027](0027-every-disk-from-one-layout.md)'s disks a build writes,
[0133](0133-the-installer-lays-out-the-disk-s-own-sectors.md)'s caveat of a
virtual machine's disk, [0100](0100-no-implicit-choices.md)'s `outputs` of a
virtual machine · **Paragraphs:** §6a, §7 · roadmap M8.28 · [the
CLI](../../manual/src/concepts/how-a-machine-is-installed.md#the-installation-medium) · [measurement
0130](../measurements/0130-a-virtual-machine-s-disk-written-by-the-installer.md) ·
[measurement 0205](../measurements/0205-a-raw-disk-takes-what-it-holds.md) ·
**Amended by:** Q-427, Q-425 and R-53 (the owner; applied 2026-12-22,
roadmap M11.12)

## Context

[Decision 0133](0133-the-installer-lays-out-the-disk-s-own-sectors.md) made
the installer lay every disk out in the disk's own logical sectors, from one
parametric path, and decided that every delivery goes through it. It left
one delivery outside: a virtual machine's disk. `atomos build` wrote it, in
every format the configuration's `outputs` named (`qcow2`, `vmdk`, `vhd`,
`raw`), laid out in 512-byte sectors (`VIRTUAL_DISK_SECTOR`) when it was
built -- for no hypervisor in particular. A hypervisor told to present the
disk in 4096-byte sectors got an image it could not start, and the record
held the hash of four copies of one layout.

The owner's decision of 2026-12-20: every delivery is laid out by the
installer for its target, "a VM image handed to a hypervisor" among them;
the build's own virtual-disk layout goes, so that one way remains.

## Decision

1. **The build writes one image for every target.** `atomos build` writes
   the UKI, the system for a slot and its verity partition, the boot loader,
   the record and the bill of materials -- for an installation and a
   virtual machine alike -- and no disk. The configuration's `outputs` is
   removed, with no former spelling: a machine file that names it is
   refused as a field the file does not take. What is built is said as a
   decision of its own (`built`, `uki`), with why for the target.

2. **`atomos installer write <file> <machine>` writes a virtual machine's
   disk.** Naming one virtual machine -- by its file, or by its name in the
   project's directory -- is its disk, never a medium; a project whose
   machines are all virtual machines has no medium, and the command says to
   name one. The finished build is read from `--images` and held to its
   record, and the UKI and the boot loader to the db certificate, before a
   byte is written, as `atomos install` holds them. The disk is the layout
   every disk of atomos's is (`atomos_engine::disks::around_the_uki`): the UKI
   on an ESP with the boot loader and the proof of its version beside it,
   the system in slot A, slot B empty, and a partition for each pool,
   marked by the GUID its list on the ESP names it by, empty. Whole, it is
   as large as
   a disk of atomos's is held to be
   ([decision 0099](0099-hardware-requirements-per-image.md)), in whole
   mebibytes, as Azure takes a VHD of no other size *(the reason gone
   with the VHD, 2026-12-22: in whole mebibytes, the unit every partition
   is aligned to)*.

3. **The file's ending names the format.** *(Superseded 2026-12-22 by
   the amendment below: one sparse raw image, `.img` or `.raw`, and a
   flat VMDK descriptor beside it.)* `.qcow2` (QEMU, Proxmox),
   `.vmdk` (VMware, VirtualBox), `.vhd` (Hyper-V, Azure), `.img` or `.raw`
   (the raw disk every one of them imports), each written by atomos's own
   writer, sparse wherever the format keeps holes. Any other ending is
   refused before anything is read, naming the endings; a disk larger than
   its format describes -- a VHD's 2040 GiB -- before anything is written.
   A hypervisor takes
   a format, not a configuration: which one is the operator's at the moment
   of delivery, and a second format is a second `write` of the same build,
   never a second build.

4. **`--sector-size` says the hypervisor's sectors.** 512 bytes where it is
   not given -- as a hypervisor presents a virtual disk unless told
   otherwise -- or 4096 for a hypervisor told to present the disk in them
   (QEMU's `logical_block_size=4096`). The one parametric path of decision
   0133 lays it out; the summary says which, and for 4096 what the
   hypervisor has to be told.

5. **The pools' members are drawn by the installer, as it writes.** A
   virtual machine with pools has a partition for each pool's one member,
   of the size the configuration gives it, marked by a GUID drawn from the
   system's randomness as the disk is laid out, and listed on its ESP
   (Q-370) -- as `atomos install` draws an installed machine's: one way for
   every disk (Q-543 (b)). The build derives no GUID and writes no list;
   no key is needed for either, the build's or the installer's. Two writes
   of one build are two disks whose members' GUIDs differ, and nothing
   else: an installation needs no reproducibility, the build keeps it. The
   test of a virtual machine's UKI lays its disk out by the same engine
   functions (`atomos_engine::disks::virtual_data`, `around_the_uki`), its
   members' partitions those the configuration declares
   (`Config::virtual_partitions`): one layout, which the test and the
   installer cannot drift apart on.

6. **Into a file only, and by this way alone.** A device is refused as
   the destination of a virtual machine's disk, before anything is
   written: its hypervisor imports a file. `atomos install` refuses a
   virtual machine before it builds anything, and a medium -- a raw disk
   -- is refused a file named for another format, so that each delivery
   has one way and a file's ending never lies about what it holds.

7. **What is written is read back** through the file it was written to:
   the UKI its ESP holds is the build's, systemd-boot starts it, and the
   list of members on its ESP is the one drawn for it, each member a
   partition of its table.

## Consequences

- One way: the build has no disk writer, `VIRTUAL_DISK_SECTOR` and the
  `Artefact` type are gone, and every disk atomos writes for a machine --
  an installation's, a medium, a virtual machine's -- is laid out by the
  installer in the sectors of where it goes. The engine's disk layouts are
  `atomos_engine::disks`; `atomos_engine::outputs` writes the UKI.
- The record names the files a build wrote: `uki`, `root`, `root-verity`
  and `loader`, each reproducible from the build's inputs. A disk's hash is
  in no record: a disk is a delivery of a build, not a second build
  product. Written twice, a virtual machine without pools is the same file
  byte for byte, in each format and sector size; one with pools differs in
  its members' GUIDs alone -- the disk's and the ESP's identifiers are
  derived from the machine's name. The VMDK descriptor names the file it is
  written as, so a `.vmdk`'s bytes follow its name as well.
- `atomos test` and `atomos build --test` of a virtual machine boot its UKI
  on a disk laid out around it, its pools as partitions of that disk
  (world kind `partition`), as for an installation; `atomos test <disk>`
  boots a disk the installer wrote, in any of its formats and sectors.
- Tested: each format written by the installer in 512- and 4096-byte
  sectors, read back by atomos and by `qemu-img` (`check` where the format
  has tables to check; `convert` to a raw disk that atomos reads as it
  reads the file itself), a
  machine started from each, its pool created on the partition the
  installer marked
  (`a_virtual_machine_s_disk_the_installer_wrote_in_each_format_boots`,
  `a_virtual_machine_s_disk_of_4096_byte_sectors_in_each_format_boots`;
  since the amendment of 2026-12-22, `a_virtual_machine_s_raw_disk_the_installer_wrote_boots`
  and `a_virtual_machine_s_raw_disk_of_4096_byte_sectors_boots`);
  a version pushed onto a virtual machine's disk the installer wrote starts
  and is marked good in both sizes
  (`a_version_pushed_onto_a_virtual_machine_s_disk_the_installer_wrote_is_marked_good`,
  `a_version_pushed_onto_a_vm_disk_of_4096_byte_sectors_the_installer_wrote_is_marked_good`).
- **Caveats.** A virtual machine's disk is written in memory before its
  format's writer lays it into the file -- the system and its verity
  partition, a few hundred megabytes -- where a medium is streamed: the
  format writers take extents, not a stream, and the cost is measured
  (measurement 0130). A disk with pools is not reproducible from its build
  and its command line: its members' GUIDs are drawn, so a written disk is
  identified by its own hash, not by the build's record. The list on an
  ESP is not authenticated: whoever may write the disk can change which
  partition a pool is created on, as on an installed machine. Nor does the
  record name the target
  it was built for: a build of an installation named as a virtual machine
  after it was built is laid out as one, unless pools tell the two apart --
  as `atomos install` holds a build to its machine by name alone.

## Amended 2026-12-22: one sparse raw image for every hypervisor

**Why.** Point 3 called the format per hypervisor the builder's detail. It
was not: the owner had decided it on 2026-12-13, by voice, and the
reconciliation of 2026-12-20 (R-53) recorded it against Q-075 and Q-085
before this decision was written. **Q-427:** one image for every
hypervisor, always the one sparse raw image of 2026-12-06, no output format
per hypervisor; VMware reads the same raw file through a flat-VMDK
descriptor beside it. **Q-425:** Hyper-V is not supported, and nothing in
1.0 talks to a cloud. So point 3 and what follows from it are brought to
those decisions, and nothing else of this decision changes.

1. **One image.** `atomos installer write <file> <vm>` writes the disk as a
   sparse raw file -- each piece that holds anything where it goes, the
   rest a hole the file system does not store (`atomos_image::raw`) -- and
   QEMU, libvirt and Proxmox import that file as it is. The file is named
   `.img` or `.raw`. Any other name -- `.qcow2`, `.vmdk`, `.vhd`, `.vhdx`,
   or none, as a device's name has -- is refused before anything is
   opened, naming the decision and the name to write instead
   (`runner.img`).
2. **VMware's reading.** Beside it, under the same name ending `.vmdk`, the
   installer writes a flat VMDK descriptor (`atomos_image::vmdk`,
   VMware's *Virtual Disk Format 1.1*, `createType="monolithicFlat"`): one
   extent of type `FLAT`, read and written, counting the raw file's exact
   size in 512-byte sectors and naming it by its file name in the same
   directory, from its start; the disk database gives the geometry of a
   disk on a SCSI adapter (`lsilogic`, 255 heads, 63 sectors a track),
   which a firmware that starts the disk by its GUID partition table never
   reads. Its content identifier is derived from the machine's name (§13),
   so that one disk written twice has one descriptor. No second copy of
   the disk is written, and no format of VMware's own. VMware Workstation
   and Fusion open the descriptor as it is; vSphere imports it into a
   datastore with `vmkfstools -i <file>.vmdk -d thin` (VMware's documented
   import of a hosted disk), until spike M11.7 runs it on VMware itself.
3. **What goes.** The qcow2, stream-optimised VMDK and fixed VHD writers of
   a delivery, the format told by the file's ending (`atomos_image::format`),
   the bound a format put on a disk's size (a VHD's 2040 GiB), and the VHD
   and stream-optimised VMDK readers of `atomos test` -- formats no atomos
   writes. No compatibility before 1.0 (decision 0082): a disk an older
   installer wrote in them is not read.
4. **qcow2 stays the test harness's.** `atomos test` starts a virtual
   machine's UKI from a qcow2 it lays out around it (`atomos_image::disk::
   write`), and a disk image beneath a qcow2 overlay (`atomos_image::
   overlay`), which leaves the image unwritten: qcow2 is the format QEMU
   takes a disk in that a raw file cannot be, never a delivery. A medium,
   which is a raw disk, is still refused a file named for another format.
5. **Read back** (point 7): the raw file through the open file it was
   written through, as before, and the descriptor's text as it was
   written. The summary names both files and what the raw file takes of
   the file system, measured, beside the disk's size.

**Tested.** The raw file is sparse, its allocation measured: it takes what
it holds, 231,882,752 bytes of a 19.5 GiB disk, since the writer makes the
file its length before it writes the extents, leaving XFS no space past
the file's end to reserve
([measurement 0205](../measurements/0205-a-raw-disk-takes-what-it-holds.md),
which corrects 0130's reading of the raw file's cost); the
descriptor's extents name the raw file and its exact size, and its whole
text is held to the format; `qemu-img` -- an independent reader of both
formats -- reads through the descriptor a monolithic flat disk whose one
extent is the raw file, identical to it byte for byte (the `mechanism`
stage's oracle). On a machine:
`a_virtual_machine_s_raw_disk_the_installer_wrote_boots` and
`a_virtual_machine_s_raw_disk_of_4096_byte_sectors_boots` write the
example virtual machine's disk in 512- and 4096-byte sectors, measure it
sparse, read it through its descriptor with `qemu-img` (`info`, `compare`,
`convert`) as atomos reads it, and boot it.

**Caveat.** VMware itself has not read the descriptor: no VMware host is
in the project's reach, and spike M11.7 is where it is held to VMware. The
descriptor is VMware's own documented format, and `qemu-img`'s VMDK
driver reads it as specified; if M11.7 finds that vSphere takes it
otherwise, M11.12's row names the fallback -- one documented import
command -- and the descriptor changes, not the image. Nor is it known
whether VMware presents a virtual disk in 4096-byte logical sectors: the
descriptor records none, so a disk written with `--sector-size 4096` is
for a hypervisor told to present 4096, and whether VMware can be told so
is M11.7's to find.

A descriptor is written beside the disk under a name nobody gave, so the
installer writes over only what holds nothing, or the descriptor of this
disk itself -- one an earlier write left there, whose extents name the raw
file and no other. A descriptor of another disk is that disk's way in --
VMware's own `<vm>.vmdk` names its `<vm>-flat.vmdk`, and `runner.img` and
`runner.raw` would share `runner.vmdk` -- so it is refused, as is a file of
anything else at that place, a disk of VMware's own among them, before
anything is written.

