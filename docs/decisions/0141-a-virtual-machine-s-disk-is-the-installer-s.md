# 0141 -- A virtual machine's disk is the installer's, written in its hypervisor's format and sectors

**Date:** 2026-12-20 · **Status:** accepted 2026-12-20: every delivery laid
out by the installer for its target, a virtual machine's disk among them,
and the build's own disk layout removed, by the owner's voice; the command
(`atomos installer write <file> <machine>`), the format told by the file's
ending and `outputs` removed with no former spelling the builder's, within
it; the members' GUIDs drawn by the installer at writing, by the owner's
voice of 2026-12-20 (Q-543 (b): "Installations need no reproducibility;
builds keep it") ·
**Amends:** [0027](0027-every-disk-from-one-layout.md)'s disks a build
writes, [0133](0133-the-installer-lays-out-the-disk-s-own-sectors.md)'s
caveat of a virtual machine's disk, [0100](0100-no-implicit-choices.md)'s
`outputs` of a virtual machine · **Paragraphs:** §6a, §7 · roadmap M8.28 ·
[the CLI](../cli.md#atomos-installer-write-destination-config) ·
[measurement 0130](../measurements/0130-a-virtual-machine-s-disk-written-by-the-installer.md)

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
   mebibytes, as Azure takes a VHD of no other size.

3. **The file's ending names the format.** `.qcow2` (QEMU, Proxmox),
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
  `a_virtual_machine_s_disk_of_4096_byte_sectors_in_each_format_boots`);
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
