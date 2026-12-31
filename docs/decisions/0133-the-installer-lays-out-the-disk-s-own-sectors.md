# 0133 -- The installer lays a disk out in the disk's own sectors, and every delivery goes through it

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-20: 4Kn disks
supported, every delivery through the installer and `write-image` removed
with no alias, by the owner's voice; the project's medium (Q-324, held to by
the coordinator the same day, Q-534), the typed device name as confirmation,
the destination opened once, by the coordinator; the command's name, the one
parametric path and the build PC's warning the builder's, within it. Built:
a virtual machine's disk is laid out by the installer since [decision
0141](0141-a-virtual-machine-s-disk-is-the-installer-s.md) (M8.28), which
removes `VIRTUAL_DISK_SECTOR` and the build's disks, and atomos Setup
installs the machine chosen from the medium since 2026-12-26 (M8.29, below),
the menu waiting for that choice since 2026-12-27; an image larger than
Setup's memory holds (M8.44) and stage 3 wait
· **Amends:**
[0027](0027-every-disk-from-one-layout.md)'s `raw` of a machine that is not
virtual and `atomos write-image`, [0028](0028-one-way-of-speaking.md)'s
example of `write-image`, [the requirements](../requirements.md)' boot disk
of 512-byte sectors · **Paragraphs:** §6a, §6b, §7 · roadmap M8.27, M8.11,
M3.44, M8.28 · [the
CLI](../../manual/src/concepts/how-a-machine-is-installed.md#the-installation-medium) · **Amended by:**
[0141](0141-a-virtual-machine-s-disk-is-the-installer-s.md);
[0285](0285-the-command-line-standard.md);
[0304](0304-the-boot-side-heals-itself.md) (2026-12-31: an ESP's reserved sectors are 4 MiB, and its volume ends
4 MiB before its partition: the machine record's room)

> **Amended 2026-12-22** (the coordinator, R12-3, with the acceptance of
> [decision 0285](0285-the-command-line-standard.md); CLI-056): `atomos
> install` is a T2 act as writing a medium is -- what it writes over is
> lost -- and confirms the same way: by the machine's name typed, and under
> `--yes` by that name as `--yes`'s value, `--yes=<machine>`; given for
> another machine, or not given, nothing is written. The two commands that
> write over a disk are the ones that read `--yes`'s name; every other
> refuses it. The code follows with M3.45 (26-clicontract's tiers); until
> then `install` keeps the typed name and a plain `--yes`.

> **Amended 2026-12-26** (the block mediumsetup; the makeshift register's
> C2-03 and the owner's D-20261223-0720-2, "every makeshift in what atomos
> ships goes"): the medium installs. Each machine's entry starts its UKI in
> atomos Setup's profile -- `options @1`, which systemd's stub takes as the
> profile to start ([decision 0260](0260-atomos-setup-the-uki-s-second-profile.md))
> -- titled `atomos Setup: <machine>`, and never its system: the live start
> of the chosen machine's system from the medium goes, with its code and
> tests. `atomos installer write` takes each machine's settings,
> `--settings <machine>=<file>`, for every machine the medium carries, holds
> them to the machine's configuration as Setup holds them, where that needs
> no disk, before anything is opened, and lays them beside the machine's UKI,
> `EFI/atomos/<machine>/settings.yml`. Setup, started by a machine's entry,
> knows the medium by that entry (`<machine>.conf`, the machine its image
> declares), takes its UKI and its settings from the machine's directory
> there, and installs the machine
> onto the disks the settings name (roadmap M8.29), as it installs from an
> installed disk. Decision (2) is delivered but for two things that still
> wait: Setup installing an image larger than its memory holds (roadmap
> M8.44; until then it refuses one in words before it writes) and stage 3,
> its look on real hardware. The paragraphs below say so in place.

> **Amended 2026-12-27** (the coordinator's ruling on the review of
> mediumsetup, finding 1, (a)): a medium never begins an installation by
> itself. Its menu waits for a choice -- `timeout menu-force` -- and the
> person's choice of a machine there is the consent to write over the
> disks its settings name (*amended 2026-12-30*, below: over the blank
> ones alone; anything a disk holds is written over only after its word
> is typed out). `LoaderEntryOneShot` does not choose under
> `menu-force` -- it highlights the entry, and the menu still waits (seen in
> QEMU on 2026-12-27) -- so a test chooses as a person does: Enter on the
> entry the variable highlights.
> The disk's side of the ruling -- Setup saying, before it writes, which
> disks it writes over and what each holds, and refusing a disk that holds
> another machine's installation -- needs a disk's table and ESP read,
> which the admission (`WholeDiskExclusive`) does not read; it is a dated
> row of roadmap M8.24.

> **Amended 2026-12-28** (the coordinator's note on the review of
> setupconsent, item 3 (a); roadmap M8.50): a disk is said to a person by
> the one description of a disk (`atomos_installer::device::said`), the
> same in `atomos installer write`'s question, `atomos install`'s and
> atomos Setup's list: its name as the kernel gives it, its maker in words
> where a reading names one (a SCSI device's T10 vendor word, never SAT's
> `ATA` nor a bus's number) and its model, as the machine's hardware record
> reads them, its size by the one writer of sizes, and the serial the
> record identifies it by -- `sdc: SanDisk Cruzer Blade, 28.7 GiB, serial
> 4C530001`. Whether it comes out, and the serial of a USB device above it,
> are no longer said: the word for how a disk is attached is the storage
> dialogue's (05-setupfindings), and until it lands a disk that can be
> taken out is not said to be one -- a gap roadmap M8.50 names under its
> Waits. The paragraph below says so in place.

> **Amended 2026-12-30** (the block setupkeepsdata; ruling 3 of the
> coordinator, 2026-12-29 17:55 -- for another machine's disk, the
> confirming word is the name of the machine found on the disk, and where
> none can be read, the disk's serial -- and the evening ruling of
> 2026-12-29, that nobody confirms another's erasure by the habit of
> typing the machine they install; roadmap M8.50 as amended 2026-12-29
> and 2026-12-30): the choice of a machine in the medium's menu is the
> consent to erase the disks its settings name only where they are
> blank -- no table, no format's signature, the first and last mebibyte
> noughts. Anything a disk holds is written over only after its word is
> typed out at the console, one question per word: the name of the
> machine found on the disk -- the chosen machine's own on its own
> installation -- or the disk's serial where no name can be read; on the
> chosen machine's own installation the update that keeps its data is
> offered first. `atomos install` asks the same questions through the same
> code (`atomos_installer::erasure`), and its own question, the name of
> the machine it installs typed whatever the disks held, goes: one act has
> one confirmation. Blank disks are installed without a question, each disk
> that holds anything is asked for by the found machine's name or its
> serial, `--yes` still answers in advance, and files standing for disks
> are not asked, as before. The paragraphs above and below say so in
> place.

> **Amended 2026-12-28** (the block projectdbkey, roadmap M8.52;
> D-20261213-0062): the project's db key and its certificate lie once, in
> the project's keys directory, `atomos.project.keys/`, and no machine takes
> a copy. `atomos installer write` reads the certificate there and holds
> every machine's UKI and the boot loader to it; a machine its key did not
> sign is refused, naming its image and the certificate, before a byte is
> written. Its `--keys`, which named only where the certificate was, goes,
> and with one certificate the check that the machines' certificates agree
> goes too. The paragraphs below say so in place.

> **Amended 2026-12-30** (the coordinator's ruling on the review of
> setupserials, 2 (a); roadmap M8.64): the refusal of a serial no disk
> attached has -- the one sentence of `atomos install` and atomos Setup,
> `atomos_installer::attached` -- names every disk attached by the one
> description of a disk, and beside it, for a disk whose kernel shows no
> serial of its own (a disk behind a USB bridge that udev asks itself),
> udev's links in `/dev/disk/by-id` that name it by a serial: those names
> alone can go into the settings, and one of them may carry the USB
> bridge's serial. The description itself still says no USB device's
> serial. The same sentence says each disk free to be written over, named
> for another serial, in use, or not opened, as the admission's own
> exclusive open finds it (read-only, nothing written, closed at once):
> no disk in use is offered as the one meant, and none is left out in
> silence.

## Context

A disk answers the kernel in a logical sector size: 512 bytes for nearly
every disk sold, including those whose physical sectors are 4096 bytes
(512e), and 4096 bytes for a disk of native 4096-byte sectors (4Kn) --
enterprise SAS and NVMe drives formatted so, and some laptops' NVMe drives
as they ship. UEFI and the GUID partition table count in that sector: the
firmware looks for the table's header at the second logical block, byte
512 or byte 4096, and the FAT of an EFI System Partition states its own
bytes per sector, which has to be the disk's for the firmware and the
kernel to read it.

Every disk atomos laid out was counted in 512-byte sectors, and
`atomos write-image` and `atomos install` refused a 4Kn disk before a byte,
by the sectors the kernel said of the opened device (`BLKSSZGET`). Whether
to keep that refusal for 1.0 or to lay out a 4Kn disk was the owner's open
question (M8.27).

`atomos write-image` copied a `raw` disk image a build had written onto a
device. That image was laid out when it was built, for no disk in
particular: in 512-byte sectors, the size of no disk it would be written
onto, and without the device's size. A delivery whose layout is decided
before the disk is known is a delivery that cannot follow the disk.

## Decision

The owner's three decisions of 2026-12-20, by voice:

1. **4Kn disks are supported.** The build stays sector-neutral; the
   installer lays the GPT out in the target disk's own logical block size
   and builds the ESP's FAT in that sector size, from one parametric path
   in which 512 is just the other value. The refusal goes, in
   `write-image` and in `atomos install` alike. Updates are unaffected,
   which is to be proved.
2. **Every delivery goes through the installer.** Tests and `atomos run`
   boot the image directly, as they do; every delivery to a machine is laid
   out by the installer for its target: a real PC, an image handed to a
   hypervisor, a disk attached to the build PC. `write-image` goes; in its
   place comes a command that writes an installer medium. Installing
   straight from the build PC onto a disk stays possible through the same
   installer, and says plainly, guiding the person, that the hardware
   selection is the configured machine's and was not detected on the PC
   that installs it.
3. **No compatibility before 1.0**: `write-image` is removed whole, with no
   alias and no former spelling.

### One parametric path

`atomos_boot_disk::sector::Size` is the logical sector a disk is laid out in,
`Bytes512` or `Bytes4096` and nothing else: the two sizes a disk that boots
answers in, and the largest sector a FAT holds. Every writer and reader of
a layout takes it:

| | 512-byte sectors | 4096-byte sectors |
| --- | --- | --- |
| The protective MBR | the first 512 bytes of LBA 0 | the first 512 bytes of LBA 0, the rest of the sector zero |
| The GPT header | LBA 1, byte 512 | LBA 1, byte 4096 |
| The entry array, 128 entries of 128 bytes (16 KiB) | LBA 2 to 33 | LBA 2 to 5 |
| The first usable LBA | 34 | 6 |
| The backup at the end | 33 sectors | 5 sectors |
| A FAT32 cluster, 4096 bytes | 8 sectors | 1 sector |
| The FAT's reserved sectors, its FSInfo and backup boot sector | 32; sectors 1 and 6 | 32; sectors 1 and 6 |

Everything else is counted in bytes and the same on either size: the 1 MiB
alignment (2048 sectors or 256), the ESP of 1 GiB, the slots and their
verity ([decision 0061](0061-the-system-on-partitions-of-its-own.md)), a
boot disk's least size, every partition's start and length. A table is read
in the size it is said to be in; a table of the other size is no table
there, as the firmware finds none. A disk image's size is read from where
its header lies, byte 512 or byte 4096 (`atomos_image::read::sector`).

A FAT's boot sector says the sectors of its disk before it
(`BPB_HiddSec`, fatgen103): the partition's first sector, in the disk's own
sectors -- 2048 for an ESP a mebibyte in on a disk of 512-byte sectors, 256
on one of 4096. Firmware ignores it; a reader that holds a volume to its
partition finds it where it is.

The build stays sector-neutral: the squashfs system, its verity tree and
the UKI are the same bytes for every disk, aligned to 4096 already. A
virtual machine's disk the build writes (`qcow2`, `vmdk`, `vhd`, `raw` of
the `vm` target) and every disk a test lays out are in 512-byte sectors,
`atomos_engine::outputs::VIRTUAL_DISK_SECTOR`, as every hypervisor presents
a virtual disk unless it is told otherwise. `atomos test` starts a disk
image presented in the sectors it is laid out in.

### `atomos installer write`

```text
atomos installer write <destination> [config] [--images <dir>] [--cache <dir>] [--sector-size <bytes>]
```

writes the project's installer medium (Q-324): every machine of the project
whose target is an installation, each its finished build -- `<machine>.efi`
in `--images`, the working directory where none is named -- held to its
record and its UKI to the project's db certificate (*amended 2026-12-28*,
above) before a byte is written, laid
out in the logical sectors of what it is written onto
(`atomos_image::installer`):

| On the medium | |
| --- | --- |
| The ESP | A gibibyte, larger where the machines' UKIs need it: systemd-boot at the fallback path; `loader/loader.conf`, `timeout menu-force` -- the menu waits for a choice and starts nothing by itself, amended 2026-12-27 -- and the project's first machine where it begins; one entry a machine, `loader/entries/<machine>.conf`, titled `atomos Setup: <machine>` and sorted by its place in the project (`sort-key atomos-001` onwards, as systemd-boot otherwise orders entries by their file names), which starts its UKI as an EFI program in atomos Setup's profile (`options @1`, amended 2026-12-26); each machine's UKI and its settings (`settings.yml`, amended 2026-12-26) under `EFI/atomos/<machine>/` |
| `medium-<n>`, `medium-<n>-verity` | Each machine's system and its verity partition, in the project's order, as large as what they hold to the mebibyte, the verity partition where its system ends |

A medium holds one version of each machine and no second slot: the
versions a machine keeps are an installed machine's, never a medium's
(Q-324). `atomos-init` finds the chosen machine's system as it finds a slot,
by the verity partition whose top block the UKI's root hash is the digest
of, among any number. An update never takes two of a medium's systems for
slots A and B: `atomos_boot_disk::disk::slots` holds a disk's two slots to the
names they are given (`SLOT_NAMES`, `atomos-a` to `atomos-b-verity`), and a medium's
are named for their place. A system larger than a slot is refused, as the
machine it installs could not hold it. The systems are copied from their
build files onto the medium as it is written, one after another, and never
held in memory: a project of many machines needs no more memory than one.

**What is written is what was verified.** Each file of a build is opened
once -- never through a link (`O_NOFOLLOW`), and only a regular file --
held to its record through that descriptor, and kept open until the medium
is written: the UKI and the boot loader are written as the bytes that were
hashed and held to the db key, and each system and verity partition is read
through the descriptor it was verified through and hashed as it is written,
a SHA-256 other than the verified one refused. A file put at a build's name
after it was verified is never read; one written to in place is refused,
saying so; a disk image's UKI is read out of what was opened and the disk
hashed again after. A device is written from the image laid out for it
through the descriptor it was made by, never by its name again. (The
coordinator, 2026-12-20, on a finding of the security review: the files
were opened by name again after they were verified.)

A device says its sectors itself (`BLKSSZGET`) and is refused
`--sector-size`; a file is a disk of 512-byte sectors, or of 4096 where
`--sector-size 4096` says the disk it stands for has them. A device is
written as `write-image` wrote one, past the page cache, every range the
medium leaves empty within its partitions and the device's last mebibyte
zeroed by the device -- between the two, on a stick larger than the medium,
what was there is left, as nothing reads it and a stick that cannot zero a
range itself would take minutes to have every byte written; the last
mebibyte, where an md superblock or a ZFS label of what the disk was lies,
is zeroed -- after the same checks -- root, a whole disk, in use by nothing,
large enough -- and the disk named and confirmed. A file is laid out for a
disk of exactly its size, its table's backup at its end, which the summary
says: a stick is written by naming its device.

**What is written to is opened once, by its own name.** The destination is
opened as a path (`O_PATH`), never through a link (`O_NOFOLLOW`), and what
was opened is asked what it is (`fstat`): a block device, a regular file,
or neither, which is refused -- a link among them, said with where it
leads. A device is opened for this program alone through that descriptor
(`/proc/self/fd`, `O_EXCL`), and a file is written through it, so that
nothing put at the name meanwhile -- the node of a stick the kernel makes a
moment later, a link -- is ever written. Under `/dev` only a device is
written: a name there the kernel made nothing of is refused, never made a
file in memory, and a regular file there is refused as no disk. What lies
under `/dev` is known by the device number of its file system, so a link to
`/dev` or a mount of it elsewhere is `/dev` as well; a name that does not
exist yet is made in the directory opened for it, never through a link
(`openat`, `O_CREAT|O_EXCL|O_NOFOLLOW`). What was written is read back
through the descriptor it was written through, and said as the medium it
is.

**Confirmed by the device's name.** The disk is said by its name as the
kernel gives it, `sdc`, with its maker, model, size, serial -- the disk's
own, its controller's or the USB device's above it, as the kernel shows it
-- and whether it comes out (*amended 2026-12-28*, above: by the one
description of a disk -- maker and model as the hardware record reads
them, size, the serial the record identifies it by; whether it comes out
waits for the attachment word), and writing over it is confirmed by typing
that name. Under `--yes` the name is `--yes`'s value, `--yes=sdc`: given for
another disk, or not given, nothing is written; given where a file is
written, which has no name to confirm, or given empty, it is refused; every
other command refuses `--yes` given a name, which it would not read. The
serial is looked for on the disk, then upwards, and no further than the USB
device, so that a hub's serial is never said as the stick's. `atomos
install` confirms as before, by typing the name of the machine it
installs after every disk it writes over is said (*amended 2026-12-22*,
above: and under `--yes` by `--yes=<machine>`; *amended 2026-12-30*,
above: a blank disk unasked, and each disk that holds anything by the
name of the machine found on it, or its serial, as atomos Setup asks): it writes one machine
onto the disks that machine's configuration names, where the medium is
written onto whatever stick is named.

atomos Setup, which every image carries (M8.24), installs the chosen
machine from the medium: the machine's entry starts its UKI in Setup's
profile, and Setup installs it onto the disks its settings, carried beside
its UKI, name (*amended 2026-12-26*, above).

**The name.** The command-line standard (Q-501, M3.39) is noun-verb under a
closed list of nouns and verbs. The noun is `installer`, as the medium is
the installer's: what is written is no image as the build left it, but a
disk laid out for the destination it is written onto, so M3.44's planned
`image write` would name the wrong thing. The verb is `write`, as M3.44
planned it and as the standard's vocabulary has it. `atomos write-installer`,
the working name of the owner's decision, is a verb-noun compound the
standard does not take.

**One boot loader every machine trusts.** The firmware starts one
systemd-boot from the medium, and each machine's firmware trusts what the
project's db key signed (Q-405, "every project with its keys"): `atomos
init` makes the pair once, in the project's keys directory, where every
machine of the project is signed with it (*amended 2026-12-28*, above) --
the db key is the project's, which its machines share, where the PCR policy
key is each machine's ([decision 0065](0065-the-signed-pcr-policy.md)). A
machine its key did not sign has no loader the others' firmware starts, and
is refused, naming its image; nothing is decided for it.

**`atomos install --sector-size`** takes the same option for the disks it
is given as files (`--disk <serial>=<file>`), each laid out in it; a device
answers for itself and is refused it.

### What goes with `write-image`

The `raw` output of an installation -- the ESP alone, which
[0027](0027-every-disk-from-one-layout.md) wrote for `write-image` -- is
refused in a configuration, at its line, as a virtual machine's disk asked of
a machine that is not virtual, naming the commands that deliver instead;
`raw` stays a virtual machine's format. `live_installer` names no format any
more and is read as any other unknown word -- no former spelling is kept
before 1.0. The warnings `raw-image-is-only-the-esp` and
`unbuilt-live-installer` are removed with them.

### Installed from the build PC

The installer reads the hardware selection -- which socket each network is
on, which disk each pool is -- from the settings, never from the machine
that runs it. Where that machine is not the one the disks are for (a disk
that is a file, one carried by what anybody takes out, or
`--for-another-machine`, [decision 0099](0099-hardware-requirements-per-image.md)),
or where a socket the settings name is not on it, `atomos install` says so
before anything is written, as the warning
[`hardware-selection-not-detected`](../warnings/hardware-selection-not-detected.md):
the selection is the configured machine's and was NOT DETECTED here, why,
and what to check on that machine before it first starts -- each socket by
name and each pool's disk by its serial -- and that `atomos doctor` there
says whether it carries the image.

### Updates read the disk in its own sectors

Updates were not unaffected as the code stood: `atomos-update` refused a
disk whose logical sector was not 512 and read the table from a fixed front
of 34 sectors of 512 bytes. It now reads the sector size the kernel states
for the disk, `/sys/class/block/<disk>/queue/logical_block_size`, refuses
any other than 512 and 4096 by name, and reads the table in it. It writes a
version through the slot's partition, by its link, and the ESP through the
kernel's own FAT, so neither write counts sectors of its own.

## Consequences

- One code path lays out every disk in either size; no 4Kn variant of the
  writers exists. Proved by `sfdisk --sector-size 4096`, `fsck.fat` and
  `mtools` on 4096-byte volumes, the init's shared ESP editor, and breakers
  for both: a table read in the wrong size is none, a partition before
  sector 6, a disagreeing backup, a boot sector that says 512 or 8192. The
  fuzz target `read_partition_table` reads every input in both sizes.
- QEMU tests on disks presented in 512 and in 4096-byte sectors:
  `atomos install` writes a disk in each and `atomos test` boots it with
  every claim holding
  (`atomos_install_lays_a_disk_of_4096_byte_sectors_out_in_its_own_and_the_disk_boots`);
  a version pushed into the other slot starts and is marked good on each
  (`a_version_pushed_onto_a_disk_of_4096_byte_sectors_starts_and_is_marked_good`);
  and the shipped `atomos`, as root in a guest, writes the medium of a
  project of two machines onto a block device of each size -- refusing it
  first under `--yes` given another disk's name -- and each medium then
  starts a machine's atomos Setup, its profile's line read back, each
  highlighted by systemd-boot's `LoaderEntryOneShot` and chosen by Enter
  (`atomos_installer_write_lays_a_medium_out_in_each_disk_s_sectors_and_it_starts`).
  `atomos-qemu` presents a disk in the logical block it is said to answer
  in, in bytes (`Disk::block`, QEMU's `logical_block_size`), not in a type
  of its own beside `atomos_boot_disk::sector::Size`: it depends on nothing of
  this project ([CONTRIBUTING](../../CONTRIBUTING.md)).
- A medium is the ESP and each machine's system: a gibibyte and a little
  more than each system, a stick of 8 GB for a project of a few machines.
- **Every delivery goes through the installer.** The 4Kn layout, the
  project's medium and the installation from the build PC are built; a
  virtual machine's disk is the installer's since decision 0141 (M8.28),
  and the medium installs through atomos Setup since 2026-12-26 (M8.29),
  proven in QEMU by `installed_by_setup`: a medium `atomos installer write`
  wrote starts Setup, which installs onto a blank disk that then starts
  alone, every claim holding. Decision (2) is delivered but for Setup
  installing an image larger than its memory holds (M8.44) and stage 3.
- **Caveats.** A hypervisor told to present a 4Kn virtual disk gets the
  build's 512-byte image, which it cannot start; the `vm` target has no
  sector option, and gets none: a virtual machine's sectors follow from its
  disk being laid out by the installer (M8.28). A medium carries no `vm`
  machine: a virtual machine's disk is the installer's own delivery
  (decision 0141). Setup started from a medium installs the UKI that names
  its root, in the machine's directory there, as on an installed disk --
  the UKI is signed, and the version is inside it: Setup admits it before
  it writes, its signer by the project's certificate in the running
  image and its version by its signed `.osrel`, never older than the one
  that runs (roadmap M8.51, built 2026-12-28; decision 0078 as amended
  2026-12-28), and the firmware judges the signer again at the machine's
  next start; `atomos-init` itself is not
  told a version by the entry, `laptop.conf`, and says so as a warning. What
  `atomos-init` writes to the medium's ESP at a Setup start -- the machine
  ID of the Setup session, `EFI/atomos/machine.id`, which no installation
  takes (the installer draws each machine's own) -- is Setup's to settle
  (M8.24). `atomos install
  --beside` on a 4Kn disk goes the same path, read and written in the
  disk's sectors, and has no QEMU test of its own yet. `atomos install`
  confirms writing over its disks by the machine's name, as decided for it
  (Q-139); `--yes` there takes no name.
