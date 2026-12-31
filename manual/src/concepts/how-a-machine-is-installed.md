---
type: explanation
area: installing
---

# How a machine is installed

A build makes a machine's image and writes no disk. How a disk is laid out
depends on the disk: its size, its sectors and what else it holds, and
that is known only when the machine is delivered. So delivering is a step
of its own, with a command of its own, and never part of a configuration.
This page explains the ways an image reaches its machine, what each one
writes, what is checked before a byte is written, and what `atomos doctor`
checks of a machine.

## Four ways to deliver an image

- **An installation medium**, written by `atomos installer write`: a USB
  stick or a disk that carries every machine of the project whose target
  is an installation, each chosen from its boot menu.
- **A virtual machine's disk**, written by the same command when you name
  a virtual machine: one file that a hypervisor imports.
- **An installation onto known disks**, written by `atomos install`: a
  machine whose wiring is known in advance, written onto its own disks
  from its settings file, without the installer's screens.
- **An installation beside another system**, `atomos install --beside`: a
  machine without a pool, written onto a disk that holds another system.
  Its boot menu holds no atomos Setup entry: the boot loader's settings on
  the shared EFI System Partition belong to the other system, so nothing
  there keeps the boot loader from starting Setup by itself after failed
  starts, and Setup would erase the disk. Such a machine is
  reinstalled from an installation medium.

atomos Setup, the installer every image carries, installs a machine from
the installation medium onto the disks that the machine's settings file names,
as [The installation medium](#the-installation-medium) explains.

## Building and writing are two acts

A disk is written from a finished build, never laid out during the build.
A disk in other sectors, or a second disk of the same machine, is a second
write of the same build, never a second build.

Building and writing also need two different privileges. Writing a device
needs root. Building needs the project's keys, which belong to the person
who made them, and a build sandbox whose subordinate user and group IDs
Debian gives to no root account. So root never builds:

- Run as root, `atomos install` takes a finished build, `--image`, the
  unified kernel image that `atomos build --settings` wrote. Without one it
  is refused before it does anything else, and the message names both
  steps: build the machine as yourself first, then install it as root.
- As an ordinary user, you can build and install in one run onto a disk
  that is a file. A device is refused, as only root writes one.
- `atomos installer write` always takes finished builds, from the working
  directory or the directory `--images` names.

What `atomos install` builds is kept beside the build cache, in
`atomos-install/`, and not in the working directory: what is installed is
the disks. Where that build opens the project's vault -- a machine whose
vault opens at boot, a key the vault lacks made in it, or its SSH host
certificate issued -- your administrator key's passphrase is typed, or
read from the file `--passphrase-file` names, `-` for standard input; and
whether it can be had is said before any disk is prepared. An installation
from `--image` builds nothing and asks for none.

## Each disk laid out by its role

Every disk a machine runs from is laid out by its role: the disks of its
**boot set** carry the boot region, and every other disk carries a pool's
member alone. The boot set is two disks, mirrored boot, unless the
machine's file writes `boot.disks` -- `1`, a single boot disk, which is
acknowledged, or `3`, three-way mirrored boot -- and a virtual machine's one
disk is its boot set. The installation medium, which only carries machines,
has a layout of its own, described in its section. A disk of the boot set
holds:

- A protective MBR and a GUID Partition Table.
- An EFI System Partition of one gibibyte, or larger where the unified
  kernel image needs it. It holds systemd-boot, the unified kernel image,
  the two boot entries that start it -- the system's and atomos Setup's,
  each titled with the version -- and the list of its pools' members, which a virtual machine's disk holds only
  where the machine has pools. An installed machine's disk also holds the
  machine's ID and a copy of its settings, which `atomos install` writes.
- System slot A, with the system and its verity partition, as the build
  wrote them and as the unified kernel image's command line names them.
- System slot B, empty, for the first update.
- After them, where the disk carries one, the partition of its pool
  member, empty -- on a virtual machine's disk, a partition for each of its
  pools. atomos Setup creates the pool on these partitions when it installs
  the machine; the installer that writes the disks never does.

A disk that carries a member alone holds its GUID Partition Table and the
member's partition from the first mebibyte, empty, and nothing else: no
EFI System Partition and no slot. Every member of one pool is the same
size: the smallest room its disks give one, rounded down to a gibibyte,
less one, so that a disk sold as the same size and a few sectors smaller
still takes a failed member's place. The rest of a larger disk stays
unused.

[Updates and boot assessment](updates-and-boot-assessment.md) explains the
two slots, and [Image-based and stateless](image-based-and-stateless.md)
what the pool keeps.

### The pool's members

Each pool member's partition is identified by a GUID drawn at random as it
is written, so that nobody can foresee it. The EFI System Partition of
every disk of the boot set lists all members in `EFI/atomos/members.id`: each by its GUID,
with what carries its disk as the kernel says it -- `external` for a disk
on USB, an SD card, Thunderbolt, FireWire or a removable medium, and
`internal` otherwise, a file included. The machine creates a pool on
listed partitions alone, never on one that is merely marked as a member,
and refuses a member it finds carried otherwise than the list says.

A disk anybody can take out is installed only for a pool whose
configuration says `external: true`. For any other pool it is refused
before anything is written, as the machine would refuse the member. Such
a disk carries a copy of the boot region only where it carries a member of
that pool and the configuration acknowledges `boot-on-an-external-disk`:
the machine starts from it by design. One that would carry the boot region
alone is refused, acknowledged or not.

## The build is checked against its record

Before a byte is written, every command that writes a disk checks the
build it writes from:

- The build record beside the unified kernel image is this machine's.
- Every file the record names -- the unified kernel image, the system, its
  verity partition and the boot loader -- is the file with the SHA-256 the
  record gives.
- The unified kernel image and the boot loader are signed by the project's
  Secure Boot db key, their signatures checked as the firmware checks them.
  The certificate is `secure-boot-db.crt` in the project's keys directory,
  `atomos.project.keys/`, the one place of the project's db key. Where
  `atomos install` finds no certificate, it does not check the
  signatures, and says so.

No private key and no vault is needed for this. The installer reads only
the certificate.

Each file is opened once, never through a symbolic link, and what is
written is read through the file that was checked. A file put in its place
afterwards is never read, and a file changed in place is refused: the
system is hashed again as it is written.

An installation never signs anything itself. The version a machine runs is
inside its signed unified kernel image, as [The keys of a
build](the-keys-of-a-build.md#the-version-inside-the-signed-image)
explains, so nothing beside the image is laid onto a disk to prove it.

## Laid out in the disk's own sectors

A disk is laid out in its logical sectors, 512 bytes or 4096 bytes (a disk
of native 4096-byte sectors, 4Kn). The partition table and the EFI System
Partition's FAT are counted in them:

- A device is laid out in the sectors the kernel reports for it. You
  cannot set them, and `--sector-size` is refused for a device. A disk
  whose sectors are neither 512 nor 4096 bytes, or whose sectors the
  kernel does not report, is refused: no disk atomos lays out has them.
- A file is laid out in 512-byte sectors, or in 4096-byte sectors where
  `--sector-size 4096` says that the disk it is written onto later has
  them, or that the hypervisor presents the disk in them.

A file is laid out for a disk of exactly its size, with the backup of its
partition table at its end, and the summary says so. Copied onto a larger
stick later, the backup is no longer at the stick's end. So write a stick
or a disk by naming its device: the layout is then made for the whole
device.

## Which disk is written

A disk is written only once every check has passed, and a refusal always
says that nothing has been written.

`atomos installer write` takes its destination by the name the kernel
gives the disk, such as `/dev/sdb`:

- The destination is opened once, by its own name, never through a link,
  and then asked what it is. A block device and a regular file are
  written, through what was opened.
- A link, such as a name under `/dev/disk/by-id/`, is refused, and the
  message says where it leads.
- Under `/dev`, only a device is written. A name there that the kernel has
  not made a device of -- a stick that is not settled yet -- is refused,
  and never made a file in memory. `/dev` is recognised by its file
  system's device number, so `/dev` reached through a link or mounted
  elsewhere counts as `/dev` too.
- A file that is not there yet is made in the directory opened for it,
  never through a link.

`atomos install` finds its disks by their serials, as the settings file
names them pool by pool: by udev's link in `/dev/disk/by-id/` that names
the serial of a whole disk, exactly. A disk that is not attached yet is
looked for again each time the kernel or udev reports a block device, for
up to 60 seconds, and the command says so before it waits. A serial no
disk has by then -- mistyped, say -- is refused, nothing written, with the
place the settings file names it at, `settings.yml:13:13`, and every disk
attached that udev names by a serial, each with its size and serial: free
to be written over -- the one meant shows the serial to write there --,
named for another serial, or in use (opened for the installer alone, as
it opens a disk it writes, the kernel refuses it: a file system mounted,
LUKS, LVM, a RAID or a ZFS pool on it). atomos Setup says the same
sentence. `--disk
<serial>=<path>` names a disk that is not attached: a device, or a file of
the disk's size that you make that size first, for example with
`truncate`. A pipeline uses such a file to install for a disk it does not
have. Whatever name reached it, a disk is what was opened: a link in
`/dev/disk/by-id/`, `/dev/disk/by-path/` or `/dev/mapper/` is measured, and
read in sysfs, as the device it opens.

A disk named for a serial is held to it, by the same rule a disk is found
by, before anything is built or written. Its serials are read from what the
kernel shows -- a virtio disk's own, a SATA or SAS disk's unit serial
number (`vpd_pg80`), an NVMe controller's, a USB stick's -- and from udev's
links in `/dev/disk/by-id/`, where `lsblk` finds its serial too, also of a
SATA disk in a USB enclosure; each as udev writes it:

- Where the kernel shows the disk's own serial, that decides. Another
  serial than the one named is refused, and the message names the path,
  both serials and udev's links: a typo in `--disk` never erases
  another disk.
- Where the kernel shows none of the disk's own -- nothing, or the USB
  bridge's serial of an enclosure -- a link of udev's that names the serial
  identifies the disk.
- A disk that nothing identifies -- a file standing for a disk, a disk that
  reports no serial, one whose links name another serial -- is installed as
  `--disk` names it. The confirmation says that no serial identifies it,
  with every serial its bridge and udev's links show, and so does the
  summary. Under `--yes`, where nobody reads that, such a disk that shows
  any serial is refused instead.

Either command refuses:

- A device, when it does not run as root.
- A partition, such as `/dev/sdb1`: a disk is written whole, with its own
  partition table.
- A disk that is mounted, or one of whose partitions is. The message names
  where.
- A disk that something else holds, such as swap, a RAID array or an LVM
  volume group. The disk is opened for this program alone, and the kernel
  refuses that while something holds it.
- A disk too small for what it has to hold. The message names what the
  disk holds and what it would need.
- A file of the build that the disk is written from: writing it would
  destroy what is read.

`atomos install` admits every disk before it writes any, and before it
builds: each is held to every rule at once, and one disk named for two
pool members is refused. A refusal names the disk and its pool. What was
admitted is what is written and read back, through the descriptor opened
then and never by its name again, so nothing can take a disk between the
check and the write. A file standing for a disk is never one under `/dev`,
nor a FIFO.

### Confirmed by its name

Before a disk is erased, the command shows what it is: its name as
the kernel gives it, such as `sdb`, with the one description of a disk --
its maker and model, its size and its serial, as the machine's hardware
record reads them under `/sys`, the same words atomos Setup uses. The maker
is said only where the disk names it in words. Whether a disk can be taken
out is not said yet: that waits for the word for how a disk is attached.

`atomos installer write` asks you to type the disk's name in full.
`atomos install` shows every disk by its path, its serial and what it is:
a device by its name, maker, model, size and serial, a file by its size.
It reads what each device holds and asks the same questions as atomos
Setup, through the same code, as [The installation
medium](#the-installation-medium) describes them. A blank device is written
without a question. Each device that holds anything is confirmed by its
own word typed out: the name of the machine found on it, or the device's
serial where no name can be read. So nobody erases another machine by the
habit of typing the one they install, and one act has one confirmation:
the command no longer asks for the installed machine's name whatever the
disks hold. A file standing for a disk is not asked for, as before. A disk
reads as the machine's own installation only where a unified kernel image
on it is signed by the key of the project's db certificate,
`secure-boot-db.crt` in the keys directory; where that certificate cannot
be read, no disk reads as the machine installed.
Without a person, `--yes` confirms: for `installer write`, its value is the
disk's name, `--yes=sdb`, and given for another disk, or without a name,
nothing is written. `--yes` with a name is refused where a file is
written, as a file has no name to confirm. With no terminal and no
`--yes`, the command is refused before its first step.

## Written past the page cache

A device is written directly, past the page cache. What the image holds is
written, and where it holds nothing within its partitions, the device is
told to zero the range itself. A stick still holds whatever was on it
before, and a disk that can zero a range does so without the zeroes
crossing the bus. Between the last partition and the device's last
mebibyte, on a stick larger than the medium, what was there is left: nothing
reads it, and a stick that cannot zero a range would have every byte of it
written. The last mebibyte is zeroed with the partition table's backup, so
that no Linux software RAID (md) superblock or ZFS label of what the disk
was before is found there later. The command ends by making sure that everything reached the
device, so a stick you pull out when it says it is done has the image on
it.

A file is written sparse: the parts that hold something are written, and
the rest is a hole the file system does not store.

Either way, the disk is read back through what it was written through: the
boot loader where the firmware looks, and the unified kernel image of every
machine where its entry starts it.

## The installation medium

The installation medium carries every machine of the project whose target is
an installation, in the project's order. Naming one machine names its
project. A virtual machine is not on a medium, and a project of virtual
machines alone has no medium: the command says to name one of them.

Each machine the medium carries is given its settings file with
`--settings <machine>=<file>`, once for each machine, and for every one.
The settings name the disks that atomos Setup installs the machine onto,
by their serials. Before anything is opened, each settings file is held to
what of the machine's configuration Setup holds it to without its disks:
a single machine's file names the machine, a class's machine's file names
nothing, every socket carries what the machine's networks say, and each
pool is given as many disks as it declares. Whether each disk is there and
large enough, Setup sees on the machine. A machine given no settings file,
or a settings file for a machine the medium does not carry, is refused,
and the message names the machines it carries; a machine given two is
refused too. A machine's networks come up on the sockets its settings name
where its build was bound by the same settings, with `atomos build
--settings`: the machine does not yet read its networks from the settings
on the EFI System Partition when it starts. So a project of two machines,
`gw01` and `files`, is built with each machine's settings file,
`atomos build office --settings gw01.yaml --settings files.yaml`, and its
medium carries both: `atomos installer write` is given the project and
each machine's file by name, `--settings gw01=gw01.yaml --settings
files=files.yaml`, and writes a disk or an image file.

The firmware starts one systemd-boot from the medium, so every machine's
firmware has to trust it. Each machine trusts what the project's Secure
Boot db key signed: `atomos init` makes that key pair once, in the
project's keys directory, `atomos.project.keys/`, and every machine of the
project is signed with it there. A machine whose image that key did not sign
is refused before anything is written, and the message names its image and
the certificate.

The medium holds:

- An EFI System Partition of one gibibyte, larger where the machines'
  unified kernel images need it. It holds systemd-boot at the fallback
  path, its `loader/loader.conf` and an entry for each machine,
  `loader/entries/<machine>.conf`, titled `atomos Setup installing
  <machine> over its disks, the version is <version>` and sorted in the
  project's order. Each machine's unified kernel image and
  its `settings.yml` are under `EFI/atomos/<machine>/`.
- Each machine's system and verity partition beside the EFI System
  Partition, `medium-<n>` and `medium-<n>-verity`, each as large as it
  needs to the mebibyte. They are copied from the build's files as the
  medium is written, and never held in memory.

A medium carries one version of each machine and no second slot: the
versions a machine keeps are an installed machine's.

The medium installs the machine chosen, and nothing by itself. systemd-boot
shows its menu and waits for a choice however long it is left (`timeout
menu-force`): a medium left in a machine that starts from it writes no
disk, and choosing a machine there chooses what is installed. The entry
chosen starts the machine's unified kernel
image in atomos Setup's profile, never its system. Setup installs the
machine onto the disks its settings name, refuses the disk it started from
as in use, writes a boot entry for those disks first in the firmware's boot
order and starts the machine again from them. A machine chosen in another
machine, whose disks its settings do not name, installs nothing. Setup
waits a minute for them and stops, saying which disks it waited for.
Before it writes or zeroes anything, Setup reads what each disk holds -- its
partition table, the machine on its EFI System Partition and the versions
there, each pool member's labels as ZFS writes them -- and names each disk
by its maker, model, size and serial. A version is read from inside a
unified kernel image the project's Secure Boot db key signed, as its
signed version says, never from the name of its file. A disk is blank only where nothing is found on it: no
partition table, no signature of a file system, an encrypted volume, a
RAID member, an LVM volume or a swap area where the format keeps it, and
its first and last mebibyte blank. Blank disks are installed; anything
else on a disk without a table is asked for by the disk's serial, as
below.

Setup takes a disk for the chosen machine's own installation only where
everything an installation leaves is found on it: the partition table
atomos writes for this machine and this disk, the machine's ID on the EFI
System Partition, settings there that name this machine where they name
one, a unified kernel image there that the project's db key signed -- the
image that runs checks it with the certificate it carries -- and a pool
member whose labels read as atomos leaves them -- a pool, none made yet,
or a creation cut short. On a machine installed already
Setup says the machine, the version installed and its pools, and offers
first the update that keeps the data; it does not make that update yet, so
it says to take the medium out to keep the data -- `atomos publish` brings
the version where the machine runs a receiver of versions -- and writes
nothing. Installing anew is a second choice, for which Setup says what
it erases and asks for a word typed out at the console -- the name of the
machine found on the disk, the chosen machine's on its own installation and
another machine's on that one's, or the disk's serial where the disk names
no machine, so that nobody erases another machine by the habit of typing
the one they install. A disk that lacks any mark of the chosen machine's
installation is asked for the same way, by the name found on it or its
serial. Any other answer, Enter alone, or no console to ask
on, writes nothing (`erasure-unconfirmed`).

Setup asks only at its console, and waits 30 minutes for an answer. The
question says what Setup waits for and until when, as a time of day in UTC
by the machine's clock, and anything typed before it appeared is thrown
away, so that no key pressed earlier answers it. Unanswered, the question
ends after its 30 minutes and Setup says so, nothing written. An
unattended Setup erases nothing, and where it finds something on a disk
it says at once what it waits for and until when. An answer given late
never shortens the write, as the two hours for writing are counted apart
from the wait.

Whenever Setup stops short, its last line says what is left to do: hold
the power button until the machine turns off. Stopped while it writes -- the machine
restarted, or Setup's time over -- Setup ends at once, as a power cut
would, and says how far it came. Either way the machine is not taken as
installed, and chosen in the medium's menu again, Setup installs it anew.

The summary names the project, each machine and its version, where the
medium was written, the sectors it is laid out in, how it starts and how
long it took.

## A virtual machine's disk

A hypervisor starts a virtual machine from a disk image it imports.
Named for a virtual machine -- by its file, or by its name in the project's
directory -- `atomos installer write` writes that disk, from the machine's
finished build, never a medium.

The disk is one image for every hypervisor: a raw disk, byte for byte,
sparse, in a file named `.img` or `.raw`. Beside it, under the same name
ending in `.vmdk`, the command writes a flat VMDK descriptor, a few lines
of text through which VMware reads the same raw file. Keep and move the two
files together.

| Hypervisor | What it takes |
| --- | --- |
| QEMU, libvirt, Proxmox VE | The `.img` file, as it is; in Proxmox VE, with `qm disk import` |
| VMware Workstation, Fusion | The `.vmdk` descriptor, beside the `.img` file |
| VMware vSphere | Both files uploaded together, then copied into the datastore with `vmkfstools -i <name>.vmdk -d thin` |

No VMware product has read such a descriptor yet, so VMware support is
unverified. No hypervisor's own format is written, and Hyper-V is not
supported.

A virtual machine's disk goes into a file only: a hypervisor imports a
file, so a device is refused. Any other name -- `.qcow2`, `.vmdk`, `.vhd` or
none -- is refused before anything is read, and the message names the
name to use instead. An installation medium, which is a raw disk too, is
refused a file named for another format, such as `.qcow2`, `.vmdk`,
`.vhd`, `.vhdx` or `.vdi`, which a hypervisor would read as no such disk.

The command writes the descriptor only where nothing is, where an empty
file is, or over a descriptor that names this disk alone, one an earlier
write left. It refuses to replace a descriptor of another disk -- a
VMware machine's own `.vmdk` beside its `-flat.vmdk`, say, or the
descriptor a `.img` file left where a `.raw` file of the same name would
put its own -- a link, the disk's own file under a second name, or a file
of anything else.

The disk is laid out in 512-byte sectors, as a hypervisor presents a
virtual disk unless it is told otherwise. For a hypervisor that you tell
to present the disk in 4096-byte sectors, such as QEMU with
`logical_block_size=4096`, write it with `--sector-size 4096`. Neither file
records the sector size: you tell the hypervisor separately, and it finds
the partition table only where it presents the sectors the disk is laid
out in.

The disk is as large as the image requires a boot disk to be, in whole
mebibytes, and the file holds only what is written. It has the layout of
a disk of atomos's boot set, its pool members' partitions empty, for atomos Setup
to create its pools on when it installs the machine. It is read back through the file:
the unified kernel image on its EFI System Partition is the build's,
systemd-boot starts it, and the list of members is the one drawn for it,
each member a partition of its table. The descriptor is read back too.

The summary, *Virtual machine's disk written*, names the machine and its
version, the raw file, the descriptor beside it, the sectors it is laid
out in and, for 4096, what the hypervisor has to be told, its size to the
machine and what the file takes of the file system, each pool's partition
and its size, and how long it took. `atomos test` starts the raw file as it
was written, in either sector size. Given the descriptor, it says to give
it the raw file.

## Installing onto known disks

`atomos install` installs a machine whose wiring is known in advance. Its
settings file names the machine, binds each of its networks to a socket
and says which disks, by their serials, make up each pool. The image is
built as `atomos build --settings` builds it, bound to that one machine,
and written one disk at a time. What the image carries of atomos's own is
taken as a build takes it: the programs, the manual and the desktop from
the one directory `--programs` names, beside the `atomos` program unless
you name another ([What a build delivers](what-a-build-delivers.md#programs-of-atomoss-own)).

- **Every disk the settings name** is written by its role: each disk named
  in `boot` with the boot region, and each disk of a pool marked as its
  pool's member by its number, its order among the pool's disks in the
  settings. The settings name exactly as many disks in `boot` as the boot
  set is, and give each pool exactly as many disks as its configuration
  declares.
- **The machine's ID** is made during the installation, the same on the
  EFI System Partition of every disk of the boot set, as the firmware may
  start any of them.
- **Each disk is held to what its role lays on it** before any is written:
  on a disk of the boot set its partition table, an EFI System Partition of
  one gibibyte and the two system slots; on a disk of a pool its member,
  the same size on every disk of the pool and at least the least the pool
  takes.
- **Every disk is read back**: on a disk of the boot set, the unified
  kernel image on its EFI System Partition, where the firmware looks, is
  the one built; on a disk that carries a member alone, its table holds
  that member and nothing else.
- **A disk that is a file is given the build's record beside it**,
  `<disk>.manifest.json`, once it is read back. `atomos test` holds an
  installed disk to what its version keeps by it, as it holds a build's
  image to the record beside it.

A machine of a class is installed the same way, with a settings file
without a `hostname`. It is named at its start by its class and the
machine ID written here, as [Projects, machines and
settings](projects-machines-and-settings.md) explains, and the installation
calls it by its class's name.

Once the machine has created a pool, its EFI System Partition records the
pool beside the ID. A start that finds the record and not the ID has lost
the ID, and makes none in its place: it says so at every start, on the
console and in the journal, with the ways back -- the ID put back from
another disk of the boot set, which keeps the same file, or from the
machine's records. Until then the machine runs on an ID made for that start
alone and never written, imports no pool and starts nothing kept on one.
The network sees the same client identifier in its DHCP requests, made of
the card's hardware address and not of the ID, so the loss does not change
the address the server gives. A device of a class is named anew from the ID
at each start, though, and tells the DHCP server that name, so its lease's
name, and a name in DNS made of it, change at each start until the ID is
back.

A virtual machine is refused before anything is built: its disk is written
by `atomos installer write`, one way for each kind of delivery.

### The hardware the disks are for

`atomos install` holds the machine to what the image needs of its hardware
before it writes anything, as [Requirements](../overview/requirements.md)
describes. It judges the machine it runs on, and that is the machine the
disks are for only where every disk is a device fixed in it. Where a disk
is a file, where a disk is carried by something anybody takes out -- USB,
an SD card, Thunderbolt, FireWire, a removable medium -- or where
`--for-another-machine` is given, the disks are another machine's. That
machine's hardware is not judged here: the installation says so, and that
the machine's updates and `atomos doctor` on it check it.

Which socket each network is on, and which disk each pool is, come from
the settings file and are never read from the machine that installs. Where
that is not the machine the disks are for, or where a socket the settings
name is not on it, the installation says so first, as the warning
`hardware-selection-not-detected`: why, what to check on the machine before
its first start -- each socket by its name, each pool's disk by its
serial -- and that `atomos doctor` there says whether the machine carries
the image.

## A machine whose vault its TPM opens

A machine whose vault its TPM opens is refused by `atomos install` and
`atomos install --beside`, and on an installation medium by `atomos installer
write`, before anything is built or written. Only atomos Setup seals the vault to the
machine's TPM, as it installs the machine, and Setup does not seal yet, so
it refuses such a machine too. Installed, the machine would find no seal at
its first start and stop at every start. Until Setup seals,
`atomos validate` and `atomos build` say so of such a machine with the
warning `unbuilt-tpm-staging`, and `atomos test` stands in for Setup.

## Beside another system

`atomos install --beside` installs a machine without a pool onto a disk
that holds another system. The disk's EFI System Partition, of one
gibibyte or more, is shared; the four partitions of the two system slots
go into the disk's free space; and no other partition is moved, shrunk or
written.

The disk is admitted under its own rules: a whole disk, shared with the
systems on it, whose other partitions may be mounted, and so never opened
for this program alone. Its EFI System Partition is found once the disk's
partition table says where it is, and is admitted before the build too:
the partition the kernel lists there, recognised by the numbers of what was
opened, with nothing of it mounted, opened for this program alone and
written through that one descriptor.

Everything that would refuse the installation is checked before a byte is
written, including the room on the EFI System Partition, counted in
clusters for every file atomos writes there:

- The version's unified kernel image under `EFI/atomos/`, and the boot
  entry that starts it under `loader/entries/`, the system's, titled
  "atomos, the version is" and the version. No atomos Setup entry is
  written on a shared EFI System Partition.
- systemd-boot under `EFI/atomos/`, and at the fallback path where atomos
  owns it. There, what the fallback path held before is kept as
  `EFI/atomos/previous.efi`, and the room of the one kept before it is
  given back first.
- The settings and the machine's ID.

The disk is read and written past the page cache. Each file is put in
place before what starts it, and a failure part-way is undone: every byte
written over is put back, and the command says what was written and that
it was undone.

### The boot entry

Where the fallback path belongs to the other system, the firmware needs a
boot entry to start atomos. The installation writes one, named `atomos`,
that names atomos's systemd-boot on the shared EFI System Partition,
`\EFI\atomos\atomos.efi`, and puts it first in the firmware's `BootOrder`.
It takes an existing entry that names that loader there, or else the first
free `Boot####`. It writes the entry through efivarfs, last, once
everything else reached the disk, and undoes it with the rest.

It writes the entry only where this machine starts from the disk: its
firmware started it from the disk's EFI System Partition, another of its
entries names that partition, or its root is on the disk. A disk this
machine does not start from, a machine that UEFI did not start and firmware
variables that efivarfs does not show are refused, before the build. A
disk that is a file, or one that `--for-another-machine` says is another
machine's, is never written into this machine's firmware: the summary
names the entry that the other machine's firmware needs.

Under Secure Boot, the firmware's signature database has to hold the
project's db certificate, or the installation is refused with the remedy:
enrol the certificate in the firmware settings, or turn Secure Boot off.
With Secure Boot off, the summary says so.

## What atomos doctor checks

`atomos doctor` holds the computer it runs on to what it needs in each of
three roles: as a build host, as a test machine and as a target, a
machine an image is installed on. `--for build`, `--for test` or `--for
target` names one role alone, `--image` the target alone, and where
neither is named, every role is held.

As a build host and as a test machine, the computer is held to every
requirement of the one table that a build's start and `atomos test` judge
too, each by its identifier, with when it is judged and what failing it
does: [what the machine
needs](https://github.com/nickhildebrandt/atomos/blob/main/docs/building.md#7-what-the-machine-needs).
The build sandbox is proven by setting it up once in the build cache's
directory, which `--cache` names, with every step a run takes, as a build
does before its first package step. A step that fails is named, with what
the kernel answered and what on this computer is known to answer so. Where
the sandbox fails, a build still finishes from the build cache, and its
first package step that the cache does not hold is refused before a package
is fetched. The archive is asked as a build asks it, through the proxy the
environment names, so `atomos doctor --for build`, and `atomos doctor` with
no role, reach the network. A requirement that only warns is the warning
`build-host-short`.

As a target, the computer's hardware is held to what an image
needs, as the installer does before it writes and the machine's updater
does before it writes a version: what they refuse, the doctor reports as
missing. [Requirements](../overview/requirements.md) describes the
dimensions and the two levels, the minimum and the recommended level. The
doctor says this under the heading *As a target*.

It reads the processor's capabilities as CPUID reports them, and everything
else as the kernel reports it: the memory, the processors online, KVM, the
IOMMU groups, the TPM, the firmware's `SecureBoot` and `SetupMode`
variables, the disks fixed in the machine, the wired network ports and the
PCI functions of the display class in `/sys/bus/pci/devices`: a desktop or
a graphical kiosk needs a graphics card other than NVIDIA's, or none in PCI
at all (decision 0407). It
reads the image's minimum and recommended level from the build record
beside the unified kernel image that `--image` names. Without `--image`, it
shows what the machine has and holds it to Secure Boot alone.

Secure Boot is held whatever the image: a machine whose firmware has Secure
Boot off, or is in setup mode, starts whatever it is given, and nothing
holds it to the project's signed images. The doctor reports that as an
error, `secure-boot-not-enforced`, with the remedy: turn Secure Boot on in
the firmware settings.

Each dimension below the recommended level is the warning
`below-recommended-*` of its dimension, which holds the installer until the
machine's configuration acknowledges it. Where the configuration
acknowledged it, the doctor shows it greyed, with the reason, as the build
record carries both.

The doctor exits with 4 where the machine falls short of the image's
minimum, its firmware has Secure Boot off or in setup mode, or a
requirement of a build or a test machine that refuses is not met, and with
0 otherwise. A requirement that only warns is said and does not change the
exit status. A firmware that has no Secure Boot at all, with no `SecureBoot`
variable, raises no error and exits with 0, with or without `--image`. It
exits with 1 where it could not read the hardware or the record, and with
2 for a usage error.

## Related

- [Requirements](../overview/requirements.md)
- [Image-based and stateless](image-based-and-stateless.md)
- [Projects, machines and settings](projects-machines-and-settings.md)
- [Updates and boot assessment](updates-and-boot-assessment.md)
- [Trust and keys](trust-and-keys.md)
- [How a PC starts](../foundations/boot/how-a-pc-starts.md)
- [Write an installation medium](../guides/installing/write-an-installation-medium.md)
- [Install on a machine](../guides/installing/install-on-a-machine.md)
- [Install beside another system](../guides/installing/install-beside-another-system.md)
- [Deliver a virtual machine](../guides/installing/deliver-a-virtual-machine.md)
