---
type: how-to
area: secrets
---

# A lost or stolen device

When a machine of your project is lost or stolen, this page says what
whoever holds it can read, which of your commands act on it, what is lost
with it and how its person gets a new device. Each answer is what atomos
does today.

## Before you begin

- Your project, in its Git repository, and your administrator key with its
  passphrase, which every command below that changes the project signs
  with.
- The name the project gives the machine: a machine of its own, entered
  `instances: one`, or the class a device belongs to, entered `instances:
  many`, whose devices each carry the class's name and eight digits of
  their own, `desk-4ae8f738`.
- From the machine's person, the services they signed in to from it and
  the keys they kept on it: what is saved in their home is read with the
  disk.

## What the finder holds

### A disk taken out

- **The system is public.** A system slot holds the image, signed and
  checked block by block, and not encrypted, as
  [dm-verity](../../foundations/boot/dm-verity.md) explains; the other
  slot stays empty until an update. The image is the same bytes on every
  machine it is installed on, every device of a class alike, and holds no
  secret. The names and SSH keys of the persons it carries can be read in
  it.
- **The EFI System Partition holds no secret.** An installation onto a
  disk of its own writes nine files there, and no others:
  - The boot loader, `EFI/BOOT/BOOTX64.EFI`, and its settings,
    `loader/loader.conf`; the version's unified kernel image, under
    `EFI/ATOMOS/`, and its two boot entries, under `loader/entries/`. They
    are the image's, the same on every device of it.
  - `EFI/ATOMOS/SSH/HOST.NEW`, the line of text that tells the first start
    to make the machine's SSH host key.
  - The machine's ID, `EFI/ATOMOS/MACHINE.ID`, and the list of the disk
    partitions its pools are made on, `EFI/ATOMOS/MEMBERS.ID`, each drawn
    at random for the device; and the copy of its settings file,
    `EFI/ATOMOS/SETTINGS.YML`, which names its network sockets and its
    disks' serials.

  atomos's own tests install two devices of one class and hold the EFI
  System Partition of each to exactly these files, the image's the same on
  both and the ID and the list different. The machine's first start adds
  systemd-boot's random seed, `loader/random-seed`, and, where the machine
  has a pool, the pools' record, `EFI/ATOMOS/pools.id`, the GUID of each
  pool it creates. A machine with SSH on and no pool makes its SSH host
  key at that start and keeps it in place of the mark, sealed to its TPM,
  in `EFI/ATOMOS/ssh/host.tpm` with its record beside it,
  `EFI/ATOMOS/ssh/host.rec`: the key opens on that TPM alone.
- **The pools are in the clear.** A pool written `encrypted: true` takes
  its key from the machine's vault as the machine starts, and `atomos
  install`, like atomos Setup, refuses a machine whose vault opens at
  boot. So every pool of a machine atomos installs holds its data as it
  is, and whoever holds the disk reads every file on it with any program
  that reads ZFS, with no key asked. A person's home on a pool is read
  with the rest: what they saved, and their saved passwords, as the atomos
  Desktop's Secret Service keeps them in the home beside the key that
  opens them.

### The machine started

- **A session opened at boot is open.** Where the machine's desktop signs
  its person in as it starts, whoever switches it on finds that person's
  session, and is asked nothing.
- **An open session stays open.** The atomos Desktop locks no session
  before the machine sleeps: a laptop taken asleep or with its lid closed
  wakes into the session that was open. The first time the session is
  asked to lock, its journal says that it did not; before a sleep, `the
  screen is not locked before the machine sleeps`.
- Whatever the machine asks as it starts, its disk taken out gives what
  *A disk taken out* says.

### What the device shares with the others

No machine atomos installs keeps a vault it opens as it starts, as the
installation refuses one. So no device carries a key of the project, a
secret of its vault or a key of another machine: what must be unique to a
device -- its ID, its SSH host key, the GUIDs of its pools -- is made as it
is installed or first starts, never in the image every device shares. A
device installed from the same build as a stolen one has the same bytes in
its system slots; its EFI System Partition's own files and its pool
differ.

[Encryption at rest](../../foundations/storage/encryption-at-rest.md#where-atomos-uses-it)
says what atomos claims against theft, which holds once 04-encrypteddefault
and 39-personkeys have landed.

## Act on the device

1. **Record it in the register.** In a project without a Management
   Plane, `atomos device lock <machine>` locks a machine the project's
   admission register admits, and `atomos device wipe <machine>` logs the
   order to wipe a locked machine, as [Administrators and their
   rights](../../concepts/administrators-and-rights.md#the-admission-register-of-a-project-without-a-plane)
   explains. Each is an act of the register, signed by your key, which
   `atomos publish` reads before every push. It changes nothing on the
   device itself: nothing on a machine reads the register, and no machine
   atomos installs takes a pushed version, as its receiver needs a vault
   that opens at boot and a class is pushed nothing.
   - A machine the register does not admit is refused: the refusal says
     that the register admits no machine of that name, and that `atomos
     device admit` admits it. A machine is admitted by the endorsement key
     of its TPM, which is read on the machine itself, so a machine that is
     gone can no longer be admitted. No installation admits a device of a
     class.
   - In a project with a Management Plane, `atomos device` is refused: its
     register is the plane's.
2. **Revoke its SSH host key.** Where the project recorded the machine's
   host key, `atomos ssh revoke <machine>` moves it to the project's
   revoked keys, and then `atomos ssh trust`, run again on each
   administrator's computer, writes the list its OpenSSH client refuses
   them by, as [Revoking a key](../../concepts/trust-and-keys.md#revoking-a-key)
   explains: until that run, a client still takes the machine the finder
   starts for yours. A machine carries the list from the next version
   built for it, and no machine atomos installs takes a pushed version, so
   each takes it with its next installer stick.
3. **Change what the person kept on it.** Their passwords at every service
   they signed in to from the device, and every key they kept in their
   home: an SSH key a machine's file lists for them is replaced there, as
   [Add users and SSH keys](../users/add-users-and-ssh-keys.md) shows.

## What is lost

- **A device of a class:** its pools, and the person's home with them. A
  backup hub pulls no device of a class, and `atomos restore` refuses one,
  saying that no hub backs it up.
- **A machine of its own:** its pools too. No machine atomos installs is
  backed up: a backup takes its keys from a vault that opens at boot, which
  the installation refuses, and a hub pulls no machine with a pool that is
  not encrypted. [Which key opens a
  backup](../../concepts/backups.md#which-key-opens-a-backup) says which
  key opens a backup where a machine has one.

## A new device for the person

1. **Write its settings file.** A device of a class has a settings file
   of its own, without a `hostname`; each pool's disks are named by the
   serials of the new device's disks. A machine of its own keeps its
   settings file, with the new disks' serials in it. [Projects, machines
   and settings](../../concepts/projects-machines-and-settings.md#each-machine-its-own-settings)
   says what a settings file holds.
2. **Install it.** `atomos install` finds each disk by the serial its
   settings name, as [How a machine is
   installed](../../concepts/how-a-machine-is-installed.md#installing-onto-known-disks)
   explains:
   - On a disk fixed in the computer you install from, build the device as
     yourself, `atomos build desk --settings desk-new.settings.yaml`, then
     install the build as root, `atomos install desk --settings
     desk-new.settings.yaml --image desk.efi --for-another-machine`, where
     the disk then goes into the new device: without it, the disk is held
     to the hardware of the computer that installs it. A disk in a USB
     enclosure is refused for a pool that is not written `external: true`.
   - On a disk that is not attached, `atomos install desk --settings
     desk-new.settings.yaml --disk <serial>=<file> --for-another-machine`
     writes into the file, which you first make the size of the disk, to
     be written onto the disk later.
   - On the device itself, an installer medium that `atomos installer
     write` makes, given the device's settings file, starts atomos Setup,
     which installs the device onto the disks its settings name, as [The
     installer medium](../../concepts/how-a-machine-is-installed.md#the-installer-medium)
     explains.
3. **Start it.** The installation draws a new machine ID, and the first
   start makes the new device's own identity from it: a device of a class
   is named by its class and the first eight digits of that ID, so it has
   another name than the lost one, and it makes its own SSH host key where
   SSH is on. A machine of its own keeps its name: record its new host key
   with `atomos ssh admit <machine>`, which revokes the one recorded
   before.

## Verify

- `atomos device lock` and `atomos device wipe` end with a summary whose
  `Standing` row says `locked` or `to be wiped`.
- At its first start the new device answers to its own name: for a device
  of a class, its class's name and the first eight digits of its new
  machine ID. `atomos doctor` on it says whether it carries its image.

## Related

- [Encryption at rest](../../foundations/storage/encryption-at-rest.md),
  what encryption keeps from a disk taken out, and all that atomos claims
  against theft.
- [Trust and keys](../../concepts/trust-and-keys.md), what a stolen
  machine starts with.
- [Backups](../../concepts/backups.md), which key opens a backup.
- [Manage administrators and the recovery key](../users/manage-administrators.md),
  when it is an administrator's key that is lost with the device.
