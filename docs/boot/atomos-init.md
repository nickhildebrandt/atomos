# atomos-init

PID 1 inside the image. The kernel unpacks the [initramfs](../output/initramfs.md),
finds this, and runs it. What it does is short and in one order:

1. Mount `/proc`, `/sys` and `/dev`, which nothing else works without. `/dev`
   is a devtmpfs rather than a written-down set of nodes, because the
   device-mapper's device does not exist until the kernel is asked for one.
2. Say which atomos made it, as the first line it writes to the kernel's log,
   which journald reads in: `atomos-init 0.1.0 (<commit> <day>)`, the line
   every atomos program says to `--version` ([decision
   0068](../decisions/0068-every-program-names-its-commit.md)) -- PID 1 takes
   no `--version`, its arguments being the kernel's. Then read the image's
   own command line, which the initramfs carries at `/atomos/cmdline`, hold
   the kernel's, `/proc/cmdline`, to it, and take its own parameter out
   of the image's ([below](#the-images-own-command-line)).
3. Load `squashfs` and `overlay`. A module that is not there is not an
   error — it means the kernel was built with the driver rather than beside it.
4. Mount the [squashfs](../output/squashfs.md) read-only, from the system's
   slot through dm-verity, as the image's own command line names it
   ([below](#the-system-from-its-slot-through-dm-verity)). Every machine reads
   its system from its slot (decision 0063): a line that names no verified
   root stops the boot.
5. Mount a tmpfs over it and stack an overlay, which is the writable layer,
   and bind the overlay's `/home` over itself, `nosuid` and `nodev`: a
   mount of its own where no set-ID file and no device node a person made
   is honoured, in place before any of the machine's programs runs -- no
   file of an image raises a privilege, and nothing a person makes may
   either ([decision
   0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md),
   amended 2026-12-30); not `noexec`, since people build and run programs
   in their homes (the machine's table of mounts,
   [storage](../modules/storage.md#the-machines-mounts)). The root overlay
   itself keeps both, as the coordinator ruled on 2026-12-30, to keep room
   for an SELinux policy, under which an exec on a `nosuid` mount changes
   no domain; no module of today's kernel needs it, which builds no
   SELinux. In
   an image fitted for a test, lay the test's parts over it — the assertion
   daemon, its claims and its unit, which the initramfs carries in an archive
   of their own below `/atomos/test` — written through the stack, so that they
   land in the writable layer and the image stays as it ships
   ([Q-184](../planning/decided.md#the-test-foundation)). An image is fitted
   for a test where its own line is a test image's, ending in the test
   fittings' words (`atomos_image_names::fitted_for_a_test`): the line is
   signed with the UKI and the kernel's held to it word for word, and a test
   image is never signed for a machine's db
   ([decision 0062](../decisions/0062-an-ovmf-variable-store-of-our-own.md)).
   The initramfs alone tells nothing: a boot loader may hand the kernel an
   archive of its own before the image's -- a Boot Loader Specification
   Type #1 entry's `initrd`, which systemd-boot loads from the ESP unverified,
   and which systemd's stub takes from release 261 on (systemd 257's refuses
   to start, measured in QEMU) -- and its files stand wherever the image's
   own archive lays nothing. So a test's parts found under any other line
   stop the start before anything of the system runs, saying so, the start
   its cause: "atomos cannot start: holding the initramfs to the image's own
   failed (...); start it by the boot entry its installer wrote, which hands
   it nothing but the image" (REQ-BOOT-254; the QEMU test `planted_initrd`).
   Every other file `atomos-init` reads from the initramfs -- the image's
   line and the tables of the modules it loads
   (`boot::read_in_the_initramfs`) -- the image's own archive lays,
   replacing a file an archive before it placed there (REQ-BOOT-255). What
   `atomos-init`'s dynamic loader reads before it runs -- an archive's
   `/etc/ld.so.preload`, its `glibc-hwcaps` libraries -- no check of
   `atomos-init`'s reaches, so no image is built on a stub that takes such
   an archive (REQ-BOOT-256, [the UKI](../output/uki.md)). A measured
   image's parts for systemd are a layer of their own, `/atomos/measured`,
   which only a measured `atomos-init` reads. A file is laid
   with its mode less the set-user-ID and set-group-ID bits: a test's file
   raises no privilege, as no image's does
   ([decision 0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md)).
   Where a test's parts were laid, and only there, the writable layer
   itself -- its `upper` and `work` directories, root's alone -- is shown
   read-only, never executed from, at `/run/systemd/overlay-sysroot`, where
   systemd's own volatile root shows its layer, before the root is entered:
   what the start wrote beside the image is there to read, and the claim
   `state:written_where_declared` reads it ([testd](testd.md),
   STD-STRUCT-27). An image that ships shows it nowhere: through it, any
   process of root's would read what another wrote past its own sandbox --
   a file below `/root` past `ProtectHome=`, one below `/etc/kea` past
   `InaccessiblePaths=`. A layer that cannot be shown is said as a warning
   and stops no boot.
6. Put the machine's ID into the new root's `/etc/machine-id`, from the ESP it
   booted from — or made there, where there is none
   ([below](#the-machines-id)) — and, on a class's device, the host name
   made of it ([below](#a-classs-devices-name)); the firmware asked to
   overwrite memory after every reset
   ([below](#the-memory-overwrite-request)); where the image carries the text of
   the slices' memory, the base's floor and the workload's bounds of
   memory and of tasks, of `MemTotal` and of what the image says the
   machine holds of its own (`/usr/lib/atomos/layers/own-memory`), laid
   over `base.slice` and
   `workload.slice` under `/run/systemd/system` for this boot and said once
   in the journal ([layers](../modules/layers.md)); and
   its ESP mounted at
   `/efi`, and the slot it booted from told the
   running machine ([below](#the-slot-it-booted-from)), and the image's
   signed PCR policy handed to systemd ([below](#the-signed-pcr-policy)).
7. **Move** `/proc`, `/sys` and `/dev` into the new root rather than mounting
   them again there — mounting again would leave the old ones behind with
   everything that had opened them pointing at copies nobody can reach. They
   were mounted with the flags systemd gives them — `nosuid,nodev,noexec` for
   `/proc` and `/sys`, `nosuid` for `/dev` — because systemd does not mount what
   it finds mounted, and these are the mounts the running system keeps.
8. Free the initramfs: everything in it but the mount point of the new root —
   the microcode already applied, this program, the drivers already loaded —
   goes, as util-linux's `switch_root` does, because it would otherwise hold
   megabytes under the running system for nothing.
9. Move the merged root onto `/` and enter it, as `switch_root` does — into it,
   `mount --move` onto `/`, `chroot .`, `chdir /` — and become `/sbin/init`. A
   `chroot` alone would leave every process on the machine chrooted, and the
   kernel refuses a user namespace to a chrooted process: every rootless
   sandbox, a browser's among them, and systemd's `PrivateUsers=`. The boot test
   asks for one after the handover.

## What PID 1 does

PID 1 does only what must come before the real init: the wait for its disk
on the kernel's word ([The wait for the disk](#the-wait-for-the-disk)), the
verified root and its overlay, the machine's ID from the ESP (Q-130), the
image's PCR policy for systemd, the failure path, and the hand-over. What a
unit or a generator can do runs there. The repair of the ESP's names
after a power cut is here for the meantime only: it is listed below with
the work that ends it.

So three jobs left it on 2026-12-23, each for the place its kind of work
belongs:

- **The ARC's most** (decision 0054): `atomos-zfs-arc.service` runs
  `atomos-pools arc` once ZFS is loaded and before any pool is created or
  imported, and writes OpenZFS's parameter at run time
  ([storage](../modules/storage.md#the-arc)). It came here only because
  kmod drops a backslash in a `modprobe.d` `install` line; a number written
  to the module's parameter needs neither kmod nor PID 1.
- **The connection table's size and the SYN proxy's thresholds**
  (measurement 0097): `atomos-connection-table.service` writes both for the
  machine's memory before `systemd-sysctl` applies the one and the ruleset
  loads the other ([firewall](../modules/firewall.md)).
- **The drop-ins of a version on trial** (decision 0067):
  `atomos-trial-generator`, a systemd generator, lays them on a counted
  boot, as `systemd-bless-boot-generator` adds its unit for the same count
  (the section on a failed start, below).

And a fourth on 2026-12-31 (B4-07): **the host ID** (decision 0054), which
only a pool's creation and import need, not systemd:
`atomos-zfs-hostid.service` runs `atomos-pools hostid` before any pool is
created or imported, and writes `/etc/hostid` of the machine ID systemd
placed in `/etc/machine-id`
([atomos-pools](atomos-pools.md#the-machines-host-id)).

What is still here that the paragraph above does not cover, each with the
work that moves it:

| What | Where it goes |
| --- | --- |
| The kernel's command line held to the image's own, the copy in the initramfs | `28-pid1cmdline` |
| The sealed secrets checked and handed (`sealed_key.rs`) | `06-setupseals`, and `04-hostkeytpm1` item 4 |
| The repair of the ESP's names after a power cut, in place before it is mounted | for the meantime: until `60-espcommit`'s transactional writer leaves no half-written state to repair and `64-bootheal`'s one way of healing takes what damage remains |
| The ESP mounted at `/efi` for the running machine (B4-09; [below](#why-the-esp-is-mounted-here)) | `63-espwriter`, which leaves no ESP mounted read-write |
| `IMAGE_VERSION` in `os-release` (B4-10) | `00-versioninimage` |
| The host name's `?` filled | `debianexit` (systemd 258 fills it itself) |
| The cryptographic modules loaded before dm-verity | `verityhash`, and `debianexit`'s own kernel configuration |

## The image's own command line

The UKI's `.cmdline` is not the only line a kernel can be started with. With
Secure Boot off, systemd's stub takes the load options of whatever started
it for the kernel's command line (systemd 257, `src/boot/stub.c`), and
firmware hands its own boot entries data of its own: an HP laptop's entry
for its disk handed 24 bytes of binary vendor data, the kernel started with
those for a line, and neither the root hash nor a word of the hardening
reached it ([decision 0102](../decisions/0102-the-image-s-own-command-line.md)).

So the build writes the line a second time, into the initramfs at
`/atomos/cmdline` -- the bytes of `.cmdline`, inside the UKI's `.initrd`,
which nothing that starts the image replaces. Everything of the image's is
read from there: the root hash and how the system is read, and the writable
layer's share. And the kernel's line is held to it before
anything of the system starts:

- the same parameters, in the same order, compared as the kernel reads each
  -- a quote it takes off, or white space of another width, differs in
  nothing;
- but for `systemd.unit=atomos-setup.target` as the kernel's last
  parameter: the line of atomos Setup, the UKI's second profile, which the
  stub measured with it into a PCR 11 of its own, so that nothing sealed to
  the image opens on that boot ([the UKI](../output/uki.md#two-profiles-the-system-and-atomos-setup),
  roadmap M8.24). Under Secure Boot that line reaches a kernel only from
  Setup's profile; without it, a line given in the load options reaches the
  system's profile too, as any line does there, and the stub measures it
  into PCR 12, which seals hold at noughts. Anywhere else, twice, or with
  another target, it is a parameter added like any other;
- and nothing else. A parameter changed, missing or added -- the kernel
  keeps the later of two values, so `init_on_free=0` after the image's
  `init_on_free=1` takes it back -- stops the boot, saying where the lines
  part. `atomos.rescue` is such a word too: the boot image carries no shell
  for it to open (D-20261224-1352), so it is a parameter added like any
  other:

```
atomos cannot start: holding the kernel's command line to the image's own failed (the kernel was started with a command line that is not the image's own -- it holds none of the image's parameters: "\u{ac4e}\u{8108}\u{9f11}..." -- and would run without what the image's line sets, its hardening among it: whatever started this image handed it a line of its own, which systemd's stub takes in place of the image's where Secure Boot is off); start it by the boot entry its installer wrote, which hands it no line of its own, and turn Secure Boot on.
```

The next step is the start's, at atomos Setup's start too: the cause is
how the machine was started (`boot::Error::cause`, `boot::Cause::Line`;
for a test's parts found under a line that is no test image's,
`boot::Cause::Archive`, whose step is the entry its installer wrote, which
hands it nothing but the image). Only a version
on trial says otherwise, as the machine falls back by itself whatever the
cause; it and every other failure end with their step
[below](#if-it-fails-one-sentence-says-why-and-what-comes-next).

What is not printable ASCII is shown escaped, a long line cut after 96
characters. A kernel started without the image's hardening never runs the
system; it is the console that says why, not a halt later in a step that
found no root. On every atomos disk the firmware starts systemd-boot, which
hands the UKI no load options of its own, so firmware data stops there; the
line reaches the stub from an entry that starts the UKI itself, the UEFI
shell, systemd-boot's editor -- or, under Secure Boot too, a hypervisor's
SMBIOS string `io.systemd.stub.kernel-cmdline-extra`, which the stub
appends. Whatever it was, the stub measured it into PCR 12, and nothing
sealed to the image opens on that boot.

**Claimed** on every machine: `hardening:kernel/command_line`, each word
that hardens the kernel the last of its name on `/proc/cmdline`
([hardening](../modules/hardening.md#the-kernels-command-line)).

## The system from its slot, through dm-verity

Decision 0061 puts the system image on a partition of its own, slot A, and
its hash tree and parity on the verity partition after it; the image's own
command line carries the root hash and every parameter, in the words
`veritytab(5)` uses -- `roothash=` and `systemd.verity_root_options=` --
and names no partition: a version lies in whichever slot an update wrote it
into ([decision 0067](../decisions/0067-atomos-writes-its-own-updates.md)).
atomos-init reads the words itself, as no systemd runs in the initramfs
(`atomos_init::verity`). A line that names a root hash and says the rest
wrong, or with an option atomos does not write, stops the boot: a root is
never believed in part, and the superblock on the disk is never read.

1. **The drivers**, from the one tree of the kernel's own modules the
   initramfs carries below `/modules` with its `modules.dep`,
   `modules.softdep` and `modules.alias`. The build chooses them from
   roots: every storage controller a machine boots from (the build's
   `deliver::FOR_THE_DISKS`) and every module atomos-init declares it loads
   -- `boot::MODULES`, dm-verity's (`verity::MODULES`) and the EFI
   variables' (`esp::EFIVARS_MODULE`) -- each with what `modules.dep` and
   its soft dependencies say it needs and nothing else (roadmap M15.71). A
   module atomos-init declares that the kernel lacks refuses the build by
   name. Each is loaded in the order modprobe would load it, its soft
   dependencies before and after it, by the one reader of the kernel's
   module files the build chose them with (`atomos-kernel-modules`).
   Loaded as the ESP's are: a driver for each device on the buses a disk
   can be behind, look after look as the kernel announces what they show,
   until the slot is there or fifteen seconds are spent
   ([The wait for the disk](#the-wait-for-the-disk)).
   **First the processor's own SHA-256** (roadmap M15.87): every module
   `modules.alias` names for `crypto-sha256` or `crypto-sha256-all`, the
   names the kernel's crypto API asks a module by -- on x86-64
   `sha256_ssse3`, which registers SHA-NI, AVX2, AVX and SSSE3 as far as
   the processor runs them, and VIA's `padlock_sha` -- roots of the
   initramfs's modules beside the others, chosen by the build from those
   declarations, not from a list of names, and resolved by the same
   reader's aliases. The kernel's generic SHA-256 is built in, so it never
   asks for one itself; and dm-verity keeps the driver it finds when its
   table is loaded for as long as the root is mounted, so a driver loaded
   later, by udev in the running system, would never hash a block of it. The kernel hands dm-verity the one of the
   highest priority, and says which (`device-mapper: verity: sha256 using
   shash "sha256-ni"`), after `atomos-init` said which modules it loaded
   (`the implementations of sha256 in sha256_ssse3 loaded for dm-verity`).
   A module for hardware the machine does not have refuses to load with
   `ENODEV` -- `padlock_sha` on every processor but VIA's and Zhaoxin's --
   and is left unsaid; any other refusal makes that line a warning naming
   it; neither is a reason to stop, as the generic driver is there. The
   slot's top block, hashed over `AF_ALG` after them, takes the same
   driver. The claim `target:root/hash_driver` holds every booted machine
   to it.
2. **The slot**: of each disk's own partition table, each root partition
   and the verity partition that begins where it ends; the one whose verity
   partition's top block -- the block at `hash-offset` -- hashed with the
   salt by the kernel's SHA-256 is the root hash. PID 1 links the C library
   alone, so the digest is the kernel's (`AF_ALG`). The match is the proof:
   the root hash is by definition that digest, where a superblock's UUID
   or a partition's name is a label anybody can copy. Of the disk the
   machine started from alone -- the one holding the ESP systemd-boot
   names, `LoaderDevicePartUUID` -- where the firmware says which: the
   medium it was installed from, the same build, left in, is never taken
   for it (`while: finding the system's slot`, after fifteen seconds), and
   the update a running machine writes goes beside the slot on that disk
   (decision 0067). Two disks whose ESPs both carry the GUID the firmware
   names -- two copies of one image, a medium and the disk it was written
   to -- start neither (`while: finding the system's slot`), as an update
   would write the other. Where the firmware names none, the first slot
   that matches on any disk, in the order the kernel lists them, and that
   said: each holds what the root hash verifies, so a machine whose disks
   mirror each other starts -- with no ESP of its own mounted, and so not
   updated.
3. **The device**, made through the device-mapper's control device --
   created read-only with its identifier, `ATOMOS-VERITY-` and the root
   hash, its table loaded, made live: format 1, SHA-256, 4 KiB
   blocks, the tree after the superblock's block, and the parity on the
   verity partition covering the image and the tree (`use_fec_from_device`,
   `fec_roots`, `fec_blocks`, `fec_start`), every number the signed line's.
4. **Mounted** read-only as the squashfs it is. Every block read from the
   disk is hashed and held to the root hash; one that is not is repaired
   from the parity where it can be, and an I/O error where it cannot -- a
   system that was changed is never read as if it were not.

Where the system comes from is the image's own command line's to say and
nothing else's: a line naming a root is read through dm-verity or not at all, and a
line that names none -- which no build makes -- stops the boot, saying so
(`while: finding the system`): every machine reads its system from its slot
(decision 0063).

## The ESP, repaired before it is mounted

A rename on FAT is two writes -- the new name's entries, then the old ones
marked deleted -- so a power cut between them leaves two names on one chain
of clusters; taking either away through the kernel's FAT driver gives back
clusters the other still names. Before the ESP is first mounted, the init
opens it as the partition it is, with the FAT editor `atomos install
--beside` writes with (`atomos_fat::edit`), and of each set of names in
`loader/entries/` and in `EFI/atomos/` whose entries point at one chain
forgets all of atomos's but one: its entry and its long name's pieces taken
away, the clusters kept. Kept is the file systemd-boot counts this boot in
(`LoaderBootCountPath`); else, where the version it started
(`LoaderEntrySelected`) counted nothing, that version's uncounted system
entry -- a mark of good cut short; else the system entry with the fewest
tries left; else an update's staged copy of a UKI, in any case and under
its alias too; else a UKI renamed aside (`.doubled`). A set
holding a name that is not atomos's is left as it is. A staged copy left
under its alias alone on its clusters -- its long name cut short as it was
written -- is taken away, its clusters given back: the update writes
nothing while one is there. So is an install's staged entry
(`loader/entries/SYSTEM.NEW`, which `atomos install --beside` writes before
it renames it in place) left alone on its clusters by a cut between the
renames, which would keep every later update from writing. Run at every start,
it finds nothing on a clean ESP and writes nothing; what it forgets is
said, a name it cannot forget is said and keeps no other set from being
repaired, and an ESP it cannot read is mounted as it is, said. A
directory longer than FAT lets one be, or a file longer than its chain, is
refused before it is read.

## The slot it booted from

A machine started from a slot knows its version from its own image, and is
told two things of the slot before systemd starts (`atomos_init::slot`), as
[updates](../modules/updates.md) need them.

**Its version is the image's own**, and `atomos-init` tells nothing of it:
the build writes the moment of its locked inputs into the image's
`/usr/lib/os-release` as `IMAGE_VERSION=` (Q-325), so that the UKI's
`.osrel`, which Secure Boot's signature covers, says it too, and dm-verity
verifies it with every other block of the root. `/etc/os-release` is the
image's link to it, and nothing writes a file of its own there: what
`hostnamectl` shows, what an update protects (`%A`) and what `atomos-update`
reads as the version that runs are the signed image's words ([decision
0078](../decisions/0078-the-tpm-anchored-minimum-version.md), as amended
2026-12-23). The entry systemd-boot started is one of the two atomos
writes for each version in `loader/entries/` (roadmap M8.32): the system's,
whose ID is `atomos_<version>.conf` with the same moment -- its file named
with the boots it counts where it is on trial, `+<left>` or
`+<left>-<done>`, decimal, which systemd-boot leaves out of the ID -- or
atomos Setup's, `atomos_<version>-setup.conf`, which counts nothing. Both
start the version's one UKI, `EFI/atomos/atomos_<version>.efi`. systemd-boot
says which it started in its EFI variable `LoaderEntrySelected`. Only an ID
exactly so is a version's: one that begins as one and is not --
`atomos_<version>+x.conf`, whose suffix systemd-boot does not strip, a
`.efi` UKI it found by itself, or a profile's `@<ID>` -- names none. `atomos-init` reads that name only to tell which UKI
on the ESP it started where it [repairs the ESP](#the-esp-repaired-before-it-is-mounted),
never as the version the machine runs.

- **The root hash it was verified against**: the verified root's device
  is made with an identifier (the device-mapper's `uuid`) of
  `ATOMOS-VERITY-` and the root hash its table is loaded with, both from
  one reading of the image's own command line. The kernel keeps it for the
  device's life and shows it at `/sys/block/<device>/dm/uuid` to every
  process that sees `/sys`: what booted, by which the updater tells a
  version of the running system from another -- never a UKI file on the ESP, which a name points
  at and the firmware need not have started, and never a file `atomos-init`
  writes for another program (measurement
  [0227](../measurements/0227-where-the-running-root-hash-is-read.md)).
- **The disk the root was laid over**: the root is an overlay over the system
  read through dm-verity, which no program can trace to a disk.
  `/run/systemd/volatile-root` points at the slot's partition by its
  numbers, `/dev/block/8:2`, as `systemd-volatile-root` writes it for a root
  it lays over itself -- on the `/run` mounted in the new root in a step of
  its own before it, as systemd mounts it, which systemd keeps where it
  finds one. A `/run` that cannot be mounted is said as a warning, and
  neither this nor the signed PCR policy is written beneath it, where
  systemd's own would hide it.

None stops the boot: a machine that cannot say what it was verified
against, or where its root came from, runs, cannot be updated, and says so
as a warning. The
command line of a system in a slot carries `systemd.gpt_auto=0`: systemd
mounts nothing of the root's disk by its partitions' types, where another
system may keep its swap and its home -- the ESP is mounted here.

```
atomos-init: the root was laid over /dev/block/253:2, as systemd is told
```

## The signed PCR policy

systemd's stub lays what the UKI carries in `.pcrsig` and `.pcrpkey` into
the initramfs, as `/.extra/tpm2-pcr-signature.json` and
`/.extra/tpm2-pcr-public-key.pem` ([the UKI](../output/uki.md#the-signed-pcr-policy),
[decision 0065](../decisions/0065-the-signed-pcr-policy.md)). systemd reads
them there only while it runs in an initramfs, which on an atomos machine it
never does, so `atomos-init` copies both, read-only, to the new root's
`/run/systemd/` -- on the `/run` it mounted, never without it -- before it frees
the initramfs (`atomos_init::policy`), as systemd's own `tmpfiles.d` line
does in an initramfs of systemd's. There `systemd-creds` and the service
manager find them: the signature that opens what is sealed to the key, and
the key a secret is sealed to; and beside them, as
`tpm2-pcr-ready-public-key.pem`, the public half of the machine's second
key, the `ready` phase's, which the build laid at the end of the initramfs
(`/atomos/tpm2-pcr-ready-public-key.pem`) and a person's wraps are sealed
to. All three at the system's start; the first key alone
at atomos Setup's -- told by the kernel's line, which ends in Setup's
parameter, never by which files are there -- whose profile of the UKI is
handed the base's `.pcrpkey` and not the system's own `.pcrsig`: the key
Setup seals the vault to for the system's next start, said at the info level
([decision 0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md));
neither where the image carries none, said at the notice level (a test's
carries a policy of the run's own, decision 0065). The key without its
signature at the system's start, a signature without its key, at atomos
Setup's start (REQ-BOOT-255) or without the `ready` phase's key, or a file
that cannot be copied is said as a warning, hands nothing on and stops
nothing: what is sealed to the policy does not open then, and says so where
it is asked.

```
atomos-init: the image's signed PCR policy is handed to systemd
```

## The wait for the disk

The disk PID 1 needs -- the slot's, which holds the ESP it started from --
may not be there when it looks first: an `NVMe` controller counts its
namespaces after its driver has loaded, and a USB stick is counted only
after its controller's, USB's and SCSI's drivers have each found it, a
second and more. The wait stays in PID 1, as it comes before the root; it
is a wait on the kernel's word, never a look on a timer.

1. **Listening first.** Before it loads a driver for storage, PID 1 opens
   a socket in the kernel's own group of `NETLINK_KOBJECT_UEVENT`, which
   hears from then on every announcement the kernel makes of a device
   added and of a block device changed (`atomos_init::arrival::HEARD`):
   the kernel keeps no other on it.
2. **Then one look**: the driver of every device of storage on the buses
   loaded, and every disk's partition table read. What was there before
   the socket was opened is in sysfs, and what comes after is announced:
   nothing falls between.
3. **Then a look again for each announcement that could change what it
   finds** (`atomos_init::arrival`): a block device -- a disk or a
   partition -- added or changed; a device added whose modalias is of
   storage or of what hangs it off, whose driver the look loads; a USB
   device added, which carries no modalias and whose interfaces -- a
   stick's mass-storage one among them -- show only once it is authorised,
   so that where devices are admitted one at a time a look is what lets
   them show; and a burst the socket's buffer lost, or a message it could
   not read, as any of these may have been one. The socket keeps only
   what may be one -- a device added, a block device changed -- and the
   kernel drops the rest before PID 1 wakes; another device's addition is
   read and passed over. A look reads sysfs whole: an announcement is a
   reason to look, never what is looked at.
4. **Until the deadline**, fifteen seconds, which is the same as before,
   with the same errors at its end.

The announcements are heard and read by atomos's one listener and reader
of them, `atomos_syscall::net::netlink::uevent` -- the power service's,
the hotplug service's and the health watch's too, each saying what it
hears as matchers the listener makes the socket's filter of --, which
refuses what the kernel never sends: a message not ended by a NUL,
a header that is no action of the kernel's and path, a field that is no
`KEY=VALUE`, and `ACTION`, `DEVPATH`, `SUBSYSTEM` or `SEQNUM` missing or the
first two not the header's (fuzzed as `read_kernel_uevent`).

A disk found at a look an announcement called for is said, with the look
and the time from the announcement that called for it to the find: the
look's own, a driver it loaded and the devices that driver showed in it
among it.

```
atomos-init: the system's slot is on /dev/sda2, found at look 4, 49693 us after the announcement that called for it
```

A disk there at the first look is said by nothing more than what follows.
The 100 ms poll this replaced looked again ten times a second, reading
sysfs each time, and began each step of a chain of drivers up to 100 ms
late -- a USB stick's three; booted from a USB stick, PID 1 now looks
four times over a wait of more than a second -- first, then on USB's
devices added, the stick's mass-storage interface and its SCSI disk --
each look at once on the announcement that calls for it, and finds the
slot 2.3 to 3.6 ms after the kernel's line that the disk is attached,
which the test bounds at 50 ms, half the old poll's period
(`atomos_init_finds_its_slot_on_a_usb_stick_as_soon_as_the_kernel_announces_its_disk`,
`crates/atomos-testkit/tests/qemu/stick.rs`; measured 2026-12-23 on a build
machine's guest).

## The machine's ID

A machine's ID belongs to the machine, not to the image (master prompt section
25), and it has to be in `/etc/machine-id` before systemd starts, which reads
it first ([Q-130](../planning/decided.md#q-130--the-machine-id-beside-the-pool-on-the-esp)).
It is kept on the ESP the machine booted from, in `EFI/ATOMOS/MACHINE.ID` —
beside the pool, where it is open on a machine whose pool is encrypted, and no
loss there: an ID is no secret. An eight-and-three name, as atomos's own FAT
writer writes only those, so that the installer can write the same file to
every disk's ESP (V4).

1. **Which partition.** systemd-stub names the partition the UKI was loaded
   from in an EFI variable, `LoaderDevicePartUUID`, by its GUID in the GPT.
   `efivarfs` is loaded from the image's modules and mounted for the moment it
   takes to read it.
2. **Which disk.** The disk of the slot whose root hash was verified at this
   start ([The system from its slot](#the-system-from-its-slot-through-dm-verity),
   step 2), which is the disk holding the ESP the firmware names: the
   partition carrying that GUID in that disk's own GPT, read off the disk,
   is the machine's ESP (decision 0067, amended 2026-12-31; REQ-BOOT-268).
   Its drivers are loaded and the disk is there already, as the slot was
   found on it, so nothing is waited for. The GUID is no secret -- the
   firmware's variable is anyone's to read, `/dev/disk/by-partuuid` lists it,
   and the installer derives it from the host name and the disk's serial --
   so another disk may carry it too: a copy of the disk, or a stick made to
   pass for it. The kernel lists its disks by the hash of their names
   (`nvme0n1`, `sdb`, `mmcblk0`, `sdc`, `nvme1n1`, `sda`, `vda`), so a stick
   at the next USB port or an SD card lists before a SATA, USB or virtual
   disk, and the first carrier listed is no answer. A partition on another
   disk that carries the GUID is never mounted, read or written. Every
   disk's table is read once, by the look of the search for the slot
   ([The wait for the disk](#the-wait-for-the-disk)): the carriers that
   look found -- the machine's ESP among them -- go with the slot, and no
   table is read again. PID 1 names each other carrier beside the
   machine's ESP, at `warning`, where it was there at that look, as the
   journal's catalogued message `esp-guid-on-another-disk`, whose name
   heads the text so that the journal finds the message by it (decision
   0256 as amended 2026-12-27); the runtime catalogue's
   [`esp-carried-twice`](../warnings/runtime/esp-carried-twice.md) judges
   the machine's root by it:

   ```
   atomos-init: [esp-guid-on-another-disk] /dev/sdb1 on another disk carries the GUID of the machine's ESP, /dev/sda1, on the disk of the slot verified at this start, too: it is never mounted, read or written -- a copy of the disk, or a disk made to pass for it
   ```

   A start that stops reads, for its trial
   ([If it fails](#if-it-fails-one-sentence-says-why-and-what-comes-next)),
   only an ESP whose disk is known: the one on the disk of the slot
   verified at this start, or, where the search for the slot waited out its
   fifteen seconds and found none, the one partition carrying the GUID
   where a single disk carries it then -- every disk had the time to show
   itself. A start that stops before that -- before any look, or while the
   search still waited -- reads none, nor one of two carriers: a GUID found
   on a disk is no answer to which disk the machine started from, and a
   stick seen first could be read where the machine's own disk is still to
   come. It is taken to have a try left, as an ESP that does not read is,
   and says why, on the console at once, naming each carrier it did not
   read:

   ```
   atomos-init: the search for the system's slot stopped before its 15 s were spent, so which disk the machine started from is not known: /dev/sdb1 carries the GUID of its ESP and is not read, the machine's own disk perhaps still to show itself, and the version is taken to have a try left
   ```
3. **The ID.** The partition is mounted as FAT, its drivers again the
   image's, once and where the running machine finds it: at `/efi` in the new
   root, root's alone (`umask=0077`, no setuid, no devices, nothing to
   execute). An ID there is read; where there is no file, sixteen bytes of the
   kernel's randomness, drawn once its generator is seeded (`getrandom(2)`
   without flags, through no device file), become one, as systemd makes one —
   a version 4 UUID without its dashes — written there, and the volume synced before anything else is done.
   A file that is not an ID is left as it is, and the partition let go.
4. **Into the new root**, as `/etc/machine-id`, before systemd starts.
5. **The ESP stays mounted for the running machine**, so that it keeps there,
   beside its ID, the GUID of each pool it creates and its imports take that
   pool by it ([Q-370](../modules/storage.md#created-at-the-first-start-never-forced-never-degraded)).
   A machine whose ID could not be kept has nothing at `/efi` (where even
   letting the partition go fails, that is said too): that is said at
   `warning` and stops nothing; it creates and imports no pool, and its units
   say so.

**One mount, let go at a clean stop.** Linux's FAT driver marks a volume it
mounts read-write as held in its boot sector (fatgen103's `BS_Reserved1`) and
clears the mark when it lets the volume go: systemd's shutdown unmounts
`/efi`, and a machine stopped so leaves its ESP clean
(`slotted::a_clean_stop_lets_the_esp_go_and_a_cut_power_leaves_a_mark_linux_keeps`).
A power cut, a kernel's panic or a watchdog's reset while it is mounted
leaves the mark, and the driver keeps a mark it finds — it warns of it at
every mount after, `Volume was not properly unmounted`, and only a checker
clears it. The ID is therefore kept on the one mount the machine runs with,
not on a mount of its own before it: the boot sector is written twice a boot,
not four times, and a marked volume is warned of once. Nothing checks the
volume or clears the mark, and beside decision 0067's repair of a cut rename
nothing repairs it: the boot partition heals itself by one method of its own,
every healing said (the owner, 2026-12-23), which is not built yet.

Every boot says which, on its console and in the kernel's log — which journald
reads in when it starts, so the line is in the journal as everything else is
(CONTRIBUTING §12d):

```
atomos-init: the machine ID is 14c409e2862547bfa1068ade128190ce, made now and kept on /dev/vda1, which is at /efi for the machine
atomos-init: the machine ID is 14c409e2862547bfa1068ade128190ce, kept on /dev/vda1, which is at /efi for the machine
```

**Never a reason to stop.** A machine that cannot keep its ID — a disk that
did not show itself in time, an ESP that cannot be written — starts with one
systemd makes for the boot, as every machine did before this, and says why. The
installer is to write the same file to every ESP it makes, since
the firmware may boot any of them; it is not built yet.

**Claimed** (Q-149): a machine runs with the ID `atomos-init`
kept — `boot:machine_id_kept`, asked by the test daemon of that line in the
journal against `/etc/machine-id`; a line that says the ID was made for this
boot alone fails it. And judged by the disk the machine started from, never
by the word of the program judged (REQ-BOOT-269): the device mounted at
`/efi` is the one partition udev knows by the firmware's GUID on a disk the
running root is read from, and the ID's file there holds the ID the machine
runs with (`atomos_hardware::esp`, the one judgement the hardware harness's
rollback trial holds a machine to too). A partition on another disk carrying
the GUID is named in the answer and fails nothing. That it is the same at
every boot is the acceptance test's, which boots a machine twice.

Everything `atomos-init` says on the way to a boot goes into the kernel's log
with its priority — what it did at `info`, what did not work and the boot goes
on without at `warning` — and onto the console once, by the kernel where the
line's priority is above the console's level and by `atomos-init` itself where
it is not. Its last words — the sentence a boot that cannot start ends with —
go straight to the console and nowhere else: no journal will read them, and the
kernel puts a line of its log on a serial console in its own time, which can
be after the machine has already stopped.

What it costs a boot is within what one boot differs from the next: systemd
started 1.1 to 1.3 seconds after the kernel on a virtual machine with it, and
1.3 without it.

### Why the ESP is mounted here

The mount at `/efi` stays PID 1's, the one mount the machine runs with, until
`63-espwriter`'s one writer of the boot set leaves no ESP mounted read-write
at all (its item 4). Neither of the ways a unit or a generator could mount it
instead is open (28-pid1hostesp, 2026-12-25):

- **systemd's GPT generator** is off on every system in a slot: the image's
  line carries `systemd.gpt_auto=0`, so that systemd mounts nothing of a disk
  another system may share by its partitions' types (decision 0061,
  REQ-BOOT-70); and where it mounts the ESP, it mounts it behind an
  automount.
- **A generator of atomos's own**, writing `efi.mount` from
  `LoaderDevicePartUUID`, would mount the ESP a second time: PID 1 mounts
  the partition all the same before the root, to read the machine's ID
  there or write a new one (Q-130), to give back atomos Setup's try
  ([decision 0283](../decisions/0283-atomos-setup-gives-back-its-boot-counting-try.md))
  and to hand on
  the sealed secrets and put them on the boot set's other ESPs
  ([below](#the-ssh-host-key-sealed-on-the-esp)); and two read-write mounts
  a boot write the volume's held-for-writing mark twice as often and warn
  of one left marked twice (above; roadmap M7.68). The coordinator ruled on
  2026-12-23 that no automount and no mounting again come in between:
  63-espwriter's design, in which PID 1 writes no ESP, replaces both.

### A class's device's name

A class's devices are one image, and each needs a name of its own
([Q-273](../QUESTIONS.md)): the build writes the class's name with a `?` for
each digit a device adds, in `/etc/hostname` and in the hosts file's line
([hostname](../modules/hostname.md)), and `atomos-init` fills them, once the ID
is in the new root, with its first digits -- `kiosk-????????` becomes
`kiosk-4f1c2a9b` -- in both files, before systemd reads either. A device whose
ID could not be kept is given one for the boot first, written as
`/etc/machine-id`, so that its name and its ID agree. A single machine's name
has no `?`, and is left as it is. It says so -- after the line of the ID, and
in words the claim of the ID's keeping does not take for its own:

```
atomos-init: the host name is kiosk-4f1c2a9b: the class's, with the first digits of its ID
```

### The Memory Overwrite Request

The kernel sets the TCG Memory Overwrite Request at every start where the
firmware keeps it, `0x01`: `ClearMemory`, with `DisableAutoDetect` clear,
which lets a firmware leave memory as it is after a stop it finds orderly.
atomos-init writes `0x11` over it once, both bits set, after the class's
device name and before systemd, so that the firmware overwrites memory after
every reset, an orderly stop's included, and atomos clears it at no stop
([decision 0250](../decisions/0250-crash-evidence-in-the-firmware-s-store-read-into-the-journal.md)).
It loads `efivarfs`, mounts it for the write alone and writes through
`atomos-uefi-variables`, the one writer of firmware variables, which lifts
the file's immutable flag for the write and lays it again. A firmware that
keeps no request is left as it is, and no variable is made. It says which:

```
atomos-init: the firmware asked to overwrite memory after every reset, an orderly stop's included: MemoryOverwriteRequestControl-e20939be-32d4-41be-a150-897f85d49829 written 0x11 over 0x01
```

A write the firmware refuses -- a request its lock holds -- is said as a
warning and stops no boot; the claim on every machine,
`hardening:memory_overwrite_requested`, then fails. Efivarfs that cannot
be let go of is a warning of its own, beside whichever line was said and
worded by what was done -- after writing, reading, or failing to write the
request: it stays mounted as atomos-init mounted it, without the options
systemd mounts it with, since systemd finds it mounted and leaves it so.
Tested: the byte and
what is said, in `memory_overwrite.rs`'s unit tests; and in QEMU,
`memory_overwrite::the_request_is_held_set_at_a_start_and_left_set_by_an_orderly_stop`
reads `0x11` in efivarfs after a start and in the store an orderly stop
left.

### The SSH host key sealed on the ESP

A machine whose vault keeps no host key keeps it sealed to its TPM on the
ESP, as `EFI/ATOMOS/ssh/host.tpm` ([`ssh`](../modules/ssh.md#the-host-keys-lifecycle),
[decision 0065](../decisions/0065-the-signed-pcr-policy.md)). The ESP is not
signed, and `systemd-creds decrypt` opens a credential however its own header
says it is sealed -- a host secret's or systemd's null key's as readily as
the TPM's -- so a credential planted there would make the machine answer with
a key its planter knows. Once the ESP is mounted at `/efi` and the image's
PCR public key handed to systemd, `atomos-init` reads the credential's headers,
which are not encrypted (`atomos_init_interface::sealed_key`, the form PID 1
shares with the programs that seal and sign), and copies it to
`/run/atomos-init/ssh-host-key.tpm`, `0400`, only where it is sealed exactly
as the ssh module's unit seals it:

- systemd's `tpm2-with-public-key`;
- PCR 7+12 by their SHA-256 values;
- the signed policy for PCR 11;
- the image's public key, byte for byte.

The opening unit opens that copy and nothing else. Anything else is refused,
said as an error, and kept: the reason is left, `0444`, in
`/run/atomos-init/ssh-host-key-refused`, which the claim `ssh:host_key_sealed`
says, no key is made in its place, and the start offers no SSH -- the
refused file is the machine's identity as far as any start knows, and only a
person's act changes it (roadmap M4.276,
[`ssh`](../modules/ssh.md#a-key-that-does-not-open)). An ESP with no sealed
key and the installation's mark, `EFI/ATOMOS/ssh/host.new`, which every disk
atomos lays out carries -- an installation's first start -- is said nothing
of on the console, and left in `/run/atomos-init/ssh-host-key-to-make`: the
one start whose units make a key. An ESP with neither makes no key: the
machine had one, or its ESP lost both, and a key made would be another
identity -- said as an error where the image seals a key, with the key the
record beside its place names and the way back
([`ssh`](../modules/ssh.md#a-key-is-made-once)). A mark beside a sealed key
-- a sealing cut between putting the key and taking the mark away -- is
taken away, said, so that no later loss of the key reads as a first start.
A copy, a reason or that word that cannot be written is said as an error,
and nothing half written is left: nothing is opened or made then either,
and the claim fails. Never a reason to stop.

Beside a sealed key `atomos-init` reads its record, `EFI/ATOMOS/ssh/host.rec`
(`atomos_init::host_identity`): the key's public half, PCR 7 and the TPM's
storage root key as they were when it was sealed -- and leaves it, `0444`,
in `/run/atomos-init/ssh-host-key-recorded`, so that a start whose key does
not open says which key it keeps, by its public half, and why. No
fingerprint is worked out: PID 1 links no cryptography library, and the
public half is what a client is shown and `ssh-keygen -l` takes. A record that is missing or does not
read is said as a warning; the key opens all the same.

```
atomos-init: the SSH host key sealed on the ESP is sealed as atomos seals it, and handed on to be opened
atomos-init: the SSH host key sealed on the ESP did not open at this start, and is kept: PID 1 refused it before it was opened, as it is sealed with a host secret alone, not to the TPM. This start offers no SSH, and no key is made in its place. The kept key is ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOrnEqcB0Fh1ZbyCjU3e9d0RCV8TRJr3BnEWCHGp3Ty. Where a copy of the sealed key this machine wrote at EFI/ATOMOS/ssh/host.tpm on its ESP is kept, put it back and start the machine again: a start that opens it serves it again; atomos keeps none. Where none is kept, the machine makes no other key by itself: installing it anew, the owner's act, is what makes one, sealed at its first start and admitted to the project (atomos ssh admit).
```

The base64 is read by PID 1's own reader, not by OpenSSL (Q-205): PID 1
links no cryptography library
([decision 0074](../decisions/0074-the-cryptography-crate.md)), and base64
is no cryptography; the reader is held to the one base64,
`atomos_cryptography::base64`, by property tests both ways. Tested by unit
and property tests against credentials systemd 257.13 sealed every way it
seals one (`crates/atomos-init-interface/tests/sealed_key.rs`, and the copy
handed on in `crates/atomos-init/tests/sealed_key.rs`), the record by unit
and property tests (`crates/atomos-init/tests/host_identity.rs`), both by
the fuzz target `check_sealed_key`, and on a booted machine that has a
credential sealed with systemd's null key, and one sealed with a host
secret, planted on its ESP, and its own put back after
(`crates/atomos-cli/tests/qemu/sealed.rs`).

The vault's seal on the ESP, `EFI/ATOMOS/vault/vault.tpm`, is not read here.
It is a sealed data object of the TPM's, not a credential of `systemd-creds`'s,
and the keyring's early unit opens it, before any pool is read
([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)
as amended 2026-12-29): PID 1 reads, checks, copies and writes nothing of the
vault's, and `atomos_init::sealed_key` holds the SSH host key's credential
alone. (Until 2026-12-23 the init held the vault's staged credential to its
headers, handed a copy on under `/run/atomos-init/` and put the full form on
the boot set's other ESPs.)

## The parameter

Read from the image's own command line ([above](#the-images-own-command-line)).

| Parameter | Meaning |
| --- | --- |
| `atomos.upper_size=` | How large the writable layer may grow: a share of memory (`50%`) or a size written out with its unit, as the one reader of a size reads it (`4GiB`, `512MiB`, `8GB`, `65536B`); a bare letter (`4G`) could be either kind of unit and is refused, the refusal naming both (`4GiB` and `4GB`), and so is `4KB` in any case but `kB`'s own, 1024 bytes to JEDEC and no symbol of IEC 80000-13's (`4KiB` and `4kB`). Defaults to half of the memory, below what the machine needs to run: filled with what does not compress, it leaves a machine of 1 GiB a hundred megabytes and every service running, where 80 % left it none ([measurement 0052](../measurements/0052-what-a-login-can-take.md)) |

It is read the way the kernel reads its own parameters, as atomos Setup's
target is, not by splitting at
every space: a value may be in double quotes (`atomos.upper_size="4GiB"`), and a
quoted value of somebody else's that happens to end in
`systemd.unit=atomos-setup.target` is that parameter's value and not a start
of Setup. `/proc/cmdline` is the text
as it was given, quotes and all, so the splitting is ours to get right. It is
bytes, too, and not always UTF-8: a boot loader's Latin-1 in a parameter of its
own leaves ours readable, and in one of ours it is a wrong value like any other.

A share is handed to tmpfs **as a share**. Resolving it here would cap the
overlay against the number we read rather than the memory the kernel has, and
those are not the same number.

A value that is there and wrong is **refused**, not defaulted. Falling back
would give a machine that boots with a setting nobody chose, and the only sign
would be a line in a log.

## If it fails, one sentence says why and what comes next

The boot image carries no shell, and nothing takes its place there
(D-20261224-1352, [Q-094](../QUESTIONS.md) as amended). A root shell that
appears on a console is a back door, not a convenience: anyone holding the
machine gets root without holding a credential. A version on trial that does
not start gives way to the version before by itself, and past that a person
chooses the version before or its atomos Setup in the boot menu; a rescue
shell, where one is ever offered, is Setup's (roadmap M8.42), built by
atomos, never the boot image's. The initramfs holds no program but
`atomos-init` and the loader and libraries it names, which a check of class
S holds it to (`crates/atomos-engine/tests/deliver.rs`, and on a built image
`crates/atomos-cli/tests/acceptance/building.rs`; CONTRIBUTING section 15,
exception 3).

What happens instead is one plain sentence on the console -- once: the
console is also the init's standard error -- naming what was being
attempted, the cause in the kernel's or the image's own words, and the next
step (`boot::cannot_start`). It is the last thing said, under nothing else:
what the init has to say besides -- a try of Setup's kept -- is said before
it. Where no console was drawn on the
screen -- a desktop machine's kernel line maps them to no framebuffer, so
that the firmware's logo stays (`fbcon=map:9`, decision 0269) -- the init
first maps them to the first framebuffer (`FBIOPUT_CON2FBMAP` on
`/dev/fb0`), and the framebuffer console takes the screen and draws them,
the sentence on it. A machine without a framebuffer has nothing to map, and
its consoles are its serial line.

The next step is one of these, in the order a machine gives way
(`boot::NextStep`):

- **A version on trial** (decision 0067): the entry systemd-boot started
  counts its tries (`LoaderBootCountPath`) -- a version an update wrote, not
  yet marked good -- and a version on the ESP has a try left. A minute after
  the sentence the machine starts again, systemd-boot counts the try off,
  and once this version's tries are used up it starts the version before. A
  machine that takes updates falls back with no person at it.

  ```
  This version of atomos cannot start: mounting the root filesystem failed (No such device (os error 19)); the machine starts again in a minute and, once this version's tries are used up, starts the version before.
  ```

- **No version that starts by itself any more**: the entry counts no tries
  -- a version marked good -- the firmware's variables or the ESP do not
  read, or no version on the ESP has a try left -- where starting again
  would start this one or one no better, the init says so first in a line
  of its own. The machine halts: the processor stops and the screen keeps
  the sentence. It does not switch itself off, which would take the
  sentence with it a moment after it appeared.

  ```
  atomos cannot start: mounting the root filesystem failed (No such device (os error 19)); choose the version before or its atomos Setup in the boot menu, which holding the space bar shows as the machine starts; if neither starts, start the machine from an atomos installation medium.
  ```

- **atomos Setup's own start** (the UKI's profile @1, [decision
  0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md)): Setup
  shares its version's root -- the same UKI, the same slot -- so what stops
  that version before its root stops its Setup too; the version before, or
  its Setup, is another root, and the medium comes last. It halts as above.
  A Setup that starts where its version's system does not -- a root of its
  own on the machine -- is roadmap M8.42's second half (06-setuprescue), an
  open claim of the owner's words "when neither version starts one comes
  into Setup from the boot menu".

  ```
  atomos Setup cannot start: mounting the root filesystem failed (No such device (os error 19)); choose the version before or its atomos Setup in the boot menu, which holding the space bar shows as the machine starts; if neither starts, start the machine from an atomos installation medium.
  ```

The same call serves the started system, so that no failure after the
initramfs leaves the logo standing either (decision 0269 point 3). Every
image carries the init in its root as well, at
`/usr/lib/atomos/atomos-init`, root's alone to run. Run with its first
word -- the first process of a PID namespace of a unit's own, as its
unit runs it -- or as any process but the machine's first, it does one
thing --
`atomos-init consoles-onto-the-screen` maps the consoles as above and
says so, `0`; a mapping the kernel refuses is said, `1` -- and two units
run it, as root with no capability. As such a program it reads its words
by its tree in `atomos-arguments`' model (`atomos_init::command_line`,
D-20261223-0659-4), as every program of atomos does, a command for each
of its words: it answers `--help` and `--version`, and refuses any other
line -- none, a word that names no command, a word more -- in GNU's words
on standard error, each line an entry of the journal, with the usage
status, `2`. The kernel's words PID 1 is handed are no option grammar
and are read as above, never by that tree. Each unit is started for one
reason, so that its start says why and it asks nobody:
`atomos-consoles.service`, started by a drop-in over
`emergency.service` and `rescue.service`, before what they say, and over
atomos Setup's `atomos-setup.service`, before its program, and by the
desktop's session once it failed for good (`OnFailure=`), which a
shutdown ends -- a session that fails as an ordinary power-off stops it
puts nothing on the screen; and `atomos-consoles-halted.service`, started
by every unit whose failure halts the machine (`OnFailure=`), which a
shutdown waits for, so that the consoles are on the screen before the
machine stops (the coordinator's ruling (b') of 2026-12-29).

Its second word holds a console. A compositor's session holds no terminal
([decision 0293](../decisions/0293-the-graphics-device-s-five-rules.md),
rule 2): the kernel gives a console no session holds to the next leader of
a session that opens it, and logind makes the console the person's file, so
a compositor that held it -- in the person's name, which the person can
end -- would leave it to the person's processes. `atomos-init
hold-the-console` is run by the session's `<unit>-console.service`, as
root with no capability and no socket, among the machine's processes: the
unit gives it the console as the controlling terminal of a session it
leads (`StandardInput=tty-fail`). It makes sure of that -- its own session
by `/proc/self/stat`, the console's number as the kernel writes it there
(`tty_nr`) -- says so, and holds the descriptor until systemd stops it with
the session, `0`, or the console is hung up under it, `1`; a console that
is not its session's terminal is refused, `1`, before it is held. The
login screen's holder is run as `atomos-init hold-the-console-in-front`:
once it holds the console it asks the kernel to bring it to the front
(`VT_ACTIVATE`, which the process whose controlling terminal the console
is may ask), so that the login screen is seen as it starts, rather than
the console of the session that failed for good before it
(D-20270102-0530-24; decision 0269); a console
the kernel will not switch to is said, and held all the same. It does
nothing else: no device of the seat, no input, no answer to anyone. The
session's unit is bound to it (`BindsTo=`), and ends with it; a graphical
kiosk's compositor's holder runs it alike.

**Emergency and rescue mode are its third and fourth word.** A start that
fails past the initramfs -- a file system of `local-fs.target` that does
not mount -- enters systemd's emergency mode, and `systemctl rescue` its
rescue mode. systemd runs `systemd-sulogin-shell` there, whose words
invite a login -- "After logging in, type ..." -- and whose `sulogin`
refuses it, root's account being locked; no console has a login
(D-20261226-1715). The hardening module's drop-in `30-atomos-message` over
each unit, on every image, runs `atomos-init emergency` or `atomos-init
rescue` instead (`atomos_init::emergency`). It asks systemd's manager over
its private socket, as `systemctl` does as root with no bus running, which
units failed and what it does once the mode's unit ends, and says on the
screen's virtual terminal and on every console the kernel lists in
`/sys/class/tty/console/active` -- the serial line, where the kernel's
line names it -- the version in the form of a good start (`atomos-init:
the version is <version>, as its image says`), what failed -- each unit by
its description, quoted and escaped as atomos shows another's text as one
value, so that none steers the terminal or breaks the line -- and the step
a person can take, in the sentence of a boot that cannot start:

```
atomos cannot start: starting the system failed ("Broken Mount" failed); choose the version before or its atomos Setup in the boot menu, which holding the space bar shows as the machine starts; if neither starts, start the machine from an atomos installation medium.
atomos-init: emergency mode: there is no login and no shell here; the machine waits, and Enter tries its start again
```

Enter on any of the consoles isolates the target the start started, as
`systemd-sulogin-shell` does -- `default.target`, or `atomos-setup.target`
where the kernel's line asks for atomos Setup, whose failed start says
Setup's own sentence -- which stops the mode's unit; a start that fails
again enters the mode again. Rescue mode, which only a request starts,
says that it was asked for, and which units failed beside it, in place of
the sentence; so does emergency mode where nothing failed. On a version on
trial, whose mode's unit starts the machine again as it ends (below), the
one sentence says instead that the machine starts again by itself --
within the unit's own `RuntimeMaxSec=`, asked of the manager, or, where it
has none, when Enter is pressed -- and falls back to the version before,
and that pressing Enter starts it again sooner: one step, as PID 1's on
trial says it in its own minute. Enter ends the unit. The console's keys
that signal -- `Ctrl-C`, `Ctrl-\`, `Ctrl-Z` -- end nothing, their signals
blocked, and `Ctrl-D` ends no console; a console hung up ends its wait. A
console that does not open is said on the others, before the rest; with
none open, what it says goes to the unit's own standard error, `1`. Each
console is written by a thread of its own, so that one whose output is
held -- a serial line stopped by its peer -- holds up neither what is said
on the others nor Enter there. The unit runs as root, as
`systemd-sulogin-shell` did.

**Past the initramfs, a version on trial starts again too** (decision
0067). On such a boot `atomos-trial-generator`, a systemd generator of
atomos's own, lays the image's `/usr/lib/atomos/on-trial.conf`
(`FailureAction=reboot`) over every unit under `/etc/systemd/system` that
would halt or power off the machine where it fails -- the vault's, the
early key's -- as a drop-in in `/run/systemd/generator`, which systemd
reads with the units: they start the machine again instead, and the
generator says which in the kernel's log. It lays one more over
`emergency.service` and `rescue.service`: where systemd sends the boot to
emergency or rescue mode, the machine starts again when what runs there
ends -- Enter pressed -- and fifteen minutes after where it does not. It
lays nothing on Setup's start, nor once `systemd-bless-boot` has marked
the boot good -- or bad, or an update renamed its file -- and a reload
runs it again, nor where no version on the ESP has a try left, as the init
does not start the machine again then. PID 1, the generator and the
updater read the boot's state on trial by one type and one reader,
`atomos_init::esp::trial::Trial::of`, over the names each lists in
`loader/entries` -- PID 1 by its own FAT reader before the ESP is mounted, the
others through the mount -- so that one listing gives one answer. A
counted boot whose state is not known is on trial for PID 1 and the
generator where it may be: an ESP that does not read is taken to have a
try left, and a file counted in that the reader refuses -- no version's
system entry under a count -- is counted all the same, on trial where a
version's system entry keeps a try. `atomos-update trial` decides nothing on either and fails,
said, so that its unit holds the machine where it is.

**atomos Setup's start is no try of the version** (roadmap M8.32, decision
[0260 as amended 2026-12-28](../decisions/0260-atomos-setup-the-uki-s-second-profile.md#amendment-2026-12-28-setup-reached-by-an-entry-of-its-own)).
Setup is the second profile of the version's one UKI, started by an entry
of its own, `atomos_<version>-setup.conf` with the options `@1`, whose name
carries no count: systemd-boot renames nothing for its start and sets no
`LoaderBootCountPath`, so there is nothing to give back, and the version's
trial goes on as it was. Setup's boot is not on trial either: no drop-in of
a trial is laid over its units.

The count is one state machine, `atomos_init::esp::boot_count`, which every
reader of a count in atomos reads it through -- the init, the update's
writer and the disk reader of `atomos test` -- each transition the rename
of the party that makes it, on the version's system entry:

| Transition | Who | From | To |
| --- | --- | --- | --- |
| written | an update puts a version in place, or ranks the running one below it | uncounted | `+3-0`, `+1` |
| started | systemd-boot, as it starts the system's entry | `+L-D` | `+(L-1)-(D+1)`, `L` no lower than nought |
| blessed | `systemd-bless-boot good` | `+L-D` | uncounted |
| failed | `systemd-bless-boot bad`, which atomos never runs | `+L-D` | `+0-D`, `+0` where `D` is nought |

The variable is read as systemd's own programs read it, each `\` a `/`,
by the one reader the ESP's repair uses too (`slot::counted_file`): the
file is the name after the last separator, in the directory before it,
and only a file in `/loader/entries` is a version's entry.

**A panic starts the machine again too**, on every boot: right after
`/proc` is mounted the init sets `kernel.panic` to ten seconds, the value
the image's own sysctl sets once `systemd-sysctl` runs (Q-296). A kernel
that panics in the initramfs, and PID 1 ending -- a Rust panic aborts the
init -- start the machine again rather
than stay where they stopped. Not `panic=` on the command line, which
Q-267 keeps to `ia32_emulation=0`.

## The processor it needs

Like everything atomos compiles, `atomos-init` assumes **x86-64-v3** — AVX2,
BMI1/2, FMA, MOVBE (`.cargo/config.toml`). On a processor without it, it does
not get as far as the message above: its first AVX2 instruction is an illegal
instruction, PID 1 dies, and the kernel panics with
`Attempted to kill init! exitcode=0x00000004`.

That is the one failure this program cannot put into words, because the words
would come from code that cannot run — and a check for AVX2 compiled for a
processor that has AVX2 answers "yes" without looking. A virtual machine needs a
processor model that has it: `-cpu host` with KVM, or a named model from the
last decade. QEMU's default, `qemu64`, has none of it, which is why the test
harness starts every machine with `-cpu host`.

It is optimised for **size** rather than speed: it computes next to nothing, so
what it costs at boot is what has to be loaded
([measurement 0012](../measurements/0012-what-is-compiled.md)).

## The system calls

PID 1 holds no `unsafe` of its own: its crate root `forbid`s it, as every
crate's does but two. Its system calls -- the mounts, `finit_module`, the
device-mapper's requests, the kernel's SHA-256 over `AF_ALG`, the socket
of the kernel's announcements and the wait on it, the change of root,
`execv`, `sync` and `reboot` -- are made through
`atomos-syscall`, whose `raw` module is one of the two places §3 lets say
`unsafe` (the other is `atomos-graphics`' calls into Mesa), every
block of it under a `SAFETY` comment that names its preconditions and held
to the running kernel by its tests
([§3](../../CONTRIBUTING.md#3-unsafe-and-the-no-c-policy),
[decision 0125](../decisions/0125-atomos-syscall.md)). `src/sys.rs` names
the flags each call is made with here and nothing more: there is no logic,
because logic there would be logic nobody can test without booting a machine
— the decisions live in `src/boot.rs`, which is pure and tested in process.

The change of root is `switch_root`'s order: into the new root, the new root
moved onto `/`, and only then `chroot(".")` and `chdir("/")` -- a `chroot`
alone would leave every process on the machine chrooted below the initramfs,
which the kernel refuses a user namespace to, and a `chroot` without the last
`chdir` would leave the working directory outside the root.

`execv` is called from that file, and the no-external-commands check has a
hole cut for exactly it. That is not a softening: §3 forbids a *build* depending on another
program being installed, and this is PID 1 becoming the real init — no child
process, no `PATH` lookup, and nothing to be installed that the image did not
put there. The bans on starting a program still apply here.

## How it is proven

The parameter handling is a pure function of two strings, so it is tested in
process: every shape of the size parameter, every way of getting it wrong, that
a later value wins over an earlier one -- and the kernel's line held to the
image's: a parameter changed, taken away or added, the firmware's vendor data
in its place, quotes and white space that differ in nothing, atomos Setup's
target last and nowhere else, by unit and property tests and the fuzz target
`read_cmdline`. The sentence a failed boot ends with is a pure function too,
tested for each of its three next steps and the order they come in. Booted on OVMF with Secure Boot off and a
boot entry that hands the vendor's data to systemd-boot, the kernel runs the
image's line; handed to the UKI itself, the boot stops with the departure
said; under Secure Boot, a hostile line handed to the UKI is dropped
(`crates/atomos-testkit/tests/qemu.rs`).

The rest is proven by booting it. A QEMU acceptance test takes `atomos-init`
the way it ships — a release build, linked against Debian's C library, built by
the `effect` stage before the test runs — puts it in an initramfs with its
loader and libraries, lays a squashfs that has a real `/sbin/init` in it into
slot A of a disk with its verity partition, and boots the result, signed
with a key of the run's own, under OVMF enforcing Secure Boot with that key
enrolled, and with a TPM.
It then asks the guest: is the handover process PID 1, is the root the one from
the image, is it an overlay, is it writable, is the root as the kernel lays
it and `/home` a mount of its own, `nosuid` and `nodev`, and did `/proc` and
`/dev` come across. Breaking any step of the sequence fails that test. That
`/home` honours no set-ID file and no device node is asked again on every
booted machine, by its claims of the machine's table of mounts
([storage](../modules/storage.md#the-machines-mounts)).

The failure path is booted too, since it is the one nobody exercises until they
need it. An image with no root filesystem in it is booted, where the sentence
has to name what was being attempted and the next step, and the kernel has to
say the machine has halted. The init mounts `/proc` before it reads the
command line, which the failure path needs to tell atomos Setup's start from
the system's. The first version of this read it before mounting `/proc` and
found no command line, so that the rescue shell the boot image then carried
was never started when it was asked for -- silently, and it took booting to
find.

That the boot image carries no shell is held where the image is built: no
program in the initramfs but `atomos-init` and the loader and libraries it
names, a check of class S (`crates/atomos-engine/tests/deliver.rs`, and on a
built image `crates/atomos-cli/tests/acceptance/building.rs`; decision 0279
section 2).

## And the whole chain, once

The tests above boot `atomos-init` with a root filesystem built for the
occasion. There is a second acceptance test that boots an image this tool
built from `examples/office/gw01.atomos.yaml` — firewall, accounts,
SSH, a service and all — and asks the only question an operator has: do
its UKI and its system in a slot start a computer. It reaches a login
prompt in under three seconds of guest time, and then
[`atomos-testd`](testd.md) answers the claims the configuration produced, on
the machine, one by one.

What is not true yet is a list in that test with a reason beside each line,
rather than a number that is allowed to be non-zero: the gateway is built
without its wiring, so its networks have no keyfiles and what would come of
them — an address, a VLAN, a default route, the PPPoE session, the clock served
on them — is excused ([the network phase](../planning/the-network-phase.md));
what the resolver and the clock ask of the world needs a network the harness
does not give it. The pool, the installer's to make, says so of its own claims.
A failure outside the list fails the test, and so does a line in it that stops
matching — which is what a gap being closed looks like.

## Related

- [The initramfs](../output/initramfs.md) — what carries this
- [The squashfs image](../output/squashfs.md) — what it mounts
- [measurement 0003](../measurements/0003-unprivileged-boot-harness.md) — the harness this is tested with
