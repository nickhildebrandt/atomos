# setup

## Summary

atomos Setup's boot, on every image: the target the UKI's second profile
starts into, `atomos-setup.target`
([decision 0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md),
roadmap M8.24). Every image's UKI carries atomos Setup as a profile of its
own, whose command line is the image's and `systemd.unit=atomos-setup.target`
after it ([the UKI](../output/uki.md#two-profiles-the-system-and-atomos-setup));
this module writes the target that names, through
[`systemd-unit`](systemd-unit.md)'s `target`.

The target is shaped as systemd's own `rescue.target` is:

| Directive | Why |
| --- | --- |
| `Requires=sysinit.target`, `After=sysinit.target` | The system's initialisation -- the local file systems, the device manager, the journal, the firewall -- and nothing more. Not `basic.target`, whose `sockets.target`, `timers.target` and `paths.target` would start the image's listeners (the update receiver's socket, `ssh.socket`) and its timers |
| `Conflicts=rescue.service rescue.target`, ordered after both | systemd's rescue mode, and its shell, is stopped before Setup is reached, as `rescue.target` stops what it conflicts with |
| `AllowIsolate=yes` | systemd starts the unit the kernel's line names by isolating it: nothing else of the image's runs beside it |

So nothing of `multi-user.target` runs in Setup: no keyring and no vault, no
network, no login on a console. Nothing sealed opens there in any case --
Setup's profile measures another PCR 11 than the one the image's policy is
signed for, and its start leaves PCR 12 apart from the noughts every seal is
bound to.

### What Setup runs: its install program

Once the target's initialisation is done, `atomos-setup.service` runs
atomos Setup's install program, `/usr/lib/atomos/atomos-setup`, which every
image carries (roadmap M8.29). Asking nobody, it installs the image the
machine started onto the disks the settings on its ESP name, by the
installer's two entry points (`atomos_installer::installation::admitted`,
then `installed`), the very sequence `atomos install` runs. It is started
from the project's installer medium -- each machine's entry there starts
its UKI in this profile ([decision
0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md),
`atomos installer write`) -- or from an installed disk's own entry; the
entry systemd-boot says it started (`LoaderEntrySelected`) tells which:
`<machine>.conf`, the medium's entry of the machine the image declares,
keeps its UKI and its settings in the machine's directory there, `EFI/atomos/<machine>/` (the UKI
the one that names the root, whatever its name; Setup admits it before it
writes -- signed by a key whose certificate the running image names in
`/usr/lib/atomos/secure-boot-db.pem`, its version the one its signed
`.osrel` says and not older than the one that runs, roadmap M8.51 -- and
refuses any other, saying what it found and that nothing has been
written); a version's
entry, `atomos_<version>.efi@setup`, keeps them where an installation puts
them. Any other entry is refused, nothing written:

1. what the image declares its installation lays out, read from
   `/usr/lib/atomos/installation` -- this module writes it, derived from the
   configuration as `atomos install` derives it (`atomos_modules::setup::declared`):
   the machine's name and whether its settings name it or the image does,
   the networks it reaches by PPPoE, whether its vault is opened by its
   TPM, the hardware the configuration asks for -- one record
   (`atomos_hardware::asked::Asked`), what its parts hold, the UKI's copies
   and the phases and shares the build measured, which the UKI closes --
   the shortfalls and the findings of the hardware's rules it acknowledges,
   whether the image takes the processors' microcode, which those rules
   judge the machine by, and each pool, on how many disks, the
   least room a member's partition must have, and whether a member may be
   on a disk anybody can take out. An image whose vault its TPM opens is
   refused here, nothing written: only Setup seals the vault there
   (decision 0258), and it does not yet (roadmap M8.30) -- installed, the
   machine would find no seal at its first start;
2. what the machine started from, as `atomos-init` found it: the UKI on
   the ESP it started from, where its entry says, whose signed command
   line names the root hash
   the kernel keeps as the identifier of the root `atomos-init` verified
   (`dm/uuid`), the version systemd-boot says it started, the
   boot loader it was started as, and the system read whole through the kernel's
   verity (the device-mapper's device `atomos-init` named `root`, found by
   that name in `/sys/block` as `atomos-init` found it), its verity
   partition made again from it -- byte for byte the build's -- with the
   salt the UKI names and held to that root hash: a system that is not the
   one that runs is refused;
3. the settings on that ESP (`EFI/ATOMOS/SETTINGS.YML`, or on a medium
   the machine's `settings.yml`, which `atomos installer write` held to
   the same rules before it wrote them), held to the image:
   a single machine's name it, a class's device's name none (its image
   does), and a socket with no network untagged carries the image's PPPoE
   sessions alone (Q-121);
4. each disk the settings name found by udev's link naming its serial in
   `/dev/disk/by-id` (`atomos_installer::serial::found`, the one rule
   `atomos install` finds a disk by too), and held to the serial the
   kernel shows of it: a disk whose shown serial is another is refused
   (`atomos_installer::serial`), as `atomos install --yes` refuses it.
   That serial is one string wherever it is shown -- in the machine's
   hardware record, in Setup's description of a disk and in the settings
   -- read by one reader and spelled as udev spells it
   (`atomos_hardware::serial`); a disk with no serial is named by the
   kernel's name alone, which no settings file names a disk by.
   A disk not there yet is asked for again each time the kernel or udev
   reports a block device (`/dev` and `/dev/disk/by-id`, watched as files
   are), up to 60 seconds, said before the wait; meanwhile Setup's own entry is the
   firmware's next start (`LoaderEntryOneShot`), given up once every disk
   was found, so a machine started again while it waits comes back into
   Setup;
5. the hardware hold (decision 0099), on this very machine where every
   disk is fixed in it (one anybody can take out is another machine's,
   whose hardware is not judged here), to what the image declares it
   asks closed over the UKI it started by the one rule the build records
   the requirements by (`atomos_hardware::asked::Asked::needs`), raised to
   the floor the image carries (`/etc/atomos/hardware-floor`, which every
   image carries): below the image's minimum it refuses, below its
   recommended level or at a held finding of the hardware's rules -- judged
   for the image that runs, which Setup's is -- it refuses unless the
   configuration acknowledges it (decision 0154), and it refuses an
   acknowledgement this machine is known not to raise, as `atomos install`
   does, by the one hold (`atomos_hardware::judged::held`; decision 0099 as
   amended 2026-12-24). What a level or a rule needed and could not judge
   is said once, neutrally -- `not judged, neither met nor short: ...`, as
   `atomos doctor` says it -- and a fact that could not be read is warned
   of; neither refuses;
6. every disk held to what it must hold before any is written -- exactly as
   many as each pool declares, each large enough, none anybody can take out
   for a pool kept on the machine's own disks, every one admitted to be
   written over whole as soon as it is found (`atomos_installer::admission`):
   opened for the program alone, so that one in use (the disk Setup started
   from among them) is refused while every disk is still as it was, and
   written through what was admitted -- then each
   written by the one writer, read back, with the machine's fresh ID, its
   settings and the members' list on every ESP;
7. last, a boot entry for each disk, first in the firmware's boot order,
   where every disk is a device fixed in the machine (decision 0102).

Done, the machine starts again -- from the disks it wrote, first in its
boot order -- by `atomos-setup-restart.service`, which runs nothing and
has `SuccessAction=reboot`. It is started by the mark the program leaves
once it installed the machine and wrote its boot entry first
(`/run/atomos-setup/installed`, its directory kept past its run): a path
unit, `atomos-setup-installed.path`, reaches `atomos-setup-installed.target`
as the mark is there, which wants the restart, and the restart starts the
machine again only on that mark, a condition of systemd's, as the
updater's restart does. The path unit is Setup's own target's: Setup holds
none of `basic.target`, so nothing there pulls in `paths.target`. Refused
or failed, the program leaves no mark, and the machine stays in Setup, the
reason on the console.

Never by systemd's word that the program succeeded: systemd 257 may count
the command of a unit with `PrivatePIDs=yes` -- the program's is one --
done while it still runs, about once in 13,000 starts (the earlydone
study, row S2). As a oneshot that did not stay active, the program was then
killed before it wrote anything, and the machine stayed in Setup with no
reason on the screen. So its unit stays active once the program ended
(`RemainAfterExit=yes`): such a word leaves the program running to its end,
which says what it did on the console, and its mark starts the machine
again. A run that
wrote every disk and no boot entry fails too -- the disks another
machine's (a disk anybody can take out is, decision 0099, and gets no
entry of this machine's, decision 0102), the firmware's variables not
there, or the mount table that says so not read: started again, the
firmware would start what it started before. A disk the machine runs from
-- its ESP mounted, its slot held by the kernel's verity -- is refused as
in use before anything is written.

### What does not start in Setup

`sysinit.target` pulls in the local filesystems, and with them every unit
of a pool's; and the SSH host key's opener. None of them has business in
Setup, so each carries `ConditionKernelCommandLine=!systemd.unit=atomos-setup.target`,
which skips it -- no failure -- where the kernel's line ends in Setup's
parameter (the unit module's `outside_setup`):

- each pool's creation, import, room and key units, and the mount of each
  of its datasets: the installed machine creates its pools at its own
  first start (Q-370), and the disks Setup installs are not imported while
  it writes them;
- the SSH host key's opener, whose seal the TPM refuses in Setup, where
  PCR 11 and PCR 12 are not those it is bound to (decision 0260).

## Parameters

None ([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
every image carries atomos Setup (Q-370 as the owner amended it), so every
image carries the target it starts into.

## Prerequisites

[`system-file`](system-file.md) and [`systemd-unit`](systemd-unit.md), which
write the target, the service and what the image declares; and `apt`, which
installs what the install program links beside the C library, in every
image: `libssl3t64` -- OpenSSL, whose generator the machine's ID is drawn
from (decision 0074).

## Declared ports

None.

## Hardening

The target is the hardening: what it does not require does not start in
Setup. The install program's service is the unit module's baseline with
what installing takes granted, each in the unit: root's
(`Root::Install`), with no capability; the machine's disks to read and
write (`DeviceAllow=block-sd rw`, `block-virtblk`, `block-blkext`, `block-mmc`) and the
verified system to read (`DeviceAllow=block-device-mapper r`: the
kernel numbers `atomos-init`'s device only when it is made); the firmware's
variables the one path it writes (`ReadWritePaths=/sys/firmware/efi/efivars`);
what it cannot start without, read only (`ReadOnlyPaths=`): the ESP, what
the image declares, and the certificates it admits the UKI by
(`/usr/lib/atomos/secure-boot-db.pem`, roadmap M8.51) -- an image without
one has its unit refused by systemd, saying which, before the program
runs; a directory of `/run` its own (`RuntimeDirectory=atomos-setup`, mode 0700),
where the writer lays each disk out before it writes it; the machine's own
network namespace, whose interfaces the hardware hold counts the ports by,
as the updater's unit that records the hardware does, and no socket of any
family (`RestrictAddressFamilies=none`) -- a disk is waited for in udev's
database, never on its netlink group, which root may not open (§12b); what it says on the console as well as in the journal
(`StandardOutput=journal+console`), as the person at the machine reads it
there; two hours at most.

## Tests

| Test | Level | What it proves |
| --- | --- | --- |
| `setup::tests::the_target_is_atomos_init_s_and_holds_the_system_s_initialisation_and_nothing_more` | L1 | The name is the one `atomos-init` lets the kernel's line end in, and the target requires `sysinit.target` alone, isolatable, nothing of `basic.target` or `multi-user.target` |
| `setup_writes_its_goldens` (`tests/golden.rs`), and the gateway's case | L2 | What a build writes, byte for byte |
| `setup::tests::systemd_verifies_every_line_of_the_target` | Oracle | `systemd-analyze verify` reads every line |
| `systemd::targets::tests::*` | L1 | The unit module's writer: the directives, and every refusal (a name that is not a target's, a target that requires nothing, a unit that is not a unit's name, a line that is two) |
| `setup::tests::a_unit_is_kept_out_of_setup_by_the_parameter_atomos_init_admits` | L1 | The condition is the parameter `atomos-init` admits, and the firmware's variables are where it mounts them |
| `setup::tests::a_member_is_named_as_the_claim_of_its_partition_finds_it` | L1 | A pool's member is one name in the image crate, `atomos-pools` and the configuration |
| `tests/setup.rs` | L2 | What an image declares is its configuration's machine and pools, as the build writes the file; the install program's service in every image, wanted by the target; every unit of a pool's and every mount of its datasets kept out of Setup |
| `atomos_installer::*` and `atomos-setup`'s own | L1 | The library's steps and the program's reading of what the machine started; property and fuzz (`read_installation`) of what it reads |
| `installed_by_setup::atomos_setup_installs_the_image_it_started_onto_the_disk_its_settings_name` | QEMU | The medium `atomos installer write` wrote of the machine's build and settings starts Setup by the machine's entry; Setup installs onto the blank disk its settings name, reaches nothing past the system's initialisation, writes a boot entry first, and the disk it wrote starts alone, the version built, every claim holding -- among them `updates:slot` (its `IMAGE_VERSION` the started UKI's) and `identity:image_id` (the machine it is) |
| `installed_by_setup::atomos_setup_refuses_the_disk_it_started_from_before_anything_is_written` | QEMU | The breaker: settings that name the disk Setup runs from are refused as in use, the disk's table as it was |
| `installed_by_setup::a_medium_left_in_a_machine_starts_nothing_until_a_machine_is_chosen` | QEMU | The medium started with nothing chosen: its menu shows every machine and no countdown, and the disk its settings name stays blank |

## Pitfalls

- **Setup installs onto the disks its settings name, and nothing asks
  first once a machine is chosen**: the medium's menu waits for the choice
  and starts nothing by itself (`timeout menu-force`, decision 0133 as
  amended 2026-12-27), the choice the consent; once chosen, the settings
  are the operator's word -- the disk Setup runs from is refused, every
  other is written. Saying what each disk holds first, and refusing one
  that holds another machine's installation, is roadmap M8.50.
- **The writer lays each disk out in memory first**: the program's
  directory of `/run`, on a tmpfs of a fifth of the RAM, holds a disk's
  image before it is written, and the system is held whole in memory. A
  system larger than the memory free (every memory node's `MemFree` in
  `/sys/devices/system/node`, as the service's `ProcSubset=pid` hides
  `/proc/meminfo`) is refused in words before it is read -- one within
  the kernel's reserve and its verity partition (under a sixtieth of it)
  of that may still not fit -- and a disk's image larger than the room
  left there
  before a byte is written; roadmap M8.44 writes the extents straight onto
  the device and is built before any real use of Setup.
- **A start of Setup counts against a version on trial**: both profiles are
  entries of one counted file, so Setup started from the menu while an
  update is on trial takes one of its tries, and gives none back until
  roadmap M8.32 ([decision 0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md#consequences)).
- **systemd-boot 257 names a counted file's Setup entry as the system's**:
  while a version is on trial its Setup entry is `atomos_<version>.efi`,
  without `@setup`, so `LoaderEntryOneShot` reaches Setup by that name only
  once the version is blessed. Setup's `.osrel` carries no sort key, so a
  system is still the entry started by default ([the UKI](../output/uki.md#two-profiles-the-system-and-atomos-setup)).

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

## See also

- [The UKI's two profiles](../output/uki.md#two-profiles-the-system-and-atomos-setup)
- [atomos-init](../boot/atomos-init.md) -- the one parameter it admits
