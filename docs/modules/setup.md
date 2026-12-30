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
image carries (roadmap M8.29). It installs the image the machine started
onto the disks the settings on its ESP name, by the installer's two entry
points (`atomos_installer::installation::admitted`, then `installed`), the
very sequence `atomos install` runs. **The consent is the choice of a
machine in the medium's menu** -- the menu waits for one and starts
nothing by itself (`timeout menu-force`, decision 0133 as amended
2026-12-27) -- and, once chosen, Setup says before anything is written
each disk it writes over and what it holds, and refuses one that holds
another machine's installation (step 7 below, roadmap M8.50). It is started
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
   what it holds read through what was admitted
   (`atomos_installer::contents`): its partition table by the one reader of
   tables -- its own GUID among it -- and, where its ESP holds an atomos
   machine's ID, the machine its settings there name;
7. the consent's second half (roadmap M8.50, the installation's
   `FrontEnd::confirmed`, which every front end has to say): each disk
   written over said on the console by the one description of a disk --
   its maker and model, its size and its serial, as the machine's
   hardware record reads them (`atomos_installer::device::said`) --
   and what it holds: `which holds no partition table`, `which holds
   partitions` (any other system's; what they are is the storage
   dialogue's, 05-setupfindings), `which holds the atomos installation of
   box`. A disk that holds the atomos installation of another machine than
   the one chosen -- its partition table's own GUID none atomos draws for
   the chosen machine and the disk's serial
   (`atomos_installer::layout::disk_guid`), whatever its settings name, a
   name or none -- is refused before any disk is said to be written over,
   naming what it holds, nothing written
   ([`disk-of-another-machine`](../warnings/disk-of-another-machine.md));
   the chosen machine's own disk, whose table bears that GUID, is installed
   again;
8. each disk written by the one writer, read back, with the machine's
   fresh ID, its settings and the members' list on every ESP;
9. last, a boot entry for each disk, first in the firmware's boot order,
   where every disk is a device fixed in the machine (decision 0102).

Done, the machine starts again -- from the disks it wrote, first in its
boot order -- by `atomos-setup-restart.service`, the install program's
`OnSuccess=`, which runs nothing and has `SuccessAction=reboot`: systemd
starts it only where the program succeeded, and it starts the machine
again only on the mark the program leaves once it installed the machine
and wrote its boot entry first (`/run/atomos-setup/installed`, its
directory kept past its run), as the updater's restart does. Refused or
failed, the machine stays in Setup, the reason on the console and, as
Setup's last line, the way out: `Nothing more happens here: hold the
power button until the machine turns off.` -- nothing in Setup answers the
power button (no logind runs there; decision 0260: no login on a console),
so the firmware's own power-off, which every machine's held power button
takes, is the one step left. A run that
wrote every disk and no boot entry fails too -- the disks another
machine's (a disk anybody can take out is, decision 0099, and gets no
entry of this machine's, decision 0102), the firmware's variables not
there, or the mount table that says so not read: started again, the
firmware would start what it started before. A disk the machine runs from
-- its ESP mounted, its slot held by the kernel's verity -- is refused as
in use before anything is written. Nothing of Setup's follows the way out
on the console: the unit is started as its program runs (`Type=exec`), so
systemd says nothing of it after the program's own last line -- no
`[FAILED]`, which a unit whose start lasted as long as its program said as
it ended. Another unit of Setup's target still starting -- a network's
protection, `atomos-ingress@<interface>.service` -- may say its own status
line after it, where Setup refused within the moments of its start.

**Stopped -- a halt, a restart, the unit's two hours' limit -- Setup ends
at once, as a power cut would** (roadmap M8.50; the setupconsent review,
finding 2). The stop is `SIGTERM`, which the program blocks first of all
and waits for on its main thread, by a signal descriptor of its own
(atomos-event-loop's `Signals`), while the installation runs on a thread
of its own (`atomos_installer::installation::stop`): its unit runs it as
the first process of a PID namespace of its own, which no signal reaches
that it has no handler for, so its case of root's answers its stop
(`Root::answers_its_stop`, said in the unit as `X-AtomosStopAnswered=` for
the build's audit), and the unit is stopped by `SIGTERM`, never by
`SIGKILL`. It never waits for the end of a long write and tidies nothing.
Before it ends it says how far it came: before its first write, that no
disk has been written -- and, while it waited for a disk, that the
machine's next start is Setup again; from its first write on, which disks
it was writing over, the writer's lines before saying how far each came,
and that the machine is not taken as installed -- neither the mark the
restart starts on nor a boot entry is written, as both come last. Its next
start treats a disk half written by the rule it has for every disk: it is
read by the partition table at its front (step 6), which the writer writes
first, front to back -- so the disk is as Setup found it before, or holds
the table written for this machine and this serial, this machine's own,
written again, and another machine's to any other. A disk the power cut
tore within that table reads as partitions, never as another machine's.

### On a machine with a screen

Setup's kernel line is the image's with its target after it (decision
0260), so a machine whose session draws on its screen starts Setup with
`fbcon=map:9` too: no console on the screen. The desktop module lays the
drop-in it lays over emergency and rescue mode over `atomos-setup.service`
as well -- `Wants=` and `After=atomos-consoles.service`, which runs
`atomos-init consoles-onto-the-screen` -- so that the consoles are on the
screen before Setup's first line, and every line after it is read there
([decision 0269](../decisions/0269-the-start-flow-a-compositor-per-session-joined-by-one-handover-frame.md)
point 3 as amended 2026-12-28). A machine with no session on a screen keeps
its consoles there throughout.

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
there; two hours at most (`RuntimeMaxSec=2h`), whose end is a stop like
any other; stopped by `SIGTERM` in its own PID namespace, which the program
answers by ending at once (`X-AtomosStopAnswered=`).

## Tests

| Test | Level | What it proves |
| --- | --- | --- |
| `setup::tests::the_target_is_atomos_init_s_and_holds_the_system_s_initialisation_and_nothing_more` | L1 | The name is the one `atomos-init` lets the kernel's line end in, and the target requires `sysinit.target` alone, isolatable, nothing of `basic.target` or `multi-user.target` |
| `setup_writes_its_goldens` (`tests/golden.rs`), and the gateway's case | L2 | What a build writes, byte for byte |
| `setup::tests::systemd_verifies_every_line_of_the_target` | Oracle | `systemd-analyze verify` reads every line |
| `systemd::targets::tests::*` | L1 | The unit module's writer: the directives, and every refusal (a name that is not a target's, a target that requires nothing, a unit that is not a unit's name, a line that is two) |
| `setup::tests::a_unit_is_kept_out_of_setup_by_the_parameter_atomos_init_admits` | L1 | The condition is the parameter `atomos-init` admits, and the firmware's variables are where it mounts them |
| `setup::tests::a_member_is_named_as_the_claim_of_its_partition_finds_it` | L1 | A pool's member is one name in the image crate, `atomos-pools` and the configuration |
| `tests/setup.rs` | L2 | What an image declares is its configuration's machine and pools, as the build writes the file; the install program's service in every image, wanted by the target, started as its program runs (`Type=exec`, `RuntimeMaxSec=2h`) and stopped by `SIGTERM`, said (`X-AtomosStopAnswered=`); every unit of a pool's and every mount of its datasets kept out of Setup |
| `atomos_installer::*` and `atomos-setup`'s own | L1 | The library's steps and the program's reading of what the machine started; property and fuzz (`read_installation`, `read_disk_holding`) of what it reads |
| `installed_by_setup::atomos_setup_installs_the_image_it_started_onto_the_disk_its_settings_name` | QEMU | The medium `atomos installer write` wrote of the machine's build and settings starts Setup by the machine's entry; Setup installs onto the blank disk its settings name, reaches nothing past the system's initialisation, writes a boot entry first, and the disk it wrote starts alone, the version built, every claim holding -- among them `updates:slot` (its `IMAGE_VERSION` the started UKI's) and `identity:image_id` (the machine it is) |
| `installed_by_setup::atomos_setup_refuses_the_disk_it_started_from_before_anything_is_written` | QEMU | The breaker: settings that name the disk Setup runs from are refused as in use, the disk's table as it was, and once systemd took the failure nothing of Setup's after the way out -- neither a line of the program's nor a status line of systemd's naming its unit |
| `installed_by_setup::a_medium_left_in_a_machine_starts_nothing_until_a_machine_is_chosen` | QEMU | The medium started with nothing chosen: its menu shows every machine and no countdown, and the disk its settings name stays blank |
| `installed_by_setup::atomos_setup_refuses_a_disk_installed_for_another_machine_before_anything_is_written` | QEMU | Roadmap M8.50: the medium chosen for `box` beside a disk holding `other`'s installation names the disk (`sda: QEMU HARDDISK, 24.0 GiB, serial TEST-DISK-1`) and what it holds, refuses it with `disk-of-another-machine`, nothing of Setup's after the way out -- neither a line of the program's nor a status line of systemd's naming its unit -- the disk's table and ESP as they were |
| `installed_by_setup::atomos_setup_refuses_a_serial_no_disk_has_naming_its_line_and_the_disk_attached` | QEMU | Roadmap M8.64: the medium chosen for `box`, whose settings name TEST-DISK-1, beside a blank disk of the serial TEST-DISK-2 refuses once its wait has passed, saying where the settings name the serial (`/efi/EFI/atomos/box/settings.yml:13:13`) and the disk attached (`sda: QEMU HARDDISK, 24.0 GiB, serial TEST-DISK-2`), the disk read back blank and the way out last; `atomos_installer::attached`'s unit tests hold the sentence over none, one and two free disks, a disk named for another serial, one in use and one not opened; the kernel's own answer to the admission's exclusive open is held by testkit's `admission::atomos_install_says_a_disk_under_a_mounted_btrfs_over_luks_in_use_beside_the_free_one` (a disk whose partition holds a LUKS2 volume with a mounted btrfs, which no mount names, said in use; released, free) and atomos-cli's `pools::a_disk_of_a_pool_imported_is_said_in_use_by_the_refusal_of_a_serial_no_disk_has` (on the pooled machine, a disk of a ZFS pool imported there said in use, the scratch disk beside it free) |
| `installed_by_setup::atomos_setup_installs_the_chosen_machine_s_own_disk_again` | QEMU | A disk holding `box`'s own installation, named as such, installed again: a machine's ID drawn anew, the operator's settings on its ESP |
| `atomos-setup`'s `a_disk_of_another_machine_s_installation_is_refused_and_the_machine_s_own_installed_again`, `each_disk_is_named_with_what_it_holds_before_one_of_another_machine_is_refused`, `what_stops_setup_is_said_with_the_way_out_last`, `setup_writes_exactly_where_no_disk_is_another_machine_s` | L1, property | The refusal end to end over a disk image (the ESP read back unchanged), its words, the way out last, and for any machine and any disks Setup goes on exactly where none is another machine's |
| `atomos_installer::contents::tests::*` | L1, property | What a disk holds, read over tables laid out as files -- none, DOS, another system's, atomos of a machine its ESP names, by settings of another form too, of none, a member alone, damaged, an ESP past the disk's end, in 512- and 4096-byte sectors, through whole blocks as a device is -- and for any disk laid out, read back as laid |
| `atomos-setup`'s `a_stop_before_the_first_write_says_nothing_was_written_and_one_after_how_far_it_came`, `a_disk_a_stop_cut_short_is_not_taken_as_installed_and_its_next_start_installs_it_again` | L1 | Stopped before its first write, Setup says nothing was written, and while it waited that its next start is Setup's; stopped from the first write on, which disks it wrote over and that the machine is not taken as installed; a disk written past its table and into its ESP is this machine's own, another machine's to any other, no installed mark, and installed again whole by the next start |
| `atomos_installer::installation::stop`'s tests, and `a_stop_ends_the_installation_at_once_and_says_how_far_it_came` (`tests/stop.rs`, its own program on its one thread, run again as a child) | L1 | `SIGTERM` sent to the process ends it at once from the stop's own thread while the main thread waits, with status 1 and what the front end said last as its last line; a descriptor that reads no stop is said and ends nothing |
| `systemd_runs::a_stop_reaches_the_first_process_of_a_pid_namespace_by_the_signal_it_takes` (atomos-modules) | L1 | Root's install case, the first of its own PID namespace, is stopped by `SIGTERM` and says why (`X-AtomosStopAnswered=`), never `KillSignal=SIGKILL` |
| `atomos_installer::installation::tests::a_front_end_is_refused_by_the_compiler_only_for_saying_nothing_of_how_it_confirms` | L1 | `FrontEnd::confirmed` has no default: the documentation's `compile_fail` front end and its compiling twin differ by that method alone |
| `desktop::atomos_setup_s_lines_are_drawn_on_the_screen_of_a_machine_a_session_draws_on` (`tests/desktop.rs`) | L2 | On a desktop image Setup's unit wants and is ordered after `atomos-consoles.service`; not on a machine without a session; the breaker takes the drop-in away |
| `installed_by_setup::a_desktop_machine_started_into_setup_draws_setup_s_lines_on_its_screen` | QEMU | The medium of a desktop machine, started as a person starts it on QEMU's standard VGA at 4 GiB: the consoles' lines drawn on the screen once Setup runs, the blank disk left blank (the case that installs a desktop waits for 05-setupstream) |

## Pitfalls

- **Setup installs onto the disks its settings name, and asks nothing
  once a machine is chosen**: the medium's menu waits for the choice and
  starts nothing by itself (`timeout menu-force`, decision 0133 as amended
  2026-12-27), the choice the consent; once chosen, the settings are the
  operator's word -- the disk Setup runs from is refused, one that holds
  another machine's atomos installation is refused, and every other is
  written, each named with what it holds first. A blank disk, or one that
  holds another system's partitions, is written over: the console names
  it, and nobody is asked. Whose installation a disk holds is its table's
  GUID, never its settings' name: a class's device's names none, and
  settings may be damaged or gone.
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
