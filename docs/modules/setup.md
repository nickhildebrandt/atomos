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
very sequence `atomos install` runs. **The choice of a machine in the
medium's menu is the consent onto blank disks** -- the menu waits for one
and starts nothing by itself (`timeout menu-force`, decision 0133 as
amended 2026-12-27 and 2026-12-30) -- and, once chosen, Setup says before
anything is written each disk it writes over and what it holds, and erases
a disk that holds anything only once its word is typed out at the console:
on an installed machine the update that keeps its data comes first (step 7
below, roadmap M8.50 as amended 2026-12-29 and 2026-12-30). It is started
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
Setup entry, `atomos_<version>-setup.conf` (roadmap M8.32), keeps them where an installation puts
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
   machine's ID, the machine its settings there name and each UKI there
   held to the signers of the image that runs (roadmap M8.51);
7. the consent's second half (roadmap M8.50 as amended 2026-12-29 and
   2026-12-30, realuse-r4-1; the installation's `FrontEnd::confirmed`, which every
   front end has to say): what the disks hold decided once for all of
   them (`atomos_installer::erasure::Found`) and each disk said on the
   console by the one description of a disk -- its maker and model, its
   size and its serial, as the machine's hardware record reads them
   (`atomos_installer::device::said`) -- and what it holds: `which holds
   no partition table`, `which holds partitions` (any other system's; what
   they are is the storage dialogue's, 05-setupfindings), `which holds the
   atomos installation of box (version 20261229t1000z; the pool data,
   23.7 GiB)` -- the versions by the signed `.osrel` of each UKI on its
   ESP that the running image's signers admit, never by a file's name
   (roadmap M8.51), each pool member by ZFS's own labels at their four
   places (`atomos_pools_model::content`), by its label's pool name and
   the member's size. A pool's datasets lie in the pool's own objects,
   which only ZFS reads once the pool is imported, and Setup imports
   nothing; the datasets and their used space are the storage dialogue's
   (06-setupdialogue). Blank disks are installed as they are, and nobody
   is asked. A disk holds this machine's installation only where all of
   it is found there (`Found::Installed`): its partition table's own GUID
   the one atomos draws for the chosen machine and the disk's serial
   (`atomos_installer::layout::disk_guid`); an atomos machine's ID on its
   ESP, the machine's record; the chosen machine named by the settings
   there, where they name one; at least one UKI on that ESP admitted by
   the running image's signers -- signed by the project's db key, whose
   certificate every image carries in `/usr/lib/atomos/secure-boot-db.pem`
   (roadmap M8.51), so that the project's identity is on the disk in
   those signed UKIs; and a pool member whose ZFS labels read as atomos
   leaves them -- a pool, none made yet, or a creation cut short.
   There Setup says it found the machine installed and offers first the
   update that keeps its data (Q-471); it does not make that update yet,
   so it says to take the medium out to keep the data -- `atomos publish`
   brings the version where the machine runs a receiver of versions, which
   a machine Setup installs today does not -- and goes no further unless
   the second choice, installing anew, is confirmed. Anything else a disk
   holds is recognised (`Found::Recognised`), another machine's
   installation and one of this machine's that lacks any of those marks
   among it. Any disk that holds anything is erased only once
   its word is typed out at the console, one question per word
   (`Erasure::questions`): the machine's own name on its own installation,
   the name of the machine found on another's -- never the one installed,
   which a habit would type (the coordinator's ruling of 2026-12-29
   evening) -- and the disk's serial where it names no machine that can
   be typed. Whatever was typed before the question appeared, waiting in
   the console's buffer, is thrown away before it is asked, so that no key
   pressed earlier answers it. The question is said as an ended line, on
   the console and in the journal at once
   (`atomos_tui::confirm_beside_a_log`), and says what Setup waits for and
   until when -- a time of day in UTC by the machine's clock, and that it
   is 30 minutes; the answer is read from the console the unit is granted
   (`StandardInput=tty`, `TTYPath=/dev/console`,
   `DeviceAllow=/dev/console rw`; the program manifest's
   `standard_input: Console`). Another word, Enter alone, or no console to
   ask on, and nothing is written
   ([`erasure-unconfirmed`](../warnings/erasure-unconfirmed.md)); nobody
   answering, the question ends unanswered after its 30 minutes and says
   so, nothing written. An unattended Setup that finds something on a
   disk says at once what it waits for and until when. The wait does
   not shorten the write: the unit's limit is two hours for writing, the
   30 minutes the question may wait and the minute the disks are waited
   for (`RuntimeMaxSec=151min`), so that the write has its whole two
   hours whenever the answer comes;
8. each disk written by the one writer, read back, with the machine's
   fresh ID, its settings and the members' list on every ESP;
9. last, a boot entry for each disk, first in the firmware's boot order,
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
none of `basic.target`, so nothing there pulls in `paths.target`. The mark
is the program's last act, after its summary: the restart waits for the
mark, not for the program's end, and a stop that reaches the program
between the two is said as one after every disk was installed and read
back. Refused or failed, the program leaves no mark, and the machine stays
in Setup, the reason on the console and, as Setup's last line, the way
out: `Nothing more happens here: hold the power button until the machine
turns off.` -- nothing in Setup answers the power button (no logind runs
there; decision 0260: no login on a console), so the firmware's own
power-off, which every machine's held power button takes, is the one step
left.

Never by systemd's word that the program succeeded: systemd 257 may count
the command of a unit with `PrivatePIDs=yes` -- the program's is one --
done while it still runs, about once in 13,000 starts (the earlydone
study, row S2). A unit that did not stay active was then stopped, and the
program killed before it wrote anything, with no reason on the screen. So
the program's unit is started as the program runs (`Type=exec`), which
leaves systemd nothing to say after the program's own last line, and stays
active once the program ended (`RemainAfterExit=yes`): such a word leaves
the program running to its end, which says what it did on the console,
and its mark starts the machine again. A run that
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

**Stopped -- a halt, a restart, the unit's limit of two hours and 31
minutes -- Setup ends at once, as a power cut would** (roadmap M8.50; the setupconsent review,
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
the table written for this machine and this serial, which reads as this
machine installed only where every mark step 7 names is there and
otherwise as recognised, erased once the name of the machine its ESP
names, or where none can be read its serial, is typed out; to any other
machine chosen it is another machine's. A disk the power cut tore within that table reads as partitions, erased once its
serial is typed out.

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
parameter (the unit module's `outside_setup`). A unit skipped so still pulls
in what it requires, wants or is bound to, which starts unless it is
skipped itself (systemd.unit(5), Conditions), so every unit pulled into
Setup's start by skipped units alone carries the condition of its own as
well. Kept out so are:

- each pool's creation, import, room and key units, and the mount of each
  of its datasets: the installed machine creates its pools at its own
  first start (Q-370), and the disks Setup installs are not imported while
  it writes them;
- the SSH host key's opener, whose seal the TPM refuses in Setup, where
  PCR 11 and PCR 12 are not those it is bound to (decision 0260);
- the early unit, `atomos-early-unlock.service`, which an encrypted first
  pool's early key's unit requires and which, where the TPM opens the
  vault, opens its seal before any pool is read: it would find no seal it
  opens in Setup and halt Setup's start (decision 0152 §7's halt);
- the vault's units -- the keyring's, the vault's gate, the device vault's
  two and the serial line's password agent's watch -- which an encrypted
  pool's units pull in (its key's unit requires the vault's gate, which
  wants the keyring; the early unit is bound to the keyring): Setup runs
  no keyring and no vault (decision 0260 point 4), and the gate would fail
  there, no seal opening in Setup, and every unit that requires it with
  it;
- the barrier before the pools, `atomos-pcrphase-pools.service`, which
  ends the moment the seal opens in before any pool is read (roadmap
  M4.60): Setup reads no pool.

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

**What each of its programs may do** is written from the program's
manifest, as its unit is, and laid beside the unit at
`/usr/share/doc/atomos/rights/<program>.md` ([decision
0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)):
[`atomos-setup`](../rights/atomos-setup.md),
[`atomos-setup-restart`](../rights/atomos-setup-restart.md).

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
database, never on its netlink group, which root may not open (§12b); the
kernel's command line -- whether it was started with `mitigations=off`,
which decides a processor's flaw the kernel says --, handed to it by
systemd, read from `/proc/cmdline` as it starts the unit
(`LoadCredential=kernel-command-line:/proc/cmdline`), since its
`ProcSubset=pid` hides it; what it says on the console as well as in the journal
(`StandardOutput=journal+console`), as the person at the machine reads it
there; two hours for writing, plus the 30 minutes its question may wait
and the minute its disks are waited for (`RuntimeMaxSec=151min`), so
that an answer given late never shortens the write, and whose end is a
stop like any other; stopped by `SIGTERM` in its own PID namespace, which the program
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
| `tests/setup.rs` | L2 | What an image declares is its configuration's machine and pools, as the build writes the file; the install program's service in every image, wanted by the target, started as its program runs (`Type=exec`, `RuntimeMaxSec=151min`), active still once it ended (`RemainAfterExit=yes`), and stopped by `SIGTERM`, said (`X-AtomosStopAnswered=`); every unit Setup's start pulls in through units kept out of it alone kept out itself -- of two pools, an encrypted first pool on the TPM's and the passphrase's way, and every example machine, each image's units walked as systemd pulls them in -- the pool's and the vault's among them; and the walk's breaker, each kind of pull |
| `atomos_installer::*` and `atomos-setup`'s own | L1 | The library's steps and the program's reading of what the machine started; property and fuzz (`read_installation`, `read_disk_holding`) of what it reads |
| `installed_by_setup::atomos_setup_installs_the_image_it_started_onto_the_disk_its_settings_name` | QEMU | The medium `atomos installer write` wrote of the machine's build and settings starts Setup by the machine's entry; Setup installs onto the blank disk its settings name, reaches nothing past the system's initialisation, writes a boot entry first, and the disk it wrote starts alone, the version built, every claim holding -- among them `updates:slot` (its `IMAGE_VERSION` the started UKI's) and `identity:image_id` (the machine it is) |
| `installed_by_setup::atomos_setup_refuses_the_disk_it_started_from_before_anything_is_written` | QEMU | The breaker: settings that name the disk Setup runs from are refused as in use, the disk's table as it was, and once systemd took the failure nothing of Setup's after the way out -- neither a line of the program's nor a status line of systemd's naming its unit |
| `early_sealed::an_encrypted_first_pool_its_tpm_opens_starts_nothing_of_its_pool_or_vault_in_setup` | QEMU | The image of an encrypted first pool its TPM opens, a test image of the daemon alone on its disk laid out as `atomos test` lays it, started into its own `@setup` entry: Setup's target reached and none past the system's initialisation, every unit of the pool's and the vault's skipped by its condition -- the early unit, the keyring and the vault's gate by Setup's own --, none failed, none whose dependency failed, no halt, read once the start has ended whole; Setup's program says the installers' refusal (`unbuilt-tpm-staging`). Without the early unit's condition the same start halts (setupearlyunit's breaker) |
| `installed_by_setup::a_medium_left_in_a_machine_starts_nothing_until_a_machine_is_chosen` | QEMU | The medium started with nothing chosen: its menu shows every machine and no countdown, and the disk its settings name stays blank |
| `installed_by_setup::atomos_setup_refuses_a_serial_no_disk_has_naming_its_line_and_the_disk_attached` | QEMU | Roadmap M8.64: the medium chosen for `box`, whose settings name TEST-DISK-1, beside a blank disk of the serial TEST-DISK-2 refuses once its wait has passed, saying where the settings name the serial (`/efi/EFI/atomos/box/settings.yml:13:13`) and the disk attached (`sda: QEMU HARDDISK, 24.0 GiB, serial TEST-DISK-2`), the disk read back blank and the way out last; `atomos_installer::attached`'s unit tests hold the sentence over none, one and two free disks, a disk named for another serial, one in use and one not opened; the kernel's own answer to the admission's exclusive open is held by testkit's `admission::atomos_install_says_a_disk_under_a_mounted_btrfs_over_luks_in_use_beside_the_free_one` (a disk whose partition holds a LUKS2 volume with a mounted btrfs, which no mount names, said in use; released, free) and atomos-cli's `pools::a_disk_of_a_pool_imported_is_said_in_use_by_the_refusal_of_a_serial_no_disk_has` (on the pooled machine, a disk of a ZFS pool imported there said in use, the scratch disk beside it free) |
| `installed_by_setup::atomos_setup_asks_before_it_erases_another_s_disk_and_writes_nothing_unconfirmed` | QEMU | Roadmap M8.50 as amended 2026-12-29: the medium chosen for `box` beside a disk holding `other`'s installation, and beside one of a DOS table, names the disk (`sda: QEMU HARDDISK, 24.0 GiB, serial TEST-DISK-1`) and what it holds and asks for the name found on it, `other`, or its serial, `TEST-DISK-1`; `box` typed by habit, or Enter alone, writes nothing (`erasure-unconfirmed`), nothing of Setup's after the way out, the whole disk's digest as it was |
| `installed_by_setup::atomos_setup_erases_the_chosen_machine_s_own_disk_once_its_name_is_typed_out` | QEMU | A disk holding `box`'s own installation is said as `box` installed, the update that keeps its data offered first; `box` typed on the keyboard installs it anew, saying what it erased: a machine's ID drawn anew, the operator's settings on its ESP -- the breaker of the next row |
| `installed_by_setup::atomos_setup_keeps_an_installed_machine_s_data_on_enter` | QEMU | Realuse-r4-1: Setup installs `box`; started from its disk, `box` keeps a file in its home dataset (an operator's test, `cp`); the medium started again, Enter pressed: Setup says `box`, its version and its pool, offers the update first and writes nothing -- the whole disk's digest as it was -- and `box` started from its disk again reads its file of the same digest |
| `installed_by_setup::the_keep_scenario_s_oracles_turn_red_once_the_name_is_typed` | QEMU | The breaker of the keep test (the independent review, finding 6): the same scenario with `box` typed at the question turns both of its oracles red -- the whole disk's digest changes, and `box` started from its disk no longer finds its file |
| `atomos_installer::erasure::tests::every_disk_that_holds_anything_is_said_and_erased_only_by_each_word_typed`, `atomos_installer::contents::tests::this_machine_s_installation_is_every_part_of_it_read_never_its_table_alone`, `atomos-setup`'s `a_question_says_how_long_it_waits_and_until_when_and_unanswered_writes_nothing`, `atomos-tui`'s `a_confirmation_beside_a_log_waits_its_time_and_takes_nothing_typed_before_it`, `atomos-cli`'s `atomos_install_asks_the_one_erasure_s_questions_and_its_old_question_is_gone`, `atomos-modules`' `setup_s_limit_is_its_writing_s_two_hours_after_its_longest_waits` and `a_service_that_reads_the_console_and_is_handed_a_socket_is_refused` | L1 | The independent review's findings: this machine installed only where every part of it is read; one confirmation for Setup and `atomos install`; the question bounded at 30 minutes, type-ahead thrown away, the write keeping its two hours; the console never beside a socket |
| `atomos-setup`'s `nothing_a_disk_holds_is_written_over_until_its_word_is_typed_out`, `a_machine_installed_already_is_offered_the_update_that_keeps_its_data_first`, `anything_else_a_disk_holds_is_named_and_erased_only_by_the_name_found_or_its_serial`, `what_stops_setup_is_said_with_the_way_out_last`, `setup_writes_over_what_a_disk_holds_exactly_where_each_disk_s_word_was_typed`; `atomos_installer::erasure::tests::*` | L1, property | The case decided once over a disk image (its ESP read back unchanged until the word is typed), the update offered first, each disk's word -- the name found, the serial where none -- and the words said; for any disk the installer's own writer laid out, the case it was laid out for |
| `atomos_installer::contents::tests::*` | L1, property | What a disk holds, read over tables laid out as files -- none, DOS, another system's, atomos of a machine its ESP names, by settings of another form too, of none, a member alone, damaged, an ESP past the disk's end, in 512- and 4096-byte sectors, through whole blocks as a device is -- and for any disk laid out, read back as laid |
| `atomos-setup`'s `a_stop_before_the_first_write_says_nothing_was_written_and_one_after_how_far_it_came`, `a_disk_a_stop_cut_short_is_not_taken_as_installed_and_its_next_start_asks_to_erase_it` | L1 | Stopped before its first write, Setup says nothing was written, and while it waited that its next start is Setup's; stopped from the first write on, which disks it wrote over and that the machine is not taken as installed; a disk written past its table and into its ESP is this machine's own, another machine's to any other, no installed mark, and installed again whole by the next start once its name is typed out |
| `atomos_installer::installation::stop`'s tests, and `a_stop_ends_the_installation_at_once_and_says_how_far_it_came` (`tests/stop.rs`, its own program on its one thread, run again as a child) | L1 | `SIGTERM` sent to the process ends it at once from the stop's own thread while the main thread waits, with status 1 and what the front end said last as its last line; a descriptor that reads no stop is said and ends nothing |
| `systemd_runs::a_stop_reaches_the_first_process_of_a_pid_namespace_by_the_signal_it_takes` (atomos-modules) | L1 | Root's install case, the first of its own PID namespace, is stopped by `SIGTERM` and says why (`X-AtomosStopAnswered=`), never `KillSignal=SIGKILL` |
| `atomos_installer::installation::tests::a_front_end_is_refused_by_the_compiler_only_for_saying_nothing_of_how_it_confirms` | L1 | `FrontEnd::confirmed` has no default: the documentation's `compile_fail` front end and its compiling twin differ by that method alone |
| `desktop::atomos_setup_s_lines_are_drawn_on_the_screen_of_a_machine_a_session_draws_on` (`tests/desktop.rs`) | L2 | On a desktop image Setup's unit wants and is ordered after `atomos-consoles.service`; not on a machine without a session; the breaker takes the drop-in away |
| `installed_by_setup::a_desktop_machine_started_into_setup_draws_setup_s_lines_on_its_screen` | QEMU | The medium of a desktop machine, started as a person starts it on QEMU's standard VGA at 4 GiB: the consoles' lines drawn on the screen once Setup runs, the blank disk left blank (the case that installs a desktop waits for 05-setupstream) |

## Pitfalls

- **Setup installs onto the disks its settings name, and asks only
  before it erases what a disk holds** (roadmap M8.50 as amended
  2026-12-29 and 2026-12-30, realuse-r4-1): the medium's menu waits for
  the choice and starts nothing by itself (`timeout menu-force`, decision
  0133 as amended 2026-12-27 and 2026-12-30); once chosen, the settings
  are the operator's word -- the
  disk Setup runs from is refused, a blank disk -- no table, no format's
  signature where it keeps one (`atomos_pools_model::signatures`, the one
  table of them), its first and last mebibyte noughts: a positive finding,
  `Holds::Nothing` -- is written, named first,
  and nobody is asked. A disk that holds anything is erased only by its
  word typed out at the console: the machine's own name on its own
  installation, after the update that keeps its data is offered first;
  the name found on another machine's, never the one installed, which a
  habit would type; the disk's serial where it names no machine. With
  nobody at the console, nothing is written: the question waits 30
  minutes, said with the time it ends, and ends unanswered; a bundle that
  names a disk to erase is 05-setupbundle's. That a disk holds this
  machine's installation is read from all its marks together -- its
  table's GUID, the machine's ID on its ESP, a UKI there the running
  image's signers admit, a pool member's labels, and the settings there
  where they name a machine -- never from its settings' name alone: a
  class's device's names none, and settings may be damaged or gone. Any
  mark missing, the disk is recognised and asked for as another's is; the
  machine found on another's is the name its ESP's settings give, where it
  can be typed. `atomos install` asks the same questions through the same
  code (`atomos_installer::erasure`), its own question of the installed
  machine's name gone. Before 2026-12-29 another machine's installation
  was refused outright and the machine's own installed again unasked: the
  coordinator's ruling 3 of realuse-r4-1 put every disk that holds
  anything under one question.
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
- **Once no version has a try left, Setup is systemd-boot's default**:
  Setup's entry counts nothing, and systemd-boot sorts every entry with no
  try left after every other, so a person who starts such a machine again
  reaches the newest version's Setup
  ([decision 0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md#amendment-2026-12-28-setup-reached-by-an-entry-of-its-own)).
  Setup's start takes no try of a version on trial, and
  `LoaderEntryOneShot` names Setup's entry whatever the system's counts.

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

## See also

- [The UKI's two profiles](../output/uki.md#two-profiles-the-system-and-atomos-setup)
- [atomos-init](../boot/atomos-init.md) -- the one parameter it admits
