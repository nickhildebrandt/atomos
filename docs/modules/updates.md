# updates

## Summary

A machine on a disk holds two slots ([decision
0061](../decisions/0061-the-system-on-partitions-of-its-own.md)): the system
it runs in one, the other empty or holding the version before. This module
writes what puts a newer version into the free slot -- `atomos-update`, for a
machine whose project says where its updates come from ([decision
0067](../decisions/0067-atomos-writes-its-own-updates.md)) -- and what
decides whether a new version stays.

A version is the moment its system was packed, `20261209T0130Z`
([Q-325](../QUESTIONS.md)). What a project publishes for it is what
[`atomos release`](../cli.md) writes, in a directory of the machine's name
under the project's update address:

| File | What it is |
| --- | --- |
| `manifest` | The project, the machine, the version, the root hash, each part's size and SHA-256, and the day it expires -- thirty days after the release -- signed by one of the project's administrators: a list of signatures, each after a line naming its scheme, today `signature ed25519` (OpenSSH's, namespace `atomos-update`) |
| `<version>.root.raw` | the system, the build's `<name>.root.raw` |
| `<version>.root-verity.raw` | its verity partition, the build's `<name>.root-verity.raw` |
| `<version>.efi` | the UKI that starts it, the build's `<name>.efi` |

Once the machine's boot is complete, its **writer** asks its **fetcher** for
the manifest, holds it to an administrator's signature, the project, the
machine, its day, a system other than the one that runs and a version newer
than it, and only then writes: the UKI that would start the free slot taken
away, each part streamed into its partition and held to its SHA-256 as it is
written -- the verity partition last, whose top block `atomos-init` knows
the slot by -- the UKI staged on the ESP, and put in place last as
`EFI/Linux/atomos_<version>+3-0.efi`. Then the machine restarts into it. The
partition table is never written: each slot keeps the name and identifiers
it was laid out with. A failure once writing began clears both partitions'
first and last mebibyte, so that nothing takes the slot for a system, and a
version whose bytes were not the manifest's is noted on the ESP and not
fetched again.

systemd-boot starts the newest version, a try counted off its name at each
start. Once the new UKI is in place, the writer renames the running
version's UKI to `atomos_<version>+1.efi`, so that it counts boots too --
one, its fallback boot. systemd-boot 257 ranks an entry that counts no
boots above one that does when both say the same version, and every UKI of
atomos's says Debian's version, because atomos's own version is not in its
`.osrel`, where systemd-boot reads one -- it is on the signed command line
(decision 0078). Without the rename, the version marked good would be
started again in place of the new one. The rename is the write's last
step: a power cut before it leaves the new UKI whole beside the running
one, and the next pass ranks it and starts the machine again, nothing
fetched again. Once the boot is complete with no unit failed,
`systemd-bless-boot` takes the count off and the version stays. A version
whose three tries all end before that is started last, the machine starts
the one before again, and that version is not written again. Where the
version before fails its one boot too -- a fault of the machine's, such as
a TPM that does not answer -- no version keeps a try, and the machine
stays on it, said at the highest priority, rather than start again for
ever ([decision 0067](../decisions/0067-atomos-writes-its-own-updates.md)).

Every machine counts a new version's boots, `installation` and `vm` alike:
every one reads its system from a slot (decision 0063). Only a machine whose
project has an `update` block takes updates.

**Once a version is marked good, there is no going back** (Q-383, [decision
0078](../decisions/0078-the-tpm-anchored-minimum-version.md)). The machine's
TPM keeps the minimum version in an NV counter, which nothing lowers -- not
root, not the index taken away and defined again: it counts days since
2026-01-01, and is raised to the day of the version that runs once
`systemd-bless-boot` marked it good. No byte of a UKI says the version it
is (Q-325), and the name of its file on the ESP is signed by nothing: the
version that runs is the name **proven by the manifest** an administrator
signed for that version, beside the UKI,
`EFI/Linux/atomos_<version>.manifest` -- signed by an administrator the
image lists, for this machine, for that version, naming the root hash the
running system was verified against, as `atomos-init` recorded it from
the UKI's signed command line -- what booted, not a file on the ESP; the
name taken only where it is exactly a version's UKI's. No UKI is laid
without it: the build signs one
for the version it built with your administrator key -- its passphrase
asked before the first step -- and lays it on every disk it writes and
beside its images (`<machine>.update-manifest`); `atomos install` copies
it onto every disk, held to the UKI first, and never signs; the writer
keeps the one it took. A build's is a proof, signed as one
(`atomos-proof 1`), and never taken as an update. An older UKI renamed
newer -- with its own manifest, beside another's, or with none once a
proven version raised the minimum -- is refused at its start; on trial,
the machine falls back. The writer then believes no version to run, and
holds an update to the minimum alone, said at the highest priority: the
update proves itself on its trial, and a lost manifest locks no update
out. Only before any proven version raised the minimum --
a disk an older build laid -- is a name with no manifest held to the
minimum alone, said at the highest priority. The writer refuses a
manifest of an earlier day than the minimum, and one of the same day
older by the minute than the version that runs.

That nothing lowers it cuts both ways: what may open the TPM may also count
it past every release, and nothing brings it back. **A minimum after
tomorrow is not enforced** -- it is ahead of the clock, which no version
marked good ever is: said at the highest priority on every start and every
pass, the raise's unit failed for it, a trial never failed for it -- where
chrony set the clock: by the firmware's, which may have been set back, a
version below the minimum fails its trial -- and a manifest held to the
version that runs alone, as before the minimum was kept. Updates go on; the state ends by itself on the counter's day, or with
another TPM and the machine installed again ([decision 0078, "The residual
risk"](../decisions/0078-the-tpm-anchored-minimum-version.md#consequences)).

### The boot assessment by role

A new version is kept once `boot-complete.target` is reached, and each
check the target requires is a unit the machine's role cannot do without,
made one by the module that runs it where it enables it
([`boot_critical`](systemd-unit.md)):

| Role, as the configuration says it | Checked |
| --- | --- |
| Every machine on a disk | `systemd-boot-check-no-failures.service`: no unit failed |
| Every machine | `chrony.service`, the clock every certificate, signature and update is judged by; `nftables.service`, the firewall (§12) |
| Every machine with a network | `NetworkManager.service` |
| A machine that resolves names itself | `unbound.service` |
| A provider handing out addresses | `kea-dhcp4-server.service` -- skipped, not failed, where its interface is not there |
| `ssh:` configured | `ssh.service`, the administrators' way in |
| `update.from` written | `atomos-update-floor.service`: the TPM's minimum read, and the version that runs not older |

Each is of the device alone -- a daemon started, a counter read -- never the
network, a peer, or a long analysis. Each is ordered before the target by a
drop-in of its own, `10-atomos-boot-check.conf` -- a unit without default
dependencies, `nftables.service`, is not by itself -- which also has it
restart without failing (`RestartMode=direct`), and restart at all, five
seconds apart and three starts a minute, where its package's unit does not
by itself: a fault that passes in seconds costs no trial. Where
the machine takes updates, each starts the fallback where it fails for good
(`20-atomos-check-falls-back.conf`): a version on trial starts again at
once. The target is pulled in only on a
counted start, a new version's first three: on an ordinary start of a
version marked good, a check that fails is a unit failed, the alert, and
never a fallback.

## Parameters

In the project's file, not the machine's -- beside the `administrators` it
lists, whose signatures no page can show, so the block alone:

```text
update:
  from: https://images.example.net/office/
```

| Field | Meaning |
| --- | --- |
| `update.from` | The project's update address: `https://`, a host and a path, nothing a client adds -- no user, query or fragment. Each machine's files are under `<from><machine>/`. Refused for a project with no admitted administrator to sign what is there |

Absent, no machine of the project looks for an update. A project with a
Management Server takes its address as the default once there is one
(M9.2).

## Prerequisites

- The disk's two slots and its ESP, which every build of a machine on a disk
  lays out and `atomos install` writes.
- `atomos-init`, which finds the slot by its verity partition's top block,
  writes the version the machine runs into `/etc/os-release` as
  `IMAGE_VERSION=` from the name of the UKI systemd-boot started, points
  `/run/systemd/volatile-root` at that slot's partition, and mounts the ESP
  at `/efi` ([atomos-init](../boot/atomos-init.md)).
- systemd-boot at the ESP's fallback path, which the build writes beside the
  image as `<name>.loader.efi`, signed as the UKI is.
- For a machine that takes updates: `atomos-update`, which the build puts at
  `/usr/lib/atomos/atomos-update` (`atomos build --update`), linked against
  the image's own libraries; the project's administrators; and a TPM 2.0
  (Q-343), at `/dev/tpmrm0`, where the minimum version is kept.

It installs `systemd-boot` -- `systemd-bless-boot` and the check that holds it
back -- and, for a machine that takes updates, `libssl3t64`,
`ca-certificates` and `tpm2-tools`, through [apt](apt.md), and writes through
[system-file](system-file.md).

## Declared ports

None. The fetcher connects out, to the update address, over HTTPS; nothing
listens on the network.

## Hardening

For every machine on a disk, the one link: `boot-complete.target` requires
`systemd-boot-check-no-failures.service`, so that a version with a failed
unit is never marked good; the modules of the machine's role add theirs
([above](#the-boot-assessment-by-role)). For a machine that takes updates, the module
writes what the program is told, and the build writes the program's units
beside the program itself, as it writes the keyring's: the writer is root,
which the [unit module](systemd-unit.md) offers no service of, on purpose,
and both carry its baseline by what they are written with. Below the header
every system file carries:

| File | What it says |
| --- | --- |
| `/etc/atomos/update` | The project, the machine and the update address, a line each |
| `/etc/atomos/administrators` | The administrators the project admits: name, the days their key is good, the key |
| `/etc/systemd/system/atomos-update.timer` | `atomos-update.service` 15 minutes after the start, then 6 hours after it last ran, spread by up to 30 minutes |
| `/etc/systemd/system/atomos-update.service` | Asks for the clock first -- `chronyc waitsync`, outside the sandbox, five minutes at most, the pass skipped and said where chrony did not set it -- then systemd for both slots' writers, `+/usr/bin/systemctl start --no-block atomos-update-write@a.service atomos-update-write@b.service`, outside its sandbox too: each instance's first condition lets the free slot's alone run. After the boot completed; no network, no device, no capability, and a PID namespace of its own (`PrivatePIDs=yes`), as every unit of root's written for the machine. No `/run` of its own: systemd mounts one for the commands outside the sandbox as well, and `systemctl` and `chronyc` there reached neither systemd nor chrony |
| `/etc/systemd/system/atomos-update-write@.service` | The writer, a template: `atomos-update free %i` as its first condition, which refuses the slot the machine runs from, then `atomos-update newer`, `atomos-update write %i`; the machine started again by the unit its success starts (`OnSuccess=atomos-update-reboot@%i.service`). After the boot completed and the version that runs is marked good (`After=boot-complete.target systemd-bless-boot.service`, the program holding it to that by the UKI's name). No network (`PrivateNetwork=yes`, `IPAddressDeny=any`, Unix sockets alone); no manager -- `/run` empty but the fetcher's directory (`TemporaryFileSystem=/run`, `BindPaths=/run/atomos-update`), so no socket of systemd's, chrony's or the bus's is there to reach -- for its `+` commands either, as systemd applies `TemporaryFileSystem=` to them too, which is why it asks neither; no process of the machine's to signal (`PrivatePIDs=yes`); `DevicePolicy=closed` and no device of its own; nothing writable but `/efi` -- `/dev` read-only (`BindReadOnlyPaths=/dev` -- `ReadOnlyPaths=/dev` is undone by the API filesystems `ProtectKernelTunables=` mounts), where udev's links are; no capability; stopped by `SIGKILL` at once (`KillSignal=SIGKILL`), as PID 1 of its namespace it takes no `SIGTERM`; a day at most (`TimeoutStartSec=1d`) |
| `/etc/systemd/system/atomos-update-write@a.service.d/50-slot.conf`, `@b` | Each slot's instance's devices: its own slot's two partitions (`/dev/disk/atomos/a`, `a-verity`), read and written -- not the other slot's, and not the disk, whose table no update writes |
| `/etc/udev/rules.d/70-atomos-slots.rules` | Links each slot's partitions of the disk the verified root reads by where they lie, as `atomos-update slot-of` names them: `/dev/disk/atomos/a`, `a-verity`, `b`, `b-verity` |
| `/etc/systemd/system/atomos-update-fetch.socket` | Where the writer asks: `/run/atomos-update/fetch`, root's alone, a connection each |
| `/etc/systemd/system/atomos-update-fetch@.service` | The fetcher: `atomos-update fetch`, the connection its input and output, the file handed over in pieces, each its length first, and a piece of none once it came whole. A user of its own (`DynamicUser=yes`), no device (`PrivateDevices=yes`), no capability, the file system read-only; a day at most (`RuntimeMaxSec=1d`) |
| `/etc/systemd/system/atomos-update-fallback.timer` | `atomos-update-fallback.service` fifteen minutes after the vault is open (`OnActiveSec=15min`, `After=atomos-keyring.service`), at once on a machine without one; no default dependencies, so that the boot is not held back for it, and wanted by `multi-user.target` |
| `/etc/systemd/system/atomos-update-reboot@.service` | Starts the machine again, `+/usr/bin/systemctl reboot --no-block`, where `systemctl show -P Result` says the writer of its slot ended in `success` -- the writer's `OnSuccess=`, which systemd starts after a pass a condition skipped as well. No network, no device, no capability, a PID namespace of its own; no `/run` of its own, as every command of its runs outside the sandbox |
| `/etc/systemd/system/atomos-update-fallback.service` | Starts the machine again, `+/usr/bin/systemctl reboot --no-block`, where `atomos-update trial` -- outside the sandbox, its condition -- says the boot is counted, not marked since, and a version's UKI on the ESP keeps a try: a version on trial whose boot did not complete, a try of it counted off. Where no version keeps one, it says so at the highest priority and the machine stays. No network, no device, no capability, a PID namespace of its own; no `/run` of its own, as every command of its runs outside the sandbox |
| `/etc/systemd/system/<check>.d/20-atomos-check-falls-back.conf` | `OnFailure=atomos-update-fallback.service`, under every unit `boot-complete.target` requires: a check failed for good on a version on trial starts it again at once (decision 0078) |
| `/usr/lib/atomos/on-trial.conf` | `FailureAction=reboot`: what `atomos-init` lays over each unit that would halt the machine where it fails, on a boot that is counted |
| `/usr/lib/atomos/rescued-on-trial.conf` | `SuccessAction=reboot`, `FailureAction=reboot` and `RuntimeMaxSec=15min`: what `atomos-init` lays over `emergency.service` and `rescue.service` on a boot that is counted |
| `/etc/systemd/system/atomos-update-floor.service` | The minimum version (decision 0078), before `boot-complete.target`, after the TPM's device (`Wants=`, `After=tpm2.target dev-tpmrm0.device`): each pass asks the TPM which NV indices it holds, and `tpm2-tools` define the counter `0x01a70001` where it has none, count it once where its public area does not say `written`, and read it and its public area into `/run/atomos-update-floor` where it does, and beside it the record of the last version proven `0x01a70002` by its Name, which binds its write policy -- PCR 7 alone, which `tpm2_createpolicy` works out of this start's PCR 7 -- a failed read tried again, never counted, and the record's refusal kept apart from the counter's. The unit never makes the record: only the raise writes it, with a version's day, so a record of no version is no record, whatever made it so (decision 0094). A TPM that does not answer or refuses is tried for a minute, then the step and what `tpm2-tools` said are recorded there. Then, outside the sandbox (`+`), whose `ProtectClock=` and read-only `/run` keep `chronyc` from asking: whether chrony set the clock, a second at most left to correct -- `chronyc waitsync`, every five seconds for two minutes at most -- left as the mark `synchronised` there or not, never failing the unit. `atomos-update floor held` names the cause -- not reached, an owner authorization set by another system, NV memory full, busy -- or checks the counter's Name and that the version that runs -- the one the manifest beside its UKI proves, naming the root hash `atomos-init` recorded, or, where none is there and the minimum is not anchored, its name, said -- is of its day or later; a minimum after tomorrow by a clock chrony set is said and passed, the version held to the last proven and marked good in its place, as the TPM records it -- with no record, none at its handle, none written or written as none, closed but for a manifest still taken: an update to its last day, or the proof of a build on the day it was signed, as a machine installed that day starts -- and a version below the minimum with no clock chrony set fails, said at the highest priority. Root's in a PID namespace of its own, no capability, no network, the TPM's resource manager its one device (`DeviceAllow=/dev/tpmrm0 rw`, opened as a member of `tss`, the group `tpm-udev` gives it), `TPM2TOOLS_TCTI=device:/dev/tpmrm0`, five minutes at most; stays active once it ran |
| `/etc/systemd/system/atomos-update-raise.service` | Raises the minimum to the day of the version that runs where `systemd-bless-boot status` -- outside the sandbox, the ESP's block device unprobed (`SYSTEMD_RELAX_ESP_CHECKS=1`, as the unit's `DevicePolicy=closed` holds a `+` command as well) -- says `good` or `clean` -- the unit failed, said at an alert's priority, where it cannot say -- and chrony set the clock. First `atomos-update floor record` leaves a proven version's day, where it is later than the TPM's record, and `tpm2-tools` write it into the record `0x01a70002` under PCR 7's policy -- defined again where it was taken away, and taken away and defined anew where it was written under another Secure Boot state -- and read it back, a refusal tried under five minutes of pauses and then said as a warning (decision 0094). Then `atomos-update floor raise` says the count it is raised to -- the count the counter has where no manifest proves the version that runs, said, and none where one refuses it -- and each pass reads the counter and counts it once where it is short of that -- refusals tried again under five minutes of pauses, a raise that counted at all kept as progress -- and the counter is read again. A minimum after tomorrow fails it, said at the highest priority; the version is recorded all the same. Requires and follows the unit above; confined as it is, twenty minutes at most |
| `/etc/systemd/system/timers.target.wants/atomos-update.timer`, `multi-user.target.wants/atomos-update-fallback.timer` | The timers enabled |
| `/etc/systemd/system/multi-user.target.wants/atomos-update-floor.service`, `atomos-update-raise.service`, `boot-complete.target.requires/atomos-update-floor.service` | The minimum's units on every start, the first a check of the boot's assessment |

The writer and the starter wait for the minimum's units; the writer is
shown `/run/atomos-update-floor` and `/run/atomos-init`, where the root
hash is recorded, read-only (`BindReadOnlyPaths=`) and reaches no TPM
itself; the minimum's units keep the last version proven and marked good
in the TPM beside the counter (decision 0094) -- not in `/var`, which is
memory -- and it holds a version at every start, and in the minimum's place while the minimum is ahead of the clock; with no record there -- none at its handle, none written, or written as none -- a version passes only where a manifest an administrator signed for the machine, still taken, proves it: an update to its last day, or the proof of a build on the day it was signed, so that a machine installed that day records the version it was installed with. The six services carry the unit module's baseline besides, word for word: the
kernel's settings, modules, logs, control groups, clock and host name
protected, a `/tmp` and a `/dev/shm` of their own, a process table with
nothing else in it, no namespaces, no real-time scheduling, no set-user-ID
files, no writable and executable memory, native system calls of
`@system-service` alone, a mask of `0077`, `DevicePolicy=closed`.

The writer trusts nothing the fetcher hands it. The manifest is read, at
most 64 KiB, and its signatures checked before anything is written; a
manifest past its day, a version built after tomorrow, a part larger than
what holds it, a part that is not the manifest's as it is written, a UKI
whose command line names another root hash -- each is refused. The running
slot's partitions are neither allowed nor opened, and dm-verity holds them,
so that an exclusive open of them is refused besides. What is written is
synced and read back past the cache. A file the fetcher handed over in
part -- an address cut off, a server that answers 404, one whose copy is
not all there yet -- is the way failing, not the version: tried again, the
longer after the more often it failed, a week at most.

What the packages' scripts enable and this module does not want stays off
(Q-398): `systemd-boot-update.service`, which would put the package's
unsigned systemd-boot over the build's signed one.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `updates:slot` | L2 | `IMAGE_VERSION` in `/etc/os-release` is the version of the UKI systemd-boot says it started (`LoaderEntrySelected`, read whole and cut in a pipe, as efivarfs refuses a seek, and compared in any case, as systemd-boot names an entry in small letters), and `/run/systemd/volatile-root` points at the numbers of the system partition the verified root reads | The machine says which version it runs, and where. Broken by moving the link aside |
| `updates:blessed` | L3 | `systemd-bless-boot status` says `good` -- or `clean`, for a version nothing counted -- waiting up to two minutes for the boot to complete (under `timeout`, which the daemon waits out), and the version's UKI lies under its own name, uncounted, on the ESP at `/efi`. Where it does not hold it says what it found: no `IMAGE_VERSION`, a boot still counted with the units that failed, a boot marked bad, the program failing, or what `EFI/Linux/` holds instead | The version booted stays. Broken by renaming its UKI as one with no tries left |
| `updates:unpinned` | L2 | No `LoaderEntryOneShot` nor `LoaderEntryDefault` among the firmware's variables but one empty or naming every version (`atomos_*`, `*`), and no `default` in `loader/loader.conf` on the ESP at `/efi` but such a one; what it found said | Nothing tells systemd-boot to start an entry by its name: a pin left from long ago would keep every version written from being started, or kept, and the writer refuses to write while there is one. Broken by a `loader.conf` saying `default @saved` |
| `updates:fetcher` | L2 | `systemctl show` of a fetcher's unit: a user of its own, no device, no capability, no new privileges | The process with the network reaches no disk. Broken by a drop-in giving it its devices back |
| `updates:writer` | L2 | `systemctl show` of slot A's writer: a network namespace of its own, Unix sockets alone, `DevicePolicy=closed`, its slot's two partitions allowed, and the real-time clock read-only, as `ProtectClock=yes` allows it by itself -- where it differs, the lines that do said | The process with the disk reaches no network and no other device. Broken by a drop-in giving it the machine's network back |
| `updates:writer_unreached` | L2 | An instance of the writer started with its commands replaced by a shell in its sandbox, which passes where `/run` holds no socket but the fetcher's and `systemctl` reaches no manager | Root in the writer cannot start, stop or change a unit, nor reboot the machine but by the unit's own command: asked of what reaches, not of what is configured. Broken by a drop-in giving the template `/run` back |
| `updates:writer_alone` | L2 | The same, the shell asking whether it is PID 1 and a signal to every process it may signal (`kill -s 0 -- -1`) reaches none | Root in the writer signals neither PID 1 -- which isolates `rescue.target` and reboots on signals -- nor another root process. Broken by a drop-in taking `PrivatePIDs=` back |
| `updates:writer_dev_read_only` | L2 | The same, the shell asking whether `/dev` and `/dev/disk` are writable, the first that is said on the console | Root in the writer replaces no link of udev's -- the slots' among them -- where other services find their devices. Broken by a drop-in taking `BindReadOnlyPaths=` back |
| `updates:floor` | L3 | The TPM's counter `0x01a70001`, read with `tpm2_nvread`, is the count of the day of `IMAGE_VERSION` -- days since 2026-01-01, a count of 1 that day -- read again until it is or the unit that raises it ended (or the unit that reads it failed), and once more after; never longer than the raising unit's own timeout, twenty minutes; where it does not hold, what it read of both indices, how the floor's unit ended and the cause it named, and what the raising unit did | The version marked good is the minimum: no version of an earlier day is written again. Broken by an `os-release` of a version of 2026-01-01 bound over the machine's |
| `updates:recorded` | L3 | The record beside the counter of the last version proven and marked good, `0x01a70002` (decision 0094), read and waited for as `updates:floor` reads the counter, is the same count | A version is held to the last one proven, the counter ahead of the clock or not. Broken by the record written one day lower with `tpm2_nvwrite` under its own policy, PCR 7 of this start, and mended by what it held written back |
| `updates:checks_ordered` | L2 | `systemctl show` of `boot-complete.target`: every unit it requires is in its `After=` | A version is marked good only once each check of its boot's assessment is done. Broken by a drop-in making the target require systemd-journald, a unit of `DefaultDependencies=no` |
| `updates:checks_fall_back` | L2 | `systemctl show` of every service `boot-complete.target` requires: `atomos-update-fallback.service` in its `OnFailure=`, and `Restart=no` or `RestartMode=direct` | A version on trial whose check failed for good starts again at once, and one whose check mended itself is marked good. Broken by a drop-in making the target require systemd-journald, which starts no fallback |
| `updates:units` | L2 | `systemctl show` of each of the updater's units, and of each unit one requires or wants: every one loaded; each name read as the shell reads it, as `systemctl show` quotes one with a backslash -- the writers' slice, `system-atomos\x2dupdate\x2dwrite.slice`; then `chronyc waitsync`, as the starter asks it, two minutes at most (under `timeout`, which the daemon waits out) | No unit of the updater's fails to start for a unit the image does not carry -- as one requiring `systemd-time-wait-sync`, which no image with chrony has, did -- and the starter's question of the clock is answered. Broken by a drop-in on the starter requiring a unit there is none of |

The golden cases `updates/on-a-disk` and `updates/takes-updates` hold every
file and link the module writes, the settings and the administrators read
back by the program's own readers; the build's own test holds the units -- each
instance allowed its own slot's devices alone, the slot that runs refused by
the first condition -- the udev rules and the timer's link. `atomos-update`'s own tests run the writer on a
machine laid out in a directory: every refusal before a byte is written --
no signature, a stranger's, a manifest changed after it was signed or past
its day, a version older than the one that runs, a part too large, the
version that runs on trial -- leaves slot B and every file of the ESP the
same bytes; every one after -- a part or a UKI that is not the manifest's,
one cut short or not all there yet -- leaves slot B cleared and nothing on
the ESP that starts it, the disk's table the same bytes throughout, the free
slot's top block cleared before a byte of the system is written; and the
fetcher behind its socket, fetching over HTTPS, an address out of reach
and a part not all there yet tried again, a day later after a second
failure. The stage-3 acceptance tests, on the laptop
(`acceptance::slots`), serve an update `atomos release` wrote at an address
of QEMU's network the test images alone trust
(`deliver::tested_taking_updates`):

- **An update into the other slot starts and is marked good**: the machine
  fetches it, writes it into slot B and restarts; the newer version starts,
  every claim holds, and the update, still served, is not written again.
- **An update that never starts falls back**: its system spoiled past its
  parity and signed all the same; each of its three starts fails in the
  init -- at the rescue shell a test image asks for, so the test restarts
  the machine, as `atomos-init` does itself where none was asked for -- the
  version before starts, still marked good, and does not write the failed
  version again.
- **An update changed after it was signed is refused**: the writer says so,
  nothing restarts, and the machine runs on as it was.
- **An update of a day before the minimum is refused, though newer than
  the version that runs**: the TPM's minimum raised to today before the
  machine starts, which runs a version built two days before, a release of
  yesterday served -- refused for the minimum, nothing fetched, nothing
  restarted, and the version below the minimum said by
  `atomos-update-floor.service`.
- **A version on trial below the minimum is never marked good**: built two
  days before, its manifest beside it, with three tries, and the TPM's
  minimum today's -- the
  floor's unit fails and says why, the version is not marked good, and the
  machine starts again at once, a try counted off -- well within the trial
  window.
- **An older UKI renamed to a newer version is refused on trial**: built
  two days before, its manifest beside it as an installer writes it, both
  renamed on the ESP to today's version, the UKI with three tries --
  `atomos-init` says the name it was started under, the floor's unit
  refuses it as the version its manifest is signed for, and the machine
  starts again at once.
- **A TPM whose owner authorization another system set is named**: the
  floor's unit cannot define the counter, and it and the writer say the
  cause; nothing is fetched or written.
- **A counter that starts ahead of the clock locks no update out**: another
  counter, counted thirty days past tomorrow and taken away before the
  first start -- the minimum is said ahead, and the update is written,
  started and marked good all the same.

The minimum's commands are held to a software TPM by the oracles of
`atomos-update/tests/floor.rs`: defined, counted once, raised to a target
and no further, read, never lowered by the index taken away and defined
again, and an ordinary index of its handle refused by its Name; a TPM out of
reach and one whose owner authorization another system set, named and no
day counted; and a counter another counter ran ahead of, ahead and locking
nothing out. The program's `floor held` and `floor raise`
and the writer's refusals -- a release of a day before the minimum, a
version started under another's name, nothing read of the TPM, an index of
another kind, a version below the minimum with no clock chrony set -- are
tested on a machine in a directory, and the clock's commands with a
stand-in for `chronyc`. Otherwise systemd,
systemd-boot and `atomos-update` read what the module writes on the running
machine alone.

## Pitfalls

**Two builds in one minute are one version.** A version is a minute; the
second is not newer, and nothing is written.

**A version that starts and has a failed unit is not kept.** That is the
point; a unit that fails on every machine -- a service whose device is not
there -- makes every update fall back. A version marked good with a unit
failed since takes the next update all the same, which may mend it. The
claim `updates:blessed` says so on the first version already.

**A slow version is not rolled back; a hung one is.** The trial window
is fifteen minutes (`atomos_config::schema::update::TRIAL_WINDOW`), one
constant for the fallback timer and for a shell in emergency or rescue
mode on trial: a version is rolled back only where its boot has not
reached good by then. It guards against a hang, not against a slow start,
so it lies well above the longest boot measured.

**A version on trial that does not complete a boot is started again.**
`atomos-init` starts the machine again a minute after it failed, where the
entry counts its tries; a unit that would stop the machine where it fails
-- the vault's, the early key's -- starts it again instead on such a boot;
a kernel that panics, or PID 1 ending, starts it again ten seconds after;
and the fallback timer, fifteen minutes after the vault is open -- at once on
a machine without one -- starts it again where the boot was not marked
good; emergency or rescue mode starts it again when its shell ends, and
fifteen minutes after where it does not; and the rescue shell a test image
asks for is not started on trial. Three tries, then the version before,
with no person -- **except
where a person is asked**: a vault opened by its passphrase waits for it,
and the fifteen minutes start once it is typed, so a person who types late is
never started again mid-boot. A boot that hangs with no timer running --
before `sysinit.target`, or a vault's passphrase nobody types -- waits for
a watchdog, a person or a power cut. A version not on trial that cannot
start stops at its message: there is nothing to fall back to.

**No update before the clock is set, and no wait without end.** The writer
asks chrony whether it set the clock from a source that proved who it is,
for five minutes at most; where it did not -- no network, or none of the
`time` module's servers reached -- that is said, nothing is fetched, and
the next pass, six hours on, asks again. Nothing waits on
`time-sync.target`, which would hold back every unit ordered after it.

**Nothing is written while the boot loader is pinned.** Where
`LoaderEntryOneShot` or `LoaderEntryDefault` names an entry -- `bootctl
set-default`, `d` at the menu -- or `loader.conf` on the ESP names a
`default`, other than an empty one or a pattern every version's UKI
matches, systemd-boot starts that rather than the newest version: a
version written would never be started, or never kept. The writer refuses,
says which pin and how to lift it, and `updates:unpinned` fails; atomos
never lifts a person's pin itself.

**A version written and passed over is left.** Where a newer version is
written and in place with tries left, or marked good, and the machine runs
another -- a person chose it at the menu, or the machine was never started
again after the writing -- the updater neither writes it again nor starts
the machine again for it, and says at each pass which: started and gone
back from, or never started. A newer version than that is written as any
is, once.

**A rename cut short is repaired at the next start, before anything else.**
A power cut while the writer renames a UKI can leave two names on FAT
pointing at one chain of clusters. `atomos-init` makes them one before the
ESP is mounted, keeping the name that starts least often -- the file
systemd-boot counts this boot in, the version it started where that was
marked good, else the fewest tries left. Until then the writer neither
stages over such a pair, nor takes away anything while a staged UKI's
alias is on the ESP; the start takes a lone one away.

**The minimum is a day.** A TPM counter adds one at a time, and a day's
count costs seconds a year where a minute's would cost hours (decision
0078): a release of the same UTC day as the version marked good, older by
the minute, is refused by the version that runs alone -- and started from
the ESP, by nothing: its day is the minimum's. A same-day release that must
never run again is withdrawn from the address.

**A version that starts below the minimum is said, not stopped.** Put on
the ESP, under its own name or a newer one, or chosen from the boot menu:
on trial it falls back, and otherwise `atomos-update-floor.service` fails,
the alert, and the writer writes nothing older than the minimum. The check
is the version's own: one built before the minimum was kept has none. Keeping its sealed secrets
from it is the sealing policy's minimum, which systemd 257 cannot express
(decision 0065).

**A machine without a TPM takes no update** (Q-343): its floor unit fails
on every start, and with it a new version's boot assessment.

**A minimum ahead of the clock lowers the protection, never the updates.**
Root, or what else may open the TPM, can count the counter past every
release, and nothing lowers it again. atomos then holds a manifest to the
version that runs alone -- the protection of before decision 0078 -- and
says so loudly on every start until the counter's day comes, or the machine
has another TPM and is installed again.

**The minimum's copy in `/run` is root's.** The TPM lowers nothing, but a
root process may leave a lower count in `/run/atomos-update-floor` before
the writer reads it -- as it may rename the running UKI. What the minimum
binds is atomos's updater, with what it is shown; every start reads the
TPM anew.

**A check that fails on trial falls back at once.** Each check starts
`atomos-update-fallback.service` where it fails for good
(`OnFailure=`, the updater's drop-in `20-atomos-check-falls-back.conf`), and
that unit starts the machine again where the boot is still counted and not
marked good: a try counted off, three as before. A check that restarts
restarts straight into its next start (`RestartMode=direct`, the modules'
drop-in), so a failure it mends neither falls back nor holds back the
boot's completion. The trial window is left for a boot that hangs, where
nothing failed; a check that cannot be started at all -- masked, its unit
missing -- fails no unit, and waits it out ([decision
0078](../decisions/0078-the-tpm-anchored-minimum-version.md)).

## Example

```text
update:
  from: https://images.example.net/office/
```

in the project's file, beside its administrators; then, for each new build
of a machine, publish it where that address is served:

```
atomos release gw.atomos.yaml --image gw.efi --to /srv/www/office
```

## See also

- [Decision 0067](../decisions/0067-atomos-writes-its-own-updates.md) -- the updater, its two processes and its order of writing
- [Decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md) -- the slots, dm-verity and the boot counting
- [atomos-init](../boot/atomos-init.md) -- the version and the slot the running machine is told
- [`atomos release`](../cli.md) -- what a project publishes
