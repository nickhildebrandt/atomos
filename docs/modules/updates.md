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
start. Once the boot is complete with no unit failed, `systemd-bless-boot`
takes the count off and the version stays. A version whose three tries all
end before that is started last, the machine starts the one before again,
and that version is not written again.

Every machine counts a new version's boots, `installation` and `vm` alike:
every one reads its system from a slot (decision 0063). Only a machine whose
project has an `update` block takes updates.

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
  the image's own libraries; and the project's administrators.

It installs `systemd-boot` -- `systemd-bless-boot` and the check that holds it
back -- and, for a machine that takes updates, `libssl3t64` and
`ca-certificates`, through [apt](apt.md), and writes through
[system-file](system-file.md).

## Declared ports

None. The fetcher connects out, to the update address, over HTTPS; nothing
listens on the network.

## Hardening

For every machine on a disk, the one link: `boot-complete.target` requires
`systemd-boot-check-no-failures.service`, so that a version with a failed
unit is never marked good. For a machine that takes updates, the module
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
| `/etc/systemd/system/atomos-update-write@.service` | The writer, a template: `atomos-update free %i` as its first condition, which refuses the slot the machine runs from, then `atomos-update newer`, `atomos-update write %i`, then `+/bin/sh -c 'kill -s RTMIN+5 1'`, the unit's own command, outside the sandbox: the signal on which PID 1 starts `reboot.target`, as `systemctl reboot` does, which needs no `/run` -- the writer's is empty for its commands outside the sandbox too. After the boot completed and the version that runs is marked good (`After=boot-complete.target systemd-bless-boot.service`, the program holding it to that by the UKI's name). No network (`PrivateNetwork=yes`, `IPAddressDeny=any`, Unix sockets alone); no manager -- `/run` empty but the fetcher's directory (`TemporaryFileSystem=/run`, `BindPaths=/run/atomos-update`), so no socket of systemd's or of the bus is there to reach; no process of the machine's to signal (`PrivatePIDs=yes`); `DevicePolicy=closed` and no device of its own; nothing writable but `/efi` -- `/dev` read-only (`BindReadOnlyPaths=/dev`, a read-only bind over it: `ReadOnlyPaths=/dev` is undone by the `/dev` systemd mounts for `PrivatePIDs=`), where udev's links are; no capability; stopped by `SIGKILL` at once (`KillSignal=SIGKILL`), as PID 1 of its namespace it takes no `SIGTERM`; a day at most (`TimeoutStartSec=1d`) |
| `/etc/systemd/system/atomos-update-write@a.service.d/50-slot.conf`, `@b` | Each slot's instance's devices: its own slot's two partitions (`/dev/disk/atomos/a`, `a-verity`), read and written -- not the other slot's, and not the disk, whose table no update writes |
| `/etc/udev/rules.d/70-atomos-slots.rules` | Links each slot's partitions of the disk the verified root reads by where they lie, as `atomos-update slot-of` names them: `/dev/disk/atomos/a`, `a-verity`, `b`, `b-verity` |
| `/etc/systemd/system/atomos-update-fetch.socket` | Where the writer asks: `/run/atomos-update/fetch`, root's alone, a connection each |
| `/etc/systemd/system/atomos-update-fetch@.service` | The fetcher: `atomos-update fetch`, the connection its input and output, the file handed over in pieces, each its length first, and a piece of none once it came whole. A user of its own (`DynamicUser=yes`), no device (`PrivateDevices=yes`), no capability, the file system read-only; a day at most (`RuntimeMaxSec=1d`) |
| `/etc/systemd/system/atomos-update-fallback.timer` | `atomos-update-fallback.service` fifteen minutes after the vault is open (`OnActiveSec=15min`, `After=atomos-keyring.service`), at once on a machine without one; no default dependencies, so that the boot is not held back for it, and wanted by `multi-user.target` |
| `/etc/systemd/system/atomos-update-fallback.service` | Starts the machine again, `+/bin/sh -c 'kill -s RTMIN+5 1'`, where `systemd-bless-boot status` -- asked outside the sandbox, its condition -- says the boot is counted and not marked good: a version on trial whose boot did not complete, a try of it counted off. No network, no device, no capability, and a PID namespace of its own (`PrivatePIDs=yes`); no `/run` of its own, as every command of its runs outside the sandbox |
| `/usr/lib/atomos/on-trial.conf` | `FailureAction=reboot`: what `atomos-init` lays over each unit that would halt the machine where it fails, on a boot that is counted |
| `/usr/lib/atomos/rescued-on-trial.conf` | `SuccessAction=reboot`, `FailureAction=reboot` and `RuntimeMaxSec=15min`: what `atomos-init` lays over `emergency.service` and `rescue.service` on a boot that is counted |
| `/etc/systemd/system/timers.target.wants/atomos-update.timer`, `multi-user.target.wants/atomos-update-fallback.timer` | The timers enabled |

The four services carry the unit module's baseline besides, word for word: the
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
| `updates:writer` | L2 | `systemctl show` of slot A's writer: a network namespace of its own, Unix sockets alone, `DevicePolicy=closed` and its slot's two partitions allowed, with the real-time clock to read, which systemd allows every unit it gives `ProtectClock=` (`char-rtc r`) | The process with the disk reaches no network and no other device. Broken by a drop-in giving it the machine's network back |
| `updates:writer_unreached` | L2 | An instance of the writer started with its commands replaced by a shell in its sandbox, which passes where `/run` holds no socket but the fetcher's and `systemctl` reaches no manager | Root in the writer cannot start, stop or change a unit, nor reboot the machine but by the unit's own command: asked of what reaches, not of what is configured. Broken by a drop-in giving the template `/run` back |
| `updates:writer_alone` | L2 | The same, the shell asking whether it is PID 1 and a signal to every process it may signal (`kill -s 0 -- -1`) reaches none | Root in the writer signals neither PID 1 -- which isolates `rescue.target` and reboots on signals -- nor another root process. Broken by a drop-in taking `PrivatePIDs=` back |
| `updates:writer_dev_read_only` | L2 | The same, the shell asking whether `/dev` and `/dev/disk` are writable | Root in the writer replaces no link of udev's -- the slots' among them -- where other services find their devices. Broken by a drop-in taking `BindReadOnlyPaths=/dev` back |
| `updates:units` | L2 | `systemctl show` of each of the updater's units, and of each unit one requires or wants: every one loaded; each name read as the shell reads it, as `systemctl show` quotes one with a backslash -- the writers' slice, `system-atomos\x2dupdate\x2dwrite.slice`; then `chronyc waitsync`, as the starter asks it, two minutes at most (under `timeout`, which the daemon waits out) | No unit of the updater's fails to start for a unit the image does not carry -- as one requiring `systemd-time-wait-sync`, which no image with chrony has, did -- and the writer's question of the clock is answered. Broken by a drop-in on the starter requiring a unit there is none of |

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

There is no oracle beside the claims: systemd, systemd-boot and
`atomos-update` read what it writes on the running machine alone.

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

**An older version is refused, for now, by its build moment.** Until the
TPM-anchored minimum is built (M9.19), what stands against an older signed
version handed back is the running one: never a version not newer than it.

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
