# sleep

## Summary

Whether the machine may sleep. A machine that must keep working while nobody
uses it -- one that runs a network, one running tests with its lid shut, a
kiosk nobody touches -- must not suspend because its lid closed, a key was
pressed or nothing happened for a while. `sleep: never` tells the two programs that decide it, each
in its own drop-in: logind ignores the lid, the sleep keys and idling, and
systemd's sleep configuration allows no kind of sleep, so whatever asks anyway
is told it is not available.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `sleep` | `allowed` \| `never` | none: a choice | on a machine that provides nothing; refused on one that provides something -- a network, a service of its own, a link's end, its site's backups, SSH it serves to a person it holds no desktop session for (root's and its own desktop session's person's SSH serve nobody else) -- which never sleeps | `never`: the lid, the sleep keys and idling are ignored, and the machine refuses every kind of sleep. `allowed`: as the system it is built from does. `allowed` is recommended ([decision 0100](../decisions/0100-no-implicit-choices.md)). |

What `never` writes, below the header every system file carries --
`/etc/systemd/logind.conf.d/atomos.conf`:

```
[Login]
HandleLidSwitch=ignore
HandleLidSwitchExternalPower=ignore
HandleLidSwitchDocked=ignore
HandleSuspendKey=ignore
HandleSuspendKeyLongPress=ignore
HandleHibernateKey=ignore
HandleHibernateKeyLongPress=ignore
IdleAction=ignore
```

and `/etc/systemd/sleep.conf.d/atomos.conf`:

```
[Sleep]
AllowSuspend=no
AllowHibernation=no
AllowSuspendThenHibernate=no
AllowHybridSleep=no
```

The refusal is systemd's own sleep configuration, not masked sleep targets.
`AllowSuspend=` and its kin are the setting systemd documents for a machine
that must not sleep. logind reads them before it answers anyone, and
`systemd-sleep` reads them before it acts, so one file covers every way in.
They are also a file the build writes and a claim can read back, beside the
live question `system:sleep/refused` asks. Masking the sleep targets would
refuse too, but as a unit that cannot be started rather than as the
machine's stated policy.

The power key is left as it is: a person pressing it wants the machine off,
which is not sleeping. `allowed` writes neither file: the machine sleeps as
systemd does, and whether it can sleep at all is its hardware's.

What `allowed` adds on a machine of hardware (`target: installation`) is
one service, `atomos-resident`
([decision 0400](../decisions/0400-the-way-to-sleep-and-back-held-in-memory.md)):
every file the way into sleep reads is held in memory, so that no step of
it waits for a disk that sleeps inside itself. Only the way into sleep is
held so far; the way back to the first picture and the first answered key
is the compositor's, which holds its own pages with the block 02-wakeheld.
A virtual machine (`target: vm`) has no lid and its hypervisor's disk,
and holds nothing. A USB disk may do
that where the kernel cannot see it: the test laptop's answered its first
read after 45 idle minutes in about 880 ms, and a lid closed then waited
that long before the machine froze. The build lists the files from the
finished image, never by hand:

- **the programs**: PID 1, its executor and logind; the system bus's
  daemon; every program the sleep's units start; every program logind
  waits for on the way, a unit whose program takes its delay lock
  (NetworkManager's); every hook in `/usr/lib/systemd/system-sleep` and
  `/etc/systemd/system-sleep`, with its interpreter -- but not what a hook
  script runs, which no file of the image names: a package's hook that runs
  `hdparm` reads `hdparm` from the disk;
- **what they load**: each program's loader and libraries, by the one ELF
  reader's search;
- **what they read**: the units of `sleep.target`, `suspend.target` and
  `systemd-suspend.service` with their drop-ins, the sleep's configuration
  with its drop-ins, and the loader's cache.

The list is `/usr/lib/atomos/resident`. The service opens each file, which
keeps its name in the kernel's caches, and maps and locks it whole
(`mlock(2)`), which keeps every page in memory whoever reads it. It runs as
a user of the moment with no capability; the kernel holds it to the bound
of 48 MiB its unit sets (`LimitMEMLOCK=`), and the build refuses a list
larger than that, naming its largest files. Its unit is ordered before
`sleep.target`, `suspend.target` and `systemd-suspend.service`, so PID 1
keeps those units loaded and never reads them again on the way. The disk
is never kept awake and nothing is written to it.

## Prerequisites

None of its own: logind and the sleep configuration are systemd's, in every
image. It writes through [system-file](system-file.md).

## Declared ports

None.

## Hardening

No directive of its own. Both files are drop-ins, read after systemd's own
defaults, in the directories atomos writes and a `files:` copy may not
([what a copy may not replace](files.md#pitfalls)).

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `system:sleep/lid-file` | L1 | `/etc/systemd/logind.conf.d/atomos.conf` contains `HandleLidSwitch=ignore` | That logind's drop-in says it |
| `system:sleep/never-file` | L1 | `/etc/systemd/sleep.conf.d/atomos.conf` contains `AllowSuspend=no` | That the sleep configuration says it |
| `system:sleep/lid` | L3 | logind's `HandleLidSwitch` property, asked over D-Bus (`busctl get-property`) | logind holds it: closing the lid does nothing. Broken by moving the drop-in aside and reloading logind |
| `system:sleep/refused` | L3 | logind's `CanSuspend`, called over D-Bus | Asked by root whether it can suspend, the machine answers `no`: forbidden by the configuration, to a caller that may otherwise (`na` would be hardware that cannot). The same question decides for a key, a desktop and `systemctl suspend`. Broken by moving the sleep drop-in aside, which logind reads at every question |

Of `allowed`, the QEMU test `the_way_to_sleep_and_back_reads_no_disk`
proves the held way: on the desktop machine, with the page cache and the
kernel's names and inodes dropped, memory reclaimed as pressure reclaims
it (`memory.reclaim` of the units logind waits for and of the slice of
the service that holds the way, which takes the pages running programs
map) and the system disk's reads held back by QEMU's throttling, the
hardware harness's `lid` claim closes a lid in the guest, and from just
before the lid to the resume recorded a block trace of every read finds
none of the disk by any process that read it with nothing held -- but the
test's own commands, whose readers a control round traces, and the lid's
own readers: the harness, the switch it makes, the session it keeps open,
the kernel's workers -- so that a program the list no longer holds is
found under its own name; a page swapped back in from memory's own swap
is no read of the disk; every other reader is named with its kernel
stack, and the closing's time and the disk's reads are said; with the
service stopped, the same lid's programs read the disk, and every file
that grew in memory then and not with the way held is one the list
names. It proves one
direction: the list holds at least what the way reads; a file listed
needlessly stays green. The closing's time is judged on the test laptop
by the `lid` claim, not under QEMU's throttle. The golden case `sleep/never` holds both
files; `sleep/allowed` holds the service's unit. The office gateway, which a
router is, never sleeps, so the boot test of the flagship asks both live
claims.

There is no oracle beside the claims: logind and systemd read these files only
when they run, and the two live claims ask them on the running machine.

## Example

A machine with a lid that runs through the night with it shut:

```yaml
# runner.atomos.yaml
sleep: never
```

## Pitfalls

**The power key still turns the machine off**: `never` is about sleep. A
power key pressed by accident ends a night's run as before; a machine whose
key must do nothing says so in a logind drop-in of its own.

**`never` is not a guarantee against the firmware**: a battery that runs
flat, or firmware that suspends on its own lid sensor, is outside what logind
decides. The claims say what systemd will do, not what the hardware does.

**The held files cost memory only under pressure**: 44.3 MiB (90 files)
on the desktop image of 2026-12-27, the bound 48 MiB
([measurement 0451](../measurements/0451-what-the-way-to-sleep-reads.md)).
They are file pages of programs that run anyway -- PID 1, logind, the
bus, NetworkManager and the plugins it loads --, in memory already on a
machine that has room, so holding them costs nothing while memory is
plentiful; what it changes is that under pressure the kernel can no longer
give them back (50 MB of the desktop's available memory). NetworkManager's
program, plugins and libraries are 22.4 MiB of it, and the list shrinks by
them once atomos's own network manager has replaced NetworkManager
(roadmap M21.27, block 12-netswitch).

**A name is not a file**: the service holds files, and with them the names
of their directories, but not every name a program looks up. A delay
inhibitor's own work on the way -- NetworkManager reads the link
`/etc/resolv.conf` before it lets the sleep go on -- reads a directory of
the squashfs if the kernel let go of that name; the QEMU test names such
reads and the `lid` claim counts them (`system-disk-reads`).

**Taking it out does not ask for sleep**: going back to `allowed` removes the
two drop-ins with the next image, and the system's own behaviour returns --
on a machine with a lid, a shut lid suspends again.

## See also

- [keyboard](keyboard.md), [locale](locale.md), [timezone](timezone.md) -- the rest of the machine's identity fields
- [system-file](system-file.md) -- how the drop-ins are written
