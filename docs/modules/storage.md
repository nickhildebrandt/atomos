# storage

## Summary

The image's half of the pools ([Q-061](../QUESTIONS.md#settled)). A pool is made
by whoever has its disks in front of them — the installer, on the machine, or
for a virtual machine the build, on the partition its disk has for the pool
([Q-114, Q-118](../output/btrfs.md)) — and found by its name: the label of its
filesystem is the pool's name. What the
image holds is everything else: `btrfs-progs`, to look at a pool, and one mount
unit per subvolume, at the subvolume's own `mount` or where the service that
keeps its state on it keeps it ([Q-093](../QUESTIONS.md#settled)).

A machine whose pool is not there fails each mount at boot, **within ten
seconds and visibly**: a machine whose data is not there is broken, and should
look broken rather than slow.

**And every pool is looked after** ([health and long operation](../planning/health.md),
step 1): **scrubbed once a month**, every block read and checked against its
checksum -- and, where the pool has a second copy, repaired from it --
**lightly balanced once a month**, its emptiest chunks rewritten into fewer so
that it does not say it is full with space still free (step 6), and **its
devices' error counters checked every day**, each by a oneshot of atomos's own
on the pool's first mount, started by a timer. What each finds is in the
journal: the kernel says every error a scrub met and every one it repaired, and
a scrub that met one it could not repair, or a counter that is not nought,
fails its unit.

And **`mounts`** ([Q-114](../QUESTIONS.md#settled)):
a filesystem that exists already — a disk a hypervisor attaches, a cloud's
volume, a stick — found by its UUID or its label, a subvolume of it for btrfs,
mounted the same way on **every** target. It is the one storage a machine
without pools has; nothing is installed for it, because the kernel finds the
filesystem's type itself.

## Parameters

None of its own. It reads [the `storage` block](../schema/README.md#storage-says-how-many-disks-never-which):
each pool's `name` and each subvolume's `name` and `mount`, and a service's
`subvolume`, whose mount point is that service's state directory. And
[`mounts`](../schema/README.md#a-filesystem-that-exists-already-is-mounted-by-what-it-is):
each one's `path`, its `uuid` or `label`, and its `subvolume`.

| Target | What it writes |
| --- | --- |
| `installation`, `vm` | `btrfs-progs`, a mount unit per subvolume, and per pool `atomos-scrub-<pool>`, `atomos-balance-<pool>` and `atomos-device-errors-<pool>`, each a service and its timer. An installation's pools are the installer's to make; a virtual machine's are made by the build, on its disk's partitions ([Q-114, Q-118](../output/btrfs.md)) |
| `network_boot` | Nothing: the check step refuses pools there, since there is no disk to keep them on |
| any, with `mounts` | A mount unit per mount, from `/dev/disk/by-uuid/<uuid>` or `/dev/disk/by-label/<label>`, with no `Type=` — or `btrfs` and `subvol=/<path>` for a subvolume — and nothing installed |

## Prerequisites

[`apt`](apt.md) installs `btrfs-progs`; [`systemd-unit`](systemd-unit.md) writes
the mounts (`systemd::mount`), which is where everything below is decided. The
pool itself, its disks and its encryption are the installer's
([the installer](../planning/the-installer.md), step 2), not this module's.

**Subvolumes more, which are atomos's.** The first pool always holds the
journal: a subvolume `atomos-journal` — a name with a hyphen, which no
subvolume a configuration declares can have — that this module mounts at
`/var/log/journal` with the pool's others, `noexec` as well
([`journal`](journal.md)). And where the vault opens at boot, the first pool
also holds the runtime vault: a subvolume `atomos-keyring`, mounted at
`/var/lib/atomos-keyring/vault` for the keyring alone, `nodev`, `nosuid` and
`noexec`. The build writes that mount with the keyring's unit
([decision 0033](../decisions/0033-the-runtime-vault.md)). Each is made where the build makes a virtual machine's
pool, which is why its first pool holds at most fifteen of the configuration's
own subvolumes — one fewer for each of atomos's beside the journal's — and
every other pool sixteen. None of their mount points can be a
configuration's.

**And its top level, for its backup**: where the machine is backed up
([`backup`](backup.md)), each pool's top level is mounted at
`/run/atomos-pools/<pool>`, `nodev`, `nosuid` and `noexec` -- every subvolume
of it below, and the backup's snapshots taken beside them, in a directory of
atomos's, outside every subvolume.

**And its room, every day** ([Q-296](../QUESTIONS.md#settled)):
`atomos-pool-room-<pool>` reads what btrfs estimates is free, as the pool's
profile spends it, against what its devices hold, says how full the pool is,
and fails at nine tenths, said at the journal's warning level -- a pool fills
slowly, and refuses every write once it is full. Claimed:
`storage:room_watched/<pool>`, its timer active, and `storage:room/<pool>`, the
check run once and under nine tenths.

**The timers.** `atomos-scrub-<pool>.timer` is `OnCalendar=monthly` with
`RandomizedDelaySec=1d`, so that a fleet built at once does not scrub at once;
`atomos-balance-<pool>.timer` is on the eighth at three, spread over a day, a
week after the scrub -- each reads the pool; `atomos-device-errors-<pool>.timer`
is `daily` with an hour's spread. All three are `Persistent=yes`, so that a start missed while the machine was off is made up
as it boots -- where systemd's record of the last start outlives a boot, which
on atomos it does not yet, and a timer with no record waits for its date
([Q-293](../QUESTIONS.md#settled)).

## Declared ports

None.

## Hardening

Every mount is **`nodev` and `nosuid`**: nothing on a pool is a device node, and
nothing on it runs with more rights than whoever started it. Not `noexec`: a
service may keep what it runs where it keeps its state.

**The scrub and the counters' check run under the baseline**, as a dynamic
user, on the pool's first mount, which they need mounted
(`RequiresMountsFor=`). The scrub, `btrfs scrub start -B -c 3`, runs in the
idle I/O class and yields to everything else; it may write the pool's mount
alone, which a scrub that repairs needs, opens the local socket it tells its
progress over and no other, and keeps its record in a state directory of its
own, `/var/lib/btrfs`. The check, `btrfs device stats --check`, writes nothing
and opens no socket. Both hold `CAP_SYS_ADMIN`, which the kernel asks of a
scrub and of a device's information, and `CAP_DAC_OVERRIDE`, to open a mount
point a service keeps as its own.

**There is no `/etc/fstab`** (master prompt D-30). Each mount is a unit named as
systemd names its path — `/srv/my-data` is `srv-my\x2ddata.mount` — enabled for
`local-fs.target`. A missing pool fails the mount rather than the boot: the
machine comes up, says loudly that its data is not there, and a service that
keeps its state on the pool does not start without it (its unit requires the
mount).

**Ten seconds.** The mount waits that long for its pool (`JobTimeoutSec=`), and
the pool's device is waited for no longer (`JobRunningTimeoutSec=` in a drop-in
for `dev-disk-by\x2dlabel-<pool>.device`) — rather than the minute and a half
systemd waits for a device by default, which held the boot's jobs open long
after the mount had given up.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/storage.rs`:

| Assertion | Why it is there |
| --- | --- |
| Each subvolume — two with a `mount`, one a service keeps its state on — has a mount unit from the pool's label, at its path, `btrfs`, `nodev,nosuid,subvol=/<name>`, waiting ten seconds, enabled for `local-fs.target`; the pool's device is waited for ten seconds; `btrfs-progs` is installed | The image's half, whole |
| A virtual machine's pool is mounted as an installation's is — a unit from the pool's label with `subvol=`, and `btrfs-progs` installed | Q-114, Q-118: the build makes it |
| Every pool is scrubbed monthly and its error counters checked daily: each a oneshot on the pool's first mount, the scrub's `ExecStart`, capabilities, writable path and socket family, the check's reading alone, both timers persistent and enabled for `timers.target` | V5: the pool looked after |
| A machine without pools has no mount unit at all, and nothing that scrubs | Nothing that could fail |
| A step with nothing to mount is refused | Nothing is guessed |
| A runner VM's two `mounts` — one by UUID, one a subvolume by label — are units from `/dev/disk/by-uuid/…` with no type, and from `/dev/disk/by-label/…` as `btrfs` with `subvol=`, `nodev,nosuid`, enabled, their devices waited for ten seconds; `btrfs-progs` is not installed for them | Q-114: on any target, with nothing installed |

The unit writer's tests (`crates/atomos-modules/tests/systemd.rs`) hold the
names to systemd's escaping — a dash, a dot at the start, a character beyond
ASCII, slashes doubled or a `.` in the path — and `Where=` to the path the name
says; a relative path, a `..`, something that is not a device, a `%`, a line
break, a space at either end or a backslash at the end, or an option with a
comma, a space or nothing in it is refused with nothing written. An **oracle**,
`systemd_verifies_every_mount_under_the_name_it_insists_on`, holds every name to
`systemd-escape --path` and has `systemd-analyze verify` load each unit, which
refuses one whose `Where=` is not the path its name says.

**Derived claims** for `mounts`, asked of the kernel's mount table with
`findmnt`: `mounts:mounted/<path>` (L3), `mounts:filesystem/<path>` — the UUID
or label the kernel's probe reads off what is mounted there, the whole answer,
so that `scratch` cannot pass on `myscratch` — `mounts:subvolume/<path>` where
one is named, held the same way, and `mounts:confined/<path>`,
`nodev` and `nosuid` among its options.
`atomos test` stands in a blank Btrfs disk for each file system, with the
label or UUID and the subvolumes its mounts find, so that a virtual machine
answers them too ([the world's disks](../boot/testd.md#the-worlds-disks),
M3.24); the acceptance test
`a_build_with_test_places_what_ships_and_then_tests_it` holds them so. A
mount by a FAT serial, and one of a subvolume below another, as the runner
below has, is not stood in, and its claims are said not asked, and why.

**What outlives a boot** is the pools' (Q-114), said at every build as the
`persistence` decision: on the first pool, or nowhere. The machine ID is not
among it: `atomos-init` keeps it on the ESP whatever the pools, and claims it
([its machine ID](../boot/atomos-init.md#the-machines-id), Q-149). There is no
unit that records a first boot.

**Its health's claims**, per pool: `storage:scrubbed_monthly/<pool>`,
`storage:balanced_monthly/<pool>` and `storage:errors_watched/<pool>`, each
timer active, broken by stopping it; `storage:scrubs/<pool>` and
`storage:balances/<pool>`, each started and run to its end under its
confinement, broken by a drop-in that makes it fail;
`storage:device_errors/<pool>`, the counters' check started and passing,
which only a failing device breaks; and `storage:trimmed/<pool>`, the round
15 test that trim is active: every device of the pool that takes a discard
has `discard` among the mount's options, which btrfs sets
itself on such a disk -- broken by a remount with `nodiscard`. The timer writer's tests hold a timer to
its calendar, its spread, `Persistent=yes` and its link, and refuse a part
that is not one line or holds a `%`; an **oracle**,
`systemd_verifies_a_timer_and_the_oneshot_it_starts`, has
`systemd-analyze verify` read one with its service. The acceptance test of a
virtual machine's disk asks all seven of its pool; on the gateway's, whose pool
the installer makes, no claim starts one: each asks for the pool's device
first, and without it fails at once, rather than waiting out the device's ten
seconds at every question of a daemon that asks again until the machine
settles.

**Derived claims** — `storage:exists`, `disks`, `integrity`, `encrypted` per
pool and `storage:mounted`, `subvol` per mount — are described with
[the schema](../schema/README.md#storage-says-how-many-disks-never-which) and
answered once a pool exists. **A virtual machine's pool exists**: the
acceptance test boots the runner from its disk and every one of them holds —
the pool found by its label, one device, its data unmirrored, not encrypted,
its subvolume mounted — and, shut down by its power button, the pool is
`btrfs check`-clean with a generation past the one it was made in: the kernel
used it. **And its power lost**: the machine that keeps its journal and its
databases on a pool, as `atomos test` tests it
(`atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s`), has its
reset button pressed while the pool is mounted and written to, and every
claim of the pool's holds again in the boot after. An installation's pool
waits for the installer: every claim the pool declares — its own, and the
journal's and the vault's runtime half kept on it — says it is not built where
it does not hold, and the acceptance test holds the gateway's two mounts to
**failing at boot by name** (`NOT_MOUNTED_YET` in
`crates/atomos-cli/tests/qemu.rs`): a mount that waited in silence would be the
boot Q-061 decided against, and the list falls away the day the installer makes
a pool.

## Pitfalls

**A scrub warns that it could not reset its throughput limit**: btrfs-progs
writes the device's limit under `/sys` before it starts, which the baseline
holds read-only; no limit was set, and the scrub runs at the pace the idle
class gives it.

**Every installation built today reports its mounts failed at boot.** Nothing
makes a pool before the installer exists; the failure is the machine saying so,
not a fault in the image.

**An encrypted pool's label appears only once it is unlocked** — not built
either. Its key will be derived from the vault's master key and stored nowhere,
so that a first pool holding the runtime vault is opened by what opens the vault
([Q-131](../planning/decided.md#q-131--an-encrypted-first-pool-opens-with-a-derived-key)).
Its mounts fail the same way.

**A pool is found by its name.** Two pools with one name on one machine — from
two configurations sharing disks — would be one label twice; the check step
refuses it within one configuration, and nothing can across two.

## Example

```yaml
# gw01.atomos.yaml
storage:
  pools:
    - name: system
      disks: 2
      subvolumes:
        - name: srv
          mount: /srv
```

A runner with no pool, which mounts what its hypervisor attaches — a cache by
its filesystem's UUID, and a subvolume of a volume labelled `scratch`:

```yaml
# runner.atomos.yaml
target: vm
mounts:
  - path: /srv/cache
    uuid: 0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b
  - path: /var/lib/builds
    label: scratch
    subvolume: data/builds
```

Realistic: [the office gateway](../../examples/office/gateway.atomos.yaml).

## See also

- [`systemd-unit`](systemd-unit.md) — the mount writer
- [the installer](../planning/the-installer.md) — who makes the pool
