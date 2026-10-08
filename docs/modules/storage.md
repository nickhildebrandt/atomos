# storage

## Summary

The image's half of the pools ([Q-061](../QUESTIONS.md#settled)). A pool is made
by whoever has its disks in front of them — the installer, on the machine — and
found by its name: the label of its filesystem is the pool's name. What the
image holds is everything else: `btrfs-progs`, to look at a pool, and one mount
unit per subvolume, at the subvolume's own `mount` or where the service that
keeps its state on it keeps it ([Q-093](../QUESTIONS.md#settled)).

A machine whose pool is not there fails each mount at boot, **within ten
seconds and visibly**: a machine whose data is not there is broken, and should
look broken rather than slow.

## Parameters

None of its own. It reads [the `storage` block](../schema/README.md#storage-says-how-many-disks-never-which):
each pool's `name` and each subvolume's `name` and `mount`, and a service's
`subvolume`, whose mount point is that service's state directory.

| Target | What it writes |
| --- | --- |
| `installation` | `btrfs-progs`, and a mount unit per subvolume |
| `vm` | Nothing yet. The disk's partitions are laid out empty and nothing makes them a filesystem ([Q-114](../QUESTIONS.md)); a mount that could only ever fail is not one to write |
| `network_boot` | Nothing: the check step refuses pools there, since there is no disk to keep them on |

## Prerequisites

[`apt`](apt.md) installs `btrfs-progs`; [`systemd-unit`](systemd-unit.md) writes
the mounts (`systemd::mount`), which is where everything below is decided. The
pool itself, its disks and its encryption are the installer's
([the installer](../planning/the-installer.md), step 2), not this module's.

## Declared ports

None.

## Hardening

Every mount is **`nodev` and `nosuid`**: nothing on a pool is a device node, and
nothing on it runs with more rights than whoever started it. Not `noexec`: a
service may keep what it runs where it keeps its state.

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
| A virtual machine with a pool gets no mount unit and no `btrfs-progs` | Q-114 |
| A machine without pools has no mount unit at all | Nothing that could fail |
| A step with nothing to mount is refused | Nothing is guessed |

The unit writer's tests (`crates/atomos-modules/tests/systemd.rs`) hold the
names to systemd's escaping — a dash, a dot at the start, a character beyond
ASCII, slashes doubled or a `.` in the path — and `Where=` to the path the name
says; a relative path, a `..`, something that is not a device, a `%`, a line
break, a space at either end or a backslash at the end, or an option with a
comma, a space or nothing in it is refused with nothing written. An **oracle**,
`systemd_verifies_every_mount_under_the_name_it_insists_on`, holds every name to
`systemd-escape --path` and has `systemd-analyze verify` load each unit, which
refuses one whose `Where=` is not the path its name says.

**Derived claims** — `storage:exists`, `disks`, `integrity`, `encrypted` per
pool and `storage:mounted`, `subvol` per mount — are described with
[the schema](../schema/README.md#storage-says-how-many-disks-never-which) and
answered once a pool exists. Until the installer makes one, the acceptance test
excuses them by name, and holds the gateway's two mounts to **failing at boot
by name** (`NOT_MOUNTED_YET` in `crates/atomos-cli/tests/qemu.rs`): a mount
that waited in silence would be the boot Q-061 decided against, and the list
falls away the day the installer makes a pool.

## Pitfalls

**Every installation built today reports its mounts failed at boot.** Nothing
makes a pool before the installer exists; the failure is the machine saying so,
not a fault in the image.

**An encrypted pool's label appears only once it is unlocked**, which the
runtime vault does — not built either. Its mounts fail the same way.

**A pool is found by its name.** Two pools with one name on one machine — from
two configurations sharing disks — would be one label twice; the check step
refuses it within one configuration, and nothing can across two.

## Example

```yaml
schema: 2
name: gw
storage:
  pools:
    - name: system
      disks: 2
      subvolumes:
        - name: srv
          mount: /srv
```

Realistic: [the office gateway](../../examples/office-gateway.atomos.yaml).

## See also

- [`systemd-unit`](systemd-unit.md) — the mount writer
- [`services`](services.md) — a service's state on a subvolume
- [the installer](../planning/the-installer.md) — who makes the pool
