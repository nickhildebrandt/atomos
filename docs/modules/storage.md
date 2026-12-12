# storage

## Summary

The image's half of the pools ([Q-061](../QUESTIONS.md#settled)), on ZFS
([decision 0054](../decisions/0054-zfs-the-one-filesystem.md), roadmap
M19.4). A pool is made on the machine — at its first start, by the machine
itself ([Q-370](../QUESTIONS.md#settled), roadmap M19.5, not built yet) — and
found by its name. What the image holds is everything else:

- **a unit that imports each pool**, `atomos-pool-import-<pool>.service`, with
  a time limit;
- **a unit that loads an encrypted pool's key**,
  `atomos-pool-key-<pool>.service`, given the key by the keyring as a
  credential and writing it nowhere;
- **one mount unit per dataset**, `mountpoint=legacy`, at the dataset's own
  `path` or where the service that keeps its state on it keeps it
  ([Q-093](../QUESTIONS.md#settled));
- **ZFS loaded at boot**, its cache — the ARC — held to a share of the memory
  atomos derives;
- **what looks after each pool**, and **`zed`**, confined, saying in the
  journal what the pools go through.

ZFS itself — its module, signed for the image's kernel, and its programs —
is the [`zfs`](zfs.md) module's. The configuration still says `subvolumes`;
each is a dataset `<pool>/<name>` now, and every configuration written for
Btrfs reads as it did.

A machine whose pool is not there **fails the pool's import at boot, within
the import's limit and visibly**, and every mount from the pool with it: a
machine whose data is not there is broken, and should look broken rather than
slow.

And **`mounts`** ([Q-114](../QUESTIONS.md#settled)): a filesystem that exists
already — a disk a hypervisor attaches, a cloud's volume, a stick — found by
its UUID or its label, a subvolume of it for btrfs, mounted the same way on
**every** target. It is the one storage a machine without pools has; nothing
is installed for it, because the kernel finds the filesystem's type itself.

## Parameters

None of its own. It reads [the `storage` block](../schema/README.md#storage-says-how-many-disks-never-which):
each pool's `name` and `encrypted`, and each subvolume's `name` and `path`,
and a service's `subvolume`, whose mount point is that service's state
directory. And [`mounts`](../schema/README.md#a-filesystem-that-exists-already-is-mounted-by-what-it-is):
each one's `path`, its `uuid` or `label`, and its `subvolume`.

| Target | What it writes |
| --- | --- |
| `installation`, `vm` | `/etc/modules-load.d/atomos-zfs.conf` and `/etc/modprobe.d/atomos-zfs.conf`; per pool `atomos-pool-import-<pool>`, `atomos-pool-key-<pool>` where it is encrypted, and `atomos-scrub-<pool>`, `atomos-trim-<pool>`, `atomos-device-errors-<pool>` and `atomos-pool-room-<pool>`, each a service and its timer; a mount unit per dataset; `zed` enabled, with two drop-ins; the keyring's table `/etc/atomos/credentials.d/storage` where a pool is encrypted |
| `network_boot` | Nothing: the check step refuses pools there, since there is no disk to keep them on |
| any, with `mounts` | A mount unit per mount, from `/dev/disk/by-uuid/<uuid>` or `/dev/disk/by-label/<label>`, with no `Type=` — or `btrfs` and `subvol=/<path>` for a subvolume — and nothing installed |

## Prerequisites

[`zfs`](zfs.md) installs OpenZFS, its programs and its unit for `zed`;
[`systemd-unit`](systemd-unit.md) writes the units (`systemd::install`,
`systemd::dataset`, `systemd::timer`, `systemd::change`, `systemd::harden`).
`atomos-init` writes the machine's **host ID**, `/etc/hostid`, of its machine
ID, before anything imports a pool ([atomos-init](../boot/atomos-init.md#the-machines-host-id)):
a pool carries the host ID of the machine that imported it last, and is not
imported by another without `-f`, which atomos never says.

**Datasets more, which are atomos's.** The first pool always holds the
journal: a dataset `<pool>/atomos-journal` — a name with a hyphen, which no
dataset a configuration declares can have — mounted at `/var/log/journal`,
`noexec` as well ([`journal`](journal.md)). Where PostgreSQL runs, the first
pool holds `<pool>/atomos-postgresql` at its data directory, `noexec`. And
where the vault opens at boot, the first pool also holds the runtime vault:
`<pool>/atomos-keyring`, mounted at `/var/lib/atomos-keyring/vault` for the
keyring alone, `nodev`, `nosuid` and `noexec`, by a unit the build writes with
the keyring's ([decision 0033](../decisions/0033-the-runtime-vault.md)). None
of their mount points can be a configuration's.

**Room of their own** (Q-287). The journal's and the runtime vault's datasets
each keep a ZFS `reservation`, which nothing else written to the pool can
take: the rest of the pool filled, journald still writes the boot to the kept
journal, and the keyring still keeps what it is handed. The journal's is what
`journal.size` says, or, where nothing does, a tenth of the pool at most 4 GiB —
journald's own sizing of a journal it is told nothing about; the runtime
vault's is 64 MiB, a file of kilobytes rewritten beside itself and ZFS's
metadata many times over. `atomos-pool-reserve-<pool>` sets them at every boot
once the pool is imported — a oneshot of a minute at most, a user of the
moment with `CAP_SYS_ADMIN` and `/dev/zfs` — so a pool made without them, or
one they were taken from, has them again; a reservation the pool has no room
for is said at the error level and fails the unit, and nothing waits for it.

### Imported, with a time limit, never forced

`atomos-pool-import-<pool>` runs before the local filesystems are mounted
(`DefaultDependencies=no`), after `systemd-modules-load` and udev's trigger:

1. a pool imported already is left as it is;
2. otherwise `zpool import` is asked what it finds, once a second: a pool seen
   whole (`ONLINE`) is imported at once; one seen with a disk missing is
   waited for ten seconds more, then imported as it is;
3. a pool not seen within a minute fails the unit, said at the journal's
   error level;
4. the import is `zpool import -N -o cachefile=none <pool>` — **never `-f`**,
   nothing mounted by ZFS, and no cache file, which a root in memory would
   not keep — and a pool that another host ID imported last is refused by ZFS
   and fails the unit, said the same way;
5. a pool imported in any state but `ONLINE` is said at the journal's error
   level: **never silently degraded**.

`TimeoutStartSec=3min` bounds the whole. A pool that is not imported fails
every mount from it (`Requires=`), and every service that keeps its state
there does not start.

### Encrypted with a key written nowhere

An encrypted pool's datasets are `aes-256-gcm`, `keyformat=raw`,
`keylocation=prompt`, each its own encryption root. Its key is 32 bytes the
vault derives for the pool — HKDF-SHA256 over the vault's key, `atomos pool
<pool>` ([Q-131](../planning/decided.md#q-131--an-encrypted-first-pool-opens-with-a-derived-key),
Q-369) — which the keyring gives `atomos-pool-key-<pool>` as the credential
`key` (`LoadCredential=key:/run/atomos-keyring/give`), and nobody else: the
keyring's table names the unit: a line `pool`, `atomos-pool-key-<pool>`,
`key`, `<pool>`, apart by tabs.
The unit loads it into each dataset that has it not yet
(`zfs load-key -L file://$CREDENTIALS_DIRECTORY/key`) and ends; systemd takes
its credentials away as it ends. Its datasets are mounted once it has — not
among the local filesystems everything waits for, which would wait for the
keyring that waits for them: a service that keeps its state there waits for
its mount all the same.

Two datasets of an encrypted first pool are needed before the vault is open:
**the runtime vault's**, which the keyring needs as it opens the vault, and
**the journal's**, which journald moves the journal onto while the machine
starts. They are encrypted with a key of their own, the **early key** (Q-399),
which is never one the vault derives and never opened by the vault: it is
opened the way the vault is.

- **The early key** is 32 random bytes of the machine's own, made at its first
  start (M19.5) or by the installer (M8.4), and never in an image. The pool
  keeps it sealed, in the user property `atomos:early-key` of its root: where
  a passphrase or the hypervisor opens the vault, as one line,
  `atomos-early-key <Argon2id header> <the key sealed with AES-256-GCM-SIV>`,
  under a key derived from that same passphrase with a salt of its own
  (`atomos_vault::EarlyKey`); where the TPM opens it, sealed by `systemd-creds`
  to the TPM under the same measurements as the vault's.
- **`atomos-early-unlock.service`** — `atomos-keyring early <way>`, written by
  the build, confined as the keyring is — reads the property once the pool is
  imported, opens it the way the vault opens (the passphrase asked once,
  asked again where it is wrong; the hypervisor's credential once), and gives
  the key to `atomos-early-key.service` alone, as the credential `key`
  (`LoadCredential=key:/run/atomos-early/give`, named by the unit and the
  credential in the address it connects from). It gives the passphrase a
  person typed to the keyring alone, so that nobody is asked twice; each is
  given once, and it ends when both are, or after five minutes.
- **`atomos-early-key.service`** loads it into both datasets and ends, within
  a minute. Both stay among the local filesystems: what gives their key waits
  for nothing that waits for them.
- A key that does not open, or does not load, stops the machine with the
  reason on its console (`FailureAction=halt`), as a vault that does not open
  does: no other way and no retry.

So the order at boot is: the pool imported, the early key opened, its
datasets' key loaded and the datasets mounted, the vault opened, the pool's
other keys given — each step with a time limit but the person typing
(decision 0054). Every other dataset keeps the key the vault derives (Q-369).
A configuration that encrypts a pool needs a vault, and a way it opens; the
check step says so.

### The ARC

ZFS keeps its own cache, the ARC, beside the kernel's page cache. Its most is
derived (`Config::arc_share`), said as the `arc` decision with its reason:

| The machine runs | The ARC holds at most |
| --- | --- |
| no PostgreSQL | half the memory |
| PostgreSQL, its buffers a share | half of what its buffers leave |
| PostgreSQL, its buffers a size | a quarter |

The image does not know the machine's memory: `/etc/modprobe.d/atomos-zfs.conf`
works it out as the module loads, from `/proc/meminfo`, in an `install`
command — and `/etc/modules-load.d/atomos-zfs.conf` loads the module early, so
that it is loaded so before anything imports a pool.

### Looked after

Every pool is looked after ([health and long operation](../planning/health.md)),
each by a oneshot of atomos's own and its timer, all `Persistent=yes`:

| Unit | When | What |
| --- | --- | --- |
| `atomos-scrub-<pool>` | monthly, spread over a day | `zpool scrub -w`: every block read and checked against its checksum, and repaired where there is a second copy |
| `atomos-trim-<pool>` | Sundays at three, spread over a day | `zpool trim -w`; a pool no disk of which takes a discard has nothing to trim, and says so |
| `atomos-device-errors-<pool>` | daily, spread over an hour | `zpool status -x`: anything but healthy fails the unit, each line said at the error level |
| `atomos-pool-room-<pool>` | daily, spread over an hour | how full the pool is; nine tenths fails the unit, said at the warning level ([Q-296](../QUESTIONS.md#settled)) |

No balance: ZFS has no chunks to rewrite.

**`zed`**, ZFS's event daemon, runs on every machine with a pool: enabled for
`multi-user.target` by the image — OpenZFS's own preset is left out of the
package — and started with its process ID and its state in a runtime
directory of its own. The scripts OpenZFS ships say every event — a disk
lost, a scrub's end, a checksum error — in the journal, under `zed`.

## Declared ports

None.

## Hardening

Every mount is **`nodev` and `nosuid`**: nothing on a pool is a device node,
and nothing on it runs with more rights than whoever started it. Not
`noexec`, but for atomos's own datasets: a service may keep what it runs where
it keeps its state.

**Every unit of the module's runs under the baseline**, as a user of the
moment, with `/dev/zfs` alone of the devices:

| Unit | Holds | Devices |
| --- | --- | --- |
| the import | `CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE` | `/dev/zfs`, and the disks (`block-sd`, `block-virtblk`, `block-blkext`) read and written: ZFS opens a pool's disks to write as it imports it, and the kernel holds that to the device policy of the process that asks |
| the key's | `CAP_SYS_ADMIN` | `/dev/zfs` |
| the scrub, the trim | `CAP_SYS_ADMIN` | `/dev/zfs` |
| the health's, the room's | nothing | `/dev/zfs` |

**`zed`** runs under a drop-in of atomos's over OpenZFS's unit (Q-091):
`AF_UNIX` and `AF_NETLINK` — the journal, and udev saying that a disk came or
went — `CAP_SYS_ADMIN`, which reading the pools' events takes, `/dev/zfs` and
the disks, and a runtime directory `/run/zfs-zed`. `systemd-analyze security`
scores OpenZFS's unit 9.4 and the drop-in 2.0; the machine holds it under 2.5
(`hardening:confined/zfs-zed.service`).

**There is no `/etc/fstab`** (master prompt D-30). Each mount is a unit named
as systemd names its path — `/srv/my-data` is `srv-my\x2ddata.mount` —
`Type=zfs`, `What=<pool>/<dataset>`, enabled for `local-fs.target`, and given
ten seconds once its pool is imported (`TimeoutSec=`): the wait for the disks
is the import's.

## Cut to atomos

**Checked:** 2026-12-12

What was read:

- OpenZFS 2.4's manual pages as the `zfs` module builds them:
  [`zpool-import(8)`](https://openzfs.github.io/openzfs-docs/man/master/8/zpool-import.8.html),
  [`zfs-load-key(8)`](https://openzfs.github.io/openzfs-docs/man/master/8/zfs-load-key.8.html),
  [`zfsprops(7)`](https://openzfs.github.io/openzfs-docs/man/master/7/zfsprops.7.html)
  (`mountpoint=legacy`, `encryption`, `keyformat`, `keylocation`),
  [`zpool-scrub(8)`](https://openzfs.github.io/openzfs-docs/man/master/8/zpool-scrub.8.html),
  [`zpool-trim(8)`](https://openzfs.github.io/openzfs-docs/man/master/8/zpool-trim.8.html),
  [`zed(8)`](https://openzfs.github.io/openzfs-docs/man/master/8/zed.8.html) and
  [`zfs(4)`](https://openzfs.github.io/openzfs-docs/man/master/4/zfs.4.html)
  (`zfs_arc_max`), and its own units, which atomos does not enable;
- [`systemd.mount(5)`](https://manpages.debian.org/trixie/systemd/systemd.mount.5.en.html)
  and [`systemd.service(5)`](https://manpages.debian.org/trixie/systemd/systemd.service.5.en.html)
  of Debian 13, for what `DefaultDependencies=no`, `TimeoutSec=` and
  `JobTimeoutSec=` count from;
- [`gethostid(3)`](https://manpages.debian.org/trixie/manpages-dev/gethostid.3.en.html),
  for the host ID's file and its byte order;
- the owner's decisions 0054 and Q-367 to Q-370.

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | Never `zpool import -f` | A pool another machine imported last is another machine's until somebody says otherwise; forcing it is how two machines write one pool |
| Security | An encrypted pool's key derived from the vault, given as a credential, written nowhere, `keylocation=prompt` | A key on a disk beside the pool it opens protects nothing; claimed (`storage:key_not_on_disk`) |
| Security | The runtime vault's and the journal's datasets encrypted with an early key of the machine's own, opened the way the vault is and never by it, sealed in a property of the pool (Q-399) | Nothing of an encrypted pool lies on it in clear, and the keyring and journald need theirs before the vault is open; claimed (`storage:early_encrypted`, `storage:early_key_sealed`, `storage:early_order`) |
| Stability | The journal's dataset reserves what `journal.size` says, or a tenth of the pool at most 4 GiB; the runtime vault's 64 MiB; set at every boot (Q-287) | A pool filled by other data left journald with nowhere to write and the boot's journal lost; sized as journald sizes the journal, so its whole share is there, and the keyring's many times what it holds; claimed (`storage:reserved`, `journal:boot_kept`) |
| Security | `aes-256-gcm`, `keyformat=raw` | ZFS's strongest cipher, authenticated; a key of 32 random bytes rather than a passphrase stretched |
| Security | Every unit under the baseline, as a user of the moment; `zed` confined, 9.4 to 2.0 ([measurement 0088](../measurements/0088-zed-confined.md)) | Root with everything root has is the exposure the baseline exists against |
| Stability | An import unit per pool, three minutes at most, an error said at `<3>` and the unit failed | A missing pool is a broken machine, said within the boot, not a boot that hangs |
| Stability | A degraded pool imported after ten seconds, and said | Its data is there; refusing it would take a machine down for a disk the mirror exists to lose |
| Stability | `mountpoint=legacy`, no cache file | The units, not ZFS, decide what is mounted where and when; a root in memory keeps no cache |
| Stability | Scrub monthly, trim weekly, health and room daily | What goes bad silently is found within a month; a full pool is seen at nine tenths |
| Speed | The ARC half the memory, less beside PostgreSQL | The ARC gives memory back later than the page cache; a database's own cache is not cached twice |
| Logging | `zed` saying every event in the journal; every unit's errors at their level | §12d: one journal, a failure visible where everything else is |

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/storage.rs`:

| Assertion | Why it is there |
| --- | --- |
| Each dataset — two with a `mount`, one a service keeps its state on, the journal's — has a mount unit, `What=<pool>/<name>`, `Type=zfs`, requiring and after the pool's import, ten seconds, `noexec` for the journal's alone, enabled for `local-fs.target`; nothing of btrfs's, no device by label | The image's half, whole |
| The import unit: early, after modules-load and udev, a oneshot that remains, three minutes, a dynamic user with `CAP_SYS_ADMIN` and `CAP_DAC_OVERRIDE`, `/dev/zfs` and the disks; `import -N -o cachefile=none`, never `-f`; the errors said at `<3>`; enabled | Imported, bounded, never forced |
| ZFS loaded at boot, its ARC's `install` line at 50 %, and at 35 % beside PostgreSQL's 30 % | The ARC derived |
| An encrypted pool's key unit: requiring the import and the keyring, `LoadCredential=key:/run/atomos-keyring/give`, a oneshot that does not remain; the keyring's table line, `0600`; its dataset not among the local filesystems | The key written nowhere |
| An encrypted first pool: `atomos-early-key.service` early, requiring the import and `atomos-early-unlock.service`, `LoadCredential=key:/run/atomos-early/give`, halting the machine as it fails, loading the journal's and the runtime vault's datasets alone; the journal's mount requiring it and among the local filesystems; the pool's own key unit loading the declared dataset alone. A plain first pool has none | Q-399: the early datasets opened before the rest |
| The first pool's reservations: `atomos-pool-reserve-<pool>` early, a oneshot of a minute requiring and after the import, `CAP_SYS_ADMIN` and `/dev/zfs`, enabled for `local-fs.target`, reserving the journal's dataset a tenth of the pool and the runtime vault's 64 MiB; room said as no number refused | Q-287: the journal outlives a full pool |
| Each pool's four services and timers: their commands, a dynamic user, after the import, `/dev/zfs`, `CAP_SYS_ADMIN` for the scrub and the trim alone; their calendars, persistent and enabled; no balance | Looked after |
| `zed`'s drop-ins: its command, its families, its capability, its devices, its runtime directory; enabled for `multi-user.target` | Confined |
| A virtual machine's pool is imported as an installation's is | Q-370: the machine makes both |
| A machine without pools has no mount unit, no import, nothing of ZFS's | Nothing that could fail |
| A step the planner does not make — no pool, no share or one of nought, a mount said in fewer parts — is refused | Nothing is guessed |
| A runner VM's two `mounts` — one by UUID, one a subvolume by label — are units from `/dev/disk/by-uuid/…` with no type, and from `/dev/disk/by-label/…` as `btrfs` with `subvol=`, `nodev,nosuid`, enabled, their devices waited for ten seconds | Q-114: on any target, with nothing installed |

**Behaviour (L2).** The import's own script, run by `sh` with a stand-in for
`zpool` (`crates/atomos-modules/src/storage.rs`): a pool seen whole is
imported once, one imported already is left alone; one seen without a disk is
imported after its wait and said at `<3>`; one not seen, or refused, fails
and says so. The reservations' script, with stand-ins for `zpool` and `zfs`:
a tenth of a pool of 10 GiB, 4 GiB of one of a terabyte, 64 MiB for the
runtime vault; a reservation refused said at `<3>`, the other set, the unit
failed; a pool not there sets nothing. The claims' scripts, run the same way
(`crates/atomos-config/tests/expectations/storage.rs`): a mirror's line and no
device's name with `mirror-` in it; the disks counted as a number; the cipher,
the key loaded and raw, and none on a plain pool; the key's location
`prompt`; the early datasets each their own encryption root, the early key
kept sealed and in no file, and the order of the boot's moments, with a
stand-in `systemctl`, failing for each one out of its place or never reached;
the dataset's whole name; and the host ID against this machine's own
machine ID.

The unit writer's tests (`crates/atomos-modules/tests/systemd.rs`) hold the
names to systemd's escaping and refuse a path, a dataset's name, a unit it
needs or an option a unit cannot say; an **oracle**,
`systemd_verifies_every_mount_under_the_name_it_insists_on`, has
`systemd-analyze verify` load each.
`systemd_analyze_scores_every_hardened_daemon_under_its_ceiling` holds `zed`'s
drop-in under 2.5 and OpenZFS's unit alone over it.

**Derived claims**, per pool:

| Claim | Asks | Broken by |
| --- | --- | --- |
| `storage:imported/<pool>` | `zpool list` names it | not broken: everything mounted from it stands on it |
| `storage:disks/<pool>` | at least as many disks by their paths as declared | not broken |
| `storage:integrity/<pool>` | a `mirror-N` in its layout, or none where `mirrored: false` | not broken |
| `storage:encrypted/<pool>` | each dataset atomos mounts from it: `aes-256-gcm`, its key available, `raw` — or `off` | not broken |
| `storage:key_not_on_disk/<pool>` | each encrypted dataset's `keylocation=prompt`, and no credentials of the key's unit left | a `keylocation` of a file, set and taken back |
| `storage:early_encrypted/<pool>` | an encrypted first pool's journal and runtime vault datasets: `aes-256-gcm`, their key available, `raw`, each its own encryption root | not broken |
| `storage:early_key_sealed/<pool>` | the property `atomos:early-key` sealed as the early unit writes it, the journal's `keylocation=prompt`, and neither the key unit's credentials nor `/run/atomos-early` left | a `keylocation` of a file, set and taken back |
| `storage:early_order/<pool>` | the early unit ready, then the early key loaded, then the journal's and the runtime vault's mounts, then the keyring ready, then each pool key unit started, by systemd's own timestamps | not broken: the order is the units' |
| `storage:reserved/<pool>` | the journal's dataset's `reservation` at least what `journal.size` says, or any where the machine sizes it, and the runtime vault's at least 64 MiB | each reservation set to `none`; mended by running `atomos-pool-reserve-<pool>` again |
| `storage:scrubbed_monthly`, `trimmed_weekly`, `errors_watched`, `room_watched` | the timer active | stopping it |
| `storage:scrubs`, `trims`, `device_errors`, `room` | the service run to its end, where the pool is imported | a drop-in that fails the scrub and the trim; the others not |

Per dataset, `storage:mounted<path>` (`FSTYPE` zfs, of what is mounted there
last) and `storage:dataset<path>` (`SOURCE`, the dataset's whole name); and
once, `storage:hostid` (the C library's host ID is the machine ID's last group
of eight digits that is not nought, broken by another in `/etc/hostid`),
`storage:arc` (`zfs_arc_max` as the load worked it out, broken by writing
nought) and `storage:zed_said` (`zed` in this boot's journal). `zed` is
`hardening:confined/zfs-zed.service` and `hardening:running/zfs-zed.service`.

**Until the machine creates its pools** (M19.5), every claim about a pool, its
datasets, the journal's and the runtime vault's on it and PostgreSQL's says it
is not built where it does not hold — on every target — and
`unbuilt-storage-pools` is said; the host ID, the ARC and `zed` hold without a
pool, and are asked as they are. The acceptance tests:

- **the gateway** holds its import and its mounts to failing at boot by name
  (`NOT_MOUNTED_YET` in `crates/atomos-cli/tests/acceptance/booted.rs`), and
  the runner its own (`a_virtual_machine_boots_from_the_disk_it_was_built_as`);
- **`a_machine_with_a_pool_loads_the_openzfs_its_build_signed`** has root
  create the pool on the pool's partition as the machine is to — `zpool
  create` and `zfs create -o mountpoint=legacy` — exports it, and has the
  image's own import and mounts take it: asked again, every claim of the
  pool's, its datasets', the machine's and `zed`'s holds, the scrub and the
  trim run under their confinement;
- **`a_machine_keeps_the_host_key_its_first_boot_made`** makes the pool the
  same way on a boot before its two, so that its host key is kept on it.

The pool on a file instead of a disk (L3) cannot be tested where the tests
run: there is no `/dev/zfs` on a build machine, and none is loaded for a test.

## Pitfalls

**Every machine built today reports its pool's import failed at boot.**
Nothing creates a pool before M19.5; the failure is the machine saying so,
within a minute, not a fault in the image.

**A virtual machine's pool partition is still written as btrfs by the
build** (Q-118) until the machine creates its pool itself: the import finds
no pool on it. An encrypted pool is allowed on a virtual machine since Q-370
and Q-399: the machine makes it and its keys, never the build.

**The early key is made by the machine or the installer, and nothing makes it
yet** (M19.5, M8.4). Until then an encrypted first pool stops the machine at
the early key, and its early claims are not built. Where the TPM opens the
vault, the image carries no early unit: the installer seals the key to the
TPM and writes the unit it is opened by (M8.4).

**The backup takes btrfs's snapshots** of a pool's top level, which a ZFS
pool has not: nothing is backed up until it takes ZFS's (M19.6), and its
claims say they are not built (`unbuilt-backup`).

**A pool imported by another machine last is refused**, as ZFS refuses it
without `-f`. A machine's disks moved into another machine — whose machine ID
and so host ID differ — are imported there by hand, once, with `zpool import
-f`, and the machine's own import takes it after.

**A pool is found by its name.** Two pools with one name on one machine — from
two configurations sharing disks — would be refused by `zpool import`, which
lists both; the check step refuses it within one configuration. And a pool is
not named as ZFS names a kind of device — `mirror`, `raidz`, `draid`, `spare`,
`log`, `c0` — which `zpool create` refuses.

## Creating a pool by hand

Until the machine creates its pools (M19.5), a pool is made as the tests make
it — on the machine, as root, on the disk the pool is to have:

```sh
zpool create -o ashift=12 -O mountpoint=none -O canmount=off \
    -O compression=lz4 -O atime=off -O xattr=sa -O acltype=posixacl \
    data /dev/disk/by-id/<disk>
zfs create -o mountpoint=legacy data/srv            # each dataset declared
zfs create -o mountpoint=legacy data/atomos-journal # and atomos's own
zpool export data
systemctl restart atomos-pool-import-data.service
```

An encrypted pool's datasets each take `-o encryption=aes-256-gcm -o
keyformat=raw -o keylocation=prompt` and the key the vault derives, which only
the machine's keyring gives: that is M19.5's to do.

## Example

```yaml
# gw01.atomos.yaml
storage:
  pools:
    - name: system
      disks: 2
      subvolumes:
        - name: srv
          path: /srv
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

- [`zfs`](zfs.md) — OpenZFS, built and signed for the image's kernel
- [`systemd-unit`](systemd-unit.md) — the unit writers
- [decision 0054](../decisions/0054-zfs-the-one-filesystem.md) — ZFS, the one filesystem
