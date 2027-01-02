# storage

## Summary

The image's half of the pools ([Q-061](../QUESTIONS.md#settled)), on ZFS
([decision 0054](../decisions/0054-zfs-the-one-filesystem.md), roadmap
M19.4). A pool is made on the machine — at its first start, by the machine
itself ([Q-370](../QUESTIONS.md#settled), roadmap M19.5), never by a build —
and bound to the machine by the GUID it was created with, kept on the ESP,
which its import takes it by and by nothing else. What the image holds is the
units that make it and keep it:

- **a unit that creates each pool**, `atomos-pool-create-<pool>.service`, on
  the disks marked as its members, once every one is there and empty;
- **a unit that imports each pool**, `atomos-pool-import-<pool>.service`, with
  a time limit;
- **a unit that loads an encrypted pool's key**,
  `atomos-pool-key-<pool>.service`, given the key by the keyring as a
  credential and writing it nowhere -- where the pool holds a dataset of
  its own key, a declared one or a project service's: a pool of the early
  key's datasets alone, as a router's state pool is, has none
  (`Config::pool_key_unit`, the one answer the backup and the claims read
  too, REQ-STORAGE-353);
- **one mount unit per dataset**, `mountpoint=legacy`, at the dataset's own
  `path` ([Q-093](../QUESTIONS.md#settled)), held where the pool lost it;
- **a unit that says the datasets each pool lost**,
  `atomos-pool-lost-<pool>.service`, without root;
- **a unit that reads the device vault's record**, on the pool that keeps
  it, `atomos-device-vault-record.service`: `atomos-pools vault <pool>
  <dataset>`, after the keyring and the device vault's mount, which it
  wants -- its question places the device vault (the coordinator's K3 of
  2026-12-30) -- and before the device vault's gate, which
  reads the record of what the pool was given -- the entry
  `<pool>/atomos-keyring#vault`, which the pool's creation plans with the
  pool's own -- and says one word to the keyring on its socket
  `/run/atomos-keyring/device`, which its `/run` of its own shows it alone:
  `make` where the entry is planned, recording it made once the keyring
  answers it made or kept, and `lost` where it is made, found or absent on
  a pool with a record; a record that cannot be read is said, and nothing
  asked ([keyring](keyring.md), decision 0033 as amended 2026-12-27,
  D-20261225-0413-3). Not Storage's case, which opens no socket: a case of
  its own, `Root::DeviceVaultRecord` ([systemd-unit](systemd-unit.md)), in
  the machine's user namespace, where ZFS answers; it fails only where the
  keyring does not answer;
- **ZFS loaded at boot**, its cache — the ARC — held to a share of the memory
  atomos derives, and its block cloning off;
- **what looks after each pool**, and **`zed`**, confined, saying in the
  journal what the pools go through.

ZFS itself — its module, signed for the image's kernel, and its programs —
is the [`zfs`](zfs.md) module's. Each of a pool's `datasets` is the ZFS
dataset `<pool>/<name>`.

A machine whose pool is not there **fails the pool's import at boot, within
the import's limit and visibly**, and every mount from the pool with it: a
machine whose data is not there is broken, and should look broken rather than
slow.

**What outlives a start is a dataset of a pool, and nothing else**
([D-20261229-1348](../planning/decided.md)): persistent storage is ZFS alone,
encrypted as the standard, so the module mounts no filesystem found by its
UUID or its label, and `validate` refuses a `mounts:` block at its line,
naming the decision. A medium a person plugs in and opens for a while is no
entry of a machine's file.

A person's home a pool's dataset holds -- at `/home/<person>`, or above it,
as one at `/home` holds every home -- hides the home the image makes. Who
gives it to its person, `0700`, depends on where it lies
([below](#a-persons-home-is-given-its-owner-by-what-makes-it);
D-20261223-0423-2, D-20261226-1659).

### A person's home is given its owner by what makes it

Without its owner the person's session writes nothing of its own: on the
versions machine (2026-12-25) the Secret Service could not make its store
under `~/.local/share` and failed, and the Clocks' alarm service, which
writes nothing until an alarm is set, would have failed at its first write.
So a home below a dataset's top is made the person's, `0700`, once, by the
start that finds it not there -- as the image makes the home it carries --
and nothing gives it again; a dataset's top that is a home is, for now,
given at every start:

| The home | Given its owner by |
| --- | --- |
| A pool's dataset at the home | The start, at every start once the local filesystems are mounted: `/etc/tmpfiles.d/atomos-homes.conf`, `d /home/<person> 0700 <person> <person> -` -- root's as ZFS makes it for the pool's units, the dataset's top is given to its person however it came to be, made at the first start, received from a backup or declared since. It stays so until roadmap M6.39's dataset homes are made the measured way: a folder of the person's in a dataset, which the service manager makes (block homefolder) |
| A home below a dataset's top | The start that finds it not there yet, once: `/etc/tmpfiles.d/atomos-homes.conf`, `d /home/<person> :0700 :<person> :<person> -`, applied once the local filesystems are mounted, before any session -- made the person's where it is not there, as for a person declared since or a dataset received from a backup without it, and left as it is found where it is |

A home below a dataset's top that another account holds -- made again
without its owner, or given to somebody else -- is left as it is found,
since what is in a person's home is theirs to put right, and said by name,
the account found and the one wanted (D-20261223-0423-2): under `atomos
test` by its claims (`storage:owner<home>`, `storage:group<home>`,
`storage:mode<home>`, below), and on the running machine in the health
alert of the storage category of atomos's `status`
([M17.51](../planning/roadmap.md), 05-statusstorage), whose reader of each
such home's owner, group and mode gives a deviation there and one journal
line. Until that reader lands, it is said only under `atomos test`. The
session still starts on it.

A dataset of an encrypted pool is mounted once the vault gives its key,
after the start's rules: a home at its top stays root's, and a home below
it that is not there yet is not made, so `atomos validate` holds it as
[`unbuilt-encrypted-home`](../warnings/unbuilt-encrypted-home.md) until
roadmap M6.39's open item is built.

## Parameters

None of its own. It reads [`pools`](../schema/README.md#storage-says-how-many-disks-never-which):
each pool's `name`, `disks`, `survives`, `encrypted`, `external` and `capacity`,
and each dataset's `name`, `path`, `holds` and `zfs` -- the two a
dataset's properties ([each dataset by what it
holds](#each-dataset-by-what-it-holds)), never both on one dataset. A
pool's `accelerate` it does not read yet: `validate` refuses it until the
installation's plan is built. And
`users`: each person's name, whose home a dataset may hold.

| Target | What it writes |
| --- | --- |
| `installation`, `vm` | `/etc/modules-load.d/atomos-zfs.conf`, the module's options, `/etc/modprobe.d/atomos-zfs.conf`, the ARC's share, `/etc/atomos/zfs-arc-share`, and `atomos-zfs-arc.service`, which writes its most at every start; `atomos-zfs-hostid.service`, which writes the machine's host ID at every start, and `/etc/hostid` laid empty for it; `atomos-pools` at `/usr/lib/atomos/atomos-pools`, written by the build; per pool `atomos-pool-create-<pool>`, `atomos-pool-import-<pool>`, `atomos-pool-key-<pool>` where it holds a dataset of its own key, `atomos-pool-lost-<pool>`, which says the datasets it lost, and `atomos-scrub-<pool>`, `atomos-trim-<pool>`, `atomos-device-errors-<pool>` and `atomos-pool-room-<pool>`, each a service and its timer; a mount unit per dataset, and its place, where it lies beside `/var`, an empty directory root's (0755), so that no start makes it ([decision 0094](../decisions/0094-one-state-model.md), STD-STRUCT-27); `zed` enabled, with two drop-ins; the keyring's table `/etc/atomos/credentials.d/storage` where a pool is encrypted |
| `installation`, `vm`, but where the backup acts on the pools | `/etc/udev/rules.d/91-atomos-zfs.rules`: `KERNEL=="zfs", SUBSYSTEM=="misc", MODE:="0600", OWNER:="root", GROUP:="root", OPTIONS+="static_node=zfs"` -- `/dev/zfs` root's alone, read after OpenZFS's rule, kept at every start of udev by the static node (attack-r35-1, roadmap M19.76) |
| any, with `desktop` or a sound card | `/etc/atomos/session-places.conf`: for each person of `desktop.users`, each place of the home a program of the session sees -- the shell's parts' `~/.config/dconf`, read, and the compositor's `~/.local/state/atomos-compositor`, written (decision 0361), from `atomos_programs::SESSION_HOME_PLACES`, the lists their units bind them from --, and for each person the sound stack runs for, WirePlumber's state, `~/.local/state/wireplumber` (`atomos_programs::SOUND_HOME_PLACES`), written, and each directory of its base's path (`~/.config`; `~/.local`, `~/.local/state`), `d <path> :0700 - - -`, owned by the person as the person's unit makes it -- no owner named, which would have the C library ask `nscd` over a unix socket, a family the unit may not open (measured 2026-12-30); and per person `atomos-session-places-<person>.service`, which applies the lines below that person's home as that person, holding no right (`systemd-tmpfiles --create --prefix=/home/<person>`, `ProtectHome=tmpfs` with that home alone bound in over it, `BindPaths=/home/<person>` -- the unit module's `Exception::OwnHome`, CONTRIBUTING §15.20 --, `RequiresMountsFor=/home/<person>`), once a start, at boot, wanted by and before the session, the shell's parts and WirePlumber's unit that bind them: made where they are not there and left as they are where they are; a home that is not the person's fails the unit, saying why in the journal (`Permission denied`), and is never re-owned, and the parts start all the same, each place it does not find unbound and its defaults in its stead (D-20261226-1659). A unit for each person of `desktop.users` and of the sound stack, though the session opens for the first alone: a place made for a person no session opens for yet is one their first does not wait for. Its `RequiresMountsFor=` pulls the home's mount in at boot, so where the home is a dataset of an encrypted pool (held on this base, `unbuilt-encrypted-home`) `multi-user.target` waits for that mount, as it does for a service whose place is on it; and a shell part's restart asks the unit again, so a home that is not the person's is said again at each. The file is not in `tmpfiles.d`, so that `systemd-tmpfiles-setup.service` never applies it as root |
| any, with `desktop` or a sound card | `/etc/atomos/session-places.conf`: for each person of `desktop.users`, each place of the home a program of the session sees -- the shell's parts' `~/.config/dconf`, read, and the compositor's `~/.local/state/atomos-compositor`, written (decision 0361), from `atomos_programs::SESSION_HOME_PLACES`, the lists their units bind them from --, and for each person the sound stack runs for, WirePlumber's state, `~/.local/state/wireplumber` (`atomos_programs::SOUND_HOME_PLACES`), written, and each directory of its base's path (`~/.config`; `~/.local`, `~/.local/state`), `d <path> :0700 :<person> :<person> -`; and per person `atomos-session-places-<person>.service`, which applies the lines below that person's home as that person, holding no right (`systemd-tmpfiles --create --prefix=/home/<person>`, `ProtectHome=tmpfs` with that home alone bound in over it, `BindPaths=/home/<person>` -- the unit module's `Exception::OwnHome`, CONTRIBUTING §15.20 --, `RequiresMountsFor=/home/<person>`), once a start, at boot, wanted by and before the session, the shell's parts and WirePlumber's unit that bind them: made where they are not there and left as they are where they are; a home that is not the person's fails the unit, saying why in the journal (`Permission denied`), and is never re-owned, and the parts start all the same, each place it does not find unbound and its defaults in its stead (D-20261226-1659). A unit for each person of `desktop.users` and of the sound stack, though the session opens for the first alone: a place made for a person no session opens for yet is one their first does not wait for. Its `RequiresMountsFor=` pulls the home's mount in at boot, so where the home is a dataset of an encrypted pool (held on this base, `unbuilt-encrypted-home`) `multi-user.target` waits for that mount, as it does for a service whose place is on it; and a shell part's restart asks the unit again, so a home that is not the person's is said again at each. The file is not in `tmpfiles.d`, so that `systemd-tmpfiles-setup.service` never applies it as root |

## Prerequisites

[`zfs`](zfs.md) installs OpenZFS, its programs and its unit for `zed`;
[`systemd-unit`](systemd-unit.md) writes the units (`systemd::install`,
`systemd::dataset`, `systemd::timer`, `systemd::change`, `systemd::harden`).
`atomos-zfs-hostid.service` writes the machine's **host ID**, of its machine
ID, to `/etc/hostid` before anything creates or imports a pool
([atomos-pools](../boot/atomos-pools.md#the-machines-host-id)): a pool
carries the host ID of the machine that imported it last, and is not
imported by another without `-f`, which atomos never says. It runs
`atomos-pools hostid` as root holding no capability, the file -- laid empty
by the build -- the one path it may write (the program manifest's
`Root::KernelParameters`), under an AppArmor profile of its own, enforced as
the ARC's is: `hardening:confined/atomos-zfs-hostid.service`, and it stays
active once it gave the host ID, `hardening:running/atomos-zfs-hostid.service`.

**Datasets more, which are atomos's.** The first pool always holds the
journal: a dataset `<pool>/atomos-journal` — a name with a hyphen, which no
dataset a configuration declares can have — mounted at `/var/log/journal`,
`noexec` as well ([`journal`](journal.md)). And
where the vault opens at boot, the first pool also holds the device vault:
`<pool>/atomos-keyring`, mounted at `/var/lib/atomos-keyring/vault` for the
keyring alone, `nodev`, `nosuid` and `noexec`
([decision 0033](../decisions/0033-the-runtime-vault.md)). This module writes
its mount, as it writes every dataset's, through the
[unit module](systemd-unit.md)'s `dataset`: the step that makes the pools
carries the input `device vault` -- the pool, and `early` where the early
key opens the dataset or `plain` -- makes `/var/lib/atomos-keyring` and the
mount point root's alone (0700), and has the mount require and follow the
pool's import and, where the input says `early`, `atomos-early-key.service`.
The [keyring](keyring.md)'s unit wants the mount and starts after it, and
requires nothing of it. None of their mount points can be a configuration's.

**What the services keep** ([decision 0094](../decisions/0094-one-state-model.md)).
The root is a verified image with a writable layer in memory over it, so what
a service writes under `/var/lib` is gone at the next start unless something
keeps it. Where a service keeps what protects somebody -- Kea's leases on a
machine that hands out addresses, the threat feeds' zones and lists where
it runs threat protection, BlueZ's bonds where it has Bluetooth
(`<pool>/atomos-bluetooth` at `/var/lib/bluetooth`, `root:root 700`, 16 MiB:
lost, every paired device must be paired again), the keys of the scanners a
person confirmed where it runs the scan service (decision 0224: a desktop,
once the Desktop root takes it, roadmap M22.130) -- each place is a
**dataset of its own on the first pool**, `<pool>/atomos-kea`,
`<pool>/atomos-feeds` and `<pool>/atomos-scand`, mounted at the path the
service and its package know -- `/var/lib/kea`, `/var/lib/atomos-feeds`,
`/var/lib/atomos-scand`
-- as PostgreSQL's is: `noexec`, its root its service's (`_kea:_kea 750`,
`atomos-feeds 755`, `atomos-scand 755`, as Debian's unit and the threats
and desktop modules say), with room of its own (32, 128 and 16 MiB,
Q-287), the early key where the pool is
encrypted (Kea and the fetcher do not wait for the vault; Q-399 amended),
never sent to a backup hub (the coordinator's K7 (a), D-20261230-0806-14).
No program is told another path -- Kea 2.6 refuses a
lease file outside `/var/lib/kea` anyway -- and nothing lies between: no bind.
systemd orders a unit after the mount its `StateDirectory=` is on and requires
it, so a pool that did not import keeps Kea and the fetcher down rather than
starting them over an empty place in memory. systemd gives a state directory
its owner only as the unit starts, and a network's Kea starts only where its
card is there; so each place's owner and mode are also a rule of
`tmpfiles.d(5)` the build writes from the model's own place
(`/etc/tmpfiles.d/atomos-state.conf`, `d /var/lib/kea 0750 _kea _kea -`),
which `systemd-tmpfiles-setup.service` applies at every start once the local
filesystems are mounted -- the places' datasets among them, as the journal's
dataset is given its owner by systemd's own rule. A place is its service's
though the service never started on this start. That rule sets a
persistent place's state again at every start, which the owner refuses
(D-20261226-1659, D-20261226-1701): it is written through the one writer
of `tmpfiles.d` lines as a member of the closed list
`atomos_config::repairs::RepairDebt` -- `StatePlacesOwned`, as the homes'
file's dataset tops are `DatasetHomesGiven`, its homes below a top made
once (`:`) and no repair -- until 05-datasetsonce makes each dataset with
its owner and mode once,
and the image's audit refuses any other such line (CONTRIBUTING §12b). What a
service makes again at its next start is kept nowhere, and the image's audit
refuses a unit whose state
directory the model does not name, and a kept place's unit whose owner or
mode is not the model's. A machine without a pool keeps every place in
memory: said as a decision, and as the required warning
[`state-in-memory`](../warnings/state-in-memory.md) where a place's loss
leaves somebody unprotected.

**The diagnostic record** (decision 0352). Where the image raises detail
(`diagnostics`), the pool that keeps the journal holds the record in a
dataset of its own, `<pool>/atomos-record`, mounted at
`/var/log/atomos-record`; journald's
namespace keeps its files in `/var/log/journal/<machine-id>.atomos-record`,
which no mount of a build can name. The same rules file gives the dataset
journald's owner and mode, `d /var/log/atomos-record 2755 root
systemd-journal -`. It holds no line for the directory named by the
machine's ID: a link made there, or the directory removed where the image
raises no detail, at every start, would be a line on a persistent place
beyond the closed list, which the image's audit refuses (CONTRIBUTING
§12b). The link is the state pool's reserve unit's instead (decision 0352,
section 6, as amended 2027-01-01): `atomos-pools reserve`, its word
`record`, lays it at every start before the record's journald starts, and
its word `no-record` takes it away where the image raises no detail; what
is there and no link -- a directory journald filled while the link was
missing -- is refused and said (`pool-record-place-refused`), never
removed. The same act gives the dataset its reservation and its quota, a
tenth of the journal's largest room each; its removal where the image no
longer raises detail is the pools' own act still to come.

**The timers' records** (roadmap M24.61). systemd keeps when each persistent
calendar timer last fired as a file of its own in `/var/lib/systemd/timers`,
`stamp-<timer>`, whose time is the moment; a timer that finds its moment
passed since then fires once as it starts -- never once for each moment
missed -- under its own random delay, and one that finds no record writes one
of the start's own time and waits for its next moment (systemd.timer(5),
`Persistent=`). Every machine with a pool
keeps them on it, as a place of the state model: `<pool>/atomos-timers`,
`root:root 755` as PID 1 makes the directory, 64 MiB of room (the least a
place keeps, decision 0094, amended 2026-12-24), so that a
scrub, a trim, a check or a backup missed while the machine was off is made
up once at its next start. systemd orders and requires every persistent
timer after the mounts that hold the directory (its implicit
`RequiresMountsFor=/var/lib/systemd/timers`), so no timer reads the records
before the dataset is mounted -- and where the pool did not import, no
persistent timer starts, as no service whose place is on the pool does.
Unlike chrony's state, which is rebuilt rather than kept so that the clock
never waits for a pool, what waits here is upkeep alone, on a machine whose
pool failure already took every kept place; a record kept in memory where
the pool is missing would be a second path for one directory. On a
machine without a pool the records are in memory and the run is not made
up: said as the build's decision, and named in `state-in-memory` where
another place raises it.

**The clock's saved time is a place nothing waits for** ([decision
0094](../decisions/0094-one-state-model.md), amended 2026-12-22): on every
machine with a pool, `<pool>/atomos-timesync`, mounted among the local
filesystems at `/var/lib/systemd/timesync`, `atomos-time 755`, with 64 MiB
of its own (the least a place keeps), where the time service keeps the last time its clock was known
synchronised ([time](time.md#the-clock-at-start)). Its unit reaches it by
`ReadWritePaths=-` and no `StateDirectory=`, so it neither waits for the
mount nor requires it: a pool that did not import leaves the file in
memory, and the clock starts all the same. Without a pool it is in memory,
which the build says and does not warn of -- the clock is set from its
servers either way. It alone makes no pool one the machine uses: a pool
with no dataset, no backups and no other place is refused as before, rather
than claim its disks for an empty file.

**Room of their own** (Q-287). The journal's and the device vault's datasets
each keep a ZFS `reservation`, which nothing else written to the pool can
take: the rest of the pool filled, journald still writes the boot to the kept
journal, and the keyring still keeps what it is handed. So does the services'
kept state, 128 MiB: a lease is a line, a zone a few MiB, each written beside
itself and renamed. The journal's is what journald fills at most — a tenth of
the filesystem it keeps the journal on, 4 GiB at most, journald's own sizing
of a journal it is told nothing about (journald.conf(5)), which the pool's
size bounds — and the room of journald's writes above it, a hundredth of the
pool, at least 128 MiB and at most 512 MiB, and never less than a rotation of
every journal the machine keeps charges — its tested three and one for each
person it declares, in journald's files of 16 MiB at most
([journal](journal.md#files-of-16-mib)): no field (decision 0100). The
least holds the claims' own load on a full pool — every attack, its logging
and a rotation —, the most that and a service logging 200 lines a second.
**Below a pool of about 50 GiB, a full pool with sustained logging at some
hundred lines a second may lose lines for seconds, and the journal says how
many**; journald takes lines again by itself once the flood ends (decision
0094, amended 2026-12-24 and 2026-12-25); the runtime
vault's is 64 MiB, a file of kilobytes rewritten beside itself by its one
writer: what OpenZFS may charge one writer on a full pool (decision 0094,
amended 2026-12-24). `atomos-pool-reserve-<pool>` sets them at every boot
once the pool is imported — a oneshot of a minute at most, root
(`Root::PoolUpkeep`) with `CAP_SYS_ADMIN` and `/dev/zfs` — so a pool made without them, or
one they were taken from, has them again; a reservation the pool has no room
for is said at the error level and fails the unit, and nothing waits for it.

**A pool that can keep them.** What a pool leaves its datasets is less than
its partition: OpenZFS takes 4.5 MiB for the labels and the boot region,
counts only whole metaslabs -- sixteen at the least, each a power of two and
at least 16 MiB, so a partition of 512 MiB or more loses less than a
sixteenth -- gives a device of more than 64 metaslabs' one to its embedded
log, and keeps back its slop, a thirty-second of the pool, at least 128 MiB,
at most 128 GiB and at most half of it, the log's metaslabs given back to
the room up to half the slop (zfs(4), zpoolprops(7), and what OpenZFS said
of new pools in a test guest, `data/openzfs/new-pools.txt` of
`atomos-config`, which a QEMU test holds it to).
`atomos_config::schema::storage::reservable` works that out as
OpenZFS 2.4.5 does -- the release atomos builds, which a test holds the
`zfs` module to, since 2.4.5 itself changed the metaslabs -- less 32 MiB for
the pool's metadata; `pool_size` is what `zpool get size` says, the embedded
log's metaslab with the rest, counted by the pool's layout
(`atomos_hardware::redundancy::Layout`): `zpool get size` counts a stripe's
and a RAIDZ's every member, parity among them, and a mirror's one; the
datasets have a stripe's every member, a mirror's one and a RAIDZ's all but
its parity -- a member's room times those, a model of a RAIDZ's room that
leaves its padding out -- so each member keeps its share. `Config::least_member` gives the least partition
each member is, in whole mebibytes, that keeps what the state pool reserves:
640 MiB, the least a pool is -- the journal's tenth and its room, the
device vault's 64 MiB, the services' 128 MiB and the most headroom a medium
asks of it, a tenth of its room ([Q-509](../QUESTIONS.md#settled)), always
fit there. `atomos install` refuses a
disk whose pool
would be smaller before it writes anything; and `atomos test` stands in a
member's disk at least that large ([the world's disks](../boot/testd.md#the-worlds-disks)).
So the reservation holds on every disk a machine is built or installed on,
and `storage:reserved` holds the machine to the rule whole: `atomos-pools
reserved` reads each reservation back through ZFS's library and judges the
journal's by the one function the act that sets it calls,
`atomos_journal::room::reservation` -- a tenth of the pool's size, at most
4 GiB, and its room above it, for the machine's journals.

### Created at the first start, never forced, never degraded

**Interim, until block 04-poolsinsetup.** By Q-370 as amended on
2026-12-20 the installer creates the pools, and no step at the first start
follows; until that block builds it, the creating unit below stands, and
with it the coordinator's ruling of 2026-12-23 on a stop during the
creation (held off, said at the info level, roadmap M19.58) -- interim in
the same sense, gone with the unit.

A pool's disks are **marked** before the machine first starts (Q-370): a
virtual machine's by the installer as it writes the machine's disk
([decision 0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md)),
its pool's partition empty, of atomos's own GPT type `a9bfc33b-a71f-4296-b2bf-445dbabb14dc` and named
`<pool>:<n>` — the pool's name, a colon, the member's number from one — and
an installation's the same way by the installer, a partition on each disk
(M8.4). A pool's name is 32 characters at most, so that the name fits a GPT
entry.

**Listed, not merely marked** (Q-370). A mark is what anybody can write on a
disk they put in, on any bus — USB, an SD card, Thunderbolt, FireWire, a SATA
disk plugged in while the machine runs. So whoever marks a member also
**lists** it, by its partition's GUID, on the ESP the machine boots from:
`EFI/ATOMOS/members.id`, a line per member, `<pool>:<n> <partition GUID>
<transport>` — `atomos install` on every disk's ESP, `atomos installer
write` on a virtual machine's disk, and `atomos test` for the disks it
stands in. A member is a partition whose GUID is listed for its pool and number
**and** whose type and name are what the list says, carried as the list says,
its GUID on no other partition; anything else is never one:

- a partition marked as one of the pool's and not listed is passed over —
  never read, never written — and named at the journal's warning level;
- a listed partition of another type or name refuses the pool, naming it: which
  is meant is a person's to say;
- a listed partition carried otherwise than the list says refuses the pool,
  naming it with both, and is never read (below);
- a listed GUID on more than one partition refuses the pool — at its first
  start and at every import — naming every partition it is on: one of them is
  a copy, and none is picked;
- a list that names no member of a number the pool has refuses it at once; a
  listed member missing is waited for its minute, and then refuses it, as
  ever;
- **an image without the list**, or with a line of it that does not say
  what carries the member's disk, creates no pool, and says so: nothing is
  guessed.

**GUIDs nobody foresees.** The list is only as good as the GUIDs on it: one
anybody could work out is one anybody could write on a stick. So no member's
GUID is derived from anything: each is drawn from the system's randomness
as its disk is laid out — by `atomos install`, by `atomos installer write`
for a virtual machine's disk, and by `atomos test` — one way for every disk
(`atomos_engine::disks::drawn`, Q-543). What is marked is listed there and
then, and nothing is rebuilt from it: a virtual machine's disk written twice
from one build has other members' GUIDs each time.

The disk's and the ESP's own GUIDs stay derived from the configuration: no list
names them.

**Carried as it was marked** (Q-370). A GUID nobody foresees is still no
secret against whoever holds the disk: it is in the disk's table and on the
ESP, to read and copy onto a stick. So the list says, for each member, what
carried its disk as it was marked — `internal`, fixed in the machine (ATA,
NVMe, SCSI, virtio: on no bus anybody can put a disk on or take it off), or
`external` (USB, an MMC or SD card, Thunderbolt, FireWire, a disk sysfs calls
`removable`, or one whose PCI device the kernel calls `removable`, behind a
port the firmware says is external, as an NVMe disk in a Thunderbolt enclosure
is). The `vm` target writes `internal`, a hypervisor's virtio disk; `atomos
test`'s stand-ins are QEMU's virtio disks, `internal`; `atomos install` writes
what the kernel says of each device it writes — a file, an image written onto
a disk later, `internal` — and so will the installer (M8.6); and `external`
only for a pool whose configuration allows it (below), refusing to write a
disk it finds external for any other. The machine takes a listed member only
where it finds it carried so: one listed `internal` and found on USB is a
copy, refused with both named and never read.

**External by the configuration, never by the list** (Q-370). The list is on
the ESP, which nothing signs: whoever can write it could list their own stick
as `external` and put it in. So whether a pool's members may be on a disk
anybody can take out at all is the pool's own field, which the image carries
signed with the rest of it:

```yaml
# appliance.atomos.yaml
pools:
  - name: data
    disks: 1
    external: true        # default false: the machine's own disks alone
    datasets:
      - name: srv
        path: /srv
acknowledge:
  - warning: data-without-backup
    digest: 7701a109d2b17fe8f3d867184b9e62dd971e22ec0a9e5b20b9a9cf5f0a55309e
    because: the appliance writes its readings to the office's archive every hour
  - warning: pool-on-external-disks
    subject: data
    digest: f1cd8b0d49e8e0028fb7c5aa9e7e1b96b3cb146725bf2a121545015b3253f896
    because: the appliance stands in a locked rack, its one disk an SD card
```

A pool that does not say `external: true` refuses a member found on such a
disk — at its first start and at every import, whatever the list says of it
— the reason named at the journal's error level and the partition never read.
One that does takes it, as the list names it, and says so once at the
journal's notice level, naming what carries it: a machine started from a USB
stick, or a mini PC whose one disk is an SD card, keeps its pool there.
Refusing every external disk — atomos's first answer — cost exactly those
machines every pool; taking any the list names — its second — let the ESP
decide what only the configuration should. A configuration that allows it is
told what it allows, [`pool-on-external-disks`](../warnings/pool-on-external-disks.md):
whoever reaches the machine's ports can carry a member away, and whoever can
write its ESP as well can put a copy in its place — a build error until it is
acknowledged where the pool is not encrypted, and a warning where it is. A
virtual machine's pool is never external: its disk is the build's, which the
hypervisor attaches as one of the machine's own, and `atomos validate` refuses
the field there.

**What is left** (Q-370), outside what this defends, as any write to a disk
before or around the machine is:

- `members.id` is on the ESP, which nothing signs: whoever can write the ESP
  can list their own disk — as whoever can write any unencrypted disk of the
  machine can change what it holds. Of a pool that does not say `external`,
  only a disk fixed in the machine, which takes opening it; of one that does,
  a stick. On an **encrypted** pool a pool put in its place lacks the key the
  vault derives for it, and opens nothing.
- The moment between `atomos-pools`' look and ZFS's import: a member
  pulled and a copy put in under the same kernel name within it is imported.
  A copy beside the members, under any partition GUID, is refused (above).
- A copy carried as the original was — a disk cloned onto another of the same
  kind — that **replaces** the real one before the machine's first start,
  with no original left beside it to show two partitions with one GUID, is
  taken: a substitution of the hardware before the first boot, as any such
  substitution is, out of scope.

Nothing else is ever a member: not a disk by its path, not one that holds
anything.

**Bound by its GUID** (Q-370). A mark is a GPT type and a name — anybody can
write both on a stick — so a mark says where a pool may be created, never
which pool is the machine's. That is its GUID, which ZFS draws as it
creates the pool: kept, once the pool is created and before it is imported,
in `EFI/ATOMOS/pools.id` on the ESP the machine booted from, a line per pool,
`<pool> <guid>`. The ESP is the one place of the machine's own that outlasts
a boot and is open before any pool is: the root is the image's and forgets,
the host ID is made of the machine's ID at every start, and a pool cannot
keep what says which pool it is. The machine's ID is kept there already
([Q-130](../planning/decided.md#q-130--the-machine-id-beside-the-pool-on-the-esp));
`atomos-init` mounts the ESP at `/efi` for the running machine, root's alone
(`umask=0077`), and keeps that ID there
([atomos-init](../boot/atomos-init.md#the-machines-id)). A GUID kept is never
kept over with another, and a line a crash cut short — no line's end — is read
as never written; any other line binds no pool, and fails the units.

`atomos-pool-create-<pool>` runs before the pool's import, which requires it,
early, as root with what the import holds (below: what ZFS makes is its
maker's). It runs one program, **`atomos-pools create <pool> <disks>
<survives> internal|external cachefile=none autoexpand=on autoreplace=off
failmode=wait|continue`** — the fourth
word the pool's `external`, each word after it one of the pool's own
properties as `<name>=<value>`, `failmode` its role's ([each pool by its
role](#each-pool-by-its-role-in-every-state)), its block shift the act's own: the larger of
12 and the base-2 logarithm, rounded up, of the largest physical block of its members'
disks, at most 16, OpenZFS's `ASHIFT_MAX` (decision 0054 as amended 2026-12-24)
([atomos-pools](../boot/atomos-pools.md)), and its `autotrim` the act's own
too: `on` where every member lies on an NVMe or a virtual machine's disk,
which frees a block at once and cheaply, `off` where any member is a SATA,
SAS or USB disk, or one of no known class, whose trim the weekly
`atomos-trim-<pool>` does instead (zpoolprops(7) `autotrim`; roadmap
M19.20); a unit that names either word itself is refused. `autoexpand=on`
grows the pool once each member of a device is replaced by a larger one
(zpoolprops(7) `autoexpand`); a member is a partition, which ZFS does not
grow where its disk grows: that waits for the partition's own growth
(roadmap M19.23); `autoreplace=off` puts nothing found in a member's place by
itself, as a replacement is a person's act (roadmap M19.20) — which asks ZFS's own libraries
(`atomos-zfs`, [decision 0054](../decisions/0054-zfs-the-one-filesystem.md)
as amended 2026-12-23) and runs no shell, `zpool` or `zfs`, as every unit of
a pool does:

1. where the pool's GUID is kept — every start after the first — it does
   nothing: nothing is looked at, and **nothing is ever created again**,
   whether its disks are there or not;
2. otherwise it reads each disk's table through sysfs, finds the partitions
   of the member type named for the pool on the machine's own disks, and
   reads the four places ZFS writes its labels on each. It waits a minute at
   most, looking once a second, for every member from one to `disks`; then it
   decides:
   - made, where a member holds the pool, committed, of its name and
     last had by **this machine's host ID**, every such member one GUID — a
     pool this machine created whose GUID a crash kept it from keeping, which
     it keeps now and says at the journal's notice level; it imports the
     pool, as a creation leaves the pool it creates, and finishes the
     creation where the crash cut it before its root's record ([a dataset
     made once](#a-dataset-made-once));
   - create, where every member is there, of one size within
     16 MiB and at least 64 MiB — what `zpool create` takes without `-f` —
     and empty; laid out in one top-level device that survives what the
     pool does -- `mirror` of every member where it survives all but one,
     `raidz1` to `raidz3` of every member otherwise -- and a stripe where it
     survives none: `survives` as written, else the most the decision table
     says of its count of disks, until the installation's plan reads their
     medium (M19.17, M19.18) -- where the table lays the count out in
     several devices, `validate` refuses the pool until then, as a pool
     keeps the layout it is created with;
   - and otherwise refuses at the journal's error level: a member missing
     after its minute, twice, of another size, too small, or holding anything
     that is not a pool's label, the signature of another format, or a pool
     of another name, another host ID or none, or two GUIDs, named — **never
     a degraded pool, never one written over, never another's taken**; and a
     machine without a host ID or without its ESP at `/efi` creates nothing;
3. it says `creating the pool <pool> on <layout>` -- the layout as `zpool
   create` is told it, `mirror /dev/vda6 /dev/vdb6` -- at the journal's info
   level and creates the pool (`zpool_create()`) with the vdev tree of that
   layout, the pool's own properties and every
   feature of the pinned release enabled, as `zpool create` enables them —
   **never forced** — and a creation that fails fails the unit, said at
   `<3>`, and the import and every mount with it. Among the pool's own
   properties the act sets itself, as it sets `ashift` and `autotrim`,
   `compatibility=openzfs-2.4`: the features of the older of the two
   slots' series (`atomos_zfs_model::compatibility::created`, the two-slot
   rule; the image's own, as the act knows no other slot's image at a
   machine's first start), so that the image before a change of series
   still imports a pool the newer one made
   ([decision 0054](../decisions/0054-zfs-the-one-filesystem.md)); a unit
   that names it is refused, and only the migration of a change of series
   raises it (roadmap M19.24). The pool's mark `atomos:begun` is among
   them, written in the transaction that creates the pool, and the record
   of its datasets is given to its root
   ([a dataset made once](#a-dataset-made-once)). The root dataset's other
   properties are not given here: the import gives them before it makes
   any dataset -- at the first start all of them, later only one the
   configuration changed -- so nothing is ever written to the root before
   they hold;
4. the pool's GUID, read from its state, is kept on the ESP, synced before
   the import runs; a GUID not kept -- or not read, the look at the pool
   made failing -- lets the pool go again by its name (`zpool_export()`,
   never forced) and fails the unit — `the pool <pool> is
   created, and let go: its GUID is not kept, which the next start keeps
   (<why>)` — and the next start finds it made, and keeps it.

`TimeoutStartSec=3min` bounds the whole. The unit may write the ESP's
`EFI/ATOMOS` alone (`ReadWritePaths=/efi/EFI/ATOMOS`), and the ESP is
unmounted only once it has ended (`RequiresMountsFor=`). The place has no
`-`: the unit must write its record there, so a machine where it is not
there fails the unit at its start, systemd saying the place, rather than
run it without the right. It is spelt as atomos's directory's one
spelling, `atomos_init::esp::DIRECTORY`: the kernel's FAT driver names the
directory as PID 1 looked it up, systemd compares the unit's place with
that name byte for byte, and a place spelt otherwise is left read-only --
every write there fails as on a read-only file system, and the record
writer then says the directory's two spellings at the error level. A shutdown that
comes while it runs stops it, as it stops every early unit (`Conflicts=`
and `Before=shutdown.target`), and the act holds that stop off where it
may not end (M19.58): while a member is waited for it ends with nothing
written, said at the info level; while labels are cleared or the pool is
created it ends once the pool is created and its GUID kept, said there
too -- within systemd's stop timeout of the unit, after which systemd
kills it. Where systemd 257 follows the stop with `SIGKILL` at once
(roadmap M24.79), and wherever the power goes, the next start finds the
pool as a crash leaves it, below.

**Safe against a crash anywhere** — checked at the next start: a creation
writes the pool's labels and then commits its first transaction, so a
member cut short holds labels that never committed one. `atomos-pools`
tells those from a pool — an uberblock of a transaction after nought whose
own checksum holds, so that a sync a lost power tore commits nothing —
clears them, as `zpool labelclear` would, and creates the pool again; a
pool committed is `made`. Before it creates one it marks each member's four
places (the marker below, in the label's first 8 KiB, which ZFS never
writes), so that labels `zpool create` wrote torn within a block, before
the pool committed, are still read as its own creation's
(`a_creation_cut_while_zpool_create_writes_its_labels_is_cleared_again`);
and once the pool committed -- `zpool_create()` returns after its first
sync -- the markers are taken away, flushed, before its GUID is kept, so
that no member of a pool made carries one that could vouch for its labels
should they fail one day
(`a_pool_made_keeps_no_marker_and_a_cut_before_it_is_still_a_pool`,
`a_member_of_a_pool_made_is_never_cleared_however_its_labels_fail`); a
power lost between leaves a pool committed beneath its markers, a pool's,
whose markers the next start takes away as it keeps the GUID (`made`). It clears **only on two checks that fail
closed**, independent of each other. The labels': every one of the four
places is noughts or a label as `zpool create` writes it — noughts where ZFS
writes nothing, and the boot environment, the configuration and the
uberblock ring each with ZFS's embedded checksum holding (`ZEC_MAGIC`, then
the SHA-256 of the block with the checksum's words replaced by the block's
place on the device, as OpenZFS's `zio_checksum_label_verifier` says; the
digest is OpenSSL's) — at least one is, and no uberblock in any is past
transaction group nought. The signatures': no ext2/3/4, XFS, Btrfs, LUKS,
swap, md RAID, LVM2, bcache, VDO, NTFS, exFAT, FAT, ISO 9660, squashfs,
EROFS or F2FS signature, and no partition table, where libblkid looks for
it. A member that fails either holds something else, named where its
signature says it, and is never cleared or taken. **The clearing is safe against a crash
too**, in three steps each flushed before the next: a marker at the start of
each place -- one sector, `atomos-writing`, the place's offset and their
SHA-256, which only atomos writes and only on labels it found a creation's
or on the noughts it creates a pool on -- then noughts over the rest of
each place, then over each marker. Every
state a lost power leaves -- cut at any sector, in any order the device
writes the second step in -- is noughts or the creation's labels, under a
marker or not, or, once all four places carry their markers, a marker before
whatever the noughts made of the rest; the next start reads each as the
creation cut short and clears again. A marker vouches only for what it was
written on: where fewer than four places carry one, each must be noughts or
the creation's label beneath it; where all four do, a label torn beneath
it, as a lost power leaves the clearing's noughts or the creation's labels
-- but never anything in the rest of the label's first 8 KiB, the pad ZFS
never writes and the clearing writes noughts over (`vdev_label_init()`,
OpenZFS 2.4.5). So whatever is written over a member while it is marked --
a file system made on the partition, from its byte 512 on, the marker's
sector kept -- takes it out of the clearing's hands: the formats the
signatures know write in the pad or are found by their magic further in,
and the signatures are looked for as independently as before. A pool's
committed labels stay a pool's, marker or not
(`a_clearing_cut_at_any_sector_is_cleared_again_at_the_next_start`,
`only_atomos_s_own_marker_at_its_place_makes_a_place_one_it_clears`,
`a_file_system_made_over_a_clearing_cut_short_is_refused_by_name`,
`any_place_of_a_clearing_cut_anywhere_written_over_is_never_cleared`,
`a_format_written_from_byte_512_on_beneath_every_marker_is_never_cleared`).
What remains is data of no format the signatures know, written beyond the
pad of every place after a clearing was cut in its second step, the pads
untouched: it would be cleared, as the places of labels are, and nothing
else of it. What
it rests on is that a device writes a sector whole or not at all. One that
tears the marker's own sector leaves a place that is something else, and the
member is refused by name at every start: a person who knows the partition
to be the machine's own member zeroes it (`blkdiscard --zeroout
/dev/<partition>`), and the next start creates the pool. The clearing before
block zfsjoin wrote each place's noughts at once, and a power lost in it
left that refusal without the marker. After the creation, the import gives the
root's properties, which the creation gives none of -- and after, only one
the configuration changed, as each dataset's (step 8); each
dataset is made once, as the pool's record of its datasets says ([a dataset
made once](#a-dataset-made-once)) -- by the import where it has no key, by
the key units with their key, its own encryption root, read from the
credential, the early key derived the same at every start. A start cut short at any step leaves nothing, or
what the next completes -- a kill at any instant among them
(`a_creation_killed_between_any_two_of_its_steps_is_finished_by_the_next_start`).
**A stop is held off where systemd waits for it**: a shutdown or a reboot while
the creating unit runs is held off by `atomos-pools` -- the first process of
a PID namespace of its own, which takes no `SIGTERM` it does not ask for --
and asked for where the act may end: while a member is waited for, the
unit then ending with nothing written, and once the pool is created and its
GUID kept, never while labels are cleared or the pool is created; each said
at the info level, the unit ending well. Its unit is stopped by `SIGTERM`,
never `SIGKILL` at once: blocked and read from a signal descriptor of the
program's own, it reaches the first process of a PID namespace, which the unit
says for the build's audit (`X-AtomosStopAnswered=`, `Stopped::HeldOff`). The unit's stop timeout, systemd's
default of 90 seconds, bounds the wait: a creation that hangs past it, on a
dying disk, is killed and the unit failed at the error level
(`a_pool_created_during_a_shutdown_is_whole_or_made_anew_and_imported_at_the_next_start`,
roadmap M19.58, and `a_stop_ends_the_wait_for_a_member_and_never_a_clearing`).
Debian's systemd 257 does not always wait: where it takes the namespace's
first process for none of its own children (`src/core/service.c`,
`service_set_main_pidref()`, which it does of each of 20 starts by hand on
an idle machine, measured, and of a creation among the boot's units too, a
race: the shutdown's test and the RAIDZ's accept either end, each checked
whole by `crates/atomos-cli/tests/acceptance/stop_ends.rs`) and the
process is alone in its unit, as the
creation is, it sends `SIGKILL` right after `SIGTERM` (`src/core/unit.c`,
`unit_kill_context_one()`, `unit_kill_context()`), and the stop is a kill at
any instant, which the next start finishes as above -- until systemd 263,
which hands the process over as its own child (roadmap M24.79).
The model's tests cut one short between each two of its steps, within
the marking and the unmarking after each write, and between a mirror's
members, on a machine of stand-ins (the disks and sysfs as files); and on a
real disk, a partition of the pooled machine's scratch disk under OpenZFS
itself, a creation run in a process of its own is killed by `SIGKILL` after
each of its acts -- each write of the clearing, the marking and the
unmarking, `zpool create`, the GUID kept -- and the next start finishes it,
the pool committed kept, never created again, and imported unforced with
its record whole
(`a_creation_on_a_real_disk_killed_between_any_two_acts_is_finished_by_the_next_start`,
run where ZFS is by `a_machine_whose_power_is_cut_imports_its_own_pool_at_the_next_start_without_force`;
[REQ-ZFS](../specification/zfs.md)).

### Imported, with a time limit, never forced

`atomos-pool-import-<pool>` runs before the local filesystems are mounted
(`DefaultDependencies=no`), after `systemd-modules-load` and udev's trigger,
and after the ESP's mount it reads the GUID off (`RequiresMountsFor=`).
Where the vault opens at boot and the machine keeps its device vault on a
pool, it -- as the pool's creation -- requires the barrier before the pools,
`atomos-pcrphase-pools.service`, and comes after it: the moment the vault's
seal opens in is over before ZFS reads anything on the disks (roadmap
M4.60). A
shutdown cancels it where it is still to start, as it does every early unit
(`Conflicts=` and `Before=shutdown.target`), so that a reboot asked at the
first start, while the pool is created, never starts it once the ESP is
unmounted. It does this:

It runs one program, **`atomos-pools import <pool> internal|external
standard|<percent> <property>=<value>... [<dataset> <property>=<value>...]...`**
— each dataset followed by its own properties ([each dataset by what it
holds](#each-dataset-by-what-it-holds)) — the third word
the share its headroom keeps, `standard` or as the configuration writes it
([the headroom](#the-headroom)) — which asks ZFS's own libraries
(`atomos-zfs`, [decision 0054](../decisions/0054-zfs-the-one-filesystem.md)
as amended 2026-12-23) and runs no shell, `zpool` or `zfs`:

1. it reads the GUID kept and the devices to take it from — each
   a listed member every look of the creation's takes: none kept — a pool
   this machine never created — anything the creation would refuse, or **any
   other partition, or disk without one, that carries the pool's labels of
   that GUID** — a member copied onto a stick under another partition GUID —
   fails the unit, said at the journal's error level, naming it; one whose
   labels cannot be read fails it too, never taken for one that holds none;
2. a pool imported already — the one its creation just made — is not
   imported again, and **fails the unit where its GUID is another**;
3. otherwise the members are read again, and libzfs searches those devices
   alone (`zpool_search_import()`) each time the kernel makes or removes a
   node in `/dev`, told by inotify — **ZFS never looks at any other
   device**, and with no member there yet it is not asked at all; the wait
   is the kernel's event, never a look once a second — and only the pool of
   that name **and that GUID** counts: seen whole (`ONLINE`), it
   is imported at once; seen with a disk missing, it is waited for ten seconds
   more, then imported as it is;
4. a pool not seen within a minute fails the unit, said at the journal's
   error level — and a pool of its name with another GUID, there instead, is
   said too, and never imported. Its GUID kept, **it is never created
   again**: a machine whose pool is gone says so at every start;
5. the import is `zpool_import_props()` of the configuration found, with
   `cachefile=none` — from the members alone, by the GUID,
   **never by the name, never forced**, nothing mounted by ZFS, and no cache
   file, which a root in memory would not keep — and a pool that another host
   ID imported last is refused by ZFS and fails the unit, said the same way;
6. a pool imported in any state but `ONLINE` is said at the journal's error
   level: **never silently degraded**;
7. the root's properties are given, before any dataset is made and as
   each dataset's are (step 8), so that nothing is ever written to the
   root before they hold; then each dataset that has no key is given to
   the pool as its record says
   ([a dataset made once](#a-dataset-made-once)): made where the record
   never had it -- a new pool, or a dataset a configuration added since --
   or a start cut short its creation, and said where the pool lost it --
   its headroom among them where its record plans one ([the
   headroom](#the-headroom));
8. each dataset there, made now or before, is given its own properties
   where the configuration changed them since atomos last gave them -- each
   dataset's own record of what it gave, `atomos:given`, which holds its
   properties given now alone and so stays within what ZFS keeps of a user
   property; a record that cannot be read gives the dataset nothing, said
   at the error level -- so that a configuration that changes what a
   dataset holds changes the dataset it made long ago, and not only one
   made after: each set once, said at the notice level with its value
   before and after (`pool-property-given`). One found otherwise than
   atomos last gave it, set so since, is said at the warning level
   (`pool-property-departed`) and left, never set back (D-20261223-0423-2),
   which the dataset's claim fails on; the root's properties are given so
   too, before any dataset is made. One ZFS refuses is said at the error
   level, naming the dataset and the property, and the rest given: the unit
   goes on (D-20261225-0413-3). A key unit does the same for the datasets
   of its key, once its key is loaded.

`TimeoutStartSec=3min` bounds the whole. A pool that is not imported fails
every mount from it (`Requires=`), and every service that keeps its state
there does not start.

### The headroom

Every pool atomos creates keeps a share of itself free of every dataset
([Q-509](../QUESTIONS.md#settled), the owner's default that costs
capacity; research zfs-tuning §5.1): **a tenth on rotational disks, a
twentieth on flash**. OpenZFS asks for more than a tenth free, and its
allocator turns to its slow best fit once a metaslab is down to about four
per cent; copy-on-write needs room even to delete. The share is kept by the
dataset **`<pool>/atomos-headroom`**: empty, mounted nowhere, its
`refreservation` the share of the room the pool's datasets have as it is
made -- its root's `used` and `available` -- which the root counts as used
and no other dataset is given.

- **Made once**, by the pool's first import: the record a pool is created
  with plans it ([a dataset made once](#a-dataset-made-once)), and the
  import makes it with its reservation (`lzc_create()`, the property in
  the list it is made with, so that a reservation the pool has no room for
  is refused and the dataset made for it destroyed again). OpenZFS sets the
  reservation in a transaction after the one that makes the dataset, so a
  start cut between the two leaves it without one: the import that finds
  it planned and there sets it as its making would have. It is never set
  again once the record says it was made -- a reservation a person let go
  stays let go; a pool made before it carries no
  plan of it and is given none (decision 0082). One taken away is lost as
  every dataset of the record is: said, and never made again.
- **Its share** is the members' medium's, read of their disks as it is
  made (`atomos_hardware::headroom`, the disks' one reading of their class):
  the most any member asks, and a tenth for a disk whose medium is not
  known -- one another machine provides, as a virtual machine's -- so that
  no pool is given less room than its medium may need.
- **Written lower** in the configuration, `pools[].headroom: 5%`, it is a
  weakening held until acknowledged
  ([`pool-headroom-lowered`](../warnings/pool-headroom-lowered.md)); a
  tenth, or more, is turned away, as a written `survives` is. `validate`
  plans the state pool's least member with the most a medium asks
  (`Config::least_member`).
- **The room watch** judges how full the datasets are of what the
  headroom leaves them (`atomos_zfs_model::state::Room::beside`): nine
  tenths of that. Its warning names, where deleting a file frees nothing
  a snapshot holds, first the oldest snapshots its backup already sent,
  to destroy, and more disks; and only last, as a weakening a person takes
  on, the headroom let go -- `zfs set refreservation=none
  <pool>/atomos-headroom` and the bytes it gives -- with the command that
  gives it back, `zfs set refreservation=<bytes> <pool>/atomos-headroom`;
  `storage:properties` fails while it is let go. atomos destroys nothing
  by itself.

### Each pool by its role, in every state

A pool's role is the first of these that holds of it
(`atomos_config::schema::storage::role`): `external` where its members may
be on disks anybody can take out ([Q-370](../QUESTIONS.md#settled)),
whatever it holds; `state` where it holds the machine's state (its one
pool, or the one that says `holds: [state]`); `backups` where it holds its
site's backups; `data` otherwise. The role sets the pool's `failmode` where
it is created, once, and answers each state it may be in -- one table, from
which this one is shown, each cell naming the record that decides it:

| Role | A member absent at the start | A member's writes failing | A member taken out under a writer | Full | Its key not loaded | The vault not open |
| --- | --- | --- | --- | --- | --- | --- |
| `external`, `failmode=continue` | imported without it once it has been missing for ten seconds, never forced, said at the error level; its health check fails until it is back and resilvered (decision 0054, roadmap M19.46) | as on `data` by OpenZFS's own rule, not measured on this role: a disk that fails every write fails the probe after it too, the pool is suspended and its `failmode` decides; one whose bad sectors are not its labels' answers the probe, the pool stays online and is never suspended, so `failmode` is never asked and its writers are held, under `continue` too (measurement 0529, roadmap M19.71, M19.81) | `continue`: the pool suspended, each write after it answered with an error at once and what the cache holds still read, so that no program hangs on the disk and the machine can still shut down (Q-370, measurement 0529) | the room watch warns from nine tenths of the room the headroom leaves, where deleting frees nothing a snapshot holds naming first the oldest snapshots its backup sent, to destroy, and more disks; last, as a weakening a person takes on, `zfs set refreservation=none <pool>/atomos-headroom` and the bytes it gives, with the command that gives them back (Q-296, Q-509, archreview R28-9) | its datasets stay shut and what keeps its state there does not start; nothing else stops (Q-499, roadmap M7.34) | its key, which the vault derives, is not given: its datasets stay shut (Q-369) |
| `state`, `failmode=wait` | imported without it once it has been missing for ten seconds, never forced, said at the error level; its health check fails until it is back and resilvered (decision 0054, roadmap M19.46) | as on `data` by OpenZFS's own rule, not measured on this role from outside: a disk that fails every write fails the probe after it too, and the pool is suspended, `wait` holding its writers; one whose bad sectors are not its labels' answers the probe, the pool stays online and is never suspended, and its writers are held (roadmap M19.81); with OpenZFS's own injector, which spares the probe, it was degraded, not suspended, and the machine ran out of memory (measurement 0529, roadmap M19.71) | `wait`: the pool suspended, each write and each read it cannot answer waits until the device is back and the operator resumes the pool, `zpool clear`, and goes on; atomos clears nothing (decision 0054, measurement 0529) | as for `data`; the journal's, the device vault's and each place's reservation keep writing (Q-287, decision 0094) | as for `data`; the journal's and the device vault's datasets open by the early key, which the vault does not derive (Q-399) | the journal's and the device vault's datasets open by the early key; every other stays shut (Q-399, Q-369) |
| `backups`, `failmode=wait` | imported without it once it has been missing for ten seconds, never forced, said at the error level; its health check fails until it is back and resilvered (decision 0054, roadmap M19.46) | as on `data` by OpenZFS's own rule, not measured on this role: a disk that fails every write fails the probe after it too, the pool is suspended and its `failmode` decides; one whose bad sectors are not its labels' answers the probe, the pool stays online and is never suspended, so `failmode` is never asked and its writers are held, under `continue` too (measurement 0529, roadmap M19.71, M19.81) | `wait`: the pool suspended, each write and each read it cannot answer waits until the device is back and the operator resumes the pool, `zpool clear`, and goes on; atomos clears nothing (decision 0054, measurement 0529) | as for `data`; each machine it pulls fills its share of nine tenths of the room the headroom leaves, and nobody else's (Q-454, roadmap M10.24, Q-509) | its datasets stay shut and what keeps its state there does not start; nothing else stops (Q-499, roadmap M7.34) | its key, which the vault derives, is not given: its datasets stay shut (Q-369) |
| `data`, `failmode=wait` | imported without it once it has been missing for ten seconds, never forced, said at the error level; its health check fails until it is back and resilvered (decision 0054, roadmap M19.46) | every write failing from outside, as a disk fails: OpenZFS's probe of the disk after a failed write fails too, so the pool is suspended at once and `wait` holds its writers; the kernel's memory stays where it was; once the disk is whole, `zpool clear` and the writers go on. About one write in three failing likewise, within two seconds. Bad sectors failing, not the labels': the probe passes, the pool stays online and is never suspended, so `failmode` is never asked, and a block laid on a bad sector is written there again without end while its writers wait (roadmap M19.81); the kernel's memory stayed where it was, at the emulated disk's pace, under `wait`, for four minutes. Under OpenZFS's own injector, which spares the probe, the same writing again filled the memory; what it keeps there is not pinned, and a disk failing faster than the emulated one is not measured (measurement 0529, roadmap M19.71) | `wait`: the pool suspended, each write and each read it cannot answer waits until the device is back and the operator resumes the pool, `zpool clear`, and goes on; atomos clears nothing (decision 0054, measurement 0529) | the room watch warns from nine tenths of the room the headroom leaves, where deleting frees nothing a snapshot holds naming first the oldest snapshots its backup sent, to destroy, and more disks; last, as a weakening a person takes on, `zfs set refreservation=none <pool>/atomos-headroom` and the bytes it gives, with the command that gives them back (Q-296, Q-509, archreview R28-9) | its datasets stay shut and what keeps its state there does not start; nothing else stops (Q-499, roadmap M7.34) | its key, which the vault derives, is not given: its datasets stay shut (Q-369) |

`failmode` is what a pool does where every copy of a block it is to write
is gone -- a whole top-level device failed, or taken out (zpoolprops(7)).
`wait`, OpenZFS's default, holds each write until the device is back and
the operator resumes the pool: nothing a program was told is written is
lost to a cable or a controller reset. `continue` answers each write asked
after with an error and the reads of what is left: a disk taken out under
a write leaves every program an error to answer, and the machine its
shutdown, rather than all of them waiting for a disk that may never come
back. No pool panics the machine ([Q-499](../QUESTIONS.md#settled):
failure is local).

### A dataset made once

The owner's rule (D-20261225-0413-3, decided 2026-12-25; roadmap
M19.68): atomos always starts as far as it can, but nothing for which not
everything is right and present -- **a missing dataset is said and its
service not started, never made again, empty**. A dataset made empty at the
next start would start its database on nothing, without a word.

So the pool's root dataset carries the **record of the datasets it was
given**, the user property `atomos:made`: each dataset as ZFS names it
and its stage, `<dataset>=planned` or `<dataset>=made`, apart by a space,
in the order of their names, the root first (`data=made data/srv=made`).
It is atomos's one record of what was made before, so its keys admit a
thing made in a dataset as well, `<dataset>#<thing>` (`#` is in no
dataset's name) -- a file a program makes with its dataset, a cluster's
founding -- told "never made" from "made and now missing" the same way; the
pools' acts make datasets alone and keep every other entry as they read it.
It is read and written by `atomos_pools_model::datasets` alone, and a dataset
is made by its one function alone, called by the import (the datasets
without a key) and by each key unit (the datasets with one). A dataset is
made only where the record never had it -- a new pool, or an image that
names a new dataset -- as a planned step of that start, said in the
journal at the notice level (`making data/srv: the image names it, and the
pool never had it`). Its three steps are ordered so that a power lost
between any two is told apart from a loss: recorded as planned, made,
recorded as made, each on the disks once ZFS answers (a property set and a
dataset made are each a sync task). So the next start reads

| Recorded | There | It is | And is |
| --- | --- | --- | --- |
| made | yes | the dataset made | used |
| made | no | **lost** | said, never made |
| planned | no | a creation cut short before its dataset | made, recorded made |
| planned | yes | a creation cut short after its dataset | recorded made |
| not | no | new | planned, made, recorded made |
| not | yes | made by somebody else | said once, at the notice level, used as it is, recorded found |
| found | yes | the dataset found | used |
| found | no | **lost** | said, never made |

A dataset found there the first time an act names it is recorded as
`found` -- the word says atomos did not make it --, so that once it is lost
it is said and never taken for new and made again, empty.

A lost dataset is said by the act that finds it so at the error level, and
**held**: the act lays a fact of it, one file in `/run/atomos-pools/held`
named after the dataset (`data+srv` for `data/srv`) that holds `lost` --
or, for a dataset not made below a lost one, `below <dataset>` -- and the
dataset's mount asserts that its fact is not there
(`AssertPathExists=!/run/atomos-pools/held/data+srv`). A failed assertion
fails the mount's start job alone and leaves the unit as it was, never
failed (systemd.unit(5)): nothing that keeps its state there starts
(`RequiresMountsFor=` requires the mount), everything else of the pool and
the machine starts, and systemd's check of a boot's assessment, which counts
the failed units, passes it over -- a version on trial is marked good for
it, as the fault is the data's, not the version's -- while a mount that fails
for any other reason fails it still. The mount alone is passed over: a check
of the boot's assessment whose own start needs the held dataset, through
what it requires, fails as that dependency, and fails the trial: a
check that needs the data is not passed over -- SSH's, on a machine whose
pool keeps its host key in the device vault, where the vault's dataset is
the one lost. The act that finds the dataset there
again takes its fact away. The claims `storage:mounted<path>`,
`storage:dataset<path>`, `storage:owned<path>` and the pool's
`storage:encrypted` fail. The early key's datasets alike: a lost one halts
nothing, unlike an early key that does not load, which halts the machine
(decision 0152 §7).

The alarm is the journal's catalogue's `dataset-missing`
([journal](journal.md)) at the error level, the pool and the dataset named
in its text. Its unit's program ends by itself, so it says the entry by its
stream (decision 0256 as amended 2026-12-26): `[dataset-missing]` before the
text, no field beside it; the health alert, a dashboard and a test find it
by its unit and its priority. The pool's acts run as
root and reach no socket (§12b), so a unit of the pool's without root says
it: `atomos-pool-lost-<pool>.service`, `atomos-pools lost <pool>`, a user
of the moment with local sockets alone, started at every start once the
import -- which it requires, so that an import that never ran is never
read as a pool that lost nothing -- and the pool's key units have laid their
facts; it reads each fact, bounded and checked, and says each lost dataset
once. The act that holds it says so at the notice level. It stays an error
until a person acts. Bringing it back
is a person's act: a restore of the pool from its backups (`atomos
restore`), which puts the backup in its place and under its name; making it
anew, empty, where its data is given up, is not possible yet.

A pool is created with its record (`data=made
data/atomos-headroom=planned`, `Record::created`), one of the root
properties `zpool_create()` sets before it answers. The pool that keeps the
device vault is created with the device vault planned in it as well
(`data=made data/atomos-headroom=planned data/atomos-keyring#vault=planned`,
the creation's argument `<pool>/atomos-keyring#vault`,
`Record::with_planned`): the one writer of a planned entry, so that a start
cut anywhere after the creation finds it planned, and an entry absent on a
pool with a record is a loss (decision 0033 as amended 2026-12-27).

OpenZFS writes a new pool's root properties in a transaction after the one
that creates the pool: `zfs_ioc_pool_create()` sets them once `spa_create()`
has synced the pool (OpenZFS 2.4.5), so a stop or a power loss between the
two leaves a pool without its record -- 3 of the 21 flushes of a first
start's creation, measured (archreview-r190 R190-3). The pool's own
properties are written in the creating transaction itself (`spa_create()`
syncs them with the pool, `spa_sync_props()`), and among them the creation
gives the pool its **mark**, the pool's user property `atomos:begun`
(`atomos_pools_model::datasets::BEGUN`; pool user properties since OpenZFS
2.2), holding the same record: a pool atomos began never lacks it, as no
pool is found before its creating transaction is on the disks
(D-20270101-1950, roadmap M19.85). `zpool_create()` answers only once the
root's properties are on the disks too (`dsl_props_set()` is a sync task),
and the GUID is kept only after it answers, so every such cut leaves the
pool made and its GUID not kept: the start that finds it so (the creation's
**made**) imports the pool in the creating unit, as a creation leaves the
pool it creates, and **finishes the creation** (`datasets::finished`): where
the root carries no record, the mark stands and holds a record a creation
begins with, and nothing but the root stands on the pool -- no dataset below
it, no snapshot, no bookmark of it --, it writes that record to the root
through the record's one writer, says `[pool-creation-finished]` at the
notice level, and the import then gives the pool its datasets as a new
pool's: the machine comes up with `srv`, the journal's dataset and its SSH
host key, the first, as the device vault's dataset stands on no pool whose
root stands alone (D-20261230-0055). The GUID is kept only then, so that a
start cut or failed while it imports the pool or finishes it is found so
again by the next. This is the creation's own last step, not a repair:
nothing was made on the pool that could be lost (D-20261223-0423-2). A start
that found the GUID kept finishes nothing, whatever it finds: there a root
alone and unrecorded is a hand's work, which needs no key. A hand that takes
away the ESP's file of kept GUIDs as well, with every dataset and the root's
record, reaches the finish, and the start then makes a second SSH host key
on a machine that kept one, against the owner's word that no start makes a
new host key where one was ever kept (D-20261230-0055). That word is not met
by this finish alone: it is met once 01-poolsinsetup lands, which
authenticates the file by the record's MAC and makes pools in Setup alone,
so that no later start creates one; its test takes away the file, the
datasets and the root's record while the mark stands, and asks that the
start stops with its message and makes no key. Until then the gap is open
only to one who holds root already and takes away three records on purpose,
who can replace the host key today as well: nothing is weaker for the
finish.

A pool that carries no record otherwise -- without the mark (received,
restored whole, made by another program), or with the mark and anything
besides its root, or its property taken away by hand -- is said at the error
level (`dataset-record-absent`), and nothing on it is made or written: each
dataset there is used as it is, none is guessed made or lost; its record is
written once, from what is there, where Setup or an adoption takes the pool
in, never at an ordinary start. A record that cannot be read is said, and
nothing is made either; so is a mark that holds no record a creation begins
with, and the creation is not finished. Whatever ZFS lists besides the root
stands, an entry whose name atomos does not take or whose properties it
cannot read among them, and the pool is left as it is; only a mark not read,
or a listing of the root ZFS refuses, fails the act: nothing is finished and
the GUID is not kept, so the next start asks again. A dataset new to the
record below one the pool lost is not made either, said: it would be made
into the lost one's place, and the act -- which the rest of the pool's
mounts need -- does not fail for it. The import, the early key's unit and
the pool's key unit write it one after the other, each reading it anew: the
pool's key unit is ordered after the early key's.

### Each dataset by what it holds

A dataset is given the properties of what it holds, from one table
(`atomos_config::schema::storage::profile::PROFILES`, roadmap M19.20),
which this page shows as the table is -- a test holds the two the same:
a dataset the configuration declares by its `holds` -- files of every kind
where it says none --, and each dataset atomos keeps by what atomos keeps
there. A dataset's role is no key of the table: what it holds places it,
the journal's and a cluster member's on the pool that holds the machine's
state. The import gives each dataset its properties where the
configuration changed them, and the key unit each dataset of its key,
saying and leaving one set otherwise since ([imported](#imported-with-a-time-limit-never-forced),
step 8); `storage:properties/<pool>` reads each back, and `storage:profile/<dataset>` each whose configuration writes its `holds` or `zfs`. The names and values
are OpenZFS's own (zfsprops(7)):

| Holds | `recordsize` | `compression` | `logbias` | `primarycache` | `secondarycache` | Why |
| --- | --- | --- | --- | --- | --- | --- |
| files of every kind (no `holds`) | `128K` | `lz4` | `latency` | `all` | `all` | OpenZFS's own but for LZ4, which gives up early on what does not compress (decision 0054); a small file is one block of its own size whatever the record |
| `holds: media` | `1M` | `lz4` | `latency` | `all` | `metadata` | large files read and written whole: objects of 8 MiB read back 3.4 times as fast at 1M as at 128K, written as fast into as much room (measurement 0608); an L2ARC keeps what is read again, not a film read once |
| `holds: archive` | `1M` | `zstd` | `latency` | `metadata` | `metadata` | written once and read rarely: Zstandard compresses the image's programs 1.88 to 1 at 1M where LZ4 does 1.53 (measurement 0608), paid once as they are written, and the caches kept for what is read again |
| `holds: database` | `32K` | `lz4` | `latency` | `all` | `all` | PostgreSQL's pages of 8 KiB written in place: at 32K pgbench ran 5,073 and 5,249 transactions a second in two passes for 32 to 33 sectors each, 16K 19 and 27 % fewer for as many, 64K 11 and 5 % more for 29 and 44 % more sectors, and `logbias=throughput` 10 to 13 % fewer (measurement 0608, roadmap M19.7); PostgreSQL reads through the cache, so the ARC keeps its data |
| `holds: vm` | `64K` | `lz4` | `latency` | `all` | `all` | a virtual machine's disk image, read and written at random in a guest's blocks: at 64K a guest's loads of 4 KiB and 64 KiB ran 51 % and 63 % more operations than at 16K and 29 % and 25 % more than at 128K, compressed 1.77 to 1 (measurement 0608, decision 0371) |
| `holds: logs` | `128K` | `zstd` | `latency` | `metadata` | `metadata` | appended to and read seldom: Zstandard compresses a journal 7.0 and 6.5 to 1 where LZ4 does 4.9 and 4.7 (measurement 0608), and the caches kept for what is read again |
| the journal's | `128K` | `zstd` | `latency` | `all` | `all` | the record size OpenZFS's own: under logins a smaller one writes no less and its backup's stream grows (speed-r16, speed-r20); Zstandard compresses a journal 7.0 and 6.5 to 1 where LZ4 does 4.9 and 4.7, in two runs, for 2 to 30 ms more on 3 MB (measurement 0608), so its reservation holds more of its history; journald reads what it maps through the cache |
| a cluster member's k3s state | `128K` | `lz4` | `latency` | `all` | `all` | etcd, k3s's files and the images' in one dataset, with ZFS's own values (decision 0148): a record for etcd's writes alone waits for a dataset of its own and its measurement (roadmap M5.234, M19.20) |
| a copy received | `readonly=on`, `canmount=noauto`, `volmode=none`, `primarycache=metadata` | | | | | kept for its machine, never written here (decision 0127 point 9, decision 0058): what the act that receives a copy gives it (roadmap M19.20, 47-copypath); until that act, the hub's delegation makes its received tree `readonly=on`, `volmode=none`, `canmount=off` |

A dataset that says ZFS's own properties instead (`zfs`, an allow-list of
OpenZFS's own names, never beside `holds`: `validate` refuses the two
together at `zfs`) is given the row of files of every kind with each
property the block writes over it and its others after. A property of the
block no row sets, written and later taken out, stays on the dataset as it
was: atomos's binding of ZFS does not ask its inheritance, which would give
OpenZFS's own back (roadmap M19.20's note).

`direct` is no column: it stays OpenZFS's own, `standard`, on every
dataset, as the image ships `zfs_dio_enabled=0`, with which OpenZFS takes
every request through the ARC whatever the property says ([Direct I/O
off](#direct-io-off); the coordinator's R141-3, D-20261230-0913). No
dataset of a CloudNativePG instance is snapshotted by ZFS to restore its
database: its point in time is restored from its write-ahead log's archive,
the database's own restore (roadmap M19.7).

### Encrypted with a key written nowhere

An encrypted pool's datasets are `aes-256-gcm`, `keyformat=raw`,
`keylocation=prompt`, each its own encryption root. Its key is 32 bytes the
vault derives for the pool — HKDF-SHA256 over the vault's unlock key, `"atomos
pool <pool>"` ([Q-131](../planning/decided.md#q-131--an-encrypted-first-pool-opens-with-a-derived-key)
as amended 2026-12-24, Q-369) — which is the device's own, whichever way
the vault opens, by the TPM, a passphrase or the hypervisor: atomos Setup
makes it at random as it installs the machine, so that no two installations
of one image share a pool's key (decision 0258, as amended 2026-12-27). The
keyring gives it `atomos-pool-key-<pool>` as the credential `key`
(`LoadCredential=key:/run/atomos-keyring/give`), and nobody else: the
keyring's table names the unit: a line `pool`, `atomos-pool-key-<pool>`,
`key`, `<pool>`, apart by tabs.
The unit, `atomos-pools key <pool> aes-256-gcm <dataset>...`, reads it into
memory it wipes and loads it into each dataset that has it not yet
(`lzc_load_key()`, from memory, never a file) — or creates the dataset with
it (`lzc_create()`) where the pool's record never had it ([a dataset made
once](#a-dataset-made-once)) — and ends; systemd takes
its credentials away as it ends. First it reads whether a restore of the
pool is due -- the image's order begun, a dataset of the key moved aside,
and the order not recorded carried out -- and then loads and makes
nothing, said, its unit failed: the restore before it may have been
counted done by systemd while it still ran (the earlydone study, row D8;
[backup](backup.md#a-restore)). Its datasets are mounted once it has — not
among the local filesystems everything waits for, which would wait for the
keyring that waits for them: a service that keeps its state there waits for
its mount all the same.

Two datasets of an encrypted first pool are needed before the vault is open:
**the device vault's**, which the keyring needs as it opens the vault, and
**the journal's**, which journald moves the journal onto while the machine
starts. They are encrypted with a key of their own, the **early key** (Q-399),
which is never one the vault's master key derives: it is derived from the
vault's unlock key, which the start has before the vault is open.

- **The early key** is HKDF-SHA256 of the vault's unlock key under the label
  `"atomos early key"` (`atomos_vault::Vault::early_key`): the same at every
  start, the first included, and kept nowhere -- the pool holds no line of
  it, no header and no version, so nothing anyone holding the disk writes
  reaches its derivation (decision 0258, as amended 2026-12-23). The unlock
  key is what the TPM keeps where it opens the vault -- the device's own,
  made as it is installed (decision 0258, as amended 2026-12-24) -- and
  otherwise what the
  passphrase gives -- Argon2id at the cost the vault's header in the
  verity-protected image says, the one derivation the start makes.
- **`atomos-early-unlock.service`** — `atomos-keyring early <way>` (told the
  keyboard layout first where a person is asked), written by
  the [keyring](keyring.md) module, confined as the keyring is, with no
  device but the TPM where the TPM opens the vault — opens the vault the
  way it opens (the unlock key the TPM keeps, which the unit opens from its
  seal on the ESP itself, in the moment before `sysinit.target` and before
  any pool is read; once the pool is imported, the passphrase asked once,
  asked again where it is wrong, or the hypervisor's credential once),
  derives the early key from the
  unlock key that opened it, and gives the key to `atomos-early-key.service`
  alone, as the credential `key` (`LoadCredential=key:/run/atomos-early/give`,
  named by the unit and the credential in the address it connects from). It
  gives the unlock key it opened the vault with to the keyring alone, so
  that the seal is opened once, nobody is asked twice and nothing is
  derived twice; each is given once, and it ends when both are, or after
  five minutes.
- **`atomos-pcrphase-pools.service`** — written by the
  [keyring](keyring.md) module wherever the vault opens at boot and the
  machine keeps its device vault on a pool: systemd's `systemd-pcrextend`,
  asked through its Varlink service, measures the phase word
  `atomos-pools` into PCR 11, which ends the moment
  the vault's seal opens in (roadmap M4.60, decision 0065 as amended
  2026-12-29). Every pool's creation and import require it and come after
  it, so that ZFS reads nothing of the disks while the seal can still be
  opened; where it fails the machine halts.
- **`atomos-early-key.service`** loads the key into both datasets — or, at
  the first start, creates them with it — and ends, within a minute. Both
  stay among the local filesystems: what gives their key waits for nothing
  that waits for them.
- A key that does not open, or does not load, ends its unit and keeps the
  datasets it opens shut, said on the console, and stops nothing else
  (Q-499, roadmap M7.34): no other way and no retry. The early unit fails,
  but for the machine's measured state, where it ends with 69, declared its
  success; `atomos-early-key.service` starts only where the early unit's
  socket is there (`ConditionPathExists=/run/atomos-early/give`), and waits
  for the early unit alone, never for the vault, which needs its datasets
  first; a key the vault derives waits for the vault opened
  (`atomos-vault-opened.service`), as every unit given a secret of it does.
  Where the early units' failure halts the machine (decision 0152 §7), on
  a desktop, whose kernel line keeps the consoles off the screen, both put
  them back on it first (`OnFailure=atomos-consoles-halted.service`,
  [decision 0269](../decisions/0269-the-start-flow-a-compositor-per-session-joined-by-one-handover-frame.md) point 3): the step that makes the pools carries where
  a halt says why (`where a halt says why`, the
  [unit module](systemd-unit.md)'s `Halted`).

So the order at boot is: the pool imported, the early key opened, its
datasets' key loaded and the datasets mounted, the vault opened, the pool's
other keys given — each step with a time limit but the person typing
(decision 0054). Every other dataset keeps the key the vault derives (Q-369).
A configuration that encrypts a pool needs a vault, and a way it opens; the
check step says so.

### The ARC

ZFS keeps its own cache, the ARC, beside the kernel's page cache. Its most is
half the memory (`schema::storage::ARC_SHARE`), said as the `arc` decision with its
reason: half caches the pools, and half is left to what the machine runs,
whose own caches a cache that grows into all of it would push out.

The image does not know the machine's memory, so it carries the share,
`/etc/atomos/zfs-arc-share`, and `atomos-zfs-arc.service` works it out in
bytes at every start: `atomos-pools arc` reads the share and the memory the
kernel counts (`sysinfo(2)`, the `MemTotal` of `/proc/meminfo`) and writes
the number to OpenZFS's parameter, `/sys/module/zfs/parameters/zfs_arc_max`,
which OpenZFS takes at run time as it takes one at the module's load. The
unit runs once `/etc/modules-load.d/atomos-zfs.conf` has loaded the module
and before any pool is created or imported, as root holding no capability,
the parameter the one path it may write (the unit module's `Root::KernelParameters`).
Its failure fails no import: the ARC keeps OpenZFS's own most, said, and the
claim `storage:arc` finds it. It is held under the ceiling of the units that
give the kernel a parameter only the running machine knows,
`hardening:confined/atomos-zfs-arc.service`, and stays active once it wrote
the parameter, `hardening:running/atomos-zfs-arc.service`. Nothing of it is
PID 1's
([atomos-init](../boot/atomos-init.md#what-pid-1-does)). The options the image
gives the module as it loads, in one line, are [block cloning's](#block-cloning-off)
and [Direct I/O's](#direct-io-off).

OpenZFS takes that most only where it is at least 64 MiB (`MIN_ARC_MAX`,
`DMU_MAX_ACCESS`) and below all the memory; any other it ignores, says
"ignoring tunable zfs_arc_max" once in the kernel's log and keeps its own
default, while `/sys/module/zfs/parameters/zfs_arc_max` still shows the
number written (OpenZFS 2.4.5, `arc_init` and `arc_tuning_update`). So
`storage:arc` reads what the cache took, `c_max` and `c_min` in
`/proc/spl/kstat/zfs/arcstats`, never the parameter. Beside the most, OpenZFS
derives the least itself -- a thirty-second of the memory, or half the most
where that is not below it, never below 32 MiB -- and atomos sets no
`zfs_arc_min`. Nor does it set `zfs_arc_sys_free`, the memory the cache
leaves free: OpenZFS's own value on Linux is three times the kernel's boosted
low watermark and a thirty-second of the memory (`arc_os.c`, 632 MiB on
16 GiB), above the `max(512 MiB, memory/64)` zfs.4 states and a research
once planned from it, which would lower it (zfscheck F3).

No `modprobe.d` file atomos writes holds a shell's expression: kmod reads a
backslash there as an escape and drops it, and an `install` command that
worked the share out in `sed` and `$(( ))` lost its backslashes so, and
ZFS no longer loaded (stage 3, 2026-12-13). `modprobe --showconfig` says
back every line of every such file as it was written
(`atomos-modules/tests/modprobe.rs`).

### Block cloning off

OpenZFS can copy a file by sharing its blocks with the copy, block cloning,
which `cp` (coreutils 9) and `copy_file_range(2)` ask for by themselves.
atomos turns it off (the owner, 2026-12-24 14:24, amending
[Q-510](../QUESTIONS.md#settled)): OpenZFS's open
[#19739](zfs.md#known-defects-of-the-pinned-release) can leave a file just
cloned with wrong contents where several writers write into it at once.
The image of every machine with ZFS carries `zfs_bclone_enabled=0` in its
`options zfs` line of `/etc/modprobe.d/atomos-zfs.conf`, so OpenZFS is
given it as `/etc/modules-load.d/atomos-zfs.conf` loads it, before any pool
is imported, and nothing writes it at run time. It stays off until the
first OpenZFS release atomos ships holds the fix: the list of the pinned
release's known defects is read again at every pin, and a test of the
storage module holds the option to that list's row of #19739.

A copy still works everywhere: `cp`, Files and every program that calls
`copy_file_range(2)` get an ordinary copy, made in the kernel; only
`ioctl(FICLONE)`, `cp --reflink=always`, is refused (`EOPNOTSUPP`), and a
program that asks for it alone has to copy itself, as atomos's package
pool does: where a build keeps its store on an atomos machine's pool, each
build's packages are written out whole rather than cloned. No atomos
machine lays a container's layers on a pool yet. A copy now costs
what writing the file costs, and takes its full room ([measurement
0348](../measurements/0348-what-a-copy-costs-with-block-cloning-off.md)).
Nothing atomos sizes counts on shared blocks: a pool's room, its reservations
and the room watch count what is allocated, and an update writes its free
slot's partitions and the ESP, never a pool. Blocks a pool holds cloned from
before are read and freed as ever.

### Direct I/O off

OpenZFS writes a request a program makes with `O_DIRECT` straight to the
disks, past its cache, the ARC, where the request is page-aligned and at
least a block of the file (Direct I/O, OpenZFS's default since 2.3).
atomos turns it off (the coordinator, 2026-12-30 09:13, D-20261230-0913,
after the owner's word on block cloning): OpenZFS's open
[#20459](zfs.md#known-defects-of-the-pinned-release) ends the kernel where
several writers write into a new file with `O_DIRECT` at once, and its open
[#20257](zfs.md#known-defects-of-the-pinned-release) can lose a Direct I/O
write `fsync` acknowledged at a power failure -- shown with a separate log
device, and likely on a pool of several top-level devices too.
The same line of `/etc/modprobe.d/atomos-zfs.conf` carries `zfs_dio_enabled=0`
beside block cloning's option -- `options zfs zfs_bclone_enabled=0
zfs_dio_enabled=0` -- so OpenZFS is given both as it loads, before any pool
is imported, and nothing writes them at run time. A program that asks for
`O_DIRECT` is still served: each request goes through the ARC as uncached
I/O, its buffer dropped once it is written or read, as under the dataset
property `direct=disabled`; its write is made in the transaction group and
logged as every other write, at the cost of one copy through memory. A
dataset's `direct=standard` acts as `disabled` then, and `direct=always`
only makes its every request uncached. It stays off until the first
OpenZFS release atomos ships holds the fix of #20459, and a test of the
storage module holds the option to that issue's row in the list of the
pinned release's known defects. The claim `storage:direct_io_off` shows it
on the running machine.

### Looked after

Every pool is looked after ([health and long operation](../planning/health.md)),
each by a oneshot of atomos's own and its timer, all `Persistent=yes`, a run
missed while the machine was off made up once at its next start from the
timers' records on the pool (above):

| Unit | When | What |
| --- | --- | --- |
| `atomos-scrub-<pool>` | monthly, spread over a day | `atomos-pools scrub`: the scrub started and waited for (`zpool_scan()`, `zpool_wait()`) until the pool's scan says it finished -- a scrub an export cut or a person cancelled fails the act --, every block read and checked against its checksum, and repaired where there is a second copy |
| `atomos-trim-<pool>` | Sundays at three, spread over a day | `atomos-pools trim`: each disk ZFS can write to, `ONLINE` or `DEGRADED`, trimmed by name and waited for (`zpool_trim()`, `zpool_wait()`), the pool read after the wait -- a trim an export cut fails the act --, OpenZFS refuses a whole trim for one it cannot write to, which is said at the warning level and left to the health check; a disk that takes no discard is said and fails nothing, a pool none of whose disks takes one says so, and a pool with no disk ZFS can write to fails the unit |
| `atomos-device-errors-<pool>` | daily, spread over an hour | `atomos-pools health`: the pool's state, read from its configuration, and its status (`zpool_get_status()`), healthy as `zpool status -x` counts one; anything else fails the unit, said whole at the error level -- its health, each device not online or with errors, the data lost, ZFS's status and the message of its knowledge base |
| `atomos-pool-room-<pool>` | daily, spread over an hour | `atomos-pools room <pool> 90`: how full the pool's datasets are, its root dataset's `used` against `used` and `available` -- not `zpool list`'s `capacity`, which ZFS's reserve and unwritten reservations keep below nine tenths on a full pool of a few gibibytes; nine tenths, the fault of the runtime catalogue's row `pool-room-used` ([table of thresholds](../warnings/runtime/README.md#the-table-of-thresholds)), fails the unit, said at the warning level ([Q-296](../QUESTIONS.md#settled)) |

No balance: ZFS has no chunks to rewrite. OpenZFS's own scrub and trim units,
`zfs-scrub@.service`, `zfs-trim@.service` and their weekly and monthly
timers, are not in the image: dpkg leaves them out of `atomos-openzfs`
([apt](apt.md#what-dpkg-leaves-out)), as these do their work.

**Why the room watch reads the root dataset, not `capacity`.** `zpool
list`'s `capacity` is the share of the pool's blocks written, and a pool
nothing more can be written to still has ZFS's reserve -- a thirty-second of
it, at least 128 MiB -- and every reservation not yet written to unwritten.
On the test machine's mirror of two 1 GiB disks, full, `capacity` said 69 %
and the root dataset 100 %
([measurement 0203](../measurements/0203-a-full-pool-s-room.md)): a watch of
`capacity` never says such a pool is full. `atomos-pools room` reads the root
dataset's `used` against `used` and `available` through libzfs, in Rust; no
shell is grown for it, as none is shipped anew (Nick, 2026-12-23 07:45). The
disk disturbance runs it on a pool filled to the brim, where it fails with
its warning, and again once the pool is emptied, where it passes
([`full`](../boot/testd.md#asked-on-its-line), roadmap M19.61): the claim
`storage:room` is shown able to fail there, not by a breaker of its own,
which would fill the pool everything on it writes to. The two that look,
the room watch and the health check, each end by their own limit, 30
seconds (`TimeoutStartSec=`; a oneshot has none of its own), and are
killed at it and given up within twenty seconds past it
(`KillSignal=SIGKILL`, and `TimeoutStopSec=5s` for each of the stop's four
phases): what the kernel
holds of an imported pool read, which writing two properties is given a
minute for -- a run measured at 80 ms on a full pool -- and, with systemd's
stop, within the minute the disturbance waits for the watch, so that a look
that hangs on a pool whose I/O is suspended fails, said as a timeout, and
never holds its daily timer off for good.

**Proven on running machines.** `a_mirror_started_without_a_member_is_imported_degraded_and_heals_once_it_is_back`
installs a machine on a mirror of two disks (`data/machines/mirrored`) and
starts it three times. Whole, its first start creates the mirror. With the
second disk left out, the import waits for it, imports the pool without it
-- never `-f` -- and says `the pool data is imported DEGRADED` at the
journal's error level; the health check fails, saying the pool's health,
the absent disk and OpenZFS's status with the message of its knowledge base
at that level; and exactly `storage:device_errors` and `storage:disks`
fail, each for OpenZFS's reason: the disks counted by their paths one
short, as ZFS lists the absent member by its GUID, `UNAVAIL`; and the check
failing on a pool it said is `DEGRADED`. The trim holds: it trims the disk
ZFS can write to and says the absent one at the warning level, left to the
health check -- OpenZFS would refuse a whole `zpool trim` for it. With the
disk back, ZFS resilvers it (`zpool events` counts a
`resilver_finish`), both disks are online and no data is lost. The import
may read the returned disk's stale blocks first: ZFS counts a checksum error
on it for each, corrects it from the other disk, and `zpool status -x` says
so (ZFS-8000-9P) until an operator clears the count -- the check stays red
until then, as it should for a disk that went away and came back (seen in
one of the scenario's runs, four such reads at the import). The counts are
evidence, and atomos never clears them by itself (the coordinator,
2026-12-22): the scenario tells the two cases apart, and clears only where
errors were counted. Then the check says `pool 'data' is healthy`, and every
claim holds. Then the disk disturbance fills the pool through `/srv` until a
write is refused, and every claim holds again. The acts' own host tests
(`atomos-pools-model`) read what OpenZFS's libraries hand over -- the pool's
configuration and status -- not text OpenZFS prints.

**`zed`**, ZFS's event daemon, runs on every machine with a pool: enabled
for `zfs.target`, and `zfs.target` for `multi-user.target`, by the image's
preset, as their own `[Install]` sections say — OpenZFS's own preset is
left out of the package — and started by the command OpenZFS's own unit
carries, once the module is loaded, its process ID and its state in a
runtime directory of its own, `/run/zfs-zed`, where the [zfs](zfs.md)
module's build places them (`--runstatedir`). The scripts OpenZFS ships say every event — a disk
lost, a scrub's end, a checksum error — in the journal, under `zed`.

### Beside the pools: the system's slots

A pool's partitions are never alone on a boot disk. Every boot disk carries,
before them, the ESP of 1 GiB and the system's two slots -- system A, verity
A, system B, verity B, 8 GiB and 256 MiB each -- the same on every disk, as
copies written by atomos rather than a mirror ([decision
0061](../decisions/0061-the-system-on-partitions-of-its-own.md), Q-403). So a
disk of a pool holds 17.5 GiB before the pool's first byte; a virtual
machine's pool partition, the `capacity` the pool says, comes after them, and
an installed machine's takes the rest of the disk. On a disk that holds
another system, the slots come from free space or the end of a partition of
atomos's own, and a pool's partition is never shrunk to make them where it
holds more than its room and a margin allow
([the installer](../planning/the-installer.md#a-disk-that-already-holds-other-systems)).

### What each disk is

The plan of a machine's pools (M19.17) starts from what its disks are, and
one reader says it for the installer, `atomos install`, `atomos test` and
the update's hardware unit alike: `atomos_hardware::disk`, over the kernel's
own files under a root it is handed -- never a tool, never a guess (Q-507,
[the specification](../specification/storage.md), REQ-STORAGE-341 to
REQ-STORAGE-348). Each disk of the machine's own is one line of the
machine's hardware record:

```text
disk sda 4000787030016 WD-WX12345 hdd 512/4096 write-back drive-managed-listed supported no-raid controller=0000:00:17.0 port=pci-0000:00:17.0-ata-1 model=WDC\x20WD40EFAX-68J
disk sdc 20000588955648 ZL2A3 hdd 512/4096 write-back not-reported:the\x20disk\x20declares\x20no\x20zones\x2c\x20and\x20its\x20model\x20is\x20on\x20no\x20maker's\x20list not-reported:only\x20ATA's\x20IDENTIFY\x20says\x20it\x2c\x20and\x20the\x20disk\x20is\x20no\x20ATA\x20disk no-raid controller=0000:01:00.0 enclosure=0x500605b0000272bf bay=SLOT\x2002 maker=SEAGATE model=ST20000NM007D
disk nvme0n2 1000204886016 S64PNX0R123456 nvme 4096/4096 write-through not-reported:the\x20disk\x20declares\x20no\x20zones\x2c\x20and\x20its\x20model\x20is\x20on\x20no\x20maker's\x20list not-reported:only\x20ATA's\x20IDENTIFY\x20says\x20it\x2c\x20and\x20the\x20disk\x20is\x20no\x20ATA\x20disk no-raid namespace=0025385b21401235 controller=0000:01:00.0
disk vda 21474836480 vd-serial-1 virtual host host host host host controller=0000:00:05.0
disk vdb 42949672960 [vdb] virtual host host host host host controller=0000:00:06.0
```

- **Which disk**: its serial as udev spells it -- the one string the
  record, atomos Setup's description of a disk, the installer and the
  settings file all show (`atomos_hardware::serial`) -- and, beside it,
  an `NVMe` namespace's own identifier (`namespace=`: its NGUID, else its
  EUI-64, else its number), as the namespaces of one controller share its
  serial. A disk that shows no serial is named by its kernel's name in
  brackets (`[vdb]`), which no settings file names a disk by; where two
  disks answer one serial, the installer refuses, naming each with its
  namespace and size.

  **Amended 2026-12-28** (roadmap M19.67): udev spells a serial by the
  rule that names the disk's link in `/dev/disk/by-id`, and the record
  spells it by the same one, told by where the kernel shows the serial
  (`atomos_hardware::serial::Rule`; systemd 257.13's
  60-persistent-storage.rules and the programs it runs):

  | Where the kernel shows it | udev's link | How it is spelled |
  | --- | --- | --- |
  | a SATA disk's page 0x80 (vendor `ATA`), a disk behind a USB bridge that does not come out | `ata-<model>_<serial>` (`ata_id`) | white space at the start passed over (but `\v` and `\f`), each run within one `_`, a run at the end none; every other character no device's name holds a `_` |
  | another SCSI disk's page 0x83, else its page 0x80 | `scsi-<digit><identifier>` (`scsi_id`): page 0x83's first designator in `scsi_id`'s order -- an NAA world-wide name (`scsi-3…`, a SAS, Hyper-V, Azure or VMware disk's), an EUI-64, a T10 identifier, a vendor's own after the vendor and model -- else `S`, the vendor, the model and page 0x80's serial | everything after the digit: each run of white space within one `_`, one at the start a `_` too, a run at the end none; every other character no device's name holds a `_`. The label's serial, page 0x80's, is said beside it to a person where the two differ |
  | a USB device's, of a disk that comes out (a page 0x80 it answers unread) | `usb-<vendor>_<model>_<serial>-0:0` (`usb_id`) | none where a byte is a control, beyond ASCII or a comma; else as `ata_id` |
  | a virtio disk's own, an MMC or SD card's, a Memory Stick's | `virtio-<serial>`, `mmc-<name>_<serial>`, `memstick-<name>_<serial>` (`$attr{serial}`) | white space at the start passed over, each run within one `_`, a run at the end none, `$%?,` a `_`; a slash within nests the link below `/dev/disk/by-id`, and the disk is then named by no serial |
  | an `NVMe` controller's or subsystem's | `nvme-<model>_<serial>_<nsid>` (`string_escape=replace`) | a space, tab or line end at the end dropped; every other character no device's name holds a `_`, each on its own: `SP  N2` is `SP__N2` |

  A settings file may name a disk by any serial so spelled; one that names
  a serial no rule spells is refused, with each rule's spelling of it. The
  installer passes over a link that leads to a partition by what it leads
  to, not by its name, so a disk whose serial ends in `-part1` is found.
  A link udev made a directory of -- a virtio serial with a slash in it --
  names no disk. A disk named by the serial its label shows where udev and
  atomos name it otherwise -- a SAS disk's page 0x80 -- is refused with the
  name it has, before any wait: the settings name it in another form, and
  no compatibility is kept (decision 0082). A disk behind a USB bridge that
  does not come out is named by its page 0x80 as `ata_id` names it, which
  udev does only where the bridge passes ATA's IDENTIFY through; no file
  of the kernel's tells, so atomos Setup says of such a disk, where it is
  chosen, that atomos may not find it again by that serial, and roadmap
  M19.70 has the reader ask IDENTIFY itself.

- **Class**: `nvme` on a controller on PCI Express, `virtual` where another
  machine provides the disk (virtio, Xen, Hyper-V, VMware's PVSCSI, an
  `NVMe` fabric), else `hdd` or `ssd` as the kernel's `rotational` says.
- **Sectors**, logical and physical: 512, 512e (`512/4096`) and 4Kn
  (`4096/4096`), the pool's `ashift`.
- **Write cache**: `write-through` where the disk has no volatile cache,
  so every write it completes is on its medium. Power-loss protection is
  in no file of the kernel's and no standard a disk answers: it is not
  read.
- **Zone model**: `host-managed` where the kernel zones the disk,
  `host-aware` or `drive-managed` where the disk declares it,
  `drive-managed-listed` where its model number is on Western Digital's
  list of 2020-07-07 -- the one maker's list of exact numbers -- and
  `not-reported` otherwise, never inferred from a family.
- **Error recovery control**: whether an ATA disk can give up on a sector
  in bounded time (IDENTIFY word 206), `not-reported` for any other disk.
- **RAID**: `raid-volume` for a logical volume a RAID controller presents
  in place of its disks, `raid-mode` behind a controller in RAID mode
  (Intel's RST and VMD among them), `no-raid` otherwise; the controller
  the disk hangs off, a fault domain, by its PCI address.
- **Place**: the bay -- the enclosure's identifier and the slot's name, as
  SCSI enclosure services link the disk -- else the port udev names it by;
  a disk reached by several paths, a SAS disk on two ports, is one disk,
  its other names its paths.
- **Maker and model**: the model as its driver says it (`model=`), and
  who made it (`maker=`) only where a word names the maker -- the T10
  vendor identification a SCSI device answers to INQUIRY, `SEAGATE`, a USB
  bridge's `SanDisk` -- never SAT's `ATA`, which every ATA disk answers
  through libata, nor a virtio disk's PCI vendor number: those makers are
  in their models. Together they are what the one description of a disk
  calls it (`Disk::product`): the installer's prompt and summary,
  `atomos installer write` and atomos Setup's list name a disk by it, its
  size and its serial (roadmap M8.50), read of the one disk by the same
  reader whatever carries it (`atomos_hardware::disk::one`).

Each fact is the one reading of a machine's facts
(`atomos_hardware::fact::Reading`, decision 0099), known or saying why it
is not, in the words every line of the record writes a state with:
`not-reported:<why>` where nothing the kernel shows says it, `error:<why>`
where its file cannot be read or says what no kernel writes -- the reason
the file and its error, never what the file or another says, and the rest
of the disk read all the same -- and `host` for a virtual disk, whose
sectors, cache, zones, error recovery and RAID are its host's -- its class stays `virtual`, and zones its
kernel enforces (`host-managed`) its own. A plan has no sector size of a
virtual disk to lay its pool out by: the host's is unknown to the guest. Only what names a disk is required: a disk
whose size or identity cannot be read refuses the reading. A namespace of
no size is no disk. The installer finds the disks the settings name by
the same serial, in udev's links (`atomos_installer::serial::found`).

A bay implies its lights: the enclosure services create `fault` and
`locate` for every slot they describe, writable, so a disk placed in a bay
can be shown to the person who pulls it.

Still open in this block: `NVMe`'s LBA formats, which are in no file of
the kernel's (only the admin Identify command says them), and the one
health word the storage screen shows, which is in no kernel file either:
it is SMART's, read by M19.22's reader. ECC memory is its own block's.

## Declared ports

None.

## Hardening

Every mount is **`nodev` and `nosuid`**: nothing on a pool is a device node,
and nothing on it runs with more rights than whoever started it. Not
`noexec`, but for atomos's own datasets: a service may keep what it runs where
it keeps its state.

So is a mount a person makes: every pool's root says **`setuid=off` and
`devices=off`**, which each dataset inherits, so that `zfs mount` of a
dataset by hand honours neither a set-user-ID program nor a device node on
it (`a_pool_full_of_what_snapshots_hold_takes_writes_again_by_the_command_its_warning_names`
runs a set-user-ID `id` there as `nobody` and writes to a device node, and
sees neither take effect, where a dataset with both on does).

**`/dev/zfs` is root's alone** (attack-r35-1, roadmap M19.76): `0600
root:root`, by atomos's own rule of udev,
`/etc/udev/rules.d/91-atomos-zfs.rules`, read after OpenZFS's
`90-zfs.rules`, which opens it to everybody (`KERNEL=="zfs",
MODE="0666", OPTIONS+="static_node=zfs"`):

```text
KERNEL=="zfs", SUBSYSTEM=="misc", MODE:="0600", OWNER:="root", GROUP:="root", OPTIONS+="static_node=zfs"
```

Final (`MODE:=`, `OWNER:=`, `GROUP:=`), so that no rule read later opens
it again; and the static node's (`OPTIONS+="static_node=zfs"`), so that
udev gives the node its mode at each of its own starts, as OpenZFS's rule
does -- without it a restart of `systemd-udevd` would leave the node
`0666` until the device's next event. The kernel judges an act asked through the
device by the caller's capabilities, and an act ZFS delegates --
`snapshot`, `send`, `hold`, `rollback`, `destroy` -- by the grants stored
on the dataset, which lie outside its encryption: whoever holds the disk
sets one without any key. Open to everybody, as OpenZFS leaves it, a grant
to everybody planted while the machine was off let any account -- `nobody`
in the attack's proof -- snapshot and send every dataset whose key was
loaded, in the clear, at the next start: every person's files and every
system log. Root's alone, no other account asks the kernel anything of a
pool, a delegation stored on a dataset is nobody's to use, and nobody but
root reads a pool's or a dataset's name, size or properties -- the answer
to M19.20's question (measurement 0529: open, a process without privileges
read them all, and not a pool's history nor its events). Every unit of the
module's that acts on a pool runs as root (below); the test daemon asks
the device itself, with no shell, at every start: its mode
(`storage:zfs_device`, broken by OpenZFS's rule alone -- atomos's laid
aside and the device's event replayed, which leaves it `0666` -- and
mended by the rule put back), its owner and group
(`storage:zfs_device_owner`, `storage:zfs_device_group`) and its kind, a
character device (`storage:zfs_device_kind`), each broken by the daemon's
breaker of its kind.

**But where the backup's accounts act on the pools** -- a machine its hub
pulls, and the hub -- they do so as themselves, through the delegations
the backup grants them ([backup](backup.md), M10.24), which they can use
through the device alone: there the image lays no rule, the device stays
as OpenZFS leaves it, every command says so
([`zfs-device-open`](../warnings/zfs-device-open.md), never held), and the
claim of its mode, `storage:zfs_device`, is not built, said with why
(its owner, group and kind, OpenZFS's as atomos's, are asked as built).
That ends when
those accounts act through a service of root's that grants each act by a
declared right (00-backupzfsright), which takes the case away
(`ZfsDevice::OpenForTheBackup`) -- the coordinator's ruling of
2026-12-31: no mode that breaks a backup, no group as an interim.

**A person's files keep their names in form D.** A dataset the
configuration declares holds people's files, and is made with
`normalization=formD`, which takes `utf8only=on` with it (the owner's
D-20261224-0145, -0146): a name and its other Unicode form -- `e` with its acute accent as one
character (U+00E9), as Linux programs write it, or as `e` and its accent, as a Mac
does -- are one file, as on APFS, at no measurable cost on a folder of
100,000 names (measurement 0529). Both are set once, by the one function
that makes a pool's datasets, where the act that makes it is told the
dataset holds people's files (`atomos_pools_model::datasets::made_with`);
no dataset is given them afterwards. A dataset that holds programs' data
-- the journal's, the device vault's, each place's, a service's state, a
cluster's images, the headroom -- is made as ZFS makes one, so that a
program writing a name of any bytes still can. A name that is no UTF-8 is
refused in a person's files: every ZIP archive's names are read as UTF-8
-- Windows's in its code page, macOS's as they are -- and a tar archive
written on UNIX with a name in an older encoding unpacks, by GNU tar,
without that file (measurement 0529).

**Every unit of the module's runs under the baseline**, with `/dev/zfs`
alone of the devices but where the disks are named. **What makes a pool or
a dataset runs as root** — the unit module's case `Root::Storage`, said in
the unit ([systemd-unit](systemd-unit.md#hardening)) — **and so does what
keeps an imported pool**, `Root::PoolUpkeep`: its reservations, scrub,
trim, health and room, through `/dev/zfs`, which is root's alone; the one
unit of a pool's that runs as a user of the moment, the one that says what
it lost, opens no device. ZFS gives the root directory of a
filesystem it makes to the uid that makes it: made by a user of the moment,
the pool's root, `/srv/home` and the device vault's directory belonged to a
uid systemd hands to the next service it starts, and the keyring, root with
no capability, could not write the device vault — the machine halted
(stage 3 of 6004d425). Root adds ownership and nothing else: each holds the
right to administer alone, which every ZFS ioctl asks of whoever asks, and
not the right to override permissions, which a user of the moment needed for
the disks and the ESP and root, who owns their nodes and files, does not.
Each dataset is made `-u`, never mounted by ZFS: the mount units mount it.
Root reaches no socket of any family — a process of root's that reaches
systemd or D-Bus is an administrator, whatever its capabilities — and the
unit module refuses a root unit that could. Nor does it signal anything:
each process of a root unit is the first of a PID namespace of its own
(`PrivatePIDs=yes`), where `kill(-1)` reaches nothing — in the machine's it
would reach the keyring and PID 1. `atomos-pools`, which every root unit of
a pool runs, needs no process but its own (ZFS's libraries read `/proc/self` and `/proc/sys`
alone, the latter hidden already by `ProcSubset=pid`), and the key units'
credential is set up by systemd before the namespace is made. Those that
keep a pool make nothing, and hold the right to administer only where
their act asks for it -- a reservation, a scrub, a trim -- and none where
they read; the two that read are killed at their limit and given up
twenty seconds after at most where the kernel holds them
(`KillSignal=SIGKILL`, `TimeoutStopSec=5s`), within the minute the disk disturbance waits for the
room's. Their `AppArmor` profiles are laid, not enforced: traced when the
five ran as users of the moment, and traced again as root on 2026-12-31
(the router's guest, its profiles in complain mode, each of the five run
by its claim), which added nothing to what they read. Until they are
enforced, root's owner bits reach what no capability guards -- a secret of
root's under `/etc` or `/var` -- should a flaw in what reads a pool's data,
written by whoever held the disk, be made to read it; the import, root's
too, has read the same data so all along. Enforcing them waits for the
enforcement to take units named for each pool and started by a timer,
whose profile's loader runs only when the unit starts (roadmap M19.76,
"Left"; the review of devzfsroot, finding 1, the coordinator's ruling of
2026-12-31 04:26).

| Unit | Runs as | Holds | Devices |
| --- | --- | --- | --- |
| the creation | root | `CAP_SYS_ADMIN` | `/dev/zfs`, and the disks read and written: `atomos-pools` reads each disk's table, clears what a creation cut short left on a member, and creates the pool through ZFS's libraries, which write the labels; of the files, `/efi/EFI/ATOMOS` alone written, where the GUID is kept |
| the import, which makes the datasets of no key | root | `CAP_SYS_ADMIN` | `/dev/zfs`, and the disks (`block-sd`, `block-virtblk`, `block-blkext`, `block-mmc`) read and written: ZFS opens a pool's disks to write as it imports it, and the kernel holds that to the device policy of the process that asks |
| the key's, and the early key's, which make the datasets of a key | root | `CAP_SYS_ADMIN` | `/dev/zfs` |
| the reservations | root | `CAP_SYS_ADMIN` | `/dev/zfs` |
| the scrub, the trim | root | `CAP_SYS_ADMIN` | `/dev/zfs` |
| the health's, the room's | root | nothing | `/dev/zfs` |
| what the pool lost | a user of the moment | nothing | none |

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

### The machine's mounts

`/home`, and every filesystem of its own a person or a service writes,
honours **no set-ID file and no device node**: no file of an image raises
a privilege ([decision
0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md),
amended 2026-12-30), and nothing a person makes may either -- a
set-user-ID file a person made in their home would run as them for
whoever starts it, a device node would open what `/dev` keeps to its
owners. `/home` is a mount of its own: `atomos-init` binds the root's
`/home` over itself, `nosuid,nodev`, as it lays the root and before any
of the machine's programs runs ([atomos-init](../boot/atomos-init.md));
a home on a dataset is mounted beneath it with the same flags. Not
`noexec`: people build and run programs in their homes.

The root overlay itself is not `nosuid`, by the coordinator's ruling of
2026-12-30: room is kept for an SELinux policy, under which an exec on a
`nosuid` mount changes no domain, short of `nnp_nosuid_transition`. No
module of today's kernel needs it -- the kernel builds no SELinux, and
AppArmor does not ask -- and no file of the image is set-ID anyway. So `/srv`, `/var` and
`/tmp` on the root are the root's; a filesystem of their own there -- a
pool's dataset -- is held to the flags its writer gives it.

One table says every mount a machine has, with its options and why:
`atomos_config::expectations::MACHINE_MOUNTS`, which the claim
`mounts:held` reads the kernel's table against. Each mount is held to the
first row that holds for it, by its place -- at it, or at it and below
it -- and its type where the row names one; the last row holds for every
mount, so none is unaccounted for. The rows, in their order:

| Place | Reach | Type | Options | Tried at | Why |
| --- | --- | --- | --- | --- | --- |
| `/dev` | at | `devtmpfs` | `nosuid` | | the kernel's device nodes, which is what `/dev` is for; nothing set-ID, as atomos-init mounts it as systemd would |
| `/dev/pts` | at | `devpts` | `nosuid,noexec` | | a terminal's pseudo-devices, which are its device nodes; nothing set-ID and nothing to run |
| `/dev/shm` | beneath | any | `nosuid,nodev` | `/dev/shm` | the memory processes share, which every account writes: a file system in memory as `/tmp` is |
| `/proc` | at | `proc` | `nosuid,nodev,noexec` | | the kernel's processes: nothing to run and no device |
| `/sys` | beneath | any | `nosuid,nodev,noexec` | | the kernel's interfaces -- its devices' attributes, the control groups, the security modules, the firmware's variables, tracing: nothing to run and no device |
| `/` | beneath | `autofs` | none | | an automount's trigger, systemd's: a directory that holds no file until what it mounts is mounted over it, which this table holds |
| `/` | at | `overlay` | none | | the root: the image's verified system under the writable layer (atomos-init), with set-ID files and devices honoured -- left so by the coordinator's ruling to keep room for an SELinux policy, which no module of today's kernel needs; no file of the image is set-ID |
| `/home` | beneath | any | `nosuid,nodev` | `/home` | the persons' homes: a mount of its own, a bind of the root's `/home` atomos-init makes before anything runs, and a pool's dataset at a home or above it -- a set-ID file a person made would run as them for whoever starts it |
| `/srv` | beneath | any | `nosuid,nodev` | | what the machine serves, which services write: a pool's dataset there; the directory on the root is the root's |
| `/var/lib/kubelet/pods` | beneath | `tmpfs` | none | | a pod's volumes the kubelet keeps in memory -- its secrets, its projected tokens, an emptyDir of memory -- as k3s mounts them, without nosuid or nodev; root's and the pod's alone, read by the container through its own namespaces; nosuid and nodev here are roadmap M5.9's |
| `/var` | beneath | any | `nosuid,nodev` | | what services keep: a pool's dataset there -- the journal's and the device vault's run nothing besides; the directory on the root is the root's |
| `/tmp` | beneath | any | `nosuid,nodev` | | temporary files: a login's own, in memory, runs nothing besides; the machine's own on the root is the root's |
| `/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io` | beneath | `overlay` | none | | the root of each of a cluster member's containers, containerd's overlay of its image as k3s mounts it, its set-ID files and devices as the image gives them -- held by the container's own namespaces, its system call filter and Kubernetes's restricted standard (decision 0148); nosuid and nodev here are roadmap M5.9's |
| `/run/netns` | beneath | `nsfs` | none | | a pod's network namespace, held open by the network plugin k3s runs: a handle of the kernel's, which holds no file to run and no device |
| `/run` | beneath | any | `nosuid,nodev` | `/run` | the running system's state -- a person's runtime directory, the credentials systemd hands a service, a person's media -- each a mount of its own or on systemd's |
| `/efi` | at | `vfat` | `nosuid,nodev,noexec` | | the ESP, root's alone: nothing on it runs on the machine, and FAT holds no owner a set-ID bit could name |
| `/` | beneath | any | `nosuid,nodev` | | every other mount: a pool's dataset, a place of a service's |

A pool's datasets are mounted `nodev,nosuid` by their units
(REQ-STORAGE-38), the journal's and the device vault's `noexec` besides; a
login's own `/tmp`, `/var/tmp` and `/dev/shm` are memory,
`nosuid,nodev,noexec` (the memory module). What a service's own mount
namespace holds -- `PrivateTmp=`, `TemporaryFileSystem=` -- is systemd's,
made in that namespace, and no row of this table. A cluster member's pods'
mounts are k3s's, in the machine's own mount namespace, and each of their
places has a row of its own -- the containers' roots under containerd's
state, the pods' network namespaces' handles under `/run/netns`, the pods'
volumes of memory under the kubelet's `/var/lib/kubelet/pods` -- which asks
of them what k3s gives them, no `nosuid` and no `nodev` (the coordinator,
2026-12-30): a pod runs whenever a workload or a claim of k3s's starts one.
Holding them to both, through containerd's and the kubelet's own settings
where they have them, is roadmap M5.9's.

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
  for the host ID's file and its byte order; and OpenZFS 2.4.5's source, for
  who reads it: the module where its parameter `spl_hostid` holds none
  (`zone_get_hostid`), its programs through `/proc/sys/kernel/spl/hostid`
  and, where they are not shown `/proc/sys`, the file itself
  (`get_system_hostid`);
- OpenZFS 2.4.5's source, for what `zpool create` refuses without `-f` —
  `zpool_in_use` (a label of an inactive pool, a transaction of nought
  among them), `ZPOOL_FUZZ` (a mirror's or a RAIDZ's devices 16 MiB apart), `SPA_MINDEVSIZE`
  (64 MiB) — and where it writes its labels and its uberblocks
  (`vdev_label.c`);
- the [UEFI 2.11 specification](https://uefi.org/specs/UEFI/2.11/05_GUID_Partition_Table_Format.html),
  §5.3, for a partition entry's type and its name of 36 UTF-16 characters;
- the owner's decisions 0054 and Q-366 to Q-372.

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | A pool created at the first start, by the machine, on partitions of atomos's own type named for it, only where every member is there and empty; never `-f`, never degraded (Q-370) | A build never writes a pool, and a creation never writes over what somebody put on a disk; a missing disk is refused rather than a pool made without its redundancy |
| Stability | Safe against a crash by checking at the next start: labels that never committed are cleared, a dataset whose creation was cut short is made, one lost never again; a marker of atomos's own at each label place, written before the creation and before a clearing and flushed, makes a label torn by a lost power read as the writing's own | What ZFS itself commits, its checksum holding, says whether a pool is there; the marker says only that atomos was writing, and vouches for a torn place only where all four places carry it and its pad, which ZFS never writes, is noughts, so that whatever is written over a member takes it out of atomos's hands |
| Security | Never `zpool import -f` | A pool another machine imported last is another machine's until somebody says otherwise; forcing it is how two machines write one pool |
| Security | An encrypted pool's key derived from the vault, given as a credential, written nowhere, `keylocation=prompt` | A key on a disk beside the pool it opens protects nothing; claimed (`storage:key_not_on_disk`) |
| Security | The device vault's and the journal's datasets encrypted with an early key of the machine's own, derived from the vault's unlock key by HKDF at every start and kept nowhere (Q-399, decision 0258 as amended 2026-12-23) | Nothing of an encrypted pool lies on it in clear, and the keyring and journald need theirs before the vault is open; claimed (`storage:early_encrypted`, `storage:early_key_prompted`, `storage:early_order`) |
| Stability | The journal's dataset reserves a tenth of the pool at most 4 GiB and at least 64 MiB; the device vault's 64 MiB; every place at least 64 MiB, what OpenZFS may charge one writer on a full pool (Kea's leases 64 MiB for each network it hands addresses out on, rounded up), and the threat zones 128 MiB; set at every boot (Q-287) | A pool filled by other data left journald with nowhere to write and the boot's journal lost; sized as journald sizes the journal, so its whole share is there, and the keyring's many times what it holds; claimed (`storage:reserved`, `journal:boot_kept`) |
| Security | What a service keeps that protects somebody -- leases, threat zones, the scanners' keys a person confirmed -- kept on the first pool, each place a dataset of its own at the path its service knows, `noexec`; a service whose place is not mounted does not start (decision 0094) | Lost at every start, a lease is handed to another client and a listed domain answered; a place in memory over the pool's would lose what the pool keeps; claimed (`storage:owned`, `state:outlived`) |
| Security | `aes-256-gcm`, `keyformat=raw` | ZFS's strongest cipher, authenticated; a key of 32 bytes derived by HKDF rather than a passphrase ZFS stretches |
| Security | `/dev/zfs` root's alone, `0600`, by a rule of atomos's read after OpenZFS's; on a machine with a backup left as OpenZFS lays it, said (`zfs-device-open`) until 00-backupzfsright (attack-r35-1, M19.76) | A delegation planted on a dataset without its key let every account send every dataset whose key was loaded; claimed (`storage:zfs_device`) |
| Security | Every unit under the baseline; what makes a pool or a dataset as root with `CAP_SYS_ADMIN` alone, what keeps one as root with it where its act asks for it, the one that says what a pool lost as a user of the moment; `zed` confined, 9.4 to 2.0 ([measurement 0088](../measurements/0088-zed-confined.md)) | Root with everything root has is the exposure the baseline exists against; a dataset made by a user of the moment is left to whoever gets its uid next, a defect of ownership and of security at once; claimed (`storage:owned`) |
| Stability | An import unit per pool, three minutes at most, an error said at `<3>` and the unit failed | A missing pool is a broken machine, said within the boot, not a boot that hangs |
| Stability | A degraded pool imported after ten seconds, and said | Its data is there; refusing it would take a machine down for a disk the mirror exists to lose |
| Stability | `mountpoint=legacy`, no cache file | The units, not ZFS, decide what is mounted where and when; a root in memory keeps no cache |
| Stability | Scrub monthly, trim weekly, health and room daily | What goes bad silently is found within a month; a full pool is seen at nine tenths |
| Speed | The ARC half the memory | The ARC gives memory back later than the page cache, and the programs' own caches keep the other half |
| Logging | `zed` saying every event in the journal; every unit's errors at their level | §12d: one journal, a failure visible where everything else is |

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/storage.rs`:

| Assertion | Why it is there |
| --- | --- |
| Each dataset — two with a `mount`, one a service keeps its state on, the journal's — has a mount unit, `What=<pool>/<name>`, `Type=zfs`, requiring and after the pool's import, ten seconds, `noexec` for the journal's alone, held by `AssertPathExists=!` on its fact in `/run/atomos-pools/held`, enabled for `local-fs.target`; nothing of btrfs's, no device by label | The image's half, whole |
| Each place the flagship keeps state in -- Kea's leases, the threat feeds' -- a `d` rule of its own in `/etc/tmpfiles.d/atomos-state.conf`, its path, mode, owner and group the state model's place, its mount among the local filesystems the rule is applied after; a pool that keeps no service's state writes none; an owner said as no account, group and octal mode refused. Oracle: `systemd-tmpfiles --dry-run` reads the rule in a root of the test's own and would make each place, and refuses it where the root has no such account (`systemd_tmpfiles_reads_the_owners_of_the_kept_places`) | Decision 0094: a place is its service's though no unit of it started -- a network whose card is absent starts no Kea |
| The places of a desktop person's home: `d <path> :0700 - - -` for `~/.config` and `~/.config/dconf`, a base before what is below it, in `/etc/atomos/session-places.conf`, each bound by every part of the shell's unit; the person's unit `atomos-session-places-ada.service` as `ada`, a oneshot that remains, no capability, `ProtectHome=tmpfs` with `BindPaths=/home/ada` alone and its reason (`Exception::OwnHome`), `RequiresMountsFor=/home/ada`, `systemd-tmpfiles --create --prefix=/home/ada`, wanted by `multi-user.target`, which every part wants and starts after, none requiring it; none on a machine without a desktop (`each_place_of_her_home_the_shell_binds_is_made_hers_by_her_before_her_session`, in `tests/desktop.rs`). Applied by systemd-tmpfiles 257 in a root of the test's own: each made `0700` and the person's; a mode the person changed kept on the next start (`systemd_tmpfiles_makes_her_session_s_places_hers_and_keeps_what_she_changed`). On the booted desktop her unit ran to its end as her and succeeded (`ActiveState=active`, `Result=success`, `User=ada`), and her places are hers. Her unit started again on the booted desktop over her `.config` laid as a link of hers to a directory of root's: failed (`Result=exit-code`), the unsafe path said, nothing made through it; over her home given to root: failed, "Permission denied" said, the owner kept and nothing re-owned; the shell's parts running on each time, and one started again meanwhile starting; each put back and her unit succeeding again (the desktop's QEMU test, `her_unit_refuses_what_is_not_hers`). On the versions machine, her home a dataset of the pool, her unit succeeded and her places are hers (`a_person_s_earlier_versions_are_read_from_her_home_s_snapshots_and_restored_in_files`) | the coordinator's ruling (b) of 2026-12-23: a setting the person changes in their first session is where the bar reads it; D-20261226-1659: the person makes them, holding no right, so nothing of the person's can turn the rule on a file of the machine's, and nothing is re-owned |
| The creating unit: early, after modules-load and udev, a oneshot that remains, three minutes, root with `CAP_SYS_ADMIN` alone, `/dev/zfs` and the disks, `/efi/EFI/ATOMOS` alone writable; one argument vector, `atomos-pools create <pool> <disks> <survives> <internal|external> cachefile=none compatibility=openzfs-2.4 autoexpand=on autoreplace=off`, every pool's properties and not its root's, its block shift and its `autotrim` its disks', no shell (`each_unit_of_a_pool_asks_atomos_pools_for_its_act_and_runs_no_shell`); enabled; the import requiring it and converging the root's properties and the datasets of no key | Q-370: created, bounded, never forced, bound by its GUID |
| The import unit: early, after modules-load, udev and the creation, a oneshot that remains, three minutes, root with `CAP_SYS_ADMIN` alone, no `ReadWritePaths=` and the runtime directory `atomos-pools/held` kept past it, `/dev/zfs` and the disks; one argument vector, `atomos-pools import <pool> <internal|external>`, the root's properties and the datasets of no key, no shell and no socket; enabled | Imported by its GUID, bounded, never forced |
| ZFS loaded at boot; the ARC's unit early, after modules-load and before every pool's creation and import, `atomos-pools arc`, root with no capability, `ReadWritePaths=` OpenZFS's parameter alone; the share at 50 % | The ARC derived |
| An encrypted pool's key unit: requiring the import and the vault opened (`atomos-vault-opened.service`, by the unit module's rule, and only where `/run/atomos-keyring/give` is there), `LoadCredential=key:/run/atomos-keyring/give`, a oneshot that does not remain; the keyring's table line, `0600`; its dataset not among the local filesystems | The key written nowhere |
| An encrypted first pool: `atomos-early-key.service` early, requiring the import and `atomos-early-unlock.service`, `LoadCredential=key:/run/atomos-early/give` alone, root, making a dataset `-u` with it where the record never had it, the runtime directory `atomos-pools/held` kept past it, only where the early unit's socket is there, failing alone where no key is given, its errors on the console, loading the journal's and the device vault's datasets alone; the journal's mount requiring it and among the local filesystems; the pool's own key unit loading the declared dataset alone. A plain first pool has none | Q-399: the early datasets opened before the rest |
| The first pool's reservations: `atomos-pool-reserve-<pool>` early, a oneshot of a minute requiring and after the import — and the early key's unit, which makes its datasets, on an encrypted pool — `CAP_SYS_ADMIN` and `/dev/zfs`, enabled for `local-fs.target`, reserving the journal's dataset a tenth of the pool, the device vault's 64 MiB, Kea's leases' 32 MiB and the threat zones' 128 MiB; room said as no number refused | Q-287: the journal outlives a full pool |
| The kept state (golden `office-gateway`): each place's dataset made early and mounted at its path, its root its service's, with room of its own; nothing else. `systemd --test` loads Kea's unit as one that requires and is ordered after the mount of `/var/lib/kea` (`systemd_requires_a_kept_place_s_dataset_of_the_service_that_names_it`) | Decision 0094: the place mounted before its service starts, never over nothing |
| Each pool's four services and timers: their commands, root in a PID namespace of its own with no socket, after the import, `/dev/zfs`, `CAP_SYS_ADMIN` for the scrub and the trim alone, the two that look killed at their limit; their calendars, persistent and enabled; no balance | Looked after |
| ZFS's device: the rule `91-atomos-zfs.rules`, read after OpenZFS's, `0600 root:root` final (`zfs_s_device_is_root_s_alone_by_a_rule_read_after_openzfs_s`); none on a machine its hub pulls nor on the hub (`zfs_s_device_is_left_as_openzfs_lays_it_where_the_backup_s_accounts_open_it`, tests/backup.rs) | attack-r35-1 |
| Every unit of root's the module writes — the creations, the imports, the key's — says `PrivatePIDs=yes`, and the image's audit holds them to it; one without it is what the audit refuses | `kill(-1)` from root reaches nothing |
| `zed`'s drop-ins: started after the module's load by OpenZFS's own command, its families, its capability, its devices, its runtime directory; enabled for `multi-user.target` | Confined, as built |
| A virtual machine's pool is imported as an installation's is | Q-370: the machine makes both |
| The device vault, in the module's own tests (`src/storage.rs`): on a plain first pool its mount unit `What=<pool>/atomos-keyring` at `/var/lib/atomos-keyring/vault`, `nodev,nosuid,noexec`, requiring and after the import, enabled for `local-fs.target`, and both directories root's at 0700; on an encrypted one it requires and follows `atomos-early-key.service` as well; a value of the input without its pool refused, nothing written (`the_device_vault_is_mounted_from_its_dataset_once_the_pool_is_imported`, `on_an_encrypted_pool_the_device_vault_waits_for_the_early_key_too`) | Q-128, Q-399: the keyring's place is there, root's, before it opens the vault |
| A dataset the pool lost (`a_dataset_the_pool_lost_is_held_by_its_mount_s_assertion_and_said_without_root`): the import, the pool's key unit and `atomos-early-key.service` each given `RuntimeDirectory=atomos-pools/held`, kept past it; each dataset's mount asserting its fact absent, at the path the program lays it; `atomos-pool-lost-<pool>` running `atomos-pools lost <pool>` as a user of the moment with `AF_UNIX` alone, requiring the import and after it and the key units, wanted by `multi-user.target` | M19.68: held and said, never made again |
| A machine without pools has no mount unit, no import, nothing of ZFS's | Nothing that could fail |
| A step the planner does not make — no pool, a pool said without its disks and layout, no share or one of nought, a mount said in fewer parts — is refused | Nothing is guessed |
| A home below a dataset above it is one create-only rule; a dataset's top at a home is one rule of every start; a service account's home and a filesystem elsewhere hold none (`a_person_s_home_is_made_given_or_left_by_what_holds_it`). Applied by systemd-tmpfiles in a root of the test's own, the homes' rule as `systemd-tmpfiles-setup.service` applies it and then the session's places' as the person's unit does, below the home alone (`--prefix`): a home not there below a dataset at `/home` made `0700` and the person's, a home there opened left as it is, a dataset's top opened as ZFS makes it given `0700`, and the session's places made in it (`systemd_tmpfiles_makes_a_home_not_there_hers_and_leaves_one_there_as_found`). On the booted versions machine, her home a dataset of the pool: its three claims hold, the Secret Service and the Clocks' alarms run and their stores are hers, and the home given back to root and opened is given to her again by the rule of every start (`a_person_s_earlier_versions_are_read_from_her_home_s_snapshots_and_restored_in_files`) | A home below a dataset's top is made once and left as found (D-20261223-0423-2); a dataset's top at a home is its person's however it came to be |

**Behaviour (L2).** Every unit of a pool, the creating one among them, is
one argument vector to `atomos-pools` and runs no shell, each act's words
held by a test (`crates/atomos-modules/src/storage.rs`,
`each_unit_of_a_pool_asks_atomos_pools_for_its_act_and_runs_no_shell`), and
each act read from its words (`crates/atomos-pools-model/src/acts/`,
`the_creation_is_read_from_its_words` among them). What the acts decide
(`crates/atomos-pools-model`), without ZFS: a pool whose GUID is kept never
created again, a pool made kept, a pool created only on every member empty
and of its size, laid out in one device that survives what is asked
(`the_members_are_laid_out_in_one_device_that_survives_what_is_asked`), its GUID
kept once created and said to its import; the import of a pool seen whole
at once and of no other GUID, one seen without a disk after ten seconds,
one not seen refused after a minute with a namesake said, one imported
already of another GUID refused and one degraded said at `<3>`; a tenth of
a pool held to its most; a pool's health and each of its troubles; the room
at its limit; a pool another host holds refused, named. What they do on a
machine, through ZFS's libraries, are the pools' QEMU tests', now that the
program links ZFS's libraries from the project's sysroot (block zfsjoin), in
`crates/atomos-cli/tests/qemu/pools.rs`:
`a_machine_whose_power_is_cut_imports_its_own_pool_at_the_next_start_without_force`
(roadmap M19.51),
`a_pool_another_host_left_imported_is_refused_and_nothing_of_it_mounted`
(M19.52),
`a_dataset_its_pool_lost_is_said_and_held_and_never_made_again_empty`
(M19.68: the dataset destroyed, the machine then stopped and started, said as
`dataset-missing` and never made again, what keeps its state there held and
every other claim holding; the dataset made again by hand passing none of
it; every dataset made once, at the first start, and recorded),
`an_update_on_trial_whose_pool_lost_a_dataset_is_kept_and_says_it`
(M19.68: the version before an update loses its service's dataset as it
stops for it, and the version after, on trial, holds the dataset's mount
and the service, says the dataset missing, and is marked good: an update
does not fall back for a fault of the data) and
`a_pool_created_during_a_shutdown_is_whole_or_made_anew_and_imported_at_the_next_start`
(M19.58) ([REQ-ZFS](../specification/zfs.md)). `atomos-pools`' check of the
members (`crates/atomos-pools-model/src/lib.rs`), against a machine of
files, each GPT entry and a member's name read by the members' own crate
(`crates/atomos-pool-members/src/tests.rs`): the four label places, a member
empty, cut short, a pool's or anything else -- labels written as `zpool
create` writes them, with their checksums, changed by a byte, moved, and
beside an md superblock; each signature of its table found on its own
(`crates/atomos-pools-model/src/signatures.rs`); the layout; every member
waited for until its time and refused after it, two of one number, sizes
apart and too small refused, labels cut short cleared before the creation.
The claims' scripts, run by `sh` against stand-ins
(`crates/atomos-config/tests/expectations/storage.rs`): the layout's vdev
property asked of the vdev the layout names, for a mirror of two and of
three and a RAIDZ2, and none for a pool that survives nothing; the disks
counted as a number; the cipher,
the key loaded and raw, and none on a plain pool; the key's location
`prompt`; the early datasets each their own encryption root, the early key
kept sealed and in no file, and the order of the boot's moments, with a
stand-in `systemctl`, failing for each one out of its place or never reached;
the dataset's whole name; and the host ID against this machine's own
machine ID.

The unit writer's tests (`crates/atomos-modules/tests/systemd/mounts.rs`)
hold the names to systemd's escaping and refuse a path, a dataset's name, a
unit it needs or an option a unit cannot say; an **oracle**,
`systemd_verifies_every_mount_under_the_name_it_insists_on`, has
`systemd-analyze verify` load each.
`systemd_analyze_scores_every_hardened_daemon_at_the_ceiling_its_walls_derive`
holds `zed`'s drop-in at the ceiling its walls derive and OpenZFS's unit alone
over it.

**Derived claims**, per pool:

| Claim | Asks | Broken by |
| --- | --- | --- |
| `storage:imported/<pool>` | the pool of its name imported has the GUID kept for it in `/efi/EFI/ATOMOS/pools.id` — the one this machine created, never another of its name | not broken: everything mounted from it stands on it |
| `storage:disks/<pool>` | at least as many disks by their paths as declared | not broken: shown failing on a machine of its own, a mirror started with a member absent, whose member ZFS names by its GUID |
| `storage:integrity/<pool>` | where it survives any disk: `numchildren` of its `mirror-0` as many as its members, or `numchildren` and `parity` of its `raidz<n>-0` its members and the number it survives (vdevprops(7)) | not broken |
| `storage:aligned/<pool>` | each top-level device's `ashift` (vdevprops(7)) — a mirror, a RAIDZ or a disk on its own — at least 12 and at least the base-2 logarithm, rounded up, of the largest physical block sysfs says of its leaves' disks, as far as 16 (OpenZFS's `ASHIFT_MAX`, the most the creating act makes), at least one leaf read | a block of 64 KiB bound over what sysfs says of its first leaf's disk, the pool untouched; mended by unmounting it |
| `storage:encrypted/<pool>` | each dataset atomos mounts from it: `aes-256-gcm`, its key available, `raw` — or `off` | not broken |
| `storage:key_not_on_disk/<pool>` | each encrypted dataset's `keylocation=prompt`, and no credentials of the key's unit left | a `keylocation` of a file, set and taken back |
| `storage:early_encrypted/<pool>` | an encrypted first pool's journal and device vault datasets: `aes-256-gcm`, their key available, `raw`, each its own encryption root | not broken |
| `storage:early_key_prompted/<pool>` | each early dataset's `keylocation=prompt` -- the key derived at every start and given there -- and neither the key unit's credentials nor `/run/atomos-early` left | a `keylocation` of a file, set and taken back |
| `storage:early_order/<pool>` | the early unit ready, then the early key loaded, then the journal's and the device vault's mounts, then the keyring ready, then each pool key unit started, by systemd's own timestamps | not broken: the order is the units' |
| `storage:properties/<pool>` | read back through ZFS's library by `atomos-pools properties`, no shell: the pool's `failmode` its role's (`continue` for `external`, `wait` for every other), every property of its root as `ROOT_PROPERTIES` sets it, as ZFS shows it (`acltype=posixacl` as `posix`), each dataset's every property of its profile as the import gives it, a record size as ZFS shows it in bytes, and its headroom's `refreservation` within a hundredth of the room of its share -- the written share, or the share of the medium read of the pool's own members' disks, a tenth for a rotational member, a twentieth for flash alone. Red where it should be: on a pool made before the headroom, which carries none (decision 0082), and once a person let the headroom go as `pool-full` names it, until it is given back | `setuid` on at the root; mended by setting it off |
| `storage:profile/<dataset>` | for each dataset whose configuration writes its properties -- its `holds`, or its `zfs` block --, `atomos-pools profile` asked of it alone, nothing of its pool's: every property its profile and its block give it, read back through ZFS's library, placed at the key that says them (`holds`, or the block's first key) (roadmap M19.20) | its `primarycache` set otherwise; mended by setting it back |
| `storage:reserved/<pool>` | read back through ZFS's library by `atomos-pools reserved`, no shell: the journal's dataset's `reservation` at least `atomos_journal::room::reservation` of the pool's size for the machine's journals -- a tenth, at most 4 GiB, and the room of journald's writes above it -- the device vault's at least 64 MiB and the kept state's at least 128 MiB | each reservation set to `none`; mended by running `atomos-pool-reserve-<pool>` again |
| `storage:scrubbed_monthly`, `trimmed_weekly`, `errors_watched`, `room_watched` | the timer active | stopping it |
| `storage:scrubs`, `trims`, `device_errors`, `room` | the service run to its end and ended well, where the pool is imported: run once in an asking as systemd runs jobs, every ask after it answered by that run until ZFS posts an event (the count of `zpool events` grown since the run is new evidence, and runs it again), so that a claim asked again while it fails never meets systemd's start limit (`pool-service-runs`, [the test daemon](../boot/testd.md), roadmap M19.47) | a drop-in that fails the scrub and the trim; the others not -- `device_errors` shown failing on the mirror started with a member absent, `room` by the disk disturbance, which runs it on the pool held full |

Per dataset, `storage:mounted<path>` (`FSTYPE` zfs, of what is mounted there
last) and `storage:dataset<path>` (`SOURCE`, the dataset's whole name). Per
dataset atomos makes — each declared, the journal's, the kept state's
and the device vault's — `storage:owned<path>`: the dataset seen at its place, and
its root's owner, group and mode as `stat -c '%U:%G %a'` says them, what its
module makes them — `root:root 755` as ZFS makes it for the root that makes
it, `root:systemd-journal 2755` for the journal's, as systemd's own
`tmpfiles.d` rule makes it -- but a declared dataset at a person's home,
which is asked as a home. Broken by giving it to uid 61184, the first a user
of the moment is given, as one that made it would have; mended by giving it
back to its owner at its mode (`chown`, `chmod`). Per person's home a
pool's dataset holds -- at the home or above it (`Config::held_homes`) --
`storage:owner<home>`, `storage:group<home>` and `storage:mode<home>`: the
person, their group and `700`, as the test daemon reads them off the
directory and says a departure -- the path, the account or the mode it
found, by name, and what was wanted -- each broken by the daemon's own
breaker of its kind, which gives the directory to another, or opens it,
and puts back what it found. Nothing on the machine mends them
(D-20261223-0423-2), save the every-start rule of a dataset's top that is a
home. And
once, `storage:hostid` (the C library's host ID and the one OpenZFS's
module holds are the machine ID's last group of eight digits that is not
nought, broken by another in `/etc/hostid`),
`storage:arc` (the cache's own `c_max` in `arcstats` as the ARC's unit works
it out, and OpenZFS's `c_min` beside it, never the parameter's file, which
shows a most OpenZFS ignored too -- testd's `arc-limits`; broken by a most a
page above, which OpenZFS takes), `storage:block_cloning_off` (on a pool on a
file of memory whose block cloning is enabled, a random mebibyte copied by
`cp` is the same as its original, the pool's `bcloneused` is nought after
it, and `zfs_bclone_enabled` is 0; broken by writing 1 there, which OpenZFS
reads at every copy, so that the copy clones), `storage:direct_io_off` (on a
pool on a file of memory, four random mebibytes written by `dd` with
`O_DIRECT`, a mebibyte a request, are read back the same, the pool's
`direct_write_count` in its `iostats` is nought after it, and
`zfs_dio_enabled` is 0; broken by writing 1 there, which OpenZFS reads at
every request, so that the write goes straight to the disk),
`storage:zed_said` (`zed` in this boot's journal),
`storage:zed_runtime` (`/run/zfs-zed/zed.pid` names the process systemd
says is the unit's main one, and `/run/zfs-zed/zed.state` is beside it;
broken by another number in the file, mended by systemd's),
`storage:zfs_device` (`/dev/zfs` of mode `0600`, as the daemon reads it;
broken by OpenZFS's rule alone -- atomos's laid aside and the device's
event replayed, `0666` -- and mended by the rule put back; not built, said
with why, where the backup's accounts open it until 00-backupzfsright),
`storage:zfs_device_owner` and `storage:zfs_device_group` (root's),
`storage:zfs_device_kind` (a character device; each broken by the daemon's
breaker of its kind), and what OpenZFS
ships for a person at the console ([zfs](zfs.md#what-it-ships-and-what-it-leaves-out),
Q-055, R-108): `storage:manual` (`man -w zpool zfsprops`, broken by a page
moved aside), `storage:compatibility` (a pool on a file of memory made with
`-o compatibility=openzfs-2.4`, the feature set every pool is created with,
broken by `compatibility.d` moved aside) and
`storage:status_scripts` (`zpool status -c upath` on such a pool, run as root
with `ZPOOL_SCRIPTS_AS_ROOT=1`, shows the script's column and the file's path
in it -- `/etc/zfs/zpool.d`'s links reach `/usr/libexec/zfs/zpool.d`, broken
by that directory moved aside). `zed` is
`hardening:confined/zfs-zed.service` and `hardening:running/zfs-zed.service`.

Every machine ([the machine's mounts](#the-machines-mounts)):
`mounts:held`, every mount of the kernel's table held to its row;
`mounts:nothing_raised<place>` at each place the table tries -- `/dev/shm`,
`/home` and `/run`, each a mount of its own -- and in the first person's home
a filesystem of its own holds, a set-ID program of `nobody`'s run as root and
a device node refused there, as the kernel answers, the node's device itself
opened beside it and the daemon under no `no_new_privs`; both broken by the
mount the place is on -- `/home`'s for the first -- given set-ID files and
device nodes again: at `/home`, what the root alone under it would honour.
Where a person has a home, `mounts:own_namespace/<person>`, the first
person's: as that person, `unshare --user --map-root-user --mount` binds the
home read-only onto itself, as a container without root binds a volume -- the
kernel locks `nosuid` and `nodev` in a copy made in a namespace a person owns,
and the bind keeps both; broken by taking user namespaces away
(`user.max_user_namespaces` 0).

**The state model's claims** (decision 0094). Every kept place gets a reboot
claim (CONTRIBUTING §7), beside the storage claim of its dataset
(`storage:owned<path>`):

| Claim | Asks | Broken by |
| --- | --- | --- |
| `state:outlived<path>` | each asking writes a witness into the place, `.atomos-outlived` -- the boot's id, then what of the service's own the place holds, Kea's leases not yet expired or each feed's zone -- beside itself and renamed, all of it as the place's own account (`setpriv`), never as root following a link that account laid, and says the boot's id in the journal; the last boot before this one the journal says it was asked in is the witness's, and every line of it still to be there is there -- a place in memory, or a service that wrote under its place before the dataset was mounted, fails at the first asking after a reboot, the disturbance `atomos test` reboots a machine with | a boot said in the journal that the witness never held; mended by the witness given back |
| `state:in_memory<path>` | without a pool: nothing mounted at the place, which is in the writable layer, as the build says | a `tmpfs` laid over it |

The anchored class -- the last version marked good -- is the
TPM's, and claimed beside the minimum (`updates:recorded`).

Every claim about a pool is asked on every target since the machine creates
its pools (Q-370), an encrypted pool's too, whatever way its vault opens --
the TPM's included, which opens it before the pool's keys are loaded
([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)).
The acceptance tests (QEMU) create real pools:

- **the gateway** boots with two disks marked as its pool `system`'s
  members, as the installer marks them, creates the mirror on them, and
  answers every claim of the pool's and the journal's on it;
- **the runner** creates its pool on the partition the installer marked
  (`a_virtual_machine_boots_from_the_disk_the_installer_wrote`), and so do
  **`a_machine_with_a_pool_loads_the_openzfs_its_build_signed`** — under
  Secure Boot, every claim of the pool's, its scrub and its trim among them
  — and **`a_machine_keeps_the_host_key_its_first_boot_made`**, whose first
  start creates the pool its host key is kept on;
- **`a_machine_rebooted_while_it_creates_its_pool_keeps_it_as_its_own_at_the_next_start`**
  asks the pooled machine for a reboot (Ctrl-Alt-Del at its console) once
  its first start says it creates its pool: nothing fails to start, and
  in the stop -- read from the journal by systemd's own message ids, never
  by wording ([its stops](../boot/testd.md#its-stops)) -- no unit fails and
  none queued before the stop is started in it; an import or a mount the
  stop cut short (killed by its signal, or still mounting) is said apart and
  is no finding, since the start after imports and mounts again. The start after imports the pool by the GUID its ESP
  keeps, every claim holding;
- **the gateway**'s first start is ended by the test's stand-in for atomos
  Setup, whose reboot may come while the pool is created: nothing fails to
  start in either start, and its stop holds as the pooled machine's does
  (`a_configuration_becomes_a_machine_that_starts`);
- **`an_encrypted_pool_opens_its_early_datasets_before_its_vault_and_the_rest_after`**
  boots twice: the first start derives the early key and makes every
  encrypted dataset, the second derives the same key and opens them, the
  pool keeping none -- its vault opened by its hypervisor; then the key
  unit, asked again once a dataset's key was let go, loads it again; asked
  once a person changed a dataset's key, fails by the kernel's reason; and
  asked once that dataset is gone and a reservation holds every byte the
  pool has left, fails for want of room (roadmap M0.358);
- **`early_sealed::an_encrypted_pool_its_tpm_opens_derives_one_early_key_at_every_start`**
  does the same where the TPM opens the vault: the gateway, its pool
  encrypted, the stand-in for atomos Setup sealing its unlock key once and
  the machine started again on that seal, the early unit opening it once
  and before the barrier before the pools, which comes before the pool is
  created and imported, the keyring taking the unlock key from it, the
  early key's claims, `vault:closed_before_the_pools` and
  `vault:seal_shut/tpm` holding at both starts and nothing made at the
  second;
- **`early_sealed::a_pool_of_the_right_name_and_another_identity_or_a_changed_wrap_gets_no_key`**
  is its breaker: the ESP's record of the pool's GUID changed, the seal
  opens and the moment ends, the import fails and no early key is given or
  loaded; the master wrap beside the seal changed, the vault does not open,
  the early unit fails and the machine halts before any key is given;
- **`early_sealed::an_encrypted_first_pool_its_tpm_opens_starts_nothing_of_its_pool_or_vault_in_setup`**
  starts the same machine's image into its own atomos Setup entry: every
  unit of the encrypted pool's and of the vault's is skipped there by its
  condition, none fails and the start does not halt
  ([setup](setup.md#what-does-not-start-in-setup));
- **`a_machine_with_a_pool_clones_no_block_and_reads_and_frees_those_cloned_before`**
  holds `storage:block_cloning_off`, sees `cp --reflink=always` refused,
  clones a file with cloning turned on for the moment, and after a reboot
  with it off reads the clone whole and frees its blocks, the pool healthy
  after a scrub;
- **`a_pool_full_of_what_snapshots_hold_takes_writes_again_by_the_command_its_warning_names`**
  holds `storage:properties/data` -- the root's properties, `failmode=wait`
  and the headroom of a tenth of a virtual disk --; mounts two datasets as a
  person would, by `zfs mount`: the one that inherits `setuid=off` and
  `devices=off` runs a set-user-ID copy of `id` as `nobody` and refuses a
  write to a device node, the control with both on does neither; then
  fills the pool with what snapshots hold, deletes every file, sees 8 MiB
  refused, reads the room watch's warning naming the snapshots first and
  the headroom's release last, runs `zfs set refreservation=none
  data/atomos-headroom`, sees 8 MiB written, and gives the headroom back by
  the command the warning names;
- **`what_each_failmode_normalised_names_and_dev_zfs_do_is_measured_on_a_machine_with_a_pool`**,
  on demand, is
  [measurement 0529](../measurements/0529-what-a-pool-does-in-each-state-by-its-role.md);
- `atomos test` stands a disk in for each member of an installation's pool
  ([the world's disks](../boot/testd.md#the-worlds-disks)), so the pairwise
  variants that are installations — v11 among them — create real pools.

The pool on a file instead of a disk (L3) cannot be tested where the tests
run: there is no `/dev/zfs` on a build machine, and none is loaded for a test.

## Pitfalls

**A mount below `/tmp` or `/run` is held until acknowledged.** The kernel
mounts `/tmp`, `/run`, `/proc`, `/sys` and `/dev` fresh at every boot, and
they are atomos's. A dataset's `path` or an entry of `mounts` below one of
them takes effect over atomos's filesystem there. `validate` holds it as a
[`conflict-displacement`](../warnings/conflict-displacement.md) about the
mount's path (`path:/tmp/cache/`), at its line, until the machine's file
acknowledges it with why. A mount at the very path is a
[contradiction](../warnings/contradiction.md), refused ([decision
0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md),
point 6).

**A disk that holds anything is never a member.** A partition of the member
type that holds a file system, an old pool, or anything but noughts and
labels a creation cut short left is refused, and the pool is not created:
the machine says which, at the error level. A label whose checksum does not
hold, a stray magic, data beside a label, or the signature of another
format is anything — never what a creation cut short left. Clearing such a
disk's labels and signatures is a person's act, never the machine's:
`zpool labelclear` for an old pool's, util-linux's `wipefs` as root (through
`run0`, an administrator's) for another format's. Both clear what names the
disk's contents, not the contents: the data behind them stays on the disk,
readable by whoever holds it where it was not encrypted. What `wipefs` may
do to the machine's own disks is held by the machine's rights alone: no
person reaches a disk's node ([decision
0300](../decisions/0300-the-exit-from-debian.md), point 4 as amended
2026-12-28).

**A pool is created once.** Changing `disks` or `survives` of a pool that
exists changes nothing on the machine: its creation finds the pool and
leaves it as it is. Growing a pool is a person's, with `zpool add` or
`zpool attach`.

**The early key** is derived by the machine at every start, the first
included, however the vault opens: from the unlock key that opened it --
where the TPM opens it, the one the TPM keeps, which the early unit opens
from its seal itself, before any pool is read
([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md),
as amended 2026-12-29).

**The backup takes ZFS's snapshots** of every dataset of a pool it sends
([backup](backup.md#what-is-sent-and-what-never-is)) by one `zfs snapshot`,
at one moment (M19.6), as `<pool>/<dataset>@atomos-backup`, mounted by
systemd below `/run/atomos-backup`, root's alone, and lets them
go after: a snapshot of that name found on a pool is a backup's
cut short, let go by the next run and as the machine starts. A dataset
`<pool>/atomos-restore-check` is a restore's check, encrypted with a key
nobody has, and destroyed the same way ([`backup`](backup.md)).

**A pool imported by another machine last is refused**, as ZFS refuses it
without `-f`. A machine's disks moved into another machine — whose machine ID
and so host ID differ, and whose ESP keeps no GUID of that pool — are imported
there by hand, once, with `zpool import -f`, and its GUID written to
`EFI/ATOMOS/pools.id` on that machine's ESP by a person; the machine's own
import takes it after.

**A pool is found by its GUID, never by its name** (Q-370). A pool of the
same name on a stick or a foreign disk — marked as a member or not — is never
imported, and never makes the machine believe its own is there. The price is
the other way round: a pool whose GUID is kept and whose disks are gone is
never created again, however often the machine starts — its data is gone, and
a person says what is to replace it, by removing its line from
`EFI/ATOMOS/pools.id`. An ESP replaced, or a machine reinstalled, keeps no
GUID and no host ID (as of 2026-12-23): the installer writes a fresh machine
ID, and the host ID is made of it, so the pool its labels say another host
ID had last is refused as another machine's — never written over, never
imported, said at the error level. Taking it over is a person's (roadmap
M19.37); an installation over an existing atomos machine that keeps its
machine ID and `pools.id` is 07-setupoverself's. A machine that keeps its ESP
— an update, a rollback, a start after power was lost — keeps both, and
imports its own pool unasked, as one not exported by this host ID. Two pools with one name on one machine — from
two configurations sharing disks — would be refused by `zpool import`, which
lists both; the check step refuses it within one configuration. And a pool is
not named as ZFS names a kind of device — `mirror`, `raidz`, `draid`, `spare`,
`log`, `c0` — which `zpool create` refuses.

**A partition is a member only where the ESP lists it.** A disk put in later
— a second disk added by hand, a replacement — is never taken, however it is
marked: a person adds its line to `EFI/ATOMOS/members.id`, or the installer
writes it again.

**A member listed as external is a member on a disk anybody can take out** —
USB, an SD card, Thunderbolt, FireWire, or behind a port the firmware calls
external. The machine says so at the notice level and creates or imports the
pool; whether a pool belongs on such a disk is the operator's to decide, and
the journal is where they see it. A disk moved from one kind of carrier to
the other — an internal disk put in an enclosure — is refused until a person
says so on its line of `EFI/ATOMOS/members.id`.

## Example

```yaml
# gw01.atomos.yaml
pools:
  - name: system
    disks: 2
    datasets:
      - name: srv
        path: /srv

acknowledge:
  - warning: data-without-backup
    digest: 6bb354091d84d9fef149d3d5fb40bf143915555323942cd79700a8f204271d29
    because: the page shows the machine alone, without the hub its site would have
```

Realistic: [the office gateway](../../examples/office/gw01.atomos.yaml).

### Refused

A filesystem mounted by its UUID or its label, which nothing encrypts --
here a person's home: declare what outlives a start as a dataset of a pool
written `encrypted: true` instead (D-20261229-1348).

```yaml refused syntax
# workstation.atomos.yaml
users:
  - name: ada
    service: false
mounts:
  - path: /home/ada
    label: work
```

## See also

- [`zfs`](zfs.md) — OpenZFS, built and signed for the image's kernel
- [`systemd-unit`](systemd-unit.md) — the unit writers
- [decision 0054](../decisions/0054-zfs-the-one-filesystem.md) — ZFS, the one filesystem
