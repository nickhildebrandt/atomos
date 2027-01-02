# backup

## Summary

A site's machines backed up by **ZFS raw sends, pulled by the site's backup
hub, which holds no key** ([Q-454](../QUESTIONS.md#settled), [decision
0058](../decisions/0058-the-backup-role.md), roadmap M10.24), and restored by
**`atomos restore`**, an order the machine's next image carries (Q-300,
M10.7). The principle, the diagrams and the caveats for a reader of the
manual: [Backups](../../manual/src/concepts/backups.md).

**The hub is the machine with a pool that `holds: [backups]`.** It pulls every
single machine of its site (`instances: one`) that has a pool and reaches it
at a fixed address on a network both are on; never a class's device, never
itself; one hub per site. Every pool of a machine it pulls must be encrypted
(refused otherwise: ZFS sends a dataset that is not encrypted only in the
clear). Every vault opens at boot, the TPM's too
([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)), and gives the units their keys.

**A backup opens with the keys of the installation that made it.** However
the vault opens -- by the TPM, by a passphrase or by the hypervisor -- the
pools' keys are derived from the key atomos Setup makes for that one
installation (D-20261224-0120), and a raw send keeps them. A restore works
on the installation that made the backup, or after its key is recovered
from the escrow on its disk with the project's recovery key. **A machine
installed anew does not open its backups from before, and the backups of a
machine that is lost -- its disk gone or installed again -- open with
nothing**: the manual's backups page says which key opens a backup and
where it lies (*Which key opens a backup*), and no notice stands for the
deposit with the backups that ends it (D-20261229-1348-3: no notice for a
part not built). That deposit is roadmap M10.16's and M10.46's, and atomos
1.0 is not released without it (*The deposits*).
Ordered such a backup, a machine installed anew fetches it and its check
refuses it before anything is marked: it starts once, and nothing it holds
is replaced or kept aside. The refusal is ZFS's own words for now
(`Incorrect key provided`); saying it in the restore's own -- the backup is
another installation's, and what a person can do -- is the first piece of
47-keyescrow.

**On a machine pulled**, every dataset of a pool its backup sends -- the
declared ones, the journal's, a cluster member's k3s's and each of the
project's services' ([what is sent](#what-is-sent-and-what-never-is)) -- is
snapshotted by one `zfs snapshot`, at one moment
([decision 0054](../decisions/0054-zfs-the-one-filesystem.md)), under the
name `atomos-<UTC moment>`. Each snapshot is bookmarked, and **signed** with
the machine's own key (`backup_signer_<machine>`, SSHSIG, namespace
`atomos-backup`) over `atomos-backup <machine> <pool>/<dataset>@<snapshot>
<guid>`, the signature kept in the snapshot's property
`atomos:backup-signed`, which the hub receives with it. Its snapshots are
kept two weeks, its bookmarks ten years, the longest a hub keeps a backup;
the newest of each is never destroyed, and one a send holds stays.

**Nothing is destroyed by a clock the machine cannot trust** (the
coordinator's ruling of 2026-12-27; [decision
0207](../decisions/0207-the-time-service.md)). Every age is measured by the
time the time service trusts, which `atomos-time trusted` tells: its clock
synchronised and its record fresh, by the rule its NTP server answers by.
Each snapshot is dated by that time as it is taken (`atomos:backup-taken`)
and aged by its date, never by ZFS's `creation`, which is the clock as it
stood; a bookmark, which takes no property of a user's, is aged by its
creation. Where no time is trusted -- a clock not yet set, a real-time clock
years ahead with no time source -- or where **the clock jumped ahead in
this boot**, further than the time service's own steering moves it since
the boot's last trusted moment, the snapshots are taken all the same and
nothing is dated or destroyed; `atomos-time` says why at the warning level,
and the snapshot program says, at the same level, that their name -- the
clock's -- says no moment they were taken at. That fact stays on the
machine, as the absence of `atomos:backup-taken` until a trusted run dates
them: a raw send carries no user property, so the hub judges every name by
its own trusted time (below).
Where it ends otherwise -- not there, or killed -- that is a fault: said as
an error, nothing dated or destroyed, and the run failed.
A clock set back is no trusted time either (`5`; the coordinator's ruling
of 2026-12-27): set back a day an hour after the time service last trusted
it, it would date a snapshot a day early and age it a day too old, so
nothing is dated or destroyed by it -- it only ever thins less.
A jump holds for the boot; the next boot judges anew, so a machine that was
off for weeks thins as its keeping says, with nobody asked. A snapshot
taken while no time was trusted is dated by the first trusted run, and so
kept from then: longer, never shorter ([decision
0295](../decisions/0295-the-journal-kept-by-the-clock-as-set.md)'s rule). The
pool's datasets the backup sends, a line each with where it is mounted and
which key opens it, are `/etc/atomos/backup/datasets/<pool>`: the only ones
any program of the backup's snapshots, sends, delegates powers over or
restores -- by name, never recursively. Each is right below the
pool's root, which is never listed, so a power granted over one reaches no
other. The build refuses a list that names the pool's root or a dataset
further down.
Files reads the same list, and the days between two snapshots the
settings `/etc/atomos/backup/settings` say (`every=`, written from the
`every` the timers are written from), by one reader beside the moment's
grammar (`atomos_backup_moment::keeping`), to tell a person how often a
dataset's earlier versions are kept and that each stays at least
`LOCAL_KEEP_DAYS` (decision 0362, amended 2026-12-28).

**Each dataset a restore puts back carries the moment marker** of its
newest snapshot, `.atomos-backup/moment` below where it is mounted --
`atomos-backup <machine> <pool>/<dataset>@<snapshot>`, the line a signature
covers but for the GUID -- written right before the one `zfs snapshot`.
Its directory is made once, right before the first snapshot, by
`atomos-backup-mark-<pool>.service` (`atomos-backup mark <pool>`), as the
snapshots' account with `CAP_DAC_OVERRIDE` -- past the permissions of the
dataset's root, which is its service's -- and `CAP_LINUX_IMMUTABLE`, for
its one purpose, the directory's flag, and effective only around the flag's
ioctl (the program lowers it from its effective set as it starts, raises it
for that one call and lowers it again): it holds the marker, the snapshots' account's own file, and is **immutable**,
so that no account -- not the service whose dataset it is in, which owns
that dataset's root (decision 0094) -- can rename, replace or fill it, and
the snapshot has `atomos-backup moment <pool> <snapshot>` write the marker
in place: through the dataset's root and the directory opened by
descriptor, never through a link, the directory held to being the
snapshots' account's and immutable, the marker to being its regular file --
a directory a service put there where the mark failed, whose link would
carry the write into another dataset's marker, is never written through.
The snapshot unit names each directory as a path it may write with
systemd's `-`, so that one the mark could not make holds back its dataset
alone, never the pool's snapshot. What stood in its place before it
was made -- a directory systemd gave a service's account, a file, a link --
is moved aside, never followed or removed, and said. A dataset whose
directory cannot be made, or whose marker cannot be written -- the dataset
full --, is said at the error level and snapshotted with the others; its
snapshots carry no marker of their moment, so a restore refuses that one
alone.

**A backed-up pool keeps its snapshots' room beside every dataset**
(`FOR_SNAPSHOTS`, 64 MiB; decision 0058 as amended 2027-01-01). One quota of
the pool's root bounds all its datasets together, at all its room less that,
and ZFS counts every dataset below it against the quota at every write. So
no dataset takes the snapshots' room, at any moment: not one a service fills
to its end, not all of them grown since the start, and the journal's
reservation stays as it is. `atomos-backup-room-<pool>.service` applies the
bound once the pool is imported, before its kept datasets' room is reserved
and before the local file systems are reached, so before any service writes
to the pool, and records it on the root (`atomos:room`: the pool's size and
room as read, and the quota set), as ZFS answers the root's room as the
quota while the quota binds. At every start after, where the quota is the
one recorded and the pool's size what it was, the bound stands as it is.
Where the bound is not applied yet -- the first start, one left short, a
disk added, grown or taken away -- it is applied once: the record marked
pending, the quota let go, all the pool's room read, the quota set, the
record written, so that a start cut in between finds it not applied yet.
Where the quota is not the one recorded, a person changed it: nothing is
set; the unit says so with the command that bounds the pool again --
`zfs set quota=` the one recorded, or, where ZFS refuses it as the datasets
hold more, `zfs set atomos:room=none` and the unit started again, which
applies it anew (`pool-not-bound`) -- and succeeds (the coordinator's ruling
of 2027-01-01 23:27): a failed unit would keep every update on trial from
being marked good (the coordinator, 2027-01-02 04:32); the claim
`backup:room` and the room watch fail for it. The reckoning is
`atomos_pools_model::room`'s, the one of a pool's room, and the program
`atomos-pools bound`'s.
- A pool with less than that room free where the bound is read is bounded at
  what its datasets hold, the lowest quota ZFS takes: said at the warning
  level (`pool-not-bound`), the unit not failed, as for a person's quota. As
  the one quota counts every dataset together, room freed in any -- by a
  person, by the room watch's advice -- is written again at once, with no
  start (archreview-r183 R183-5 (a)); the next start applies the bound in
  full.
- A pool at its bound keeps it across a start: its datasets filled to the
  end hold a little more than the quota (measured, 117 KB past it after the
  fill, 486 KB once the snapshots were taken), and ZFS refuses a quota
  below what is held. The pool's room changes with its size alone, as
  atomos clones no block and offers no deduplication; a checkpoint a
  person takes by hand is not followed.
- Where the pool is at its bound, every dataset is full: the snapshot of
  every dataset is still taken at one moment, but no marker can be
  written, so that moment restores no dataset, each said and held back
  from a restore; every moment before stays whole (the coordinator's
  ruling 1 (a) of 2027-01-01). One service that fills its dataset to the
  bound so holds back every marker of the pool's, where a quota per
  dataset held back its own alone -- but only until another dataset grew:
  ZFS bounds no dataset against what the others hold. So the pool's room
  watch speaks well before it: from nine tenths of what the bound leaves
  the datasets it fails, naming the dataset that holds the most and the
  unit that writes it (`pool-nearly-bound`), where the storage module told
  it each dataset's unit -- a dataset the configuration declares is
  people's files.
- A disk added while the machine runs counts only from its next start,
  the bound read anew then; until then the watch says the pool full at its
  bound.
- A pool backed up no more has its bound let go by its import: told
  whether its backup bounds it, the import marks the record pending, lets
  go the quota the backup recorded (`atomos:room` on the root) and then
  strikes the record (`pool-unbound`), so that a start cut in between lets
  it go again, or applies it where the pool is backed up again; a quota
  with no record, or another than the one recorded, is a person's, and
  stays.
- A reservation does not keep the room: ZFS counts one in its root's
  `used`, which the check of a snapshot holds against the pool's size
  beside its slop space. Measured in a guest on 2027-01-01
  ([measurement 0601](../measurements/0601-the-room-a-filled-pool-leaves-the-backup.md)):
  with 64 MiB more reserved beside the headroom's, a service that filled
  the pool left no snapshot to be taken (`out of space`); with the root's
  quota, 66.6 MB stayed beside the bound and the snapshot was taken.

**The hub asks the machine's endpoint** -- an SSH server of the backup's own,
port 2022, run as the account `atomos-backup` -- for the list of the
backup's snapshots, each with its GUID and its signature, and the bookmarks,
and for each snapshot it lacks a raw stream (`zfs send -w`): a step per
snapshot from the one before, from its bookmark where the machine has one;
whole where it holds nothing. A pull makes one SSH connection and asks for
the list and each stream over it (OpenSSH's `ControlMaster`, its socket in
the unit's own runtime directory), as a fetch does, so that no number of
datasets reaches the firewall's ceiling on new connections. Where the
connection cannot be made or ends, the run ends failed there, and what is
held stays. It receives each with `zfs receive -u`, never
`-F`, into a **generation**:
`<pool>/atomos-backups/<machine>/<its pool>/<dataset>/<generation>`, named
for the snapshot it began with. The tree above the generations --
`atomos-backups`, each machine's, each of its pools' and the parent of each
dataset its backup takes, all named from the project -- is made once, apart
(`mountpoint=none`, `readonly=on`, set as it is made), as the hub's pool is
imported, by what gives a pool its datasets as its record says, and
recorded there; a part of it that is not there after it was made is said as
an error, by the delegation and by the pull, never made anew, empty: the
machine it is of is given no power to receive and is not pulled until a
person puts it back. The delegation reads the tree's properties and says a
departure as a warning, never setting it back (D-20261223-0423-2). A
parent that holds no generation is said as a warning as its first is
received: the machine's first backup, or the earlier generations lost. A machine that holds neither the snapshot
nor the bookmark the newest generation goes on from -- a pool made anew, a
restore -- begins a new generation, whole, beside the earlier one, and says
so as an error (`<3>`): the earlier generation's newest snapshot is held
first (`atomos-broken-chain`), so that nothing of it is thinned and ZFS
destroys none of it. The pull ends as it pulled; the machine's unit of its
own, `atomos-backup-undecided-<machine>.service`, started after each of its
pulls, says each undecided break again and fails -- what the hub's health
shows, beside a pull's own outage -- until a person lets the earlier
generation age out by releasing that hold (the owner's
D-20261225-0413-3: what a machine lost is never let go unsaid; no command
does it yet, `zfs release atomos-broken-chain <snapshot>` as root on the
hub). What is received lies below `atomos-backups`, which carries
`volmode=none`, set by the delegation at every start: a volume a machine
sends is never a device on the hub. Each generation is held to being a
filesystem with no descendant and sealed; one that is not is refused,
naming the machine, never pulled onto and never sent back, and the hub's
thinning takes it away -- the receiving account holds no `destroy`. Each
snapshot received is held to the GUID it was listed with and
to being no clone, given the time the hub received it
(`atomos:backup-received`, the time the hub's time service trusts, none
where none is) and the signature it was listed
with, and the newest held (`atomos-newest`), every earlier hold of the
pull's let go.

**The hub takes away what a pull refused first**, whatever the time: every
descendant below a generation, and a volume or a dataset in the clear in a
generation's place; one encrypted but not sealed it says and keeps, never
pulled onto, since a later stream can change a key's format or carry a
property onto it, and a generation's history is not destroyed for that:
the next pull holds its last whole snapshot for a person, as a broken
chain's. A restore fetches nothing of a generation that is not sealed --
the endpoint refuses it -- so what becomes of that copy is the person's to
decide.
A generation or a snapshot whose name no pull gives was named by a
machine's stream: ZFS allows a space in a name. The pull refuses such a
snapshot as it receives it (a received generation is held to every
snapshot's name being a backup's). The thinning takes it away by its full
name, says so at the error level, and counts that machine's part as not
thinned whole (attack-r28-2).
The thinning never word-splits a name:
- it reads every list line by line;
- it destroys nothing but by a full name that lies below the part of the
  machine being thinned;
- it thins each machine's part in a statement of its own.

So a name like `x <the hub's pool>` reaches nothing outside its own
dataset, and a name with a space stops no other machine's thinning.

**Backups follow the chain, never a name** (attack-r2-1, attack-r2-2,
2026-12-29). A snapshot's name is the moment the machine's clock said as it
was taken -- a clock that may stand anywhere until the time service sets it
([decision 0207](../decisions/0207-the-time-service.md)), and that root on
the machine sets as it likes -- so a name is a label: `--at` looks one up,
and a reader judges one against a trusted time; nothing is continued or
ordered by it. The hub goes on from the snapshot its newest generation
received last, finds it by its GUID among the machine's bookmarks, which the
endpoint lists in the order the machine took them (`createtxg`), and takes
every snapshot whose bookmark comes after it, in that order; a snapshot
whose name was taken late or early is no exception. The newest generation is
the one the hub received last (`createtxg` on the hub), and so is the
current one its thinning keeps the newest of -- never the one of the latest
name, nor by `atomos:backup-received`, which is absent while no time is
trusted. A snapshot whose name the generation holds already, of an earlier
snapshot -- a clock that stood back gave it again -- is not received (ZFS
keeps one snapshot of a name), said at the error level with its GUID, and
the next goes on from the one before it: the chain never stops at it. The
machine itself takes no snapshot under a name one of its bookmarks holds
already, which it could neither bookmark nor sign, and says so at the error
level; so the hub meets a name twice only where a bookmark was destroyed by
hand. A new generation whose name an earlier one has is named for its first
snapshot's GUID besides, said at the warning level. A **name from the
future** is warned of, never refused -- the data comes first: where the
hub's trusted time is earlier than a name it receives by more than 3 s
(twice RFC 5905's `MAXDIST`, the root distance -- the error bound of the
time a clock follows -- within which a time service trusts one, on the side
that named it and the side that judges it, and the second both are cut to; a
wall clock still slewed towards its time may be further off, which raises a
warning at most, never a refusal), the pull says so at the warning level,
naming the machine, the dataset, the name and its own time. What it receives
while no time is trusted, or the clock jumped, it marks
(`atomos:backup-name-unjudged`) and judges at its first pull of that machine
that trusts one, once.

**The hub thins by its own trusted time**: a snapshot received longer ago
than `backup.keep` is destroyed, never the newest of the newest generation;
an earlier generation is thinned whole, and destroyed once it holds nothing
-- never one held for a break no person decided, nor one a later stream
left unsealed, whose last whole snapshot the next pull holds the same way
(D-20261231-1241-2; 05-hubholdact builds the signed act that lets either
go).
As on the machine, nothing is destroyed where no time is trusted or the
clock jumped in this boot, and a snapshot received without a date is dated
at the first trusted thinning and kept from then. A destroy that fails --
a hold, a clone a captured machine's part leaves -- holds back nothing but
itself: it is said at the error's priority naming the machine, every other
machine is thinned all the same, and the thinning's unit fails once it is
done, so that one machine never stops the others' thinning and fills their
shares.
**Each machine's part is bounded** by a quota, its share of nine tenths of
the pool (`used + available`, split evenly between the machines pulled), so
that a machine sending without end fills its own share and no other's. The
pool is scrubbed monthly, as every pool ([`storage`](storage.md)), which
needs no key.

**Every part is an account of its own, given exactly its powers over ZFS by
`zfs allow`**, and none is root but the delegation, the check and the
restore. Each opens `/dev/zfs` as itself, which on a machine without a
backup is root's alone ([storage](storage.md), roadmap M19.76): on a
machine with one -- pulled, or the hub -- it stays open to every account,
as OpenZFS leaves it, which every command says
([`zfs-device-open`](../warnings/zfs-device-open.md)), until the accounts
act through a service of root's that grants each act by a declared right
(00-backupzfsright):

| Unit | Account | What it does | Its powers (`zfs allow`) |
| --- | --- | --- | --- |
| `atomos-backup-delegation.service`, as the machine starts, once each pool is imported and the key of each that has a unit to load one (`Config::pool_key_unit`, REQ-BACKUP-214) is loaded | root, `Root::Storage`, no network | `delegate-the-backup`: every power the accounts held taken back (`zfs unallow -r`), a hold a send cut short left let go (`atomos-send-*`), on a machine its staging dataset made where it is not, never mounted, on a hub each part of its tree not there said as an error and its machine given no power, the tree's properties read and a departure said, `volmode=none` set on what a stream is received below, each account's powers granted where it needs them, and on a hub each machine's quota | -- |
| `atomos-backup-room-<pool>.service`, as the machine starts, after the pool's import, before its kept datasets' reservations and the local file systems | root, `Root::PoolUpkeep`, no network | `atomos-pools bound <pool>`: the pool's root bounded by a quota of all its room less its snapshots' (`FOR_SNAPSHOTS`), kept while the pool's size is what it was | -- |
| `atomos-backup-endpoint.service` | `atomos-backup`, its shell `send-a-backup` | `sshd` with `/etc/atomos/backup/sshd_config`: keys alone, `authorized_keys` its own, every key forced to one scope | `hold,release,send:encrypted` on each of the machine's datasets; on a hub, on what it received |
| `atomos-backup-mark-<pool>.service`, right before the snapshot | `atomos-snapshot`, no network, no device, nothing of ZFS; `CAP_DAC_OVERRIDE` and `CAP_LINUX_IMMUTABLE` ambient -- the latter for one purpose, `FS_IMMUTABLE_FL` on each marker directory, effective only around that ioctl | `atomos-backup mark <pool>`: each dataset's marker directory made once and immutable, what stood in its place moved aside, a directory another account put in its place as it was made refused (its owner looked at through the open descriptor) | -- |
| `atomos-backup-snapshot-<pool>.service`, by its timer | `atomos-snapshot`, no network | `snapshot-a-pool <pool>`: the snapshots, their bookmarks and signatures, and what is past keeping | `bookmark,destroy,mount,snapshot,userprop` on each dataset |
| `atomos-backup-pull-<machine>.service`, by its timer, on the hub | `atomos-receive-<n>`, one per machine | `pull-a-backup <machine>` | `create,hold,mount,receive:append,release,userprop` below that machine's part alone |
| `atomos-backup-undecided-<machine>.service`, after each pull of the machine, on the hub | `atomos-receive-<n>`, the machine's | `pull-a-backup <machine> undecided`: each break no person decided said, failed while one stands | none beyond reading |
| `atomos-backup-thin.service`, daily at 04:00 UTC, on the hub | `atomos-thin`, no network | `thin-the-backups` | `destroy,mount,userprop` below `atomos-backups` |
| `atomos-restore-fetch-<pool>.service` | `atomos-restore` | `fetch-a-restore <pool> newest`: what an earlier fetch left taken away once the hub answered, then every dataset of the pool's key received whole from the hub as of **one moment** -- the machine's own newest that the hub holds of every one, by the machine's bookmarks -- below `<pool>/atomos-restore` | `create,destroy,mount,receive:append,userprop` there |
| `atomos-restore-check-<pool>.service` | root, `Root::Storage`, no network, a mount namespace of its own | `atomos-backup check <pool> asked`: each dataset fetched judged alone -- sealed, a filesystem, a snapshot this machine took, of the moment its marker names, and every block that holds data read with the pool's key | -- |
| `atomos-restore-release-<pool>.service`, as the machine starts | `atomos-restore`, no network | `release-a-restore <pool>`: what a fetch left taken away, but what is kept for a restore order not carried out | as the fetch |
| `atomos-restore-order-fetch-<pool>.service`, `-order-check-`, `-order-restart-`, as the machine starts, where its image carries a restore order -- waited for by no target, as the fetch waits for the network and a hub out of reach would hold the boot | as the fetch and the check; the restart no command at all, started by `atomos-restore-order-checked-<pool>.target`, which a path unit reaches as the check's word is there (`/run/atomos-restore/<pool>`, the file it writes last), and run on that word alone (`ConditionPathExists=`) | the order's fetch and check, the check's mark, and a restart (`SuccessAction=reboot`) once both are done | -- |
| `atomos-restore-<pool>.service`, early, after the pool is imported and before its own key is loaded | root, `Root::Storage`, no network | `restore-a-pool <pool>`: the order carried out, below | -- |

The units of a restore -- `atomos-restore-fetch-`, `-check-`, `-release-`,
the order's and `atomos-restore-<pool>.service` -- are laid only for a pool
a restore puts something back of: one that holds a dataset of its own key
(`Config::restored`). A pool of the early key's datasets alone, a router's
`state`, has nothing a restore puts back (REQ-BACKUP-162): it has none of
them, and a restore order of it is refused by `atomos restore`, by the build
that reads the order and by the backup's step (REQ-BACKUP-215).

`userprop` lets the thinning set any property of a user's, the signature a
received snapshot carries (`atomos:backup-signed`) among them: a thinning
taken over could blank it, and every restore would then refuse that copy. It
holds the power to date what was received while no time was trusted, and the
coordinator accepted it (ruling of 2026-12-27), as `destroy`, which its work
needs, already lets it do worse: destroy the copy itself.

`send:encrypted` is the kernel's: a stream in the clear is refused whatever
a receiver asks, a resumed send among it (OpenZFS #14153).
`receive:append` is a receive that cannot roll back (`-F`). `mount` is what
ZFS asks beside snapshot, destroy and receive; on Linux it is not the power
to mount, and every unit of an account is refused every call that mounts
besides (`SystemCallFilter=~@mount`). The check alone mounts, as root, in a
mount namespace of its own (`PrivateMounts=yes`, `SystemCallFilter=@mount`),
and only a snapshot, read-only; it reads every file whatever its permissions
say (`CAP_DAC_READ_SEARCH`), as a service's own directory is its account's
alone, and writes none.

**Each endpoint knows who may ask it, by key and by address**
(`/etc/atomos/backup/authorized_keys`), and the firewall opens port 2022 to
that address alone: on a machine, the hub's key, from the hub's address,
forced to `own`, the machine's datasets; on the hub, each machine's key,
from its address, forced to `returned <machine>`, what the hub holds of that
machine, in every generation, and nothing else. OpenSSH runs a key's forced
command through the account's shell, and that shell is the endpoint's one
program -- `Shell::Restricted`, a program of `/usr/lib/atomos/`, which only
the backup's endpoint has (CONTRIBUTING §12b): it answers `list` and
`send <pool>/<dataset> <snapshot> [<guid>]`, holds the snapshot while it
sends and lets it go however the send ends -- the end, a signal, a client
gone -- and refuses everything else. The clients hold the one host key they
accept for each address (`/etc/atomos/backup/known_hosts`,
`StrictHostKeyChecking=yes`).

**What crosses the network is one grammar**, each line with one reader and
one writer in Rust (`atomos_config::schema::backup`), fuzzed
(`read_backup_request`, `read_backup_list`) and read back as the very text
it was written as: the request, `list` or
`send <pool>/<dataset> atomos-<moment> [<guid>]`, one space between its
words; and the list, a line each, each ended by a line feed --
`<pool>/<dataset>@atomos-<moment> <guid> <signature|->` for a snapshot,
from a machine alone `<pool>/<dataset>#atomos-<moment> <guid>` for a
bookmark, and
`deposit <pool>[/<dataset>] SHA256:<fingerprint> <share> <key> <signature>`
for a **deposit**: a pool's key, or the key of a dataset with one of its
own, wrapped to the project's backup public key (`atomos_vault::deposit`,
Q-397, roadmap M10.16) -- the fingerprint that public key's, the share and
the key wrapped the unpadded base64 of 32 and 48 bytes, the signature the
machine's, as a snapshot's is and never `-`, a list holding one deposit of
each pool and of each dataset at most. It travels in the list beside the
snapshots, since a raw stream carries no property of a user's, and is
opened only on an administrator's computer, held to the machine's
signature over it (below, *The deposits*). A dataset is a pool's name and
a name right below its root, each by the one grammar of names (a pool's 32 characters at most, a dataset's
63); a moment is `YYYYMMDDTHHMMSSZ`, a second of the calendar in UTC from 1970; a GUID a whole number of 64
bits from 1, without a leading zero, as `zfs get -p guid` says it; a
signature the SSHSIG's standard base64, padded, shorter than the 8192 bytes
a user property holds. A list whose last line has no end -- an answer cut
short within a line -- is refused, and so is a bookmark in the hub's; an
answer cut between two lines reads as the lines before, which is why a
reader judges how the client ended as well. A restore order names its pool
and its moments by the same rules (`read_restore_order`). The requirements
are [the specification's](../specification/backup.md). The endpoint, the
pull and the fetch are shell today and hold the lines to the same grammar
by their own expressions, looser in places -- runs of spaces, a snapshot
named by any word after `atomos-` -- and the pull asks for a whole stream
with a space after the snapshot, which the grammar refuses; their ports to
Rust write and read every line with these types alone, both sides at once
(roadmap M10.46).

**A replicated volume's copies speak the same grammar**
([decision 0127](../decisions/0127-volumes-replicated-by-atomos.md);
replication-review §3.2, §4: one code path, no zrepl or syncoid). The scope
a key forces is one grammar too (`Scope`, fuzzed as `read_backup_scope`):
`own`, `returned <machine>`, `copy <volume>` -- the volume a machine holds,
for a copy of it in the site -- or `copy <volume> other-site` for a copy at
another site, and `hub <volume>` for the hub's backup of it, wherever the
hub is. In a copy's scope a request names the volume, never a dataset --
`send <volume> atomos-<moment> [<guid>]` -- since the dataset it is on
differs from machine to machine; a request is admitted only in the scope it
belongs to: a dataset in `own` and `returned`, the scope's own volume in
`copy` and `hub`. The home's list names the volume too:
`<volume>@atomos-<moment> <guid> <generation> <signature>` for a snapshot,
with the generation its home took it in (`<site>.<in-site>`, read by the
one reader of `atomos_replication::generation`) and that home's
signature, never `-`, and `<volume>#atomos-<moment> <guid>` for a bookmark;
a volume's snapshot without its generation is refused at its line, and a
home's list holds its volume's lines alone. A dataset's snapshot's
signature is over `atomos-backup <machine> <name> <guid>`, a volume's over
`atomos-replication <machine> <name> <guid> <generation>`, ended by a line
feed (`Listed::signed`): the two never one another's, and a lower
generation listed under a signature made for a higher one, or for none,
does not verify. The hub keeps a volume's backups in a place of its own
beside the machines', `atomos-volume-backups/<volume>`, since a volume
moves between machines -- not within `atomos-backups`, where a machine's
name or its receive account would reach it -- and takes the signatures of
every machine the volume may have its home on; it pulls from the home alone,
from its newest to the home's newest in one step, while a copy pulls
every snapshot between (`atomos_replication::hub`, `copies`). The programs
that serve and pull copies are not built yet (roadmap M10.40, part 2).

**A copy at another site may resume a cut send**, and only it: within a
site and at the hub a cut send is sent again from its base. Its request
carries the remainder of the send, never a token: `resume <snapshot>
<guid> <guid|-> <object> <offset>` -- the snapshot by its whole name on
the home, its GUID, the GUID of the bookmark the send goes on from or `-`
for a whole send, and the object and the offset the copy's receive stood
at, the numbers in decimal without a leading zero
(`atomos_zfs_model::resume::Remainder`, read by the request's reader and
fuzzed with it as `read_backup_request`). The copy reads them of its own
kernel's `receive_resume_token` (`atomos_zfs::Zfs::remainder`): the
token's header held to its bounds before libzfs reads it, the list libzfs
makes of it read by `atomos_zfs_model::resume::read`, and a token of a
plaintext or a redacted send asking nothing. No resume token another
machine wrote is parsed anywhere, in Rust or in C (D-20261231-0818-4):
the home reads none. It judges the remainder as it judges any send
(`atomos_zfs::Zfs::send_resumed`): a snapshot of the dataset it serves, of
the GUID the kernel reads for it, from that dataset's bookmark of the GUID
asked -- each refused before the kernel is asked -- and sends the rest raw
by its own fixed flags whatever the copy asks, which the endpoint's
`send:encrypted` enforces in the kernel as well (OpenZFS #14153). The
scope over the home's list -- its volume's dataset, a snapshot it lists by
name and GUID, a base it lists as a snapshot or a bookmark -- is
`atomos_replication::resumption`'s; which judge the endpoint calls is
chosen with the copy path's programs (roadmap M10.40, part 2).

**The keys are the vault's, and atomos makes them** (`atomos key rotate
backup --of <entry>` makes each anew): `backup_host_<machine>`, the host
key each endpoint answers with; `backup_pull_<hub>`, the key the hub pulls
with; `backup_restore_<machine>`, the key a machine fetches its own backups
back with; `backup_signer_<machine>`, the key it signs its snapshots with, whose
public half is its `/etc/atomos/backup/allowed_signers`. Each public half is
a file beside the project's keys (`backup-host-<machine>.pub`, ...), which
the build reads into the other end's files. The keyring gives each to the
one unit that uses it; the pool's key, to the check alone. The hub holds no
key of the data it keeps.

### The deposits

**One backup key pair for the project** (Q-397 as amended by [decision
0096](../decisions/0096-the-administrators-rights.md); roadmap M10.16): an
Ed25519 pair the first build of a machine a hub backs up makes, its private
half the vault's entry `backup_key` -- opened by every recipient of the
project's vault, the administrators holding `full` and the recovery key, and
never put on a machine -- and its public half `backup-key.pub` beside the
project's keys, for the image of every machine a hub backs up -- not of
every machine of the project, as Q-397 says it, and for the list's writer
of roadmap M10.46 to deposit to (below): a key carried where nothing is
ever deposited serves nothing, and 47-movablevolumes carries it to every
machine whose movable volume deposits its key (roadmap M10.16, the
coordinator's ruling of 2026-12-30). `atomos key
rotate` makes no pair anew in its place: a new pair opens nothing deposited
to the old one.

**A deposit is one key of a machine's, wrapped to that public half** by the
vault's one wrapping to a key (age's `ssh-ed25519` construction, decision
0060: X25519, HKDF-SHA-256 and ChaCha20-Poly1305) under the label
`"atomos backup deposit ssh-ed25519 <machine> <what it opens>"`, so that a
deposit put under another machine's or another key's name opens nothing.
A key is taken by what it opens: a pool's key once for the pool, the key of
a dataset with one of its own once for that dataset. The public half is
public, so anyone can wrap a key of their own to it: the machine signs each
deposit as it signs its snapshots, with its own key `backup_signer_<machine>`
in the namespace `atomos-backup`, over
`atomos-backup <machine> deposit <opens> <fingerprint> <share> <key>` and a
line feed, and the opener (`atomos_vault::deposit::Deposit::opened`) refuses
a deposit another key signed -- of an intruder's, or of another machine's --
or one moved to another machine's or another pool's line, before it reads
anything in it, checking the signature against every public half that key
has had, since `atomos key rotate backup` replaces it (REQ-BACKUP-205). That
holds against the hub, which never holds a machine's signing key, and still
holds once the machine is lost, as the public halves are the project's; it
does not hold against root on the machine, which signs with that key, as it
could sign snapshots it forged. The opener runs on an administrator's
computer, with the project's vault opened by an administrator's key or the
recovery key, and never on a machine.

**What is built, and what waits.** The pair, the deposit's wrap, line and
signed text, the list's reader and writer of the line, and the opener are
built. No
machine deposits a key yet, and nothing of a pool ever keeps a deposit --
no property or other value of the pool, which a stolen disk carries
unencrypted: every recipient of the project's vault, a holder of `full`
who has since left among them, would open the pool with it for the pool's
life (the coordinator's ruling of 2026-12-30 on simpler-r16's finding 3).
The deposit is made where the machine's list is written, travels in that
list and is kept by the hub beside the backups it lists back -- the
endpoint's and the pull's, which are shell until their port to Rust
(roadmap M10.46), since a line of the list is written by its Rust writer
alone. Nor is a home dataset deposited while a person's home is under its
pool's key, before persons' keys of their own (39-personkeys): a deposit
of it would open a person's files to the administrators (D-20261225-0846).
Until then the summary's paragraph on a backup that opens with its
installation's keys alone holds for every machine.

**A holder of `full` leaving rotates the pair** (decision 0057: "leaving
rotates what the leaver could read"): one removed keeps the old private half
in their copy of the vault from before, so every key wrapped later to the
same public half would open for them. The act that removes them, or that
replaces the recovery key, is to make a new pair as it seals the vault anew
(`BackupKeys::rotated`); it makes none yet, and one removed opens what is
deposited after too, until roadmap M18.23 wires the call into that act
(REQ-BACKUP-206). With it, deposits written after it are wrapped to the
new public half, which reaches the machines as their images are built again, and every older private half
stays in the entry to open what was deposited to it, and nothing is wrapped
to it again. **The bound:** the new pair protects the keys deposited after
it, not the data. A raw send carries each dataset's master key wrapped under
its wrapping key, so a pool whose deposit the one who left could open stays
readable to them in every later backup, on every hub and every copy, until
it has a new encryption root: new pools, filled by a restore (roadmap
M4.48).

### A restore

**`atomos restore <machine> [--pool <pool>]... [--at <moment>]`** writes a
restore order beside the machine's keys (`restore.order`, the keys
directory of [`atomos build`](../../manual/src/concepts/backups.md#restoring)); the next
image of the machine carries it (`/etc/atomos/backup/restore/<pool>`), built
by `atomos build` and put on the machine by `atomos publish` or
`atomos install`. The order is exactly as authentic as the image: no other
way into a machine is opened for it. As the machine starts with it:

1. **The order's fetch** takes the moment the order names -- refused, with
   the moments the hub holds, where it holds no backup of every dataset at
   it -- or the newest; the same moment for every dataset of the pool's key.
   `newest` is the machine's own newest that the hub holds, by the chain:
   the newest moment, in the order of the machine's bookmarks, that the hub
   lists of every dataset with the GUID the bookmark has; each moment the
   machine took after it, which the hub does not list so -- a hub that is
   late, or withholds them -- is named at the warning level, with
   `atomos restore --at` as the way to name another, and the fetch goes on
   (a hub merely late blocks no restore; the coordinator's ruling of
   2026-12-29). Where no bookmark of the machine's confirms a moment -- a
   pool made anew -- it is the last the hub lists, in the order the hub
   received them in, said at the warning level to be unconfirmed by the
   machine; where the machine keeps bookmarks the hub lists none of, the
   latest they hold is named beside it, with `--at` again. By that order
   alone, too, at a start with no trusted time. A moment the order names is taken as named; any
   moment fetched whose name lies after the machine's trusted time by more
   than the 3 s above is warned of (REQ-BACKUP-204).
2. **The order's check** (`atomos-backup check <pool> ordered`), as root,
   judges each dataset alone, one that is refused holding back nothing but
   itself. It holds each to being *sealed* --
   encrypted, its own encryption root, under a raw key, no property received
   with it --, a filesystem, and a snapshot this machine took: its GUID one a
   bookmark of the live dataset has (and says how many snapshots behind the
   newest it is), or, where no bookmark of the live dataset's has its GUID --
   a pool made anew, though it may have taken snapshots of its own since, or
   one that lost its bookmarks -- a signature by the machine's own key over
   its name, its moment and its GUID; a backup neither holds is refused.
   Then the pool's key is loaded into it, its snapshot mounted read-only --
   without devices, set-user-ID or execution -- in the unit's own mount
   namespace, its moment marker held to the moment asked, and every block
   that holds data read (`files read whole`), each dataset on a thread of
   its own: a raw receive checks no block's MAC -- the key is not loaded,
   and a stream's own checksums are unkeyed, so a hub that alters a block
   recomputes them -- and this read with the key is what checks every
   block's MAC. Holes hold no block and are never read (`SEEK_DATA`,
   `SEEK_HOLE`): a check takes the time of the data a dataset holds, never
   of the size its files say -- that data as its files read it, a block
   that compresses read as large as it was written (decision 0058, as
   amended 2026-12-29) -- and says every minute how far it is with each
   dataset it still reads; it has no time limit. Besides its file data it
   reads each file's extended attributes and each link's target, which
   lie in blocks of their own -- a system-attribute spill block where
   `xattr=sa` -- under the same MACs. Each key and mount is let go of as
   its dataset's read ends (a stop leaves the key loaded: below).
   For the order, the check does not wait for the slowest read (the
   coordinator's ruling 3 of 2026-12-30): once it says how far it is and one
   dataset is whole, it stops the reads still running, which follow at a
   later start. It takes the fetching account's powers over what was
   fetched back, records on the pool's own dataset each dataset it refused
   with its reason (`atomos:restore-refused`, `<order> | <name>: <why>...`),
   then marks the order, the moment and each dataset it found whole with
   the GUID it read (`atomos:restore-order`, `<order> <moment>
   <name>=<guid>...`, which only root sets), and leaves its word last
   (`/run/atomos-restore/<pool>`), which starts the restart unit, and that
   restarts the machine. The word, not systemd's account of the check,
   starts it: systemd 257 may count the check done while it still runs, a
   condition read then finds no word yet, and the restart never came (the
   earlydone study, row S3). With none whole, nothing is marked, no word
   is left, and the machine is not restarted.
3. **Early in the next start**, after the pool is imported and before its
   key is loaded or anything of it mounted, `restore-a-pool` holds each
   fetched dataset the check marked to what it marked -- the snapshot of its
   GUID, and nothing received onto it since; it gives each marked one the
   live dataset's own properties, renames the live one to
   `<pool>/atomos-replaced/<name>`, never mounted (`canmount=off`), the
   fetched one into its place, and records it in place on the pool
   (`atomos:restore-placed`, `<order> <moment> <name>...`). Each dataset it
   did not mark stays as it is, said with the check's reason, and **the
   order stays pending for it** (the coordinator's ruling 5 of 2026-12-30):
   the services of the datasets in place start now, and at the next start
   the release keeps what was fetched for a dataset whose read was stopped
   and takes away one the check refused, the fetch fetches what is left as
   of the moment the others are in place -- the pool restored to one moment
   --, the check reads it, and the start after puts it in place. Status says
   which datasets the order waits for and why (`Restore pending`). Once
   every dataset is in place it records the order carried out on the pool
   (`atomos:restored`), and only after that takes the check's mark, the
   fetch's moment and its records away. A start cut short is taken up where
   it was left. It is refused while an earlier restore's replaced datasets
   are kept unconfirmed. A dataset the hub sends altered at every fetch
   holds its order pending for good, said at every start: a person orders
   the restore of another moment, or none.

**The pool's key waits for the restore's own result.** The key's unit is
ordered after the restore's, but systemd 257 may count `restore-a-pool`
done while it still runs -- about once in 13,000 starts, for any command
of a unit with `PrivatePIDs=yes` -- and then kill it and record its
success (the earlydone study, row D8). So the pool's key reads, in its own
process and before it loads or makes anything, whether the restore is
due: the image carries a restore order, the pool marks it begun -- the
mark `restore-a-pool` sets on `atomos-replaced` before it checks what it
puts in place --, a dataset of the key is moved aside below
`atomos-replaced`, the proof of a rename, and the pool does not record the
order carried out. While it is, the key loads and makes nothing, says so
at the error level and fails its unit, so that nothing of the pool's key
is mounted: no service starts on datasets of two moments, or on a dataset
moved aside and not yet replaced. A start of the machine takes the restore
up where it was left, and the key loads then. A restore that moved
nothing holds nothing back: one that refused -- an earlier one kept
unconfirmed, or, its mark already set, what it was to put in place not
sealed, not what was checked, or not fetched at all -- fails its own
unit, saying why, and the key loads the live datasets as they are. Not a
dataset missing from what was fetched is the proof, which a failed fetch
leaves too, nor a live dataset with the checked snapshot's GUID, which the
dataset the backup was taken of carries as well. A restore cut after it
renamed in only datasets that had no live one, before any that had, is
not seen: the pool's own live datasets are untouched, and the next start
puts the rest in place. The early key's datasets, which no restore puts
back, are loaded as ever (`atomos-pools early-key`).

**What a stop in the middle of a restore leaves.** A stop ends the restore
at once -- by `SIGKILL`, which atomos's unit gives as its stop signal,
since its program is the first process of a PID namespace of its own, which
the kernel gives no `SIGTERM` -- and a power cut does anywhere; each of its
steps is one ZFS command, done whole or not at all, and the next start runs
the restore again from its beginning:
- *stopped before the order is recorded*: every step it took stays, and
  the next start takes it up there -- a dataset already in place is not
  moved again (recorded in place, or, where the stop came before its
  record, known by the live one moved aside and its snapshot's GUID -- a
  GUID alone is no proof, as the dataset the backup was taken of holds the
  snapshot too), one moved aside is made unmountable if the
  stop came before that, the others are moved -- and records the order
  then;
- *stopped once the order is recorded*: the order is carried out. Whether
  it is, is read from the record alone; the check's mark it had not yet
  taken away is read only once a later order is pending, whose order it
  does not name, so it is taken for none, and the next order's check marks
  the pool anew; the fetch's moment it left is taken away by the release
  at the next start -- until then a check a person starts finds nothing
  fetched as of it, and fails saying so.

Recorded last, as until 2026-12-26, a stop after the mark was taken away
and before the record left the order unrecorded and unmarked: the next
start said it waited for a check, fetched and checked it again, and every
start after refused it, as the dataset it would keep aside was kept aside
already.

**A key loaded while a check reads** stays loaded only while it reads
that dataset: the check lets it go before it loads the next, and on every
end of its program, its errors among them. A stop ends the program without
that: the check's unit stops it by `SIGKILL` -- its program is the first
process of a PID namespace of its own, as a root unit's is unless it
shares the machine's processes -- which runs no trap. What it had mounted goes with it, as the
mount lies in the unit's own mount namespace, which the kernel ends with
its last process; the key stays loaded. So every check first lets go of
each key loaded below `<pool>/atomos-restore` -- of each dataset there that
is its own encryption root and whose key is available -- and says so: a key
a check cut short left loaded stays so at most until the next check reads,
or until the machine stops. Without that first step the next check failed
at its load (`Key already loaded`), as OpenZFS loads no key twice. Two
checks of one pool at once -- a person's beside the start's order check --
are not kept apart, as they were not before: either may fail, at its mount
(the other let its key go first) or at its unload (`is busy`, while the
other has the snapshot mounted). Nothing is exposed: the key is the pool's
either way, and only the checks mount. An order check that fails so marks
nothing and restarts nothing, and the next start fetches and checks for
the order again. Keeping a pool's checks apart is M10.31's executor's.

Nothing else reads what was fetched. The pool's key, which alone opens it,
is the check's: the keyring gives it to the check, and to the pool's key
unit, which loads the keys of the datasets the image mounts, by name, never
one below the staging. The account that fetches holds no `load-key` among
its powers (`create,destroy,mount,receive:append,userprop`), is no root,
and its unit refuses it every call that mounts; the restore renames and the
release destroys, neither loading a key nor mounting.

**A restore order is carried out after the version is marked good**
(the coordinator's ruling of 2026-12-28, on the review of the brief
trialnetwork): its fetch, check and restart are waited for by no target,
since the fetch waits for the network and a hub out of reach would hold
the boot and fail the version's trial. A version is judged by what it is,
not by whether a hub answers. So the order runs after the boot's
assessment: where its fetch cannot reach the hub, or its check or the
restore in the next start refuses what was fetched, that step fails, said
at the error's priority, and the pool stays as it was -- nothing replaced,
the order waiting for its next try (REQ-BACKUP-192). Until 2026-12-27 the
three came before `boot-complete.target`, inside the trial.

**What a restore replaced is kept** until
**`atomos restore <machine> --confirm`** orders it destroyed, in the next
image again; nothing else destroys it. The early key's datasets the
backup sends -- the journal's and a cluster member's k3s's -- are never put
back: a pool made anew holds datasets made anew, though under the same early
key, which is derived from the vault's unlock key and kept nowhere (decision
0258, as amended 2026-12-23).

A pool lost with its disks is made anew by the installer
([`atomos install`](../../manual/src/concepts/how-a-machine-is-installed.md#installing-onto-known-disks)),
under the keys of a new installation, so the same order fetches its backup
and the check refuses it, as the head of this page says, until the hub
keeps each machine's deposits beside its backups (*The deposits* above;
roadmap M10.16); from then on it is restored by that order, no bookmark of
it left, and the signature holds each dataset to this machine's key.
`atomos restore` takes the first pool -- the system's own -- as any other:
the restore runs before the pool's key is loaded, and nothing of the pool
is mounted yet.

### What is sent, and what never is

**A pool sends** the datasets the configuration declares on it and, of the
places atomos keeps the machine's state at, where they are on it, the
journal's, a cluster member's k3s's -- until a cluster is shown to come back
whole without it -- and each of the project's services' (`Config::backed_up`,
decided by the kind of each place; the coordinator's K7 (a),
D-20261230-0806-14). **Never sent, from any pool**, are the places of the
machine's own state -- the clock's last synchronised time, the bonds, the
scanners' pins, the leases and every other of [decision
0094](../decisions/0094-one-state-model.md)'s -- and the device vault
(D-20261230-0900): a machine that took them back would roll back its
counters and its seals, which is an attack, and a machine made anew makes
its own.

**The hub keeps what a machine says it sends.** Each pull keeps the
datasets the machine's endpoint listed, the machine's own word for what it
sends, on the hub's part of it (`atomos:backup-datasets` on
`<holding>/atomos-backups/<machine>`); the hub's claim `backup:current/<machine>`
judges the age of those alone, and says what it holds of any other as kept
since the day it received it last, which fails nothing (the coordinator,
2026-12-30: neither a claim that is red for a month nor one that is
silent). A dataset listed that does not come fails it, as before, and so does
a machine whose list the hub holds none of. As the list is the sender's
word, a list that shrinks is said once, at the warning level, in the pull's
journal (`<machine> no longer lists <pool>/<dataset>: ...`): a machine taken
over must not end its backups unseen. The hub has no page of its own yet
that would say it too.

**What an earlier image sent of them stays as the thinning leaves it.** On
a hub, the older snapshots of such a dataset, and its earlier generations
once a person let their hold go, age out by `backup.keep` as any other's
do. The newest snapshot of its current generation does not: the hub's
thinning never destroys it and the pull holds it (`atomos-newest`), so it
stays on the hub, as nothing yet ages a dataset its machine no longer lists
(roadmap M10.12 carries that, counted from the day the hub received it). On
the machine, the backup's snapshots and bookmarks of them stay where they
are: its snapshots are thinned only for the datasets its list names, and
nothing removes what an earlier image left ([decision
0082](../decisions/0082-no-compatibility-before-1-0.md)).

## Parameters

| Field | What it decides here |
| --- | --- |
| `pools[].holds: [backups]`, a machine's | Its machine is the site's hub, and that pool holds the backups |
| `pools[].encrypted`, of a machine pulled | Must be `true`: refused otherwise, at the field |
| `backup.every`, the project's | A choice (decision 0100). The backup's one schedule (`atomos_config::schema::backup::schedule`), every time in UTC: each pool's snapshot timer at 00:00 UTC, spread over an hour -- `1d`, the recommendation, `OnCalendar=*-*-* 00:00:00 UTC`; `7d`, `Mon *-*-* 00:00:00 UTC`; any other whole number of days up to `30d`, `*-*-01/<days> 00:00:00 UTC`, the first of each month and every `<days>` days after it, a month's last stretch the shorter. The hub's pulls two hours after, on the same days at 02:00 UTC; its thinning daily at 04:00 UTC, two hours after the pulls. Written in UTC, each elapses on every day whatever the machine's zone and its changes of time -- a local time the zone skips on a day would be passed over by systemd and never made up -- and a tzdata update changes none; the local time a person sees a run at moves with the zone's change of time: 01:00 and 02:00 in Berlin's winter and summer, 19:00 and 20:00 in New York's, 09:00 all year in Tokyo |
| `backup.keep`, the project's | A choice (decision 0100): how long the hub keeps a backup, by the time it received it, from `every` to `3650d`; `90d` is recommended |

A restore is no field: `atomos restore` writes its order, which the build
reads beside the machine's keys.

| Target | What it writes |
| --- | --- |
| a machine pulled, its vault opened at boot | `openssh-client`, `openssh-server`, the accounts, the programs below `/usr/lib/atomos`, the settings, `known_hosts`, `authorized_keys`, `allowed_signers`, `sshd_config`, its part of the keyring's table, the units above, and the restore order's file and units where its image carries one |
| a hub, its vault opened at boot | the same, with `/etc/atomos/backup/sources/<machine>` -- its address, its pools and the account it is received as -- per machine it pulls, the pulls and the thinning in place of the snapshots and the restore |

## Prerequisites

[`apt`](apt.md) installs the packages; [`account`](account.md) makes the
accounts; [`systemd-unit`](systemd-unit.md) writes the units and the
timers; [`storage`](storage.md) imports the pools and makes their datasets;
the [keyring](../boot/atomos-keyring.md) gives the keys.

## Declared ports

`tcp/2022`, the endpoint, opened on a machine pulled to its hub's address
alone, on the network both are on, and on the hub to each machine's address
alone; held to the SSH rate of the flood filters.

## Hardening

Every unit runs under the baseline. The three of root's reach no network
and open no socket; the check mounts only in a namespace of its own. The
endpoint's SSH server runs as its account, with no capability, keys alone
(`AuthenticationMethods publickey`, no password, no keyboard-interactive,
no PAM), no TTY, no forwarding of any kind, the cryptography register's
algorithms ([ssh](ssh.md#the-algorithms-of-the-register)): its key exchange,
cipher and MAC, and `ssh-ed25519` alone for its host key and the keys that
log in to it -- which the backup's client asks for, and nothing else. A
hub's endpoint sends a machine its own backups and nothing of another's;
each machine is received as an account of its own, which reaches that
machine's part alone.

**What a hub that is taken over can do**: destroy or withhold what it holds;
see what ZFS keeps in the clear -- the datasets' and snapshots' names, and so
when each was taken, their sizes and what changed between two, their GUIDs,
the signatures, the encryption's algorithm and key format -- and what a raw
stream's records leave in the clear for a receiver to place each block: how
many objects a dataset holds, each one's size to the block, and which
changed between two snapshots, never a file's name, data or attributes; and
send a machine fetching its backup something else -- which reaches that
machine's kernel's `zfs receive`. It cannot read a backup. It cannot alter one
unnoticed where the check reads it: `zfs receive` refuses a stream whose
checksums do not hold, but those checksums are unkeyed (Fletcher-4), and a
raw receive checks no block's MAC, so a hub that alters a block and
recomputes them gets it received -- and that block, as any altered in what
the hub keeps, fails its MAC when the check reads it with the pool's key,
which is why the check reads every block that holds data. It cannot make a
machine's kernel read a block device of its own bytes: what the restore
receives lies below a staging with `volmode=none`, which no backup account
may change, and a volume, a descendant or a dataset in the clear is
destroyed whole by the fetch before the check sees it -- the check refuses a
volume and a dataset in the clear of its own, and judges no descendant,
which the fetch has taken away by then (attack-r5-2). **It cannot hand an older
backup back as a newer one**: a snapshot's name and the GUID a raw stream
carries are the hub's word, which no MAC covers -- a hub can rename its
copy of an earlier snapshot to a later one's name, whose GUID a bookmark of
the machine's has, or write a later one's GUID into the stream -- so every
dataset of the pool's key carries a **moment marker**
(`<mountpoint>/.atomos-backup/moment`, `atomos-backup <machine>
<pool>/<dataset>@<snapshot>`), written by the snapshot program right before
the one `zfs snapshot`. It is part of the encrypted data, under the MACs a
hub without the key can neither forge nor alter; the check reads it from the
mounted snapshot, never through a link, and refuses a dataset whose marker
names another moment, machine or dataset (`its moment marker names it`
otherwise). **What it can do is withhold**: keep the newest backups back
and admit only older ones. A restore's `newest` is the machine's own
newest that the hub holds, by the machine's bookmarks, and the fetch names
each later moment the machine took at the warning level (REQ-BACKUP-127
at the restore; its signal outside a restore waits for M10.18); the check
says how many snapshots behind the newest bookmark it is. A pool made
anew, which keeps no bookmark, cannot tell: its fetch says the moment is
unconfirmed.
What the restore replaced is kept until confirmed either way. A service
that owns its dataset's root cannot move the marker's directory away while
its snapshot is taken: the directory is immutable. atomos puts no validator of its own
in front of `zfs receive` (Q-454).

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/backup.rs`: on a machine
pulled, the settings, `authorized_keys` with the hub's key from its address
forced to `own`, `known_hosts`, `allowed_signers`, the datasets with their
keys, the keyring's lines -- the signer's to the snapshot alone; the
endpoint's `sshd_config` and unit, its account's shell the endpoint's
program, the other accounts without one; the snapshot unit as its account
with no network and no capability, its timer every three days; the
delegation; the check as root, mounting in a namespace of its own, with no
network; a restore order carried as its file and its units, the restore
early, before the pool's key where the pool has a unit of its own key and
with no such order where it has none; on a hub, the sources, each pull as its
machine's own account with `@mount` refused, the timer weekly, the thinning,
the delegation and no key of the data it keeps, and nothing of its own pool
sent to itself; the programs whole.
A step said otherwise
than the planner says it, an order of a pool it does not list, a list that
names the pool's root or a dataset further down, or a key no build read, is
refused (`tests/build.rs`, the module's own tests). Goldens:
`backup/hub`, `backup/pulled`.

**The grammar** (`crates/atomos-config/src/schema/backup/`, and the
properties in `crates/atomos-config/tests/properties.rs`): each field at its
boundaries -- a moment one character short and one past, each month's last
day and the day after it, the 29th of February by the leap rule, a pool's and a
dataset's name at their longest and one past, a GUID of 1 and of 2^64 - 1
and one past, a signature as long as a user property holds and one past --
and each request, line and list read back as its own text; every other
request refused in the endpoint's own words, a line for its first fault, a
list cut short and a bookmark from the hub refused; and, as properties over
what the grammar allows, every request, list and restore order read and
written again as it was, every prefix of a list refused unless it ends
between two lines, a byte of no field's alphabet refused wherever it is put,
and moments sorting as the times they name. The fuzz targets
`read_backup_request`, `read_backup_list` and `read_restore_order` hold the
same of any input. **A copy's grammar**: each scope read and written as
itself and every other refused; a decision table of each scope against
each request; a home's lines with a generation at its bounds and one
past, without a generation or a signature refused at the line, and each
sender crossed with each kind of line; the signed text against the
snapshots' program's, and a real SSHSIG over it that verifies and, as the
breaker of a lower generation listed, over the text without the generation
or with a higher one, that does not; a remainder read as its fields and
written again as its words, each field out of its form refused in the
endpoint's words, and a resumption admitted only at another site;
properties over every scope and every remainder the grammar allows
(`atomos_zfs_model::resume`). The fuzz targets `read_backup_scope` and
`read_backup_request` hold the same of any input.

**The programs, run** (`crates/atomos-modules/src/backup/programs/mod.rs`),
against a model of `zfs` -- datasets, snapshots, bookmarks, holds,
properties, generations and streams, every call kept -- and stand-ins of
`ssh`, `ssh-keygen`, `mount`, `date` and `atomos-time` -- a snapshot holding
what its mountpoint held, carried by its streams: each dataset of the pool's
key given its moment marker before the one snapshot, and none snapshotted
where a marker cannot be written; the marker's directory made anew, a link
in its place never followed; every dataset snapshotted by one call,
bookmarked, signed, dated by the trusted time and thinned by it but the
newest, nothing dated or destroyed where none is trusted or the clock
jumped, a snapshot or a received one without a date dated at the first
trusted run and kept from then, a bookmark aged by its creation on a trusted
run alone; the endpoint's list with signatures and bookmarks and its raw
send held while it runs and let go when it is cut short, from the bookmark
whose GUID it is asked for, an unknown base said, the hub's endpoint sending
a machine its own alone, and every login, scope and request it does not have
refused; a first pull whole, a pull step by step from bookmarks, its newest
alone held, a broken chain beginning a new generation; the chain, never a
name: a snapshot named ten years ahead stopping no later pull, warned of
once, and never `newest`, a name its generation holds refused and said while
the chain goes on, a generation begun later under an earlier name continued
and kept current, a name received while no time is trusted or the clock
jumped judged once at the first trusted pull, and a property over random
histories of clocks standing right, ahead and back
(`chain::tests::property`); a list that is none of the backup's, a snapshot
received as another than listed and a clone each refused; the thinning by
the hub's trusted time, never the newest, an earlier generation whole but
for one a pull held for a person as a later stream left it unsealed; a fetch
of one moment for the whole pool, the newest or the one asked, the newest
being the machine's own newest the hub holds -- the later ones a hub
withholds named, one without the machine's GUID none of its own, a pool
without bookmarks taking the hub's last received, said unconfirmed -- a
tampered stream and a GUID other than listed refused; an older snapshot
handed back under a newer name, or under a newer GUID besides, and one
without its marker or with a link in its place, refused by the check; the
check reading every file with the pool's key, letting the key go on a block
that fails, letting go first of a key a check cut short left loaded -- the
breaker, the check without that step, failing at its load -- refusing a
snapshot no bookmark has the GUID of, taking one a lost pool's signature
holds and refusing another's or none; a dataset in the clear, under another
root or key, or with a property of its own, refused by the check and the
restore; a restore order fetched, checked, marked where only root marks, the
fetching account's powers taken back, refused once received onto after the
check, put in place with the live datasets kept aside, a second one waiting
for the first's confirmation, a confirmation destroying what it replaced, a
restore cut short taken up, one stopped once it recorded the order found
carried out at the next start and left alone, one stopped right before that
record taken up and recorded, one stopped between moving a dataset aside and
making it unmountable made so at the next start -- and, as their breaker,
the former order of its records, under which the stop right before the
record leaves the order waiting and then refused at every start; the
delegation taking every power back before it grants, letting a send's stale
hold go, and bounding each machine by its share. OpenSSH itself verifies the
signature the snapshot's program makes, and refuses one changed (the
mechanism stage's oracle).

**Derived claims.** On a machine pulled: `backup:endpoint`, the endpoint
running as its account and refusing a password (broken by giving it back to
root); per pool `backup:scheduled/<pool>`, the timer on the interval
written; `backup:snapshotted/<pool>`, a run that snapshots, bookmarks and
signs every dataset, the signature verified with `allowed_signers`;
`backup:raw_only/<pool>`, a raw send as the endpoint's account that the
kernel takes and a plain one it refuses, and the powers as `zfs allow` lists
them (broken by granting `send` besides); and of a pool a restore has
something to put back on -- a dataset of its own key (`Config::restored`,
REQ-BACKUP-162), never a router's state pool of the
early key's datasets alone -- `backup:restorable/<pool>`, the pool
snapshotted, its backups fetched back as of that moment once the hub
holds it -- a fetch again, a few seconds apart, for four minutes at most,
while the fetch finds nothing to fetch yet (it ends 75, `NOTHING_TO_FETCH`)
or an earlier moment, and the claim failed at once by a fetch refused --
checked and read whole and released (broken by turning a byte of each stream
the fetch receives, which ZFS refuses); `backup:moment/<pool>`, the same
run, each dataset's moment marker naming the moment fetched (broken by
handing an older snapshot to the hub under the newest's name, as a hub that
renames one would hand it back: the breaking run breaks the machine under
test, so each new snapshot is replaced there, as soon as it is taken, by the
oldest under its name, bookmarked under it, and every other snapshot and
bookmark is destroyed, the endpoint stopped meanwhile -- the hub, holding
nothing to go on from, pulls it whole as a generation of its own and lists
it as the newest, and the machine's own bookmarks, the chain a fetch takes
its newest by, confirm it: its marker alone tells). A fetch counts as the
moment taken or a later one by the order of the machine's bookmarks, never
by the names. `backup:room/<pool>`: what the pool holds free for the backup
while a dataset is filled to its end -- the room the bound was read of less
the quota, at least the snapshots' room, the pool's size not less than it
was then, and ZFS answering at least the quota -- asked through ZFS's
library by `atomos-pools bounded` (broken by taking the quota away, mended
by striking the record and the room unit's start). While the quota binds ZFS
answers the root's room as the quota, so the claim reads the room beside it
from what the room unit read, not anew: the QEMU case, which fills a dataset
to its end and takes the snapshot, proves the room, not the claim (the
coordinator's ruling 2 (a) of 2027-01-01). On a hub, per machine:
`backup:append_only/<machine>`, its receiving account's powers on its part
alone, without `receive` whole or `destroy`, the part read-only, and a
rollback by that account to the newest snapshot it received refused by the
kernel as one it has no permission for (broken by granting `rollback` and
`destroy` besides, which the kernel then honours);
`backup:bounded/<machine>`, its quota below the pool's room, judged by
`atomos-pools within` where the room is reckoned, or what it found (broken
by taking it away); `backup:pulled/<machine>`, a run of the pull that brings
the machine's datasets up to date, as its own lines say -- a machine that
lists no snapshot yet is not pulled (broken by a pull that never runs); a
test asks it back to back, so the claim resets the unit's count of starts
before each ask (`systemctl reset-failed`), having read the unit's state and
last result, which it says where the pull then fails -- and a unit that hit
its start limit before the claim's first ask of a start of the machine is
the product's own failure, refused and never reset;
`backup:current/<machine>`, the newest backup the hub received of each
dataset the machine sends no older than the interval and a day, by the hub's
clock -- the age monitoring asks: what it sends is the list the last pull
read (`atomos:backup-datasets`, [what is
sent](#what-is-sent-and-what-never-is)), a dataset listed that the hub holds
no backup of fails it, and so does a machine whose list the hub holds none
of; what the hub holds of a dataset no longer listed is said kept since the
day it received it last and fails nothing. It prints a line of each dataset
listed and of each kept, which the scenario below reads (broken by setting
the time each was received to the epoch's first second, and back); and
`backup:thinned/<pool>`, the thinning run on a part of the claim's own below
the received backups, named as no machine can be (`atomos_thinning`) -- an
earlier generation and the current one, each sealed as a pull leaves it,
encrypted under a raw key of its own, a snapshot each, received at the
epoch's first second, and before the current one's another with no received
time, each generation and the current one's snapshots named against the
order they were made in -- removing the earlier whole, keeping the current
one's newest, dating the one with no received time by the trusted time and
keeping it, and the part taken away again (broken by a thinning that runs
and removes nothing). Each says why it fails, which the breaking run says of
its breaker.

**Scenario (L3-L4).**
`a_hub_pulls_its_machine_raw_and_the_machine_restores_from_it_read_whole`
(`crates/atomos-cli/tests/qemu.rs`): the project
`crates/atomos-cli/data/machines/backup`, tested by `atomos test`, each of its
machines with the other booted beside it -- `keeper`, the hub, and `files`,
the machine it pulls -- and nothing standing for either ([the backup hub
of the machine](../boot/testd.md#the-backup-hub-of-the-machine)). In
`keeper`'s own run, `atomos test` asks `keeper` to pull `files` on
`keeper`'s own line to its daemon, which the run lends the pulls from
`keeper`'s round until `files` has said its own in its transcript. Real
OpenZFS and real OpenSSH on both ends: `keeper` pulls `files` through the
machine's endpoint, as the account it receives it as, into generations below
its part, the newest held; tested, `files` is pulled by `keeper` as the test
goes on, `atomos test` asking `keeper`'s daemon for the pull again and again
and typing its vault's passphrase at its console, and `backup:restorable`
fetches the moment it snapshotted back from `keeper`'s endpoint and reads it
whole, and `backup:moment` holds it to its moment marker. The breaking runs
break each claim on its own machine, and the test holds each to the reason it
failed for: on `keeper`, a pull that never runs, `rollback` and `destroy`
granted (the account may roll back), the quota taken away, a thinning that
removes nothing (what is past keeping is left) and the newest backups made
stale; on `files`, a byte of the stream turned, which `zfs receive` refuses,
the oldest snapshot handed to `keeper` under the newest's name, which the
check refuses by its marker, and a plain send granted to the endpoint's
account, which the claim then finds sent in the clear. Each kind of call
the programs make of `zfs` is made in one sequence below a dataset of its own
and held to what OpenZFS answered when it was recorded
(`atomos_testkit::zfs_answers`, the calls as data and the recording; the
testkit's test target `zfs_answers` makes them): of the model of `zfs` the
programs' own tests run against, on every host, and of the pooled machine's
OpenZFS -- the same package and module as `keeper`'s, its pool made the same
way -- to which the QEMU test
`a_machine_with_a_pool_answers_the_backup_s_calls_as_openzfs_was_recorded`
hands the test program to run as root: a model that drifts from OpenZFS, or an
OpenZFS that answers otherwise, fails there. Both machines say what
their pools hold after each summary ([what its pools
hold](../boot/testd.md#what-its-pools-hold)), which a failed run keeps.
`files` holds a fixed address on `lab`, which nobody runs and which is no way
out: told no name server, it claims `dns:the_machine_asks_nobody`.
`a_hub_pulls_a_router_whose_pool_holds_the_early_key_s_datasets_alone`
(assurance-r14-1, roadmap M10.60): the project
`crates/atomos-cli/data/machines/backup-router`, the studio's router in the
form of a virtual machine -- `router` provides `servers`, where `keeper`
stands, and keeps its state on an encrypted pool of the early key's datasets
alone, with no unit that loads a key of the pool's own -- tested as above,
each machine beside the other, the breaking runs left out: the router's
endpoint answers, its pool is snapshotted, and `keeper` pulls it and holds
the journal's dataset it lists, current.

**Across the machine's starts (L4, roadmap M10.43).** A restore order
travels only with a machine's next image, which `atomos test` does not hand
the machine it tests; the acceptance harness does
(`crates/atomos-cli/tests/acceptance/restored.rs`). It builds the same
project, `files` administered on a network of its own -- its receiver and
root's SSH on QEMU's network -- and both machines' vaults opened by their
hypervisor, boots `keeper` and `files` beside each other on a wire, and
asks `keeper`'s daemon for its pull whenever `files` starts and once the
witness is snapshotted. Root writes a witness into `/srv`, the pool is
snapshotted by its own unit and pulled, and what a restore is, is read beside
it -- the witness, the snapshots and bookmarks of the live and the replaced
datasets, the journal of the start before -- never from what its programs
say alone. Where the restore order's own steps are judged, what their units
said in the start before stands beside systemd's records of their jobs, and
the next start says the order is in place (REQ-OBSERVE-391):
- `a_published_restore_order_puts_the_backup_in_place_across_two_starts_and_its_confirmation_destroys_what_was_kept_aside`:
  first, the list `Config::backed_up` gives `files`' pool is its declared
  dataset and the journal's -- no place of the machine's own state and not
  the device vault, which `files` keeps there ([what is
  sent](#what-is-sent-and-what-never-is)) -- and `keeper`'s claim
  `backup:current/files` holds with exactly a line of each of them and of
  nothing kept: what the hub holds of `files`, read through the hub's own
  claim, by the length and SHA-256 its daemon says the claim's output by.
  Then
  the witness changed and snapshotted again, `atomos restore --at` the moment
  the hub holds, and the next image published by `atomos publish`. Its first
  start fetches and checks, as its fetch and its check say and as systemd
  says each start job ended, and only then restarts, once; its second puts the backup in place: the witness
  as the backup took it, the live dataset another than the one that took the
  change and holding the backup's snapshot by the GUID it was taken with,
  none of the change's, the dataset that took the change kept below
  `atomos-replaced` by its GUID, and the restart's condition no longer met.
  The image after it, `--confirm`, destroys what was kept aside at its one
  start.
- `a_pool_without_a_bookmark_is_restored_by_its_signature_and_an_order_the_hub_cannot_carry_restarts_nothing`:
  first the daemon's breaker of `backup:moment/data` replays an older
  snapshot under a newer moment's name, which the hub pulls. Then `files`
  is started on a disk made anew, as a machine whose pool is lost is
  installed again from the image its order travels with. Ordered a moment
  the hub never held, the fetch refuses it naming that moment; ordered the
  renamed moment, the fetch receives the snapshot the hub holds under it, as
  ZFS's own history of the pool records, and the check refuses it naming it,
  as no
  signature of the machine's holds that snapshot under that name. Each time
  the restart's condition is checked and not met, the machine starts once
  and nothing is replaced (01-restoreorderboot's case). Then `files` starts
  again on the installation that made the backup, its disk as it left it:
  root takes away every snapshot and bookmark of its pool, as a pool that
  lost its history keeps none, the pool takes a snapshot of its own, and it
  is published the next image, ordered the backup's moment: it starts
  twice, the witness is the backup's, its own bookmark is kept aside with
  the dataset it replaced, and OpenSSH verifies the machine's own signature
  on the snapshot in place -- the signature took the backup no bookmark of
  it has, with the installation's own key.
- `a_machine_installed_anew_opens_no_backup_of_the_installation_before_and_changes_nothing`:
  `files` started on a disk made anew around the image its order travels
  with, ordered the backup's moment: the fetch receives it, the check
  cannot load its key with the new installation's and fails, the restart's
  condition is checked and not met, the machine starts once, the witness is
  none and nothing is kept aside (D-20261224-0120, until 47-keyescrow).
  Before it, the image carries the backup key's public half and no
  property set on a file system of the pool keeps a deposit, by its name or
  by its value read as a deposit's words (*The deposits*).
- `a_restore_stopped_right_after_its_record_is_left_alone_at_the_next_start_and_one_stopped_right_before_it_is_recorded_then`:
  the order published and put in place across two starts as above; then
  root lays again the state the restore is in once its last dataset is in
  place and it has recorded nothing -- the check's mark on the pool, as
  ZFS's history of the pool records the check setting it, the fetch's
  moment on its staging, which the restore's release has emptied -- and
  runs the image's own restore program from there with a `SIGKILL` of
  itself written right after its record that the order is carried out, the
  stop landing between the same two commands every run; then the machine
  starts again. The restore says nothing and ends well, and the order stays
  recorded. Then the same with the stop right before the record: the next
  start records the order, says once that it is in place, and takes the
  mark away. Each time the witness is the backup's, the dataset in place
  and its snapshot keep their GUIDs, what is kept aside is what was, and
  the machine starts once. The breaker writes the former order of the
  records into the program under the same stop right before the record:
  the mark is gone and nothing recorded, and the image's restore, run again
  as it is, waits for a check each time.
- `a_slow_dataset_is_read_beside_the_others_says_how_far_it_is_and_a_check_stopped_reading_it_leaves_no_key_that_stops_the_next`:
  `srv` holding 1 GiB that compresses to little, backed up and fetched;
  the check's unit has no start timeout. The image's own check run by its
  unit, held to a thousandth of a processor by its cgroup's `cpu.max`:
  `notes` and `ledger` are read whole while `srv` is still read, and after
  a minute the check says how far it is with `srv`; it is stopped there by
  `systemctl stop`: the snapshot is mounted in the check's own mount
  namespace and not in the machine's, OpenZFS refuses root to let its key
  go while it stands (`is busy`), and the stop ends the check by
  `SIGKILL`, the key left loaded -- which OpenZFS will not load again
  (`Key already loaded`), what a check that did not let go first would
  meet. The image's check run next says it let that key go, reads every
  dataset whole, and leaves no key loaded below the staging. Then the
  order's check, given to the same unit by a drop-in with an order laid
  beside it and slowed alike: it reads `notes` and `ledger` whole, stops
  `srv`'s read once a minute passes, marks the two for the order alone,
  says `srv` follows at a later start, refuses nothing, and ends well.
- `a_pool_keeps_its_snapshots_room_whatever_fills_it_and_its_bound_s_claim_says_so`:
  the bound the room unit set as the machine started, what it was read of
  kept beside it, said, and the claim holding. Growth between two starts,
  its breaker first: a quota of `notes` of what the pool had free at the
  start, as until archreview-r176-4, `ledger`'s service grows its dataset by
  128 MiB, and `notes`' service fills its own -- the pool is full first (`No
  space left on device`), ZFS takes no snapshot (`out of space`), and the
  claim fails. The pool near full beside the journal's reservation: `ledger`
  grows until 96 MiB are left below the bound, a quota of the journal's
  dataset of what it holds and what the pool has free is refused by ZFS (its
  breaker), and the room unit started again keeps the bound as it was. The
  claim's own breaker, the quota at all the pool's room, fails it. A service
  that fills its dataset: `notes`' service fills it until ZFS refuses it
  (`Disk quota exceeded`), the claim still holding, the room unit started
  again at the bound keeping it; the reading struck, the unit started again
  bounds the pool short, at what its datasets hold, said, and succeeds, no
  unit failed; `srv`'s service is refused, and once a person removes a file
  of `srv`'s that no snapshot holds and the pool synced past the frees ZFS
  defers, it writes again with no start (archreview-r183 R183-5 (a)), the
  unit started again setting the bound back and `notes` filled to it again;
  the room watch failing and naming `data/ledger`, a dataset the
  configuration declares (people's files), as holding the most, and the
  snapshot takes every dataset at one new moment, each marker said
  unwritten. Its breaker: the quota taken away, the claim fails; the last
  moment whole, pulled by the hub as the machine started, fetched back and
  checked, each dataset read whole; `notes`' service fills the rest (`No
  space left on device`), and the snapshot takes nothing (`out of space`),
  the newest snapshot staying the one before.
- `a_check_reads_only_what_is_allocated_and_refuses_one_dataset_alone_beside_two_whole_ones`:
  each dataset's root given to an account of no power, as a service owns
  its own; that account gives files the sizes 1 PiB and `MAX_LFS_FILESIZE`
  and writes nothing into them, fills `ledger` to a quota root set, and
  tries to rename, replace, write into and take away each marker's
  directory as the machine started, snapshotted, fetched and checked --
  refused each time (`EPERM`, `EACCES`). The snapshot run says `ledger`'s
  marker could not be written and fails; the check reads `srv` and `notes`
  whole within two minutes, fewer bytes of data than the pool holds, and
  refuses `ledger` alone for its marker. The breaker sends `srv` back with
  one block of its data altered and every checksum of the stream written
  anew: `zfs receive` takes it, the check refuses it, not whole; and then
  with the spill block of a link whose target of 2999 bytes fits no dnode
  altered alike, refused the same, as the check reads each link's target.
- `a_volume_or_a_descendant_received_below_the_staging_reaches_no_device_and_the_next_fetch_is_whole`:
  a volume holding a partition table and a dataset in the clear with a
  child, sent as a hub may send them and received below the staging by
  the restore's account: the volume's `volmode` is `none`, inherited from
  the staging, and the kernel makes no block device of it; the child is
  mounted nowhere; the check refuses the volume for its kind and the tree
  for its encryption; the next fetch takes everything away and fetches
  what the hub holds, read whole. The breaker: the staging's `volmode` left
  to the pool's, and the same volume is a device udev names.
- `a_hub_receives_a_volume_as_no_device_and_its_thinning_takes_away_what_a_pull_refused`
  (`backed_up_hub`): the hub's half, on a real `keeper` tested by `atomos
  test` beside `files`, by four tests of the hub's own that its daemon runs
  as root -- the hub takes no root shell. A volume made with a partition
  table and sent with its `volmode=full` (`zfs send -p`) is received by the
  account the hub pulls `files` as, below `files`' part of what the hub
  received: its `volmode` is `none`, inherited from that tree, which the
  account has no power to set, and the kernel adds no block device for it,
  watched from before the receive. The breaker, a test of its own: the
  received tree's `volmode` left to the pool's, and the same volume is a
  device udev names, mended at once. And the thinning, run in a part of the
  test's own named as no machine can be: a volume in a generation's place
  and a descendant below a sealed generation are taken away, a dataset in
  the clear too where the pool lets one be made, and the sealed generation
  stays. The fourth test (attack-r28-2) checks what a captured machine's
  streams could name, received by `files`' own account: a snapshot named
  with a space, and descendants named `x <the hub's pool>` and `x -r`.
  - Each is taken away by its full name.
  - The thinning says `files`' part is not thinned whole, and its unit
    fails.
  - The hub's pool stands.
  - A second part beside it, of sealed generations, is thinned as its
    keeping says: its earlier generation and an older snapshot go, and its
    newest stays.

What of these the pool form's units say -- which order the fetch, the check
and the restart started in, whether the restart's condition held, what the
fetch and the check refused, how each unit ended -- is read from systemd and
the journal by those units' names. M10.31's per-service executor replaces
those units, and these assertions move to its steps with them; the witness,
the datasets by their GUIDs, the bookmarks, the signature, the number of
starts and what is kept aside until `--confirm` are the restore's interface
and stay as they are.

**Mended on the way (2026-12-24)**: the check held a dataset to the
machine's bookmarks whenever it kept any, and to the signature only when it
kept none -- so a pool made anew that took a snapshot of its own before its
order came refused its own signed backup. It now falls back to the signature
wherever no bookmark has the GUID, never to less: an unsigned backup, or one
under another signature, is still refused (the programs' model tests). And a
file below `/etc/atomos/backup/restore` that holds no order now fails every
program that reads it, saying so, where the programs took it for no order.

**What a byte turned on the order's path is held by**: the stream a fetch
receives is ZFS's raw send, whose every block's MAC the check verifies as it
reads the snapshot whole; `backup:restorable`'s breaker turns a byte of that
same stream into the same fetch and receive, and is refused
(`a_hub_pulls_its_machine_raw_and_the_machine_restores_from_it_read_whole`).
A breaker the daemon sets lives in `/run` and does not outlast the restart
an order's fetch follows, so the order's own path takes no second one. A
byte turned in the snapshot the hub *holds*, before an order fetches it --
the hostile hub, where on a pool made anew the MACs are what is left -- is
owed by M10.31's executor (08-restoreexec), which replaces this fetch.

**Scenario: a clock the backup cannot trust (L3).**
`a_backup_destroys_nothing_by_a_clock_it_cannot_trust_and_thins_by_one_it_trusts`
and `a_hub_thins_nothing_by_a_clock_it_cannot_trust_and_thins_by_one_it_trusts`
(`crates/atomos-cli/tests/qemu.rs`, roadmap M10.54): `files` alone, started
three times on its own pool, each case dating a snapshot past keeping so that
a thinning by the clock as it stands would destroy it. A trusted clock thins
it (the control). The wall clock set five minutes ahead after the time was
trusted destroys nothing, each run saying why, and the record says `jumped
yes`; the next start, with a trusted time, thins what the jump held back,
nobody asked; the clock then set ten years ahead destroys nothing; and a start
with the real-time clock ten years ahead and no time source at all destroys
nothing, as no time is trusted. `keeper`, the hub, started alone twice,
its vault opened by the hypervisor rather than a passphrase typed at its
console, has a part of the test's own laid below what it received -- named
as no machine can be, an earlier generation and the current one's older
snapshot received past keeping: with the clock set five minutes ahead inside
its boot its thinning destroys nothing and says why; the next start, with a
trusted time, destroys both and keeps the current one's newest; and with the
clock then set ten years ahead it destroys nothing again. Their oracle
reads the thinning unit's own lines by the unit, never by its run's
invocation: journald names none for a line of `atomos-time trusted`, which
ends before journald reads who sent it.

**Scenario: a name ten years ahead (L3).**
`a_snapshot_named_ten_years_ahead_stops_no_later_backup_and_is_never_the_newest`
(`crates/atomos-cli/tests/qemu.rs`, roadmap M10.58; attack-r2-1): the site
backed up, root on `files` sets its wall clock ten years ahead for one
snapshot and back for the next. `keeper` is started again with its
real-time clock ten years ahead and no time source, and pulls both: it
receives them, marks them unjudged and warns of nothing. Started once more
with a time it trusts, its first pull that trusts it warns of the name ahead
once and the next pull not again -- the mark taken away under its own
delegation -- read from the journal QEMU keeps of it, never over SSH, which
`keeper` does not give root. Then `files` fetches `newest`. Oracle: the
order ZFS took them in, never their names -- the hub receives the snapshot
named back after the one named ahead, the fetch brings back the one taken
last and names no later moment, and the snapshot unit says each name was
given by a clock the time service does not trust.

## Pitfalls

**A snapshot is the dataset as it was at that moment**: what a service had
not written out is not in it, as after a power cut. A service that keeps
data a power cut would leave half written recovers it as it starts, as a
database does from its write-ahead log.

**One ZFS release on both ends**: a raw stream is OpenZFS's own; every atomos
image carries the same release, and a hub and a machine on different
releases may not take each other's streams.

**A pull cut short starts that step again**: no resumable receive, as a
resume token is one more input a receiver could forge.

**A broken chain is a new generation**: a machine that holds neither the
snapshot nor the bookmark the hub's newest generation goes on from -- a pool
made anew, a restore -- is sent whole into a new generation, which costs a
whole copy's room until keeping thins the old one. The quota counts both.

**A restore is two starts of the machine**, the second before anything of
the pool is mounted; and a third image, with `--confirm`, before what it
replaced is given back to the pool's room.

**A signing key made anew leaves what it signed unverifiable**: a pool made
anew checks each dataset by the signature over its GUID, with the key the
machine holds then. After `atomos key rotate backup --of
backup_signer_<machine>`, take a snapshot, and let the hub pull it, before
the backups signed with the key before are what a lost pool would be
restored from.

**A machine's backup block is no field**: who pulls a machine is derived from
its site's hub.

```yaml refused syntax
# archive.atomos.yaml
backup:
  to: nas
```

## Example

```yaml
# atomos.project.yaml
name: office
organisation: Example Organisation
title: The office's machines
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
networks:
  - name: lan
    range: 192.168.10.0/24
    internet: none
machines:
  - name: keeper
    instances: one
backup:
  every: 1d
  keep: 180d
```

The hub, whose pool holds the backups -- every single machine with a pool
added to the site at a fixed address on `lan` is pulled by it, each of its
pools `encrypted: true`:

```yaml
# keeper.atomos.yaml
networks:
  - network: lan
    address: 192.168.10.2
vault:
  unlock: passphrase
pools:
  - name: backups
    disks: 2
    holds: [backups]

acknowledge:
  - warning: backups-held-once
    digest: 72e2bccd49b7cc40990732ba229f4dda80af5dbabd4618ead5654147d4706fc0
    because: the copy at a second site follows once atomos builds it
```

## See also

- [Backups](../../manual/src/concepts/backups.md) — the principle, for the
  reader of the manual
- [`atomos restore`](../../manual/src/concepts/backups.md#restoring) — the order a restore is
- [`storage`](storage.md) — the pools and their datasets
- [the keyring](../boot/atomos-keyring.md) — who gives the keys
