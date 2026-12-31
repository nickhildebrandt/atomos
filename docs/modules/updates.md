# updates

## Summary

A machine on a disk holds two slots ([decision
0061](../decisions/0061-the-system-on-partitions-of-its-own.md)): the system
it runs in one, the other empty or holding the version before. This module
writes what puts a newer version into the free slot -- `atomos-update`, for a
machine whose project admits an administrator, who pushes its versions
([decisions 0067](../decisions/0067-atomos-writes-its-own-updates.md) and
[0098](../decisions/0098-versions-pushed-without-a-management-server.md)) --
and what decides whether a new version stays.

A version is the moment of the image's locked inputs, `20261209t0130z`
([Q-325](../QUESTIONS.md)), written into the image's own `os-release` and so
into its UKI's signed `.osrel`, in digits and small letters alone
(REQ-BOOT-207): its UKI is `EFI/ATOMOS/atomos_20261209t0130z.efi`, which
its system entry starts, `loader/entries/atomos_20261209t0130z.conf`, and
`atomos_20261209t0130z+3-0.conf` while it is on trial (roadmap M8.32), and
systemd-boot starts it where its one-shot names `atomos_20261209t0130z.conf`
(`bootctl set-oneshot`, `systemctl reboot --boot-loader-entry=`), counted or
not; a default would name it too, and pins the machine to it: no version is
written while one stands, and the machine says so (`updates:unheld`).
systemd-boot 257 folds such a name to small letters and keeps a counted
file's case in its entry, so a version written in capitals could not be named while on trial
([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md),
amended 2026-12-25). Where the project has no Management Plane, an administrator's
[`atomos publish`](../../manual/src/concepts/updates-and-boot-assessment.md#what-atomos-publish-hands-over) pushes it to the machine over mutual TLS, hop by hop
along its chain of generations, each hop waited for until the machine runs
it and marked it good. What it hands the machine's writer, file by
file as the writer asks:

| File | What it is |
| --- | --- |
| `manifest` | The project, the machine, the version, the barrier it requires where it is of a later Debian release than the first version published (`requires`), the root hash, each part's size and SHA-256, and the day it expires -- thirty days after it is signed -- signed by one of the project's administrators -- a statement of the one form every signed text of atomos keeps, `atomos-statement`, in the namespace `atomos-update/manifest` (decision 0349): a list of signatures, each after a line naming its scheme, today `signature ed25519` (OpenSSH's, namespace `atomos-update/manifest`) -- and what the version's image carries that decides whom the machine trusts and how it brakes: the administrators it admits, a line each, `administrator <name> <created> <expires> <key>` -- each line after `administrator ` in the one form `/etc/atomos/administrators` holds, read by the same reader (below) -- the recovery key's public half, `recovery <key>`, and the velocity brake's limits, `brake <class> <hour> <day> <project hour> <project day>`: what the velocity brake counts by. The signatures begin at the first line that begins `signature `; the whole is at most 65,535 bytes and carries at most 8 signatures, the form's bounds, held before any signature is checked: the writer checks them over the raw bytes of the lines before it reads any line |
| `approval.<SHA-256>` | An approval of the velocity brake's, named by the SHA-256 of the manifest's bytes it releases or plans, naming the manifest's signer and every act it makes -- class, weight, objects: `atomos approve` writes it into the versions `atomos publish` keeps of the machine, signed by one administrator alone where the project admits one, by two where it admits several -- one neither the signer nor one the signer added in the last day -- or by the recovery key. Asked for after the manifest; an empty answer is none -- until the work roadmap M4.56's note of 2026-12-27 names lands, which removes it with `atomos approve` ([decision 0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md)) |
| `<version>.root.raw` | the system, the build's `<name>.root.raw` |
| `<version>.root-verity.raw` | its verity partition, the build's `<name>.root-verity.raw` |
| `<version>.efi` | the UKI that starts it, the build's `<name>.efi` |

The administrator's command reaches the machine's **receiver** with a
certificate its administrator key issued for the one connection, which names
the machine and the one use it is for -- `update:<machine>` or
`report:<machine>`. The receiver completes mutual TLS before it reads a
byte, judges the certificate against the administrators the image lists,
and relays the connection to the free slot's socket, where systemd starts
that slot's **writer** on it. The writer asks
for the manifest, holds it to an administrator's signature, the project,
the machine, its day, its barrier, a system other than the one that runs
and a version newer than it, and only then asks for each part and writes: the entries and the UKI that would start the free slot taken
away, each part streamed into its partition and held to its SHA-256 as it is
written -- the verity partition last, whose top block `atomos-init` knows
the slot by -- the UKI staged on the ESP and put in place as
`EFI/atomos/atomos_<version>.efi`, and its entries written last in
`loader/entries/`: atomos Setup's, `atomos_<version>-setup.conf`, which
counts nothing -- only on an ESP atomos owns, whose `loader.conf` names
atomos's `default`, the system entries alone (decision 0260 as amended
2026-12-28; on an ESP shared with another system none) -- and the
system's, `atomos_<version>+3-0.conf`, whose name systemd-boot counts the
version's three tries in (roadmap M8.32). Then the
machine restarts into it -- at once where nobody is in front of it, or as
the person in front of its desktop allows, held by logind's block
inhibitors until the deadline of a version marked security-critical, and
as long as they are held for any other (M9.63). The
partition table is never written: each slot keeps the name and identifiers
it was laid out with. A failure once writing began clears both partitions'
first and last mebibyte, so that nothing takes the slot for a system, and a
version whose bytes were not the manifest's is noted on the ESP and not
taken again -- but a connection cut while the system is written keeps what
was written of it, which the next push takes up (below). The writer says
how its pass ended on the connection -- `written`, `refused` or `failed` --
and the administrator's command waits for the machine's report.

**What a publish does to the machine's trust is counted first** ([decision
0097](../decisions/0097-the-velocity-brake.md), [the velocity
brake](../../manual/src/concepts/the-velocity-brake.md)). What its manifest
declares, held to what the version that runs carries, makes acts, all of
them the signer's: the version is a publication; each administrator added,
given another key or more days is a grant, each one left out or given fewer
days a removal; a limit raised is a weakening. Each is counted in its class
and taken on the signer's signature alone, no second administrator's
([decision 0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md));
one's own key revoked, and the removal of a signer this machine blocked
for their own count in the last day, are responses -- counted, never
blocked.
The writer counts them in the machine's ledger,
`EFI/ATOMOS/brake` -- a log of the one log engine, `atomos-ledger`
(decision 0307): each entry a leaf of its Merkle tree, each pass's entries
one checkpoint, signed by a key whose seed lies beside it on the ESP
(`brake.key`, its verifier key `brake.vkey`) -- per signer and for
every signer together, per class over the last hour and the last day,
against the lower of the limits the image carries in `/etc/atomos/brake`
and those the manifest declares. Half a limit is said at a warning's
priority; a limit passed by a signer who holds `full` is written,
recorded as exceeded and said at an alert's priority as the alarm, and a
limit passed by any other signer blocks the version -- nothing written,
the writer's pass refused and said at an alert's priority and on the
connection, recorded as blocked; nobody releases another's act, and a
holder of `full` publishes it, if it is to be published, as a version of
their own. Until the work roadmap M4.56's note of 2026-12-27 names lands,
the writer still blocks every signer past a limit and asks the consents
decision 0418 ended. The time elapsed is the least of
the wall clock's, the boot's (`CLOCK_BOOTTIME`, of one boot alone) and the
TPM's clock, so that no clock set forward empties a window; where neither
the boot nor the TPM goes back to an entry, a wall clock set by NTS
then and now, or else how long this boot has run. The ledger is never taken
for empty: one that cannot be read -- not its key's log, a tile gone above
its signed minimum, a leaf that is no entry -- is put aside under
`brake.unread/`, named by the SHA-256 of its head that its epoch names and
with the verifier key it was held to beside it, so that a second never takes
the first one's place, and begun anew -- the new log, its epoch its first
checkpoint, written beside as `brake.new` before the old one is put aside
and named in after, so that no cut leaves a ledger with nothing in it; one
behind its anchor in the TPM, and one under a TPM clock gone back begin an
epoch -- each an entry saying why, every act but a response held for a day.

**Kept for the security evidence's period** (decision 0160): every hour,
`atomos-update-brake-keep.timer` starts `atomos-update brake keep <days>`,
the days the project's `retention.security_evidence`, after the brake's
clock unit read the clocks. It closes the log's open tile -- 256 leaves --
with padding once its first entry is a tenth of the days old, carries
forward the last decision of each statement still blocked, and takes away,
at a checkpoint and under the minimum it signs first, every entry past the days by a wall clock NTS set
both when it or a later entry was made and now, and past every window by
the brake's own clocks -- so that no count changes but while an epoch is
a day old or less, when every act is held whatever the counts, and under a
wall clock set back past the days -- and no entry outlives its days by more
than a tenth of them and two rounds. **By authenticated
time only**: where NTS never set the clock, nothing is taken away, however
old the stamps; the round says how many entries the wall clock alone
would take, and ends 4, so that its unit fails until the machine reaches
its time servers. The clock counts as set by NTS where the time service
says it is synchronised and the kernel's flag agrees (decision 0078 as
amended 2026-12-31: what is taken away is gone for good); where the two
disagree, nothing is taken away or moved, both answers said at an alert's
priority, and the round ends 1 -- and nothing is added either, as each
writer refuses a push by the same clock before the brake's pass. The
ledger's one bound is the ESP's room: no evidence is taken away to meet
it, no act passes once it is reached, and the keeper and the writer say
it at an alert's priority. Where nothing can set the clock at all, the build tells
the keeper so (`brake keep <days> unsettable`): it keeps every entry, says
so and ends 0, and `validate` holds
[`brake-evidence-without-end`](../warnings/brake-evidence-without-end.md)
until it is acknowledged. Such a machine keeps every entry since NTS last dated
one; a log put aside goes once anything of the log begun after it is taken
away, as each is older than that; a reader whose head the round pruned past
reads once more from the head in place; the log keeps one partial form of a tile (decision 0307, amended
2026-12-25). Measured in the ESP's 4 KiB clusters: a year of a publish a day kept for ninety days
takes at most 184 KiB of the ESP; a pass an hour without NTS, 124 KiB
until its first tile fills; a day's period, a tile closed every three
hours, 128 KiB. **Room never costs evidence**: an ESP with no room
for a pass's entries fails the pass, said, and nothing is taken away to
make room -- no act passes until room is made, as one the brake cannot
record does not pass.

systemd-boot starts the newest version, a try counted off the name of its
system entry at each start: it ranks the entries in `loader/entries/` by
the sort key and the version each says -- every system entry the same key,
`atomos`, so that the version alone decides and a machine's name ranks
nothing, every Setup entry `atomos-setup`, after them -- and one with no
tries left last (`atomos_image::boot_entries`, the one model of its order,
held to what systemd-boot itself was measured to start). Each version has
two entries of its one UKI, `EFI/ATOMOS/atomos_<version>.efi` (roadmap
M8.32): the system's, `atomos_<version>.conf`, which counts, and atomos
Setup's, `atomos_<version>-setup.conf`, which never does, and which is laid
only on an ESP atomos owns. On such an ESP `loader/loader.conf` names
`default atomos_*[0-9]z.conf`, every system entry and no Setup entry, so
that where no system has a try left a system starts again, never Setup.
The new version's UKI and its Setup entry are put in place first, its
system entry last, as `atomos_<version>+3-0.conf`; the running version's
system entry keeps its name and counts no boots. A power cut before the
system entry is in place leaves the running version to start; one after
it, the new version on trial. A
version in place that was never started -- the machine not started again
since, or a person who chose the version before at the boot loader's menu
once -- is not written again: the next pass starts the machine again into
it, as after a write; a choice that is to hold is `bootctl set-default`,
which the writer honours. Once the
boot is complete with no unit failed, `systemd-bless-boot` takes the count
off and the version stays. A version whose three tries all end before that
is started last, the machine starts the one before again, counting none,
and that version is not written again. Where the version before fails too
-- a fault of the machine's, such as a TPM that does not answer -- its
start is no trial: the machine stays on it rather than start again, and the
fallback the failed check starts says at the highest priority which
versions ran out of their tries and what a person can do, repairing
nothing ([decision
0067](../decisions/0067-atomos-writes-its-own-updates.md), amended
2026-12-27).

Every machine counts a new version's boots, `installation` and `vm` alike:
every one reads its system from a slot (decision 0063). Only a machine whose
project admits an administrator takes updates.

**Once a version is marked good, there is no going back** (Q-383, [decision
0078](../decisions/0078-the-tpm-anchored-minimum-version.md)). The machine's
TPM keeps the minimum version in an NV counter, which nothing lowers -- not
root, not the index taken away and defined again: it counts days since
2026-01-01, and is raised to the day of the version that runs once
`systemd-bless-boot` marked it good. **The version that runs is the one its
signed image says**: the build writes the moment of its locked inputs into
the image's `/usr/lib/os-release` as `IMAGE_VERSION`, so the UKI's `.osrel`,
which Secure Boot's signature covers, says it too, and dm-verity holds it
with every block of the root; `atomos-update` reads it from the running
root, never from the name of a file on the ESP, which nothing signs. An
older UKI renamed newer still says its own, older version, and is refused
at its start below the minimum; on trial, the machine falls back. The
writer refuses a manifest of an earlier day than the minimum, and one of
the same day older by the minute than the version that runs; a manifest of
the system that runs, by its root hash, is nothing to write. Until the
configuration is a locked input with a moment of its own, two images built
from one lock are one version, so a configuration changed alone is refused,
said, never passed over (roadmap M9.78): `atomos publish` refuses to keep a
build whose UKI is another than the one kept under its version, naming
both, or to take a machine that runs another system under that version for
one that runs it already, and the writer refuses a manifest of another system under the
version that runs, saying that two images of the same inputs' moment are
told apart by nothing a machine orders by. The administrator locks the
inputs again (`atomos lock update`) once the archive moved on, which gives
the build a version of its own.

That nothing lowers it cuts both ways: what may open the TPM may also count
it past every release, and nothing brings it back. **A minimum after
tomorrow is not enforced** -- it is ahead of the clock, which no version
marked good ever is: said at the highest priority on every start and every
pass, the raise's unit failed for it, a trial never failed for it -- where
the clock's keeper set the clock: by the firmware's, which may have been set back, a
version below the minimum fails its trial -- and a manifest held to the
version that runs alone, as before the minimum was kept. Updates go on; the state ends by itself on the counter's day, or with
another TPM and the machine installed again ([decision 0078, "The residual
risk"](../decisions/0078-the-tpm-anchored-minimum-version.md#consequences)).

### The boot assessment by what the machine runs

A new version is kept once `boot-complete.target` is reached, and each
check the target requires is a unit that something the configuration names
cannot do without, made one by the module that runs it where it enables it
([`boot_check`](systemd-unit.md)), which declares what it needs before it
starts:

| What the configuration says | Checked | Ordered after |
| --- | --- | --- |
| Every machine on a disk | `systemd-boot-check-no-failures.service`: no unit failed | The default target, by systemd's own unit |
| Every machine | The clock's keeper, `atomos-time.service`, the clock every certificate, signature and update is judged by | Nothing more: it starts with no source reached, and where the hypervisor is KVM the driver's unit (`modprobe@ptp_kvm.service`), ordered before it, loads the driver once -- no wait. chrony's loop for `/dev/ptp_kvm` went with chrony, ended by the time service (roadmap M5.133; the loop's own row, M4.73) |
| Every machine | `nftables.service`, the firewall (§12) | Nothing: the package's unit starts it before `network-pre.target`, and its ruleset loads with no card there and no link up -- every interface by name, the loopback alone by index |
| Every machine with a network | `NetworkManager.service`: the daemon running, never a network reached | The keyring, by the networks' own drop-in |
| A machine that resolves names itself | `unbound.service` | Nothing: it binds what it serves whether the address is there yet or not (`ip-freebind`) |
| A machine the XDP ingress program protects (every machine with a network) | `atomos-ingress.service`, the program loaded; `atomos-ingress-assessment.service`, every network protected where it is there, made where its card is, and served by its Kea -- a card missing said at critical, never failed ([`ingress`](ingress.md)) | The loader nothing: it runs in a network namespace of its own; the assessment each network's unit and its Kea, by its own unit. A wait today: Kea started is not Kea serving, so the assessment looks once a second, for up to a minute, for each protected network's Kea to hold its socket -- ended by atomos's own DHCP server in place of Kea (roadmap M21.41) |
| `ssh:` configured | `ssh.service`, the administrators' way in | The units that make, open or hand its host key, by their own; it listens on every address |
| An administrator admitted | `atomos-update-floor.service`: the TPM's minimum read, and the version that runs not older | The TPM: `tpm2.target` and `/dev/tpmrm0`, wanted and waited for (`Prerequisite::Tpm`). No wait of its own: `atomos-update floor check` asks the TPM once through `atomos-tpm`, and a TPM that does not answer is said and fails the check (archreview-r1 item 3, ended with the images' generated shell programs, the block tpmnv) |
| An administrator admitted, and a network the machine is administered (`ssh.reachable_from`) or updated (`updates.reachable_from`) on that the build binds to a card | `atomos-update-networks.service` (REQ-UPDATE-247): NetworkManager's word of each such network -- its profile loaded, and its device brought up or coming up, never failed for a reason of the configuration's -- a card with no link, a network that never answers and a card away failing nothing, the last said at critical | Nothing more: its own unit orders it after NetworkManager and the system bus, all it asks, and it waits for each network within its own bound of 20 s (`atomos_update::networks::PATIENCE`) |

Each is of the device alone -- a daemon started, a counter read -- never the
network, a peer, or a long analysis: none needs a link up (an update does
not check whether the network still works before it is kept; the owner,
2026-12-23). Each is ordered before the target by a drop-in of its own,
`10-atomos-boot-check.conf` -- a unit without default dependencies,
`nftables.service`, is not by itself -- and after what it needs, the last
column, and is judged on its first start: the drop-in restarts nothing,
and leaves `RestartMode=` at systemd's `normal`, so that a check's first
failure is its verdict, whatever its daemon's own `Restart=` does after.
What a check needs comes before it, never a retry in its place
([decision 0078, amended 2026-12-23](../decisions/0078-the-tpm-anchored-minimum-version.md#the-boot-assessment-by-what-the-machine-runs)).
Where the machine takes updates, the same drop-in has each start the
fallback where it fails, by the target every such check reaches
(`OnFailure=atomos-update-check-failed.target`), which wants the fallback: a
version on trial starts again at once. Which of the two a check is written with is the
configuration's, and every step that makes a check carries it as its input
`a check that fails for good` -- `falls back` where an administrator signs
versions for the machine, `is said` elsewhere (`systemd::Failed`) -- so that
a check kept from an earlier build's cache is kept with what it did. The
target is pulled in only on a
counted start, a new version's first three: on an ordinary start of a
version marked good, a check that fails is a unit failed, the alert, and
never a fallback.

## Parameters

One block, `updates`, the machine's, and its one field,
`updates.reachable_from`: the networks the machine's receiver answers on,
named as SSH's are (Q-336). A single machine takes the versions an
administrator pushes where its project admits one (`administrators`, the
project's file): the administrators the machine trusts are those the
project admits, each for the days its key is good. A project that admits
none takes no update, as nobody could sign one, and refuses `updates`,
which would say nothing.

`updates.reachable_from` is a choice, written on every single machine on
a network of a project that admits an administrator, and refused missing
as `choice-not-written` ([decision
0100](../decisions/0100-no-implicit-choices.md)). What [decision
0098](../decisions/0098-versions-pushed-without-a-management-server.md#how-versions-reach-a-machine-updates)
derived is its recommendation, which the refusal proposes: each network
the project runs that the machine is on -- one it provides, or one
another machine of the project provides -- but one the internet reaches
into, and a network for guests. Every network keeps its clients apart
(Q-492), so that no longer tells a network for guests from another: until
`for: guests` names one (roadmap M5.125), a network whose DHCP pool hands
an address to any device is taken for one and left out. A network kept
apart that the machine takes its address on by DHCP or from a session is
left out as well: its provider can let no client through to it there.
Never, so, a network somebody else runs, behind
which the internet is: a provider's uplink, a cafe's Wi-Fi. A network
named there that the internet reaches into makes the receiver public, and
is warned of
([`reached-from-the-internet`](../warnings/reached-from-the-internet.md)).

Written empty, `updates.reachable_from: []`, is a machine that must not
be reachable: nothing of the push is built -- no receiver, no socket, no
writer started for one, no report, no account, no opening
-- and a version reaches it by its installation medium alone. That weakens it,
every fix waiting for somebody at it: the warning
[`updates-by-stick-alone`](../warnings/updates-by-stick-alone.md), until
the configuration acknowledges it with why. Where nothing could be
recommended -- a machine on networks of somebody else's alone -- the
refusal recommends nothing, and says to name such a network or write
`[]`.

A class (`instances: many`) runs no receiver: its devices would answer with
one key between them, which a stolen one would give away for every other
([`unbuilt-receiver`](../warnings/unbuilt-receiver.md)), and
`updates.reachable_from` is refused there. Its devices take their versions
by their installation medium, or from a Management Server once there is one,
until each has a key of its own (M18.32).

With a Management Server (M9.2), a machine runs no receiver at all --
nothing listens, no account, no opening -- and takes its versions from it
instead (M9.22).

## Prerequisites

- The disk's two slots and its ESP, which every build of a machine on a disk
  lays out and `atomos install` writes.
- The image's own `/usr/lib/os-release`, which the build stamps with the
  version, `IMAGE_VERSION=`, and for a machine that takes updates the digest
  of what it declares, `ATOMOS_DECLARATION_SHA256=`; `/etc/os-release` is
  the image's link to it.
- `atomos-init`, which finds the slot by its verity partition's top block,
  makes the verified root's device with an identifier naming its root hash, points
  `/run/systemd/volatile-root` at that slot's partition, and mounts the ESP
  at `/efi` ([atomos-init](../boot/atomos-init.md)).
- systemd-boot at the ESP's fallback path, which the build writes beside the
  image as `<name>.loader.efi`, signed as the UKI is.
- For a machine that takes updates: `atomos-update`, which the build puts at
  `/usr/lib/atomos/atomos-update` (`atomos build --programs`), linked against
  the image's own libraries; the project's administrators; a vault that
  opens at boot, which gives the receiver, through the keyring, the key the
  project made for it (`receiver_<machine>`) -- a machine with none runs no
  receiver ([`unbuilt-receiver`](../warnings/unbuilt-receiver.md)) -- and
  `atomos publish` accepts the machine by
  ([the machine's identity](../decisions/0098-versions-pushed-without-a-management-server.md#the-machines-identity));
  and a TPM 2.0 (Q-343), at `/dev/tpmrm0`, where the minimum version is
  kept.

It installs `systemd-boot` -- `systemd-bless-boot` and the check that holds it
back -- and, for a machine that takes updates, `libssl3t64` and
`tpm2-tools`, through [apt](apt.md), the accounts `atomos-receive` and, where
it checks the version's own networks, `atomos-networks` through
[account](account.md), writes through [system-file](system-file.md), and writes its units through the [unit module](systemd-unit.md).

## Declared ports

TCP 7443, the receiver's, where the machine receives pushes: listened on
the interfaces of the networks `updates.reachable_from` names alone -- a
socket bound to each (`BindToDevice=`), so that a network a person joins
on another interface, a hotel's or a cafe's, never reaches it, whatever
the firewall says (roadmap M9.61) -- and opened on those networks alone, for the
reason "the versions an administrator pushes, over mutual TLS", the new
connections of one sender limited as SSH's are -- an IPv6 sender counted by
its /64 on every network, as one host may take any number of addresses of
it, each another share of the receiver's connections. On a network the
internet is behind, the opening is narrowed to its own subnet (Q-330).
Each socket starts after the firewall's rule set is loaded
(`After=nftables.service`, of its own), and is ordered before no target of
the boot: its interface's device starts it once the card is there, and a
card that is not there holds no boot (decision 0086).

## Hardening

For every machine on a disk, the one link: `boot-complete.target` requires
`systemd-boot-check-no-failures.service`, so that a version with a failed
unit is never marked good; the modules the configuration names add theirs
([above](#the-boot-assessment-by-what-the-machine-runs)). For a machine that takes updates, the module
writes what the program is told, and the build puts the program into the
image and nothing else of it. The program's units are this module's,
written by its step "Write the units that run atomos-update" -- and, where
the build binds the machine's administration or update networks to cards,
by its step "Check at every start that this version's administration and
update networks come up" -- through the
[unit module](systemd-unit.md), under the baseline every unit of atomos's
carries; the engine holds no unit text of them. Those of root's are the unit
module's case `Root::Update` -- each a oneshot run to its end, never started
again by itself, in a PID namespace of its own, with no capability and no
socket of any family to open (`RestrictAddressFamilies=none`) -- a socket of
root's could reach systemd's private one, where root is taken for an
administrator: the writer and the reporter are handed the connection
systemd accepted, and the units whose program asks the time service whether
the clock is set -- the minimum's two and each push's writer -- open local
sockets alone, in a network namespace of their own, and see of `/run` one of
their own that shows the time service's socket and, beside it, only what the
updater's own units left there (§12b; the owner's D-20261225-0926-5, the
updater may always ask the time service of its machine); none of their
commands runs outside the sandbox (`+`). Nothing of theirs asks systemd: the firmware's variables and
the ESP are read inside the sandbox, and a unit that decides the machine
starts again leaves its reason for the restart's wait and the reboot, each
started on a condition of systemd's alone; the reboot runs no command. The
restart's wait, which reads logind on the system bus (M9.63), is no root's:
it runs as `atomos-restart`, an account of its own, so that the bus answers
it what it answers anybody -- root could ask systemd's manager there for
anything. Whether the clock is set is
asked inside the sandbox too, by `atomos-update` itself
([`atomos_update::clock`]): the time service's interface asked by its one
client and followed while the judgement may wait -- in the minimum's
check's own process (`atomos-update floor check`) and the raise's
condition (`atomos-update floor clocked`), the owner's D-20261224-1329-4,
the clock's state through an interface of the time service, never a file
-- the one way the updater learns the clock's state. Where the answer
cannot be undone -- whether an older version may be let in, the
minimum's check, the raise's last step (`floor held`) and each push's
writer, or whether the velocity brake's evidence is taken away for its
age, its keeper -- the kernel's flag is read beside it, once as it
comes and with no wait of its own, the guard against a service that lies
(`atomos_time_interface::client::for_what_cannot_be_undone`, decision 0078 as amended
2026-12-31): those units read the clock's discipline and change
nothing of it (`clock: ClockAccess::Read`), each mode that reads it
saying so (`Mode::reads_clocks`), and every other unit of the
updater's keeps `ProtectClock=yes`, the baseline's. A unit that asks the
service keeps every tree beyond `/run` where another daemon may listen
hidden (`HIDDEN_FROM_THE_UPDATER`: `/var/lib`, where a cluster server's
kubelet listens, `/srv`, `/workload` and the like), so that a root
writer reaches the time service's socket and no other. Until 2026-12-23 the wait ran
outside (`AsksTheClock`), holding every capability for up to five minutes
at each boot and push; the reboot asked systemd (`AsksTheManager`) and the
raise read the boot loader (`ReadsTheBootLoader`) outside it until the same
day; until clockjudge (2026-12-31) the raise's typed step `atomos-time
wait` waited beside the program, and the program read the kernel's
discipline itself after its wait, the raise and the brake's clock with
it. The step carries two inputs
beside the administrators: `versions`, `pushed` where versions are pushed to
the machine and `taken` where they are taken by stick alone -- the receiver,
the writers, the reboot, the brake's clock and the report's
units written in the first case alone -- and `clock`, `settable` or
`unsettable` ([`time::settable`](time.md)), which decides whether the
minimum's check and the raise follow the time service while they may or
ask it once (`floor check unsettable`, `floor clocked unsettable`) -- the
word the minimum's check and the raise's judge after it are handed: the
service, given every server the project names, those this machine has no
way to among them, would say only "not yet" for the whole wait. Below the header every system file carries:

| File | What it says |
| --- | --- |
| `/etc/atomos/update` | The project and the machine, a line each, as the updater's own writer writes them (`atomos_update::settings::Settings::written`); on a server of a site's cluster `cluster`; where versions are pushed, `restart` -- `session` on a machine with a desktop, `unattended` on one without (M9.63) |
| `/etc/atomos/administrators` | The project's owners, the administrators it admits with `full` ([decision 0096](../decisions/0096-the-administrators-rights.md)): name, the days their key is good, the key, a line each in the one form an update's manifest declares them in too (its grammar: `atomos_vault::administrator::Administrator`'s `Display`). The updater reads the list whole or not at all: a line it refuses -- a name twice or no name of the project's, a key twice, a key that expires on or before the day it was made or more than a year after it -- is said by its number and field, and the machine takes no update. The project file's own checks refuse each of these first, so a build writes no such line |
| `/etc/atomos/brake` | The velocity brake's limits, per class an hour's and a day's for one administrator and for all together -- the defaults, or lower, or higher where the project acknowledged `brake-raised` |
| `/etc/atomos/recovery` | The public half of the project's recovery key, on every machine of a project that has one -- written by this step from the project's `recovery` block alone, apart from what the image is told of the administrators: what may give any approval of the velocity brake alone, and what atomos Setup escrows a machine's own key to where its TPM opens its vault ([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md) as amended 2026-12-24) |
| `/etc/atomos/credentials.d/updates` | The keyring's table (`0600`): `give`, to `atomos-update-receive@.service`, the credential `receiver.key`, the vault's entry `receiver_<machine>` -- the key the project made for the machine's receiver, given to each connection's instance of the template |
| `/etc/passwd`, `/etc/group` | `atomos-receive`, a service account with no home, no shell and no way in, which the receiver runs as and the push and report sockets belong to; and, where the version's own networks are checked, `atomos-networks`, another such, which `atomos-update-networks.service` runs as -- Debian's system bus closes the connection of a user of the moment as it opens; and on every machine with administrators `atomos-restart`, another such, which `atomos-update-restart.service` runs as, for the same reason (M9.63) |
| `/etc/systemd/system/atomos-update-receive@<interface>.socket` | Where `atomos publish` reaches the machine: TCP 7443 on each interface of the networks `updates.reachable_from` names -- the wire's, and the tunnel beside it where a `WireGuard` access joins the network -- bound to it (`BindToDevice=`), an instance of the receiver for each connection (`Accept=yes`), 16 at once on each and 4 from one address at most, for what comes before a handshake; one publication at a time carried of them (the receiver's lock) |
| `/etc/systemd/system/base-agent-atomos\x2dupdate\x2dreceive.slice.d/10-atomos-together.conf` | All the receiver's instances at once, on however many interfaces, in the slice of their own below the agents' layer that the receiver's template names (`Slice=`, decision 0152): held to what 16 hold, 1 GiB (`MemoryMax=1024M`) and 64 tasks (`TasksMax=64`) -- decision 0098's total, whatever the number of networks named |
| `/etc/systemd/system/sys-subsystem-net-devices-<interface>.device.d/10-atomos-upholds-atomos-update-receive.conf` | The interface's device upholds its socket (`Upholds=`): listening whenever the interface is there, however late or often it appears; the binding stops it as the interface goes |
| `/etc/systemd/system/atomos-update-receive@.service` | The receiver: `atomos-update receive`, the connection its standard input, as `atomos-receive`, its key from the keyring (`LoadCredential=receiver.key`, requiring and after `atomos-vault-opened.service` by the unit module's rule, so that a machine whose vault did not open takes no update). Completes mutual TLS -- TLS 1.3, the hybrid ML-KEM groups and suites of the policy's server profile, no resumption -- within 5 seconds of its start, before it reads a byte, and makes nothing -- reads no setting, no administrator, no key -- before its client's first byte; admits one certificate, no chain, an hour long at most, issued by an administrator the image lists whose key has not expired -- the signature judged first -- for `update:<machine>` or `report:<machine>`; then takes the machine's one lock of a publication at once -- `/run/atomos-update-receiving/publication`, its own runtime directory, shared by every instance and kept past each (`RuntimeDirectory=atomos-update-receiving`, `RuntimeDirectoryPreserve=yes`), the name of the administrator who began it written in it -- and relays to the free slot's push socket or the report's, each read bounded; where another holds the lock, refuses at once with `refused "a publication <name> began is under way on <machine>, which takes one at a time: ask again once it has ended"`, its words one quoted value (decision 0098, amended 2026-12-26 and 2026-12-28). No capability, a network namespace of its own (`PrivateNetwork=yes`, `IPAddressDeny=any` -- the connection systemd handed it is its only one), a PID namespace of its own, Unix sockets alone, an empty `/run` with the push and report sockets' directory bound in read-only and its own directory, `DevicePolicy=closed`, nothing else writable, 64 MiB and 4 tasks, a day at most. A connection refused, cut or answered with a refusal ends it in success, said in the journal; only a fault of the machine's fails it |
| `/etc/systemd/system/atomos-update-push-a.socket`, `-b` | Where a version pushed into each slot arrives: `/run/atomos-update/push-<slot>`, `atomos-receive`'s alone (`0600`), an instance of the slot's writer for each connection, one at a time |
| `/etc/systemd/system/atomos-update-push-a@.service`, `-b@` | The slot's writer: `atomos-update take <slot>`, the connection its input and output, which refuses the slot the machine runs from, asks the connection for each file, and writes no version the velocity brake blocks (decision 0097); the machine started again, at the moment the restart's wait its success starts finds (`OnSuccess=atomos-update-restart.service`, M9.63), on the reason it leaves where it wrote, `/run/atomos-update-restart/written` -- or `risked` -- which names the version and the deadline its manifest signs, or none -- its own runtime directory, kept past its run (`RuntimeDirectory=atomos-update-restart`, `RuntimeDirectoryPreserve=yes`) -- a refusal ending 3, a success too, and leaving none. After the boot completed, the version that runs is marked good and the minimum's units ran (`After=boot-complete.target systemd-bless-boot.service`, the program holding it to that by the UKI's name). Its own slot's two partitions (`/dev/disk/atomos/<slot>`, `<slot>-verity`), read and written -- not the other slot's, and not the disk, whose table no update writes. No network (`PrivateNetwork=yes`, `IPAddressDeny=any`, local sockets alone: `RestrictAddressFamilies=AF_UNIX`, the connection handed in); no manager -- `/run` its own (`TemporaryFileSystem=/run`), showing the time service's socket and what the units before it left, so no socket of systemd's or the bus's is there to reach, and every tree beyond it where another daemon may listen hidden (`InaccessiblePaths=`: `/var/lib`, where a cluster server's kubelet listens, `/var/cache`, `/var/log`, `/var/spool`, `/var/opt`, `/var/local`, `/srv`, `/workload`, `/opt`, `/mnt`, `/media`); no process of the machine's to signal (`PrivatePIDs=yes`); `DevicePolicy=closed`; nothing writable but `/efi` and its reason's directory -- `/dev` read-only (`BindReadOnlyPaths=/dev` -- `ReadOnlyPaths=/dev` is undone by the API filesystems `ProtectKernelTunables=` mounts), where udev's links are; no capability; the clock's discipline its to read and nothing to change it (`ClockAccess::Read`): it asks the time service itself, as the push arrives, whether the clock is set -- its first answer -- and believes a `synchronised` only where the kernel's flag agrees (decision 0078 as amended 2026-12-31, the guard against a service that lies), refusing the push where the clock is not set and, said with both answers at an alert's priority, where the two disagree -- however long after the boot, the day of the clock so believed; stopped by `SIGKILL` at once (`KillSignal=SIGKILL`), as PID 1 of its namespace it takes no `SIGTERM`; a day at most (`TimeoutStartSec=1d`); what it reads and writes counted (`IOAccounting=yes`), so that systemd says, as it stops, what it wrote and held at most -- the one account of a writer the reboot after it leaves (measurement 0240) |
| `/etc/systemd/system/atomos-update-report.socket`, `atomos-update-report@.service` | The machine's report, asked by the receiver, the socket `atomos-receive`'s alone: `atomos-update report` says the project, the machine, the version that runs, as its image says it, the root hash the kernel shows of the verified root, whether it is on trial or marked good, and the TPM's minimum where it was read. On a server of a site's cluster it says how its restart's admission and its look after a start stand, read from the two units' standings and held to the reasons the writer left: a standing older than the reason is unasked yet (`none` on every other machine). Then the publication the machine took last, as its velocity brake's ledger on the ESP records it -- its manifest's SHA-256, who signed it, its version and when, or `none` -- which the next manifest signed for it follows (the coordinator's R10-1). Last, a version written and not yet run and its deadline, read from the reason the writer left, or `none` (M9.63). A oneshot, four connections at a time, a minute each; shown what the writer is shown, read-only, and writing nothing |
| `/etc/systemd/system/atomos-update-brake-clock.service` | The clocks and the ledger's anchor for the velocity brake (decision 0097), wanted and required by each slot's writer and started before each push it takes (`Requires=`, `After=`) -- a oneshot that does not stay active, ordered after the TPM's resource manager's device and `tpm2.target`. First, never failing: the boot's identifier, as systemd's `%b` says it, as `ProcSubset=pid` hides `/proc/sys` from a unit, and `tpm2_readclock`'s answer, into `/run/atomos-brake/sensed` (`RuntimeDirectory=`, kept), written beside and renamed -- a TPM that does not answer leaves the boot alone; the clock's reader moves into `atomos-tpm` once it reads `TPM2_ReadClock`. Then `atomos-update brake anchor`: the ledger's anchor, the NV counter `0x01a70003`, and the record of the count it was begun at beside it, `0x01a70004`, each read through `atomos-tpm` and held to the Name atomos Setup defined it with (decision 0094, amended 2026-12-26) -- a record found unwritten under a counted counter written with the count, a begin cut off before it -- and, as the ledger asks, begun (counted once, the record written with that count over whatever it held) or raised to the count the last pass recorded, once the record is written, and read again; what it holds left in `/run/atomos-brake/anchor/reading` -- `counted <n>`, `begun <n>` or `undefined`, never counted -- written whole. An index missing, another program's at atomos's handle, or a TPM that refuses fails the unit, the cause said and the mark `failed` left in its place, and with it the writer's start; nothing is defined, reset or taken away, and nothing waited out: the next pass's start asks again. Shown the writer read-only (`BindReadOnlyPaths=-/run/atomos-brake`), which reaches no TPM itself. Root's, no capability, no network, the TPM's resource manager its one device as the minimum's units have it, three minutes at most: what the ledger wants of its anchor asks nothing of the clocks |
| `/etc/systemd/system/atomos-update-brake-keep.service`, `atomos-update-brake-keep.timer`, `timers.target.wants/atomos-update-brake-keep.timer` | Keeps the velocity brake's ledger for the project's `retention.security_evidence` (decisions 0097, 0160): `atomos-update brake keep <days>`, every hour (`OnCalendar=hourly`, five minutes spread, not `Persistent=`: an hour missed comes back within the hour, and no stamp is touched on the pool, REQ-STORAGE-354), wanting the brake's clock and after it. Closes the open tile once its first entry is a tenth of the period old by authenticated time, carries forward what still counts, and prunes whole tiles at a checkpoint by index; nothing without authenticated time (exit 4, a warning; where nothing can set the clock, `unsettable` on its command line, a warning and exit 0), a full ESP a fault said, never a deletion. Root's, `/efi` its one writable path, the clock unit's directory shown read-only (`BindReadOnlyPaths=-/run/atomos-brake`) and no minimum's -- it keeps the ledger by its clocks alone -- the time service's socket in its own `/run` and every tree beyond where another daemon may listen hidden, the clock's discipline to read for the kernel's flag and nothing to change it (`ClockAccess::Read`), ten minutes at most |
| `/etc/udev/rules.d/70-atomos-slots.rules` | Links each slot's partitions of the disk the verified root reads by where they lie, as `atomos-update slot-of` names them: `/dev/disk/atomos/a`, `a-verity`, `b`, `b-verity` |
| `/etc/systemd/system/atomos-update-fallback.timer` | `atomos-update-fallback.service` fifteen minutes after the vault is open (`OnActiveSec=15min`, `After=atomos-keyring.service`), at once on a machine without one; no default dependencies, so that the boot is not held back for it, and wanted by `multi-user.target` |
| `/etc/systemd/system/atomos-update-restart.service` | Waits for the moment the machine starts again where the updater left a reason to in `/run/atomos-update-restart` (`ConditionDirectoryNotEmpty=`, M9.63): the `OnSuccess=` of each writer, a oneshot that runs `atomos-update restart`, which decides when, never whether -- at once for a version on trial, and for a version written at the moment a person in front of the machine (`restart session` in `/etc/atomos/update`: a session of the class `user` at a seat, not remote) and logind's block inhibitors on shutdown allow, warning a person 15 minutes ahead, at once where nobody is in front of it, until the deadline the writer left with its reason where the version has one -- and ends in success then alone; its `OnSuccess=` starts `atomos-update-reboot.service`, on a server of a site's cluster `atomos-update-admission.service` first: the moment is waited for before the cluster's turn is taken, whose lease of half an hour the wait would outlast. Every other end is a failure that starts nothing, after which systemd starts it again (`Restart=on-failure`, `RestartSec=1min` growing in four steps to `RestartMaxDelaySec=16min`, never given up: `StartLimitIntervalSec=0`). As `atomos-restart`, never root: local sockets alone (`RestrictAddressFamilies=AF_UNIX`) in a network namespace of its own, no capability, writing nothing, the machine's `/run` as the networks check sees it -- the reasons readable by all, and the system bus, on which it reads logind's sessions, `BlockInhibited` and their signals and asks logind and systemd's manager for nothing; the first of a PID namespace of its own (`PrivatePIDs=yes`), stopped by `SIGKILL` at once (`KillSignal=SIGKILL`) -- a stop is a failure, and starts nothing. Under its own `AppArmor` profile, enforced (roadmap M4.9; the coordinator's ruling of 2027-01-01): `AppArmorProfile=atomos-update-restart`, loaded before it by `atomos-apparmor-profiles.service`, which its own start pulls in once, just before its first run (`Wants=`, `After=`; no boot runs the parser for it), and `ReadOnlyPaths=` the reasons, `/etc/atomos/update` and its own `memory.peak` -- all it reads beside the bus, and all its profile grants. On every machine with administrators |
| `/etc/systemd/system/atomos-update-reboot.service` | Starts the machine again where the updater left a reason to in `/run/atomos-update-restart` (`ConditionDirectoryNotEmpty=`): the `OnSuccess=` of the restart's wait, `atomos-update-restart.service`, once its moment came (M9.63) -- on a server of a site's cluster, of the admission after it -- and wanted by `atomos-update-trial-restart.target`, which the fallback's reason reaches (below), a oneshot that runs no command at all -- systemd starts the machine again as it succeeds (`SuccessAction=reboot`). A condition of systemd's decides, as a unit skipped by its `ExecCondition=` would trigger its `OnSuccess=` and `SuccessAction=` all the same, and so start the machine again for a push refused ([measurement 0234](../measurements/0234-what-a-skipped-unit-triggers.md), systemd 257); one skipped by a condition of systemd's is never started (so systemd v263's `unit_notify` reads as well). A writer takes away every reason in the directory as it first changes the free slot, and no sooner, so that a push refused leaves a version written before and its restart alone; the fallback takes away its own first; each decides nothing and fails where it cannot (decision 0067, amended 2026-12-29): a reason a run cut short left starts the machine again for no later run's success, a refusal's among them. The writers and the fallback do not overlap in the one window that could lose a reason this way -- a writer waits for `boot-complete.target`, and the fallback leaves a reason only on a boot that did not complete -- and where one were taken away between a writer's end and the reboot's start, the version written starts at the machine's next start: a restart lost, never one made. On every machine with administrators |
| `/etc/systemd/system/atomos-update-admission.service` | On a server of a site's cluster alone (roadmap M5.244, [decision 0148](../decisions/0148-k3s-the-cluster-of-a-site.md), amended 2026-12-26): each writer's `OnSuccess=` in the reboot's place, and wanted by `atomos-update-trial-restart.target` in its place too -- the trial's start again into the version before takes no second voter either -- on the same condition (`ConditionDirectoryNotEmpty=/run/atomos-update-restart`), ordered after nothing of the cluster's: a boot that hangs is started out of through it, which a rejoin waiting for that boot would hold for ever, so each writer waits for a rejoin still running instead (`After=atomos-update-rejoin.service`), and the rejoin never gives back a turn a push's admission took. `atomos-update admission` restarts the machine only while the other voters of the cluster's etcd keep the quorum without it: where the reason is `risked` -- the administrator's `--risk-quorum` -- at once, the turn taken where it is free; else it takes the cluster's one turn (`/atomos/voters/turn`, put by etcd's transaction only where absent, under a lease of half an hour) and asks its own member, four minutes at most, how many of the other voters it reaches; where its own etcd takes no connection at every look of that time, its voter is down and it is admitted -- a look that found it answering is no voter down. Admitted, it succeeds and its `OnSuccess=atomos-update-reboot.service` starts the machine again; else it gives the turn back and fails, the version staying written for the next push, the counts and what to do in the journal and in its standing, `/run/atomos-update-admission/standing`, which the report reads. The account `atomos-quorum`, one of atomos's own with no password, home or shell (a user of the moment may not keep its runtime directory past its run, §12b), the loopback alone (`IPAddressDeny=any`, `IPAddressAllow=127.0.0.0/8`, Unix and IPv4 sockets), k3s's client of etcd handed by systemd as its credentials -- `atomos.etcd-server-ca.crt`, `atomos.etcd-client.crt`, `atomos.etcd-client.key`, each loaded by PID 1 from k3s's file by its path (`LoadCredential=atomos.etcd-client.key:/var/lib/rancher/k3s/server/tls/etcd/client.key`; `server-ca.crt` and `client.crt` beside it), never by a name alone, which systemd would look up first in what the machine was handed at its start ([decision 0337](../decisions/0337-what-a-machine-takes-from-outside-its-image.md)); beside each its default (`SetCredential=<name>:not given: its source gave nothing at this start`, the one default every optional credential has), which systemd hands where k3s has not made the file, so that the unit starts rather than failing before its program (`243/CREDENTIALS`) -- `atomos-update` judges each file before any parser reads it, and where one holds that default says once, naming its unit and k3s's file, that it asks no etcd: a notice within one start of k3s (four minutes) since the machine started, an error past it -- the one new read, and nothing else of k3s's; the reasons' directory shown read-only; six minutes at most. Started at most five times within four minutes (`StartLimitBurst=5`, `StartLimitIntervalSec=240`), the bound a storm of reloads meets: at the limit systemd refuses the start and does nothing more, the reason kept, and the first start after it asks again -- never given up while the reason stands. Asked again while a refusal it left stands, it says no wait on the way and its end only where it changed: one line in the journal a change, read from the standing it left, never one an ask ([decision 0148](../decisions/0148-k3s-the-cluster-of-a-site.md), the ruling of 2026-12-29) |
| `/etc/systemd/system/atomos-update-renewal.service` | On a server of a site's cluster alone, at every start once k3s started (`After=k3s.service`; `multi-user.target.wants/`): `atomos-update renew` waits, four minutes at most, for its etcd to answer, and where this member holds the cluster's turn -- it restarted on it -- puts it again, compared on its own member ID, under a lease of half an hour granted then, so that the turn outlasts its trial and its rejoin however long the start took; a turn another holds it leaves. It says what it came to in the journal alone, and always succeeds: a failed unit would fail the boot's check and start the machine out of its trial. Confined as the admission is, keeping nothing past its run and shown no socket of `/run`'s |
| `/etc/systemd/system/atomos-update-rejoin.service` | On a server of a site's cluster alone, at every start, after `k3s.service`, the renewal, and once the boot is marked good (`Requires=basic.target boot-complete.target`, `After=basic.target k3s.service atomos-update-renewal.service boot-complete.target systemd-bless-boot.service`; `multi-user.target.wants/`) -- a version on trial may still be started out of, and holds the turn until then; a boot that does not complete gives nothing back, its start out of the trial admitted with the turn it holds. A boot whose check of the minimum left no pass -- failed, or counted done before its verdict (roadmap M9.101) -- does not complete either, on trial or not: `boot-complete.target`'s assertion fails its start, and the rejoin, which requires it, does not run, the turn held until its lease of half an hour lapses or the next start's rejoin gives it back. No default dependencies (`DefaultDependencies=no`, its shutdown's two kept): `multi-user.target`, which wants it, would be ordered after it and so after `boot-complete.target`, a cycle with `systemd-boot-check-no-failures.service` on every counted start, which systemd would break by dropping the check or the rejoin: `atomos-update rejoin` gives the cluster's turn back where this member holds it, once its etcd answers and the other voters keep the quorum without it, four minutes at most, and says `whole` or why not in `/run/atomos-update-rejoin/standing`, which the report reads and `atomos publish` waits on before it goes on. Confined as the admission is, shown no socket of `/run`'s; it always succeeds, a quorum not whole being no fault of this machine's |
| `/etc/systemd/system/atomos-update-fallback.service` | Decides whether the machine starts again: `atomos-update trial`, confined -- the firmware's variable `LoaderBootCountPath` read through the read-only `/sys`, the ESP through the read-only `/efi` -- where the boot is counted, its file not renamed since, and a version's system entry on the ESP keeps a try -- a version on trial whose boot did not complete -- leaves its reason, `/run/atomos-update-restart/trial`, written whole as its last act -- everything it says said before, and, where the check of the minimum's pass is there all the same, that systemd counted that check done before its verdict (roadmap M9.101: the start the early done struck, said by its name) -- and the reason itself starts the machine again, a try of it counted off: it reaches `atomos-update-trial-restart.target` (below), which wants the reboot -- on a server of a site's cluster that takes pushed versions, `atomos-update-admission.service` instead, so that the restart waits until the other voters keep the quorum without it, and a version on trial whose restart is held keeps running, said (roadmap M5.244). Where no version keeps one, it says so at the highest priority, the unit fails, and the machine stays. Active once it ran (`RemainAfterExit=yes`), and starting nothing by its own success (roadmap M9.103): systemd 257 may count `atomos-update trial` as done while it still runs (roadmap M24.79, amended 2026-12-28), and a oneshot that did not stay active was then stopped and the trial killed before its reason, the fallback lost; a later check's failure finds it active after a run that ended well, its first verdict standing -- a run that failed leaves it failed, and the next failed check runs it again. Root's in a PID namespace of its own, no network, no device, no capability, its runtime directory the one path it writes. Ordered after `sysinit.target` and `basic.target` without requiring either (`DefaultDependencies=no`, `Conflicts=` and `Before=shutdown.target`): a check that fails before `sysinit.target` is reached -- `nftables.service`, which the target wants -- starts it while the target's start is queued, and a requirement would add the target's wants to that start again, the failed check started anew until its start limit; its first verdict stands, its one start its only one |
| `/etc/systemd/system/atomos-update-trial-restart.target`, `atomos-update-trial-restart.path`, `paths.target.wants/atomos-update-trial-restart.path`, `atomos-update-trial-restart.target.wants/atomos-update-reboot.service` (on a server of a cluster that takes pushed versions, `atomos-update-admission.service`) | What the trial's reason starts (roadmap M9.103), written by the unit module's `marked` as the time module's `atomos-time-synchronised.target` is: a path unit, enabled for `paths.target`, reaches the target once `/run/atomos-update-restart/trial` is there (`PathExists=`), and the target wants the reboot. A target stays active once reached, so the path unit, which looks at the file again only as what it started becomes inactive, starts it once, and a reboot under way starts nothing more (a path unit whose own stop is pending starts nothing). A reload starts the target again as it re-reads the path unit, which starts its wants anew where they are inactive (seven of ten reloads in [measurement 0415](../measurements/0415-a-raise-the-clock-starts-later.md)): on a server of a cluster, an admission that refused -- failed, so inactive -- is asked again at each reload while the reason stands, and never otherwise; one admitted has started the machine again. The successor started by the result, never by the fallback's state |
| `/etc/systemd/system/<check>.d/10-atomos-boot-check.conf` | Written by the [unit module](systemd-unit.md)'s `boot_check` for each check, by the module that makes it: here, `OnFailure=atomos-update-check-failed.target` in it, so that a check failed on a version on trial starts it again at once (decision 0078) |
| `/etc/systemd/system/atomos-update-check-failed.target`, `atomos-update-check-failed.target.wants/atomos-update-fallback.service` | What a check of the boot's assessment that fails for good reaches (its `OnFailure=`, and the vault's gate's), written by the unit module's `reached`: a target that wants the fallback alone (`WantedBy=` in the fallback's unit) and is ordered after nothing: a target's default dependencies order it after what it wants only where that keeps its own, which the fallback, of `DefaultDependencies=no`, does not, and nothing waits for the target. No unit names the fallback in its `OnFailure=`, so that systemd 257 never weighs which of several failed checks started it: it said `multiple trigger source candidates for exit status propagation` at every start of the fallback -- its timer's too -- once two checks had failed ([measurement 0573](../measurements/0573-several-checks-start-the-fallback-through-a-target.md)). Each start of the target starts the fallback where it is not active: a run that ended well stands, and a run that failed is run again by the next check that fails, as a check's own `OnFailure=` had it. The fallback is never told which check failed (`$MONITOR_UNIT`), which it never read |
| `/usr/lib/atomos/on-trial.conf` | `FailureAction=reboot`: what `atomos-trial-generator` lays over each unit that would halt the machine where it fails, on a boot that is counted |
| `/usr/lib/atomos/rescued-on-trial.conf` | `SuccessAction=reboot`, `FailureAction=reboot` and `RuntimeMaxSec=15min`: what `atomos-trial-generator` lays over `emergency.service` and `rescue.service` on a boot that is counted |
| `/etc/systemd/system-generators/atomos-trial-generator` | A link to `/usr/lib/atomos/atomos-trial-generator`, which the build writes: the generator systemd runs at every start and reload before it loads a unit. On a counted boot (`LoaderBootCountPath`) -- atomos Setup's never is, as its entry counts nothing (roadmap M8.32) -- whose file `systemd-bless-boot` has not renamed since -- a reload after the boot was marked lays nothing -- and where a version on the ESP has a try left (`atomos_boot_disk::esp::trial::Trial::of`, the one reader of the boot's state on trial PID 1, `atomos-update trial` and `atomos-update marked-good` read it by too; a counted boot whose state is not known taken, said, to have a try left where the ESP does not read, and to be on trial where a version keeps a try where the file counted in is none the reader takes), it lays the two files above as `99-atomos-on-trial.conf` in `/run/systemd/generator`, over each service under `/etc/systemd/system` whose last `FailureAction=` halts or powers off -- its unit file there, or a package's unit file with atomos's drop-ins for it there, read in systemd's order, so that decision 0065's PCR barrier is one -- and over emergency and rescue mode; on any other boot nothing. It says which units in the kernel's log ([atomos-init](../boot/atomos-init.md#what-pid-1-does)) |
| `/etc/systemd/system/atomos-update-hardware.service` | The machine's hardware as its kernel and its processor say it ([decision 0099](../decisions/0099-hardware-requirements-per-image.md)), at every start of every machine with administrators: `atomos-update hardware` removes the last record, reads the memory blocks online, the processors online, the processor's capabilities by CPUID, whether `kvm` is registered, the IOMMU groups, the TPM's version, Secure Boot's state from the firmware's `SecureBoot` and `SetupMode` variables, the disks fixed in the machine and the wired ports, and writes them into `/run/atomos-update-hardware/inventory`, which stays (`RuntimeDirectoryPreserve=yes`) for the writer, which reads no hardware itself. It holds the reading to no version's minimum -- the writer holds each update to its own (decision 0099, amended 2026-12-23): hardware it could not read, a record it could not write, or Secure Boot off or in setup mode fails it, said at the highest priority, and no update is refused for Secure Boot's state. Root's in a PID namespace of its own, no capability, no socket at all (`RestrictAddressFamilies=none`, `IPAddressDeny=any`), its own processes alone of `/proc` (`ProcSubset=pid`, as the baseline has it) -- the kernel's command line, which says whether a `Vulnerable` line of the processor's flaws is the kernel's own `mitigations=off`, handed to it by systemd, read from `/proc/cmdline` as it starts the unit (`LoadCredential=kernel-command-line:/proc/cmdline`; where it is not there, such a line is unread) -- and the machine's network namespace, whose interfaces it lists and never opens; a oneshot each writer wants and follows, never held back by the start limit (`StartLimitIntervalSec=0`), since every push and every claim of it starts it again |
| `/etc/systemd/system/atomos-update-networks.service` | The version's own networks at every start (REQ-UPDATE-247; the archreview-r78 addendum, the coordinator's ruling Q1 (a) of 2026-12-28): `atomos-update networks held <network>:<uuid>,...` for each administration and update network the build binds to a card -- never a `PPPoE` session or a `WireGuard` network -- each with its profile's uuid as the build wrote its keyfile. It listens for NetworkManager's `StateChanged` of every device and its `DeviceAdded` first, then asks `Settings.GetConnectionByUuid` -- the profile loaded -- and `GetDeviceByIpIface` -- the device of the network's interface -- and the device's `DeviceType` and `StateReason`, and waits on those signals alone, no sleep and no retry, until each network is brought up or failed for a reason of the configuration's (`NMDeviceStateReason` `CONFIG_FAILED` 4, `SUPPLICANT_CONFIG_FAILED` 9, `PPP_START_FAILED` 12, `DHCP_START_FAILED` 15, `DEPENDENCY_FAILED` 50, `IP_METHOD_UNSUPPORTED` 65, `SRIOV_CONFIGURATION_FAILED` 66, `DEVICE_HANDLER_FAILED` 68), or 20 s after its start (`atomos_update::networks::PATIENCE`): above NetworkManager's own wait for a card's link at its start, six seconds (`carrier-wait-timeout`), and the 1.6 to 2.0 s a virtual card took from NetworkManager's start to activated (measured 2026-12-28 in two QEMU runs of `clocked::networks::a_version_on_trial_whose_update_network_s_cable_is_out_is_marked_good`). What the bound ends is judged by the state NetworkManager says then (§5d rule 45): still activating -- a DHCP server that has not answered -- no link, a WLAN with no access point of it, or a failure of the world's (`IP_CONFIG_UNAVAILABLE`) is no fault, said; no device of the interface is the hardware's (decision 0086), said at critical; a profile not loaded, a failure for the configuration's reason, a wired card with its link NetworkManager never brought up, or one it leaves alone fails the check, said at error. Its own account, `atomos-networks` -- Debian's system bus closes the connection of a user of the moment as it opens, seen at every start in QEMU on 2026-12-28 -- no capability, local sockets alone (the system bus), nothing to write; after `basic.target`, `dbus.service` and `NetworkManager.service`, never after `network-online.target` (REQ-UPDATE-242); no default dependencies, so that `multi-user.target`, which wants it, waits not for it, and `boot-complete.target` alone waits for its verdict, its first one, never restarted -- a run of up to 20 s restarted five seconds apart would never meet the checks' start limit, and the version would wait on trial for good (seen in QEMU on 2026-12-28); stays active once it ran |
| `/etc/systemd/system/atomos-update-floor.service` | The minimum version (decision 0078), before `boot-complete.target` and after the TPM's device (`Wants=`, `After=tpm2.target dev-tpmrm0.device`) by its check's drop-in, below. `atomos-update floor check settable` -- `unsettable` where nothing the machine reaches can set its clock -- one command and one process from its first read to its verdict (roadmap M9.102), first takes away the pass an earlier run left (`held`, below), then reads, through `atomos-tpm`, the counter `0x01a70001` and the record of the last version marked good `0x01a70002`, each held to the Name atomos Setup defined it with -- the record's binding its write policy, PCR 7 by value (decision 0094, amended 2026-12-26) -- once, in sessions whose HMAC binds that Name, and leaves what it read in `/run/atomos-update-floor`: the count, and the record, or the mark of a record not defined (`proven-absent`), never written (`proven-unwritten`) or of its shape under another policy (`proven-unbound`), which it says and leaves as it is; a refusal of either -- an index missing, another program's at atomos's handle, a TPM that does not answer or is busy -- is marked apart (`failed`, `proven-failed`) and said. It defines, counts and writes nothing in the TPM: Setup defined both and counted the counter. Then it names the cause, or checks that the version that runs -- as the image's own `/usr/lib/os-release` says it, signed in its UKI's `.osrel` -- is of the counter's day or later; a minimum after tomorrow by a clock its keeper set is said and passed, the version held to the last marked good in its place, as the TPM records it -- with no record, none written or written as none, closed but for a version whose own signed moment is of the last 30 days by the clock its keeper set, passed with a warning that names the lost record (decision 0094) -- and a version below the minimum with no clock its keeper set fails, said at the highest priority. The clock decides that last verdict alone -- a version of an earlier day than the minimum -- so only there does the check wait for it, in its own process and sandbox, by the time service's one wait: the time service asked over its interface by its one client whether the clock is synchronised -- a second of error at most, as it judges -- two minutes at most, once where `unsettable`; its first answer waited for 10 s at least, and a service not reached or not answering within that an error of its own, the clock taken as not set (amended 2026-12-30, D-20261224-1329-4: the kernel asked beside the time service's record until then), and the clock set where the service says `synchronised` and the kernel's flag, read once as the answer comes, agrees (amended 2026-12-31, the coordinator's ruling on clockjudge: the kernel's flag the guard against a service that lies; where the two disagree the version is held closed, both answers said at an alert's priority). A version of the minimum's day or later -- every update, which is newer than the version marked good the minimum was raised to -- is held at once, so that `boot-complete.target` and `multi-user.target`, which `systemd-boot-check-no-failures` waits for, wait for no clock, and a version on trial is marked good offline as fast as online (decision 0078, as amended 2026-12-26: before, every start waited up to two minutes, and three starts shorter than that spent a version's three tries). Root's in a PID namespace of its own, no capability, no network, the TPM's resource manager its one device (`DeviceAllow=/dev/tpmrm0 rw`, opened as a member of `tss`, the group `tpm-udev` gives it), local sockets alone and of `/run` the time service's socket, every tree beyond it where another daemon may listen hidden, the clock's discipline to read and nothing to change it (`ClockAccess::Read`), five minutes at most (`TimeoutStartSec=300s`, `FLOOR_TIMEOUT`); stays active once it ran. On a passing verdict alone it leaves its pass, `/run/atomos-update-floor/held` (the version that runs, whole), which `boot-complete.target` asserts (`AssertPathExists=`, below; roadmap M9.101): systemd 257 may count the check as done while it still runs, and the version is marked good on the check's own pass, never on its unit's state -- a pass missing fails the target's start, `systemd-bless-boot` marks nothing, and the trial's deadline decides. And it says its act done itself (the unit module's kind `Act`, roadmap M24.107): `Type=notify`, `NotifyAccess=main`, the program's `READY=1` told last, after its pass and the line of what it held, and heard -- `sd_notify_barrier(3)`'s barrier, half a minute at most, a word unheard said and the check failed -- so that a start systemd counts done before that word fails (`Result=protocol`): the target is not reached and the fallback starts, a try counted off. For it, the notify socket alone of root's sockets (`AF_UNIX`, its network namespace its own), behind a `/run` of its own (`TemporaryFileSystem=/run`) that shows it the notify socket and, where something can set the clock, the time service's directory, `/run/atomos-time`, whose marker the wait for the clock wakes by too -- the unit ordered after `atomos-time.service`, which makes it as it starts, and left out only where that unit never started, the wait then woken by the clock set alone -- in a user namespace of its own (`PrivateUsers=yes`; decision 0327) |
| `/etc/systemd/system/atomos-update-raise.service` | Raises the minimum to the day of the version that runs where `atomos-update marked-good` -- confined, reading the boot's assessment as the Boot Loader Interface leaves it and `systemd-bless-boot status` reads it, by the one reader of the boot's state on trial (`atomos_boot_disk::esp::trial::Trial::of`): `LoaderBootCountPath`, and the file it names under the name it was counted in, without its count, or with no try left -- says it is marked good on this boot (`good`) or before it (`clean`) -- the unit failed, said at an alert's priority, where it cannot say -- and the clock is set: `atomos-update floor clocked settable`, its second condition, inside the sandbox, the time service followed five minutes at most, at once where it says nothing the machine reaches can set the clock, and asked once -- `floor clocked unsettable` -- where the build found nothing can, the pass skipped and why said at every pass, the unit failed at an alert's priority where the service would not say. After every pass, however it ended -- skipped among them, which systemd follows with `ExecStopPost=` too -- `atomos-update floor outstanding settable` says, a warning, what a clock not set leaves outstanding: where the version that runs is marked good and the minimum the TPM holds is of an earlier day, "*version* is marked good, and this machine's TPM still holds a minimum version of *day*, not yet raised to *day*: the clock is not synchronised by a source that proved who it is (`atomos-time status` says why), and the minimum is raised as soon as it is". Where nothing the machine reaches can set its clock it is `floor outstanding unsettable`, which promises no raise that cannot come and names the remedy: "... not raised to *day*: nothing this machine reaches can set its clock, as its configuration has it -- no time server it has a way to, and no hypervisor's clock -- and only a set clock raises the minimum; a time server the configuration gives it a way to (`time.servers`) raises it at the first start of the image built with it" (the coordinator's ruling of 2026-12-26). Each judged from that state alone, so it is said for as long as it holds and never with the clock set, on trial, or once the minimum is raised, and it fails nothing. Active once it ran (`RemainAfterExit=yes`), a pass its condition skipped inactive. Wanted by `multi-user.target` and by the time module's `atomos-time-synchronised.target`, which its waiter's success reaches once the time service says the clock synchronised over its interface: a clock that comes after the wait starts the raise again in the same start, once, and the minimum is raised then -- no polling, and no process gains a privilege for it. A target started again -- its waiter started again by hand, or a reload, which under the path unit started it again in seven of ten reloads ([measurement 0415](../measurements/0415-a-raise-the-clock-starts-later.md)) -- starts nothing of a raise that ran, active. Amended 2026-12-30 (timeinterface, D-20261224-1329-4): until then the target was reached by the time service's mark of the clock synchronised, which a path unit watched, PID 1 watching the mark. Each of its two steps that write the TPM reads the boot's assessment itself first, by the same reader as the condition, and writes nothing where the version that runs is not marked good -- on trial or marked bad, said as an error, or where that cannot be said, said at an alert's priority -- the step failed (roadmap M9.100): systemd 257 may count the condition as passed while it still runs, and a counter raised for a version on trial would hold the version before out for good. First `atomos-update floor record` writes the day of the version marked good into the record `0x01a70002`, where it is later than the record, through `atomos-tpm` under its write policy, PCR 7 of this start, and reads it back -- a record of its shape under another policy, atomos's own after a Secure Boot state changed among them, said and left as it is, never taken away (decision 0094, amended 2026-12-26). Then `atomos-update floor raise` counts the counter, read before each count, up to the day of the version that runs as its image says it -- a count whose answer was lost read, never counted again -- and leaves the count it ended at and the record read again, itself; `atomos-update floor held` after it holds the version that runs to what `floor raise` left, said, reading no TPM again and touching no pass of the check's; a refusal, or a TPM busy with its rate of NV writes, ends the pass, said, and the next start counts on. A minimum after tomorrow fails it, said at the highest priority; the version is recorded all the same. Needs the unit above and follows it, and never starts it (`Requisite=`): at the boot it waits for that read and fails where it fails, as `Requires=` would, and the clock's later start fails at once where the read failed rather than run it again -- its verdict stands, its fallback started once ([measurement 0415](../measurements/0415-a-raise-the-clock-starts-later.md)); confined as it is, twenty minutes at most |
| `/etc/systemd/system/sockets.target.wants/atomos-update-push-a.socket`, `-b`, `atomos-update-report.socket`, `multi-user.target.wants/atomos-update-fallback.timer` | The sockets and the fallback's timer enabled |
| `/etc/systemd/system/multi-user.target.wants/atomos-update-floor.service`, `atomos-update-raise.service`, `atomos-time-synchronised.target.wants/atomos-update-raise.service`, `boot-complete.target.requires/atomos-update-floor.service`, `atomos-update-floor.service.d/10-atomos-boot-check.conf`, `boot-complete.target.d/atomos-update-floor.service.conf` | The minimum's units on every start -- the raise again as the clock is synchronised, where its wait ran out first -- the first a check of the boot's assessment, made one by `boot_check`: ordered after the TPM's target and device in its drop-in, judged on its first start -- a version below the minimum stays below it -- and falling back as it fails; the target asserting the check's own pass (`AssertPathExists=/run/atomos-update-floor/held`, the check's `BootCheck::passed`) |

The writer and the reporter wait for the minimum's units, and the writer
for the hardware's; both are shown `/run/atomos-update-floor`, and the
writer `/run/atomos-update-hardware`, read-only (`BindReadOnlyPaths=`) --
the root hash the system was verified against each reads from `/sys`, the
identifier the kernel shows of the verified root's device
([atomos-init](../boot/atomos-init.md)) -- and
neither reaches a TPM itself; the minimum's units keep the last version marked good
in the TPM beside the counter (decision 0094) -- not in `/var`, which is
memory -- and it holds a version at every start, and in the minimum's place while the minimum is ahead of the clock; with no record there -- none at its handle, none written, or written as none -- and the minimum ahead, a version passes only where its own signed moment is at most 30 days old, said as a warning that names the lost record, and records itself once it is marked good where the record's index is there, never written; one taken away stays missing, said, as only atomos Setup lays it: so whoever removes the record gains starts of signed versions of the last 30 days, nothing older and nothing unsigned (decision 0094, amended 2026-12-23 and 2026-12-27). The services carry the unit module's baseline besides, word for word: the
kernel's settings, modules, logs, control groups, clock and host name
protected, a `/tmp` and a `/dev/shm` of their own, a process table with
nothing else in it, no namespaces, no real-time scheduling, no set-user-ID
files, no writable and executable memory, native system calls of
`@system-service` alone, a mask of `0077`, `DevicePolicy=closed`.

The writer trusts nothing the connection hands it. The manifest is taken
whole, at most 65,535 bytes with its signatures, the one form's bound; its
signatures -- at most 8, counted by their `signature ` lines before any is
read, the form's other bound -- are split off at the first line that begins
`signature ` and checked over the raw bytes of its lines before any line is
read -- the reader of the lines takes only what a
signature of an administrator the image lists held over -- and all before
anything is written; a
manifest past its day, one signed to last later than thirty days after
tomorrow (CONTRIBUTING §12), a version built after tomorrow, a part larger than
what holds it, a part that is not the manifest's as it is written, a UKI
whose command line names another root hash, whose signed `.osrel` says
another version than the manifest, or carries another digest of what its
image declares -- administrators, recovery key, brake limits -- than the
manifest declares, or none -- each is refused, the last three before the
UKI is put in place, the slot cleared (decisions 0078 and 0097). The running
slot's partitions are neither allowed nor opened, and dm-verity holds them,
so that an exclusive open of them is refused besides. What is written into
the slot is written and read back past the page cache (`O_DIRECT`, as the
installer writes a device), synced, and none of it stays in the cache, so
that an update does not push a small machine's services out of memory
([measurement 0371](../measurements/0371-the-update-s-slot-in-the-page-cache.md));
the UKI, a file on the ESP, is settled as it is written and forgotten as
it is read back, a few mebibytes at a time ([measurement
0240](../measurements/0240-the-memory-each-built-part-holds.md)). A connection that ends before a part
is whole, or says nothing for two minutes, is the way failing, not the version: nothing starts the slot, and
the administrator's command, run again, pushes the version again. Where
the connection ended while the system was written, more of it come than
the pass took up and not all of it, what came of it stays in the slot,
synced, the verity partition cleared, and the ESP notes it (`EFI/ATOMOS/update-prefix`: the
slot, the system's size and SHA-256, and how many bytes are written and
their SHA-256). The next push of the same system into the same slot reads
those bytes back from the disk, holds them to the note, and asks for the
rest alone -- `atomos publish` says how much the machine holds and how
much is left -- and the whole is held to the manifest as always: a rest
that does not complete it, or of which not a byte comes, is refused and
never stitched, the slot cleared
and the next push writing the system whole. A note that does not read, or
a beginning the disk does not hold as noted, is said, and the system is
written from its start; every other failure clears the slot as before.

What the packages' scripts enable and this module does not want stays off
(Q-398): `systemd-boot-update.service`, which would put the package's
unsigned systemd-boot over the build's signed one.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `updates:slot` | L2 | `IMAGE_VERSION` in the image's own `/usr/lib/os-release`, which the build stamps and the UKI's signed `.osrel` carries, is the version of the UKI systemd-boot says it started (`LoaderEntrySelected`, read whole and cut in a pipe, as efivarfs refuses a seek, and compared in any case, as systemd-boot gives a counted file renamed in capitals in its own case), and `/run/systemd/volatile-root` points at the numbers of the system partition the verified root reads | The machine says which version it runs, and where. Broken by moving the link aside |
| `updates:blessed` | L3 | `systemd-bless-boot status` says `good` -- or `clean`, for a version nothing counted -- waiting up to two minutes for the boot to complete (under `timeout`, which the daemon waits out), and the version's system entry lies under its own name, uncounted, in `loader/entries/` on the ESP at `/efi`. Where it does not hold it says what it found: no `IMAGE_VERSION`, a boot still counted with the units that failed, a boot marked bad, the program failing, or what `loader/entries/` holds instead | The version booted stays. Broken by renaming its system entry as one with no tries left |
| `updates:unheld` | L2 | `atomos-update held-back`, the one judgement the writer refuses and waits by, exits 0: no `LoaderEntryOneShot` nor `LoaderEntryDefault` among the firmware's variables but one empty or taking every version's system entry and no Setup entry, no `default` in `loader/loader.conf` but such a one (`atomos_image::entries::unpinned`: atomos's own `atomos_*[0-9]z.conf`; `*` and `atomos_*` take Setup's too, so they pin), no version's system entry out of tries, no line in `EFI/ATOMOS/update-refused` (read no further than the sixteen lines the writer keeps), `LoaderEntrySelected` naming the version that runs or no version, the version that runs not below its floor, and not older than a version marked good on the ESP; each state it found said in the journal, exit 4. The version that runs built from inputs older than a release's days is said too, and fails no claim: the publication that cures it is never refused | Nothing holds the machine back from its updates, as the machine judges it itself at every start: a pin left from long ago, a refused line naming a version to come, an older version chosen at the menu would keep versions from being written, or started. Claimed where an administrator signs the machine's versions. Broken by a `loader.conf` saying `default @saved` |
| `updates:writer` | L2 | `systemctl show` of slot A's writer: a network namespace of its own, local sockets alone (`RestrictAddressFamilies=AF_UNIX`), `DevicePolicy=closed`, its slot's two partitions allowed, nothing else -- where it differs, the lines that do said | The process with the disk reaches no network and no other device. Broken by a drop-in giving it the machine's network back |
| `updates:writer_unreached` | L2 | An instance of the writer started with its commands replaced by a shell in its sandbox, which passes where its whole file system (`/proc` and `/sys` aside) holds no socket but the time service's -- each path asked whether it is a socket, one shown alone as it is bound over a file and a link as its target, but `/dev/stdin`, `/dev/stdout` and `/dev/stderr`, the asking shell's own streams, which no path connects to -- and `systemctl` reaches no manager. The start waits for the minimum's units and the velocity brake's clock: so the writer's four claims come after `updates:units` and the minimum's claims, and each waits for its start as long as the brake's clock may take and a minute more, four minutes: an instance not started by then stopped, said, and its drop-in taken away all the same | Root in the writer cannot start, stop or change a unit, nor reboot the machine but by the unit's own command: asked of what reaches, not of what is configured. Broken by a drop-in giving the template `/run` back |
| `updates:writer_alone` | L2 | The same, the shell asking whether it is PID 1 and a signal to every process it may signal (`kill -s 0 -- -1`) reaches none | Root in the writer signals neither PID 1 -- which isolates `rescue.target` and reboots on signals -- nor another root process. Broken by a drop-in taking `PrivatePIDs=` back |
| `updates:writer_dev_read_only` | L2 | The same, the shell asking whether `/dev` and `/dev/disk` are writable, the first that is said on the console | Root in the writer replaces no link of udev's -- the slots' among them -- where other services find their devices. Broken by a drop-in taking `BindReadOnlyPaths=` back |
| `updates:writer_clock` | L2 | The same, the shell asking the time service whether the clock is set, once, over the interface's socket the writer asks it by (`atomos-time wait 0`, the service's first answer; the kernel by `atomos-update clock` until clockjudge, 2026-12-31): it is (0); where nothing can set the clock, it is not (3) -- never the service unreached (255). Where the clock is expected set, the time service is asked first, outside, over its interface (`atomos-time wait 0`; the kernel until clockjudge, 2026-12-31), and a clock not synchronised, or a service that would not say, fails the claim at once, said: the writer would hear the same, and its start waits behind the raise, whose condition waits five minutes for the clock (114 s of a round's 600 on a machine whose servers did not answer, 2026-12-26) | The writer reaches, in its sandbox, the time service it asks whether the clock is set, and judges nothing before; where nothing can set it, it hears no clock set, so every push is refused. Broken by a drop-in that takes its local sockets away again (`RestrictAddressFamilies=none`) -- a refusal of the unit's filter the breaker declares it provokes (seccomp, `errno`, `socket`) |
| `updates:by_stick_alone` | L2 | Wherever no receiver runs -- `updates.reachable_from: []`, no network derived, a class, no vault: neither the receiver -- the template each of its sockets starts --, nor a push socket, nor the report's, is loaded, and there is no account `atomos-receive` | Nothing listens for a push on a machine that must not be reachable. Broken by a push socket written under `/run/systemd/system` and the manager reloaded |
| `updates:floor` | L3 | The TPM's counter `0x01a70001`, read with `tpm2_nvread`, is the count of the day of `IMAGE_VERSION` -- days since 2026-01-01, a count of 1 that day -- read again until it is or the unit that raises it ended -- inactive again, or active, as it stays once it ran -- (or the unit that reads it failed), and once more after; never longer than the raising unit's own timeout, twenty minutes; where it does not hold, what it read of both indices, how the floor's unit ended and the cause it named, and what the raising unit did. Where nothing can set the machine's clock, it holds as well where the raising unit is loaded and never started its command this boot -- what systemd keeps through `systemctl reset-failed`, which the breaking run asks before each breaker -- and the counter is still what the reading unit read at boot (`/run/atomos-update-floor/count`), the TPM having refused it nothing (no `failed` beside it), and no more than the version's count; a failure says that reading first, and the raise's own last line | The version marked good is the minimum: no version of an earlier day is written again -- and where nothing can set the clock, none is raised, closed rather than open (decision 0078). `IMAGE_VERSION` is read from the image's own `/usr/lib/os-release`. Broken by an `os-release` bound over it that names a version of the day before the epoch, 2025-12-31 -- the count 0, which no minimum holds |
| `updates:recorded` | L3 | The record beside the counter of the last version marked good, `0x01a70002` (decision 0094), read and waited for as `updates:floor` reads the counter, is the same count -- or, where nothing can set the clock, as there, the raise never started, what was read at boot (`/run/atomos-update-floor/proven`), unrefused (no `proven-failed`), and no more than the version's count, or none as marked -- none at its handle (`proven-absent`), one never written (`proven-unwritten`), or one of its shape under another write policy (`proven-unbound`) | A version is held to the last one marked good, the counter ahead of the clock or not. Broken by the record written one day lower by the test's stand-in for atomos Setup (`atomos-test-setup nv lower`), under its write policy, PCR 7 of this start, and mended by what it held written back (`nv restore`); where no record is written yet, it is broken as `updates:floor` is, by an `os-release` of the day before the epoch bound over the image's |
| `updates:hardware` | L2 | `hardware-seen` ([testd](../boot/testd.md)): `atomos-update-hardware.service` started again -- a oneshot, which `systemctl start` waits for -- ends well, and its record in `/run/atomos-update-hardware/inventory` is, line for line, what the same reader reads of the machine outside the unit's confinement; where the unit fails or records nothing, its last lines | The writer has the record it holds the next version to, which is what the machine has: the unit's confinement hides nothing the reader needs. Broken by a drop-in hiding the TPMs from the unit, whose record then lacks TPM 2.0, which the same reader outside the unit finds: the record held to the machine bites on every machine |
| `updates:hardware_secure_boot` | L2 | The same | The firmware's Secure Boot is read, and its state held to. Broken by a drop-in hiding the firmware's variables, which the record then says absent |
| `updates:hardware_disks` | L2 | The same | The disks are read, and held to the minimum's. Broken by a drop-in hiding `/sys/block`, which the record then says has no disk |
| `updates:hardware_memory` | L2 | The same | The memory is read, and a reader that cannot read records nothing. Broken by a drop-in making `/sys/devices/system/memory` inaccessible |
| `updates:hardware_graphics` | L2 | The same, on a machine that draws a session on its screen -- a desktop, a kiosk on a graphical display | The graphics cards are read ([decision 0407](../decisions/0407-no-nvidia-graphics-in-atomos-1-0.md)), and held to the minimum's card other than NVIDIA's, or none in PCI at all. Broken by a drop-in hiding `/sys/bus/pci`, which the record then says has no card where the machine has one -- every machine the tests draw a session on, given QEMU's standard VGA |
| `updates:hardware_confined` | L2 | `systemctl show` of the unit: no capability bounding, `NoNewPrivileges=yes`, `ProcSubset=pid`, no socket of any family (an empty `RestrictAddressFamilies=`), a PID namespace of its own, `DevicePolicy=closed` -- where it differs, the lines that do said | The reader of the hardware sees its own processes alone of `/proc`, the processor's capabilities read by CPUID. Broken by a drop-in lifting `ProcSubset=` |
| `updates:checks_ordered` | L2 | `systemctl show` of `boot-complete.target`: every unit it requires is in its `After=` | A version is marked good only once each check of its boot's assessment is done. Broken by a drop-in making the target require systemd-journald, a unit of `DefaultDependencies=no` |
| `updates:checks_fall_back` | L2 | `systemctl show` of `atomos-update-check-failed.target`: `atomos-update-fallback.service` in its `Wants=`; and of every service `boot-complete.target` requires: `atomos-update-check-failed.target` in its `OnFailure=`, and `RestartMode=normal` | A version on trial whose check failed starts again at its first failure, whatever the unit's own `Restart=`. Broken by a drop-in making the target require systemd-journald, which starts no fallback |
| `updates:raise_proves_marked` | L2 | In a mount namespace of the claim's own, a boot on trial stood in for -- `LoaderBootCountPath` naming a counted image of the version that runs, and that image on the ESP, each on a `tmpfs`, the machine's own untouched -- `atomos-update floor record` and `floor raise` each end 1, saying what they did not write; the TPM (`/dev/null` bound over `/dev/tpmrm0`) and `/run/atomos-update-floor` (a `tmpfs` over it) kept from both, so that a step that went on writes nothing | Each step of the raise that writes the TPM reads the boot's assessment itself and refuses a version on trial however it was started, as systemd 257 may count its unit's condition as passed while it still runs (roadmap M9.100). Broken by the updater bound over by `/usr/bin/true`, a step that goes on whatever the assessment says |
| `updates:floor_passed` | L2 | `systemctl cat` of `boot-complete.target`: `AssertPathExists=/run/atomos-update-floor/held`; and the pass there, naming the version that runs, exactly where `atomos-update-floor.service` is active, and not there where it failed -- asked again until it holds, or the unit settled with no process left in its control group, or the unit's five minutes and half a minute more passed | A version is marked good on the check of the minimum's own pass, never on its unit's state, which systemd 257 may give while the check still runs (roadmap M9.101), and the check reads the TPM in its own process: a read that came late or never leaves no pass (roadmap M9.102). Broken by the pass taken away, as a check that never left it |
| `updates:trial_restarts_by_its_reason` | L2 | `atomos-update-fallback.service` has no `OnSuccess=` and `RemainAfterExit=yes`; `atomos-update-trial-restart.path` watches `PathExists=/run/atomos-update-restart/trial` and is active; `atomos-update-trial-restart.target` is not reached while that reason is not there, and wants the reboot or the admission | A version on trial whose boot did not complete starts again by the reason the trial left, never by the fallback's state, which systemd 257 may count as done before the reason (roadmap M9.103); and with no reason, nothing starts it. Broken by a drop-in that has the path unit watch `/run` too, the path unit started again: the target reached with no reason, the reboot and the admission skipped by their own condition; mended by the drop-in taken away and the target stopped |
| `updates:receiver` | L2 | `systemctl show` of an instance of the receiver: `User=atomos-receive`, no capability in its bounding or ambient set, `NoNewPrivileges=yes`, a network namespace of its own, Unix sockets alone, `DevicePolicy=closed` -- where it differs, the lines that do said | The process that reads what the network hands it holds no right but its key, and reaches nothing but the connection and the sockets it hands that on to. Broken by a drop-in giving it the machine's network back |
| `updates:receiver_powerless` | L2 | An instance of the receiver started as a oneshot with its commands replaced by a shell in its sandbox, which passes where `CapEff` in `/proc/self/status` is all noughts | The process that parses a stranger's handshake has no capability in effect, whatever its unit says. Broken by a drop-in that gives the template `CAP_NET_RAW`, bounding and ambient |
| `updates:receiver_unnetworked` | L2 | The same, the shell asking which interfaces `/proc/self/net/dev` lists: `lo` alone | The receiver reaches no network but the connection systemd handed it. Broken by a drop-in taking `PrivateNetwork=` back |
| `updates:receiver_unix_alone` | L2 | The same, the shell opening an IPv4 and an IPv6 datagram socket (bash's `/dev/udp`, whose connecting sends nothing to wait for), each refused as of a family not supported -- a refusal of the unit's filter the claim declares its probe provokes (seccomp, `errno`, `socket`), so that `hardening:nothing_refused` counts it for nothing while it is asked | The receiver opens no socket but a Unix one. Broken by a drop-in emptying `RestrictAddressFamilies=` |
| `updates:receiver_sees_its_sockets` | L2 | The same, the shell listing the sockets under `/run`: the push sockets and the report's, no other | Of `/run` the receiver reaches the sockets it hands a connection to alone -- no manager's, no journal's, no bus. Broken by a drop-in taking `TemporaryFileSystem=` back |
| `image:receiver_only_on_named_networks` | L2 | `ss -Hltn` on port 7443: the interfaces its listening sockets are bound to are exactly those of the networks `updates.reachable_from` names that are there (`/sys/class/net`), each once, and none listens on every interface -- a named network no profile brings up has no socket listening, as a socket is bound only while its interface is there; that one is missing where it should be is told by `networks:up`, `networks:pppoe_session` and `wireguard:up`, never here | The receiver is reached from the named networks alone, never from one a person joins (roadmap M9.61; project-core §4.6.1). Broken by the receiver on every interface by its own unit, on one network as on three: the other sockets moved to port 7444 by a drop-in each (`ListenStream=` emptied, then 7444) -- not stopped, since each interface's device upholds its socket and starts a stopped one again at once, masked or not -- and the first bound to no interface by a drop-in (`BindToDevice=` empty), alone on the port; beside a bound socket the kernel would refuse it the port. The mend takes every drop-in away and starts every socket again, the first first, whichever step failed, and holds that each is active |
| `updates:receive_reached` | L2 | `stat` of each push socket and of the report's: `atomos-receive:atomos-receive 600`; where one differs, which and what it is | What the receiver hands a connection to is its account's alone: no other process of the machine reaches the writer or the report. Broken by a drop-in binding the report's socket to root, the socket started again |
| `updates:units` | L2 | `systemctl show` of each of the updater's units, and of each unit one requires or wants: every one loaded; each name read as the shell reads it, as `systemctl show` quotes one with a backslash; and the time service asked over its interface, two minutes at most, whether the clock is set (`atomos-time wait 120`; the kernel until 2026-12-30), the clock the writer judges by -- not where nothing can set it | No unit of the updater's fails to start for a unit the image does not carry -- as one requiring `systemd-time-wait-sync`, which no atomos image carries, did. Broken by a drop-in on the report's socket requiring a unit there is none of |
| `updates:anchor_indices` | L2 | On a machine versions are pushed to: the velocity brake's clock unit, `atomos-update-brake-clock.service`, started again, ends well -- the ledger's anchor `0x01a70003` and the record of the count it was begun at `0x01a70004` read through `atomos-tpm`, each held to the Name atomos Setup defined it with | An index of atomos's is told by its Name, never by its handle alone: another program's at its handle is refused for what it is and left as it is (decision 0094, amended 2026-12-26). Broken by the test's stand-in for atomos Setup (`atomos-test-setup nv foreign`) taking the anchor away where it was never counted -- else the record beside it -- and defining another program's index at its handle, of atomos's attributes and size under a write policy no index of atomos's has, so of another Name; mended by atomos's defined there again as it held (`nv own`), which refuses unless the other program's index is there as it was set |
| `updates:quorum_uncredentialed` | L2 | On a server of a site's cluster that versions are pushed to: a unit of the claim's own, `atomos-asked-quorum-credentials.service`, made of the renewal's unit copied whole under `/run/systemd/system` -- its credentials and their defaults, its user, `atomos-quorum`, and its sandbox as the unit module wrote them -- with a drop-in of its own (`atomos-asked`) that replaces its command alone by `atomos-testd read-credentials "not given: its source gave nothing at this start" atomos.etcd-server-ca.crt atomos.etcd-client.crt atomos.etcd-client.key`, has its lines go to the journal, marked (`StandardOutput=journal`, `SyslogIdentifier=atomos-asked-quorum-credentials`) and has systemd forget the unit once its run ended, however it ended (`CollectMode=inactive-or-failed`); started alone (`--job-mode=ignore-dependencies`, as the renewal waits for k3s's start), its program opens each file of its credential directory, reads it to its end and says it read it by its name -- or, where it holds the default and nothing else, that it was handed its default, not its file; never what it holds -- names every declared credential not handed and every file not declared, and says last how many of the declared it read; its lines read from the journal after a cursor taken before the start, once the last is there, half a minute at most: the start ended 0 and the program said `read` of each of the three, in the order of their names, and `3 of 3 declared credentials read`, nothing else. The copy is a second unit that is handed k3s's client of etcd, and is held to this: it exists on a test image alone -- the test daemon it runs is laid by the test image's layer, and the build's audit refuses any image that carries a unit of a program it does not have, this one among them, as its test holds -- and for the length of the check alone; its program says no credential's content; and it and its drop-in are taken away as the check ends, a `TERM` of its `timeout` (a minute and a half, then 10 s) among the ways; a check killed leaves them under `/run`, gone with the next start and written over by the next ask, the unit itself gone from systemd with its run. Nothing else is touched: no file of k3s's is moved, no unit of the updater's started and no voter taken -- a check on a person's machine moves no live key of the cluster and starts nothing that can restart it. That the admission, the renewal and the rejoin are written from the one declaration the copy is made of is the module's tests' and the build's audit's to hold; that the rejoin works with k3s's own files, a credential of the same name handed to the machine at its start standing in for none, the QEMU test's, in its guest | The units that ask the cluster's etcd are handed every credential they declare from k3s's files, by count and by name, as systemd hands it on the image's own systemd -- where k3s has not made a file, systemd hands the default in its place and the program says which file, rather than failing the unit before it ran (`243/CREDENTIALS`). Broken by a drop-in over the claim's own unit, read after its command's, that loads the last credential from a path that does not exist (`LoadCredential=atomos.etcd-client.key:/var/lib/rancher/k3s/server/tls/etcd/client.key.absent`, after an empty `LoadCredential=` and the other two from their files): systemd hands its default, and its program says `atomos.etcd-client.key was handed its default, not its file` and `2 of 3 declared credentials read`, which the claim's failure quotes. The mend takes the drop-in away |
| `updates:clock_wait_unprivileged` | L2 | Where something can set the clock: the clock's keeper (`atomos-time.service`) cut off from every source it could synchronise by -- no address, and on a virtual machine no device, set on it for the moment (`systemctl set-property --runtime`) -- and started again, until its interface says the clock is not synchronised (`atomos-time wait 0`), as at a boot before the first answer; not stopped, as its socket would start it again at the wait's first question (amended 2026-12-30, D-20261224-1329-4: until then the keeper stopped and the kernel's clock marked unsynchronised where it stood -- its status word alone, `clock_adjtime(2)`, `ADJ_STATUS`, by `atomos-testd mark-unsynchronised`, never a step: the step it made until 2026-12-26 left it 3.2 to 17.7 ms behind, slewed away for minutes after); `atomos-update-raise.service` restarted -- a oneshot that ran at the boot and stays active once it ran, its version marked good as `updates:blessed` holds -- and its waiting condition, `atomos-update floor clocked settable`, found among its processes by its command line -- `atomos-update marked-good` before it is the same program -- the wait under way, looked at while it waits, not after; then every process of every unit of the updater's, its templates' instances among them, read from `/proc/<pid>/status`: no capability permitted, in effect or ambient. The keeper given its sources back and started again however it ends, the settings' files taken away by name; where its interface said the clock was synchronised as the claim began (the kernel, until 2026-12-30), the clock waited for again and the raise's end a minute at most -- it does again what it did at the boot, nothing counted -- and where it did not, neither, as nothing the machine reached had set it: on a machine whose clock nothing sets that wait was three minutes of every round (measured 2026-12-24); half a minute to find the wait, four minutes in all; last of the updater's claims | Waiting for the clock holds no privilege: until 2026-12-23 the waits ran outside their sandboxes (`+`), holding every capability -- `CAP_BPF` and `CAP_SYS_ADMIN` among them, which `ingress:privilege_unheld` caught in the raise's -- for up to five minutes at each boot and push. The minimum's check asks by the same program in its own sandbox, and only where its verdict needs the clock, which the units' and the program's tests hold. Broken by a drop-in that makes the raise's one condition its wait run with `+` again |
| `updates:brake_<class>` | L1 | `/etc/atomos/brake` holds the line `<class> <hour> <day> <project hour> <project day>` -- a claim for each of the velocity brake's fourteen classes, from the class's fields of the project's `brake` block, or atomos's defaults where it says nothing of them | The image carries the limits the project set, no other (decision 0097): the writer judges publications, administrator grants and removals and weakenings by them; the other classes' lines wait for their executors. Broken by the file's content replaced |
| `updates:recovery` | L1 | `/etc/atomos/recovery` holds the project's recovery key's public half -- on every machine of a project that has one | The machine takes the recovery key's approval, and no other key's in its name (Q-384); a machine whose TPM opens its vault has its own key escrowed to it, and no other key (decision 0258 as amended 2026-12-24). Broken by the file's content replaced |
| `updates:restart` | L1 | `/etc/atomos/update` holds `restart session` on a machine with a desktop | The updater restarts into a version it wrote as the person in front of the machine and logind's block inhibitors allow, until the deadline of a version marked security-critical (M9.63). Broken by the file's content replaced |

The golden cases `updates/on-a-disk` and `updates/takes-updates` hold every
file and link the module writes, the settings and the administrators read
back by the program's own readers; the module's own tests (`src/updates/`) hold the units -- each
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
push's two sides against each other (`atomos-update/tests/pushed.rs`): a
version written over one connection, a refusal and a failure said back, a
connection cut off; and the receiver over TLS on the loopback -- a version
pushed through it into the writer, the report carried back whole, a
stranger's certificate, one for another machine or another right, and a
receiver with another key each refused with no byte read and no writer
reached, a fault of the machine's failing the run. `atomos_cryptography`'s
tests hold the TLS: the exchange key by key, an impostor refused, a key not
admitted, a wrong principal, a certificate ran out, a chain, no certificate
and TLS 1.2 each refused, and the hybrid group agreed. `atomos publish`'s own tests push to a machine in
memory that judges as the writer does: a chain of barriers, each waited
for; a machine that says it is another, and one that refuses a version
signed for another name; a run cut off and run again; a version that falls
back. The stage-3 acceptance tests, on the laptop (`acceptance::slots`,
`qemu/pushed.rs`), run `atomos publish` against a machine whose receiver
QEMU forwards a port of the loopback to (`atomos_test_image::fitting::Fitting::UpdatesSaid`):

- **A version pushed into the other slot starts and is marked good**: the
  machine writes it into slot B and restarts; the newer version starts,
  every claim holds, and the publication ends once it is marked good.
- **A version pushed that never starts falls back**: its system spoiled
  past its parity, its record holding it; each of its three starts fails in
  the init -- which says so in one sentence and starts the machine again,
  as on any machine (D-20261224-1352) -- the version before starts, still marked good, the failed version
  is not written again, and the publication says it fell back.
- **A machine a generation behind is pushed each barrier first**: the
  version of the next generation published, the barrier kept as a
  publication to another machine left it -- written, started and marked
  good, and only then the version asked for.
- **A publication cut off while it pushes and run again goes on where the
  machine is**, and ends on the version asked for, each version written
  once.
- **A publication for another machine is refused by its key, and by the
  machine's own receiver**: the administrator's client, expecting the other
  machine's key, refuses this one's in the handshake; made to accept it,
  the receiver refuses the certificate for another machine's name. Nothing
  is written, and the machine runs on.
- **A client without an administrator's certificate is refused before any
  byte is read**: one that speaks no TLS, and one whose certificate a key
  the machine does not admit issued under the administrator's own name --
  each refused at the handshake, the refusal in the machine's journal, no
  writer started.
- **The machine's identity holds across its reboots**: every hop of the
  chain is a start the client meets with the same pinned key, the one the
  project made.
- **A version of a day before the minimum is refused, though newer than
  the version that runs**: the TPM's minimum raised to today before the
  machine starts, which runs a version built two days before, a version of
  yesterday pushed -- refused for the minimum, nothing written, nothing
  restarted, and the version below the minimum said by
  `atomos-update-floor.service`; the machine said held back below its
  floor at its start (`updates:unheld` failing), and the publication's
  refusal ending in that state.
- **A pin made at the menu or on the ESP is said at every start**: a
  version marked good, the version before selected at the boot loader's
  menu and `d` pressed -- systemd-boot writes `LoaderEntryDefault`, the
  next start with nothing pressed starts the version before again, and the
  machine says it is pinned by that variable and runs older than the
  version marked good; a `loader.conf` laid by mtools whose `default`
  names the version before pins it again, said as `loader.conf`'s. The
  breaker: the line taken away, the version marked good starts, and nothing
  holds the machine back.
- **A version offered while an older one chosen at the menu runs waits**:
  the version before started at the menu over a version marked good, a
  third version pushed is not written over the version marked good, the
  machine says why and does not restart by itself; its next start starts
  the version marked good, and the third, pushed again, is written and
  marked good.
- **A version on trial below the minimum is never marked good**: built two
  days before, with three tries, and the TPM's
  minimum today's -- the
  floor's unit fails and says why, the version is not marked good, and the
  machine starts again at once, a try counted off -- well within the trial
  window.
- **An older UKI renamed to a newer version is refused on trial**: built
  two days before and renamed on the ESP to today's version, with three
  tries -- its signed `.osrel` and its root still say its own version, the
  floor's unit refuses it below the minimum, and the machine starts again
  at once.
- **A TPM whose owner authorization another system set is named**: the
  floor's unit cannot define the counter, and it and the writer say the
  cause; the publication is refused, and nothing is written.
- **A counter that starts ahead of the clock locks no update out**: another
  counter, counted thirty days past tomorrow and taken away before the
  first start -- the minimum is said ahead, and the version pushed is
  written, started and marked good all the same.

The minimum's commands are held to a software TPM by the oracles of
`atomos-update/tests/floor.rs`: defined, counted once, raised to a target
and no further, read, never lowered by the index taken away and defined
again, and an ordinary index of its handle refused by its Name; a TPM out of
reach and one whose owner authorization another system set, named and no
day counted; and a counter another counter ran ahead of, ahead and locking
nothing out. The program's `floor check`, `floor held` and `floor raise`
and the writer's refusals -- a release of a day before the minimum, a
version started under another's name, nothing read of the TPM, an index of
another kind, a version below the minimum with no clock its keeper set -- are
tested on a machine in a directory, the time service's word on the clock
given in place of the service's (`Context::clock`), and the span each
judgement lets it wait recorded. Otherwise systemd,
systemd-boot and `atomos-update` read what the module writes on the running
machine alone.

The units that ask a cluster's etcd -- the admission, the renewal and the
rejoin -- are handed to `systemd-analyze verify` by an oracle of the
module's units' tests (`units/tests.rs`), which the mechanism stage runs:
no line of theirs is one systemd reads past, the default beside each
credential among them, and the form they had before -- each default empty
(`SetCredential=<name>:`) -- is read past as "Invalid syntax".

## Pitfalls

**An empty `SetCredential=` is no default in a unit file.** systemd takes
`SetCredential=<name>:` from a transient unit alone (measurement 0114, run
8, amended 2026-12-27); a unit file's line is refused, and a
`LoadCredential=` from a path that does not answer fails the unit with
`243/CREDENTIALS` before its program runs. A credential a program starts
without has a default that is not empty beside it
(`ProgramManifest::optional_credentials`, each handed
`atomos_secret::credential::NOT_GIVEN`): each file of k3s's client of etcd,
which the units that ask the cluster's quorum are handed, has that default,
and `atomos-update` says which file k3s has not made.

**A credential loaded by its name is the machine's to replace.** systemd
looks a `LoadCredential=` with no absolute path, and every
`ImportCredential=`, up first in what the machine was handed at its start
-- a hypervisor's SMBIOS, the firmware's -- and only then in
`/etc/credstore`, `/run/credstore` and `/usr/lib/credstore`. A link in the
image's own store would be read only where nothing of that name was
handed from outside. The build's audit refuses every such credential but
`atomos.vault`, the keyring's.

**Two builds in one minute are one version.** A version is a minute; the
second is not newer, and nothing is written.

**A version that starts and has a failed unit is not kept.** That is the
point; a unit that fails on every machine -- a service whose device is not
there -- makes every update fall back. A version marked good with a unit
failed since takes the next update all the same, which may mend it. The
claim `updates:blessed` says so on the first version already.

**A slow version is not rolled back; a hung one is.** The trial window
is fifteen minutes (`atomos_config::schema::update::TRIAL_WINDOW`), one
constant for the fallback timer and for emergency or rescue mode on
trial: a version is rolled back only where its boot has not
reached good by then. It guards against a hang, not against a slow start,
so it lies well above the longest boot measured.

**A version on trial that does not complete a boot is started again.**
`atomos-init` starts the machine again a minute after it failed, where the
entry counts its tries; a unit that would stop the machine where it fails
-- the vault's, the early key's -- starts it again instead on such a boot;
a kernel that panics, or PID 1 ending, starts it again ten seconds after;
and the fallback timer, fifteen minutes after the vault is open -- at once on
a machine without one -- starts it again where the boot was not marked
good; emergency or rescue mode starts it again when Enter ends what it
says there, and fifteen minutes after where nobody presses it. Three
tries, then the version before,
with no person -- **except
where a person is asked**: a vault opened by its passphrase waits for it,
and the fifteen minutes start once it is typed, so a person who types late is
never started again mid-boot. A boot that hangs with no timer running --
before `sysinit.target`, or a vault's passphrase nobody types -- waits for
a watchdog, a person or a power cut. A version not on trial that cannot
start stops at its message: there is nothing to fall back to.

**A machine's clock judges the push.** The receiver holds the certificate
to its window, from five minutes before it was made to ten after, by the
machine's clock: a machine whose clock is more than five minutes behind
the administrator's, or ten ahead, refuses it in the handshake, and says so
in its journal; `atomos publish` reads the refusal on its first read, as
TLS 1.3 ends the client's side of the handshake first, and names the clock
among its likely causes. The writer judges the manifest's thirty days and the
administrator's key's days by it, and judges nothing before it is set:
it asks the time service itself as the push arrives -- its first answer,
hours after the boot, today's word -- and where the clock is not set, the
push is refused -- "the
clock is not set by a source that proved who it is" -- and `atomos publish`
says so. Where the time service would not say at all -- out of the reach
of the writer's sandbox, or taking the question and never answering --
the writer fails, said at an alert's priority, rather than refuse as for a
clock not set: every push refused for a service out of reach, and nobody
told, would be no update, as the raise fails for it too. A push in the
first minutes of a boot waits with the writer's start for the minimum's
check, which waits for the clock only where the version that runs is of an
earlier day than the minimum, two minutes at most; a version below the
minimum with no clock set fails its trial (decision 0078, as amended
2026-12-26). Every wait is `atomos-update`'s own, inside its unit's
sandbox, with no
capability. Nothing waits on `time-sync.target`, which would hold back
every unit ordered after it.

**Nothing waits for a clock nothing can set.** Whether anything can set a
machine's clock is known when it is built
(`atomos_config::schema::time::settable`): a time server it has a way to
-- atomos's own or the project's over a network the internet is on, an
address on a network it has, or the clock of the machine that runs a
network it is on -- or, on a virtual machine, its hypervisor's clock. Where
nothing can -- an installation on networks the internet is not on, with no
time server of its own -- the clock is never set (measured on the pairwise
variant v18, 2026-12-18, under the clock's former keeper: no source at all,
the clock not synchronised for as long as it ran), and every wait for it is a verdict
delayed and never changed. So there the minimum's check and its raise ask
the time service once, its first answer (`atomos-update floor check
unsettable`, `floor clocked unsettable`), rather than follow it for two
minutes and five: a version of an earlier day
than the minimum fails its check two minutes sooner (every other verdict is
given at once on every machine, decision 0078 as amended 2026-12-26), a
push is refused at once, and the raise says why the clock is not set at
every pass. The machine stays closed, as decision
0078 has it: no pushed version is taken, and the minimum is never raised.
Its claims hold it to exactly that (below). Whether anything can set the
clock is judged from the configuration, by the build: the time service
cannot say it as early, as it is given every server the project names,
those this machine has no way to among them, and says of them only that
the clock is not set yet -- it says `unsettable` where it has no server at
all, which ends a wait at once too. A server a network without the
internet answers by a name of its own is taken for none -- the machine then
asks once where it would have waited, and still judges by a clock
set by then, but `updates:writer_clock` fails, as the writer hears the clock
set; where it is set only later -- NTS took 35 s on v16 -- the minimum is
raised only then, as the clock's mark starts the raise again, and a push
that arrives first is refused, which is the price of the misjudgement and
why a server only a resolver of the operator's own names should be written
by its address -- and a virtual machine on a hypervisor other than KVM for
one, which waits as a machine whose servers do not answer.

**A machine without a vault is pushed nothing.** Nothing gives its receiver
the key the project made, so no receiver runs, and `atomos publish` refuses
it, naming why ([`unbuilt-receiver`](../warnings/unbuilt-receiver.md)).
Update it by its installation medium. A vault opens at boot however it opens,
the TPM's too ([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)).

**Nothing is written while the boot loader is pinned.** Where
`LoaderEntryOneShot` or `LoaderEntryDefault` names an entry -- `bootctl
set-default`, `d` at the menu -- or `loader.conf` on the ESP names a
`default`, other than an empty one or a pattern every version's UKI
matches, systemd-boot starts that rather than the newest version: a
version written would never be started, or never kept. The writer refuses,
says which pin and how to lift it, and `updates:unheld` fails; atomos
never lifts a person's pin itself.

**A machine held back from its updates says so** (decision 0067 as amended
2026-12-30, Q-383). `atomos-update-held-back.service` runs `atomos-update
held-back` at every start -- after `boot-complete.target`, so that no
trial waits for it or fails by it, its exit 4 a success -- and again once
the clock is set; every pass of the writer says the same. Each state goes
into the journal at its priority with its cause and its one next step, one
message each: `update-held-back-pinned`, `-out-of-tries`, `-refused` (each
line of the refused list, with the version it names, as nothing signs the
list and whoever holds the disk may add one), `-below-floor` (as the
floor's check judges it; an error), `-expired` (the newest of the inputs
the version that runs is built from -- its version's moment -- more than
thirty days, as many as a release is signed for, before today by a clock
its keeper set: Q-383's expired release; it fails no claim, its next step
to lock newer inputs; `atomos validate` and `atomos publish` warn
`inputs-past-release-days` of such a lock list or version), `-misnamed`
(the boot loader started an entry under a name other than the version that
runs: a name the writer never gives, put there by whoever held the disk)
and `-chosen-older`; a refused list longer than the sixteen lines the
writer keeps is read no further and said once. No field acknowledges a
held state nor declares a held version. The report a publication asks
carries each state as a `held` line, and `atomos publish` warns of them. The journal is what leaves the machine
unasked: where the project names a telemetry receiver, `atomos-node` ships
it there, and the plane's alerts read it. A push's answer says the version
that runs below its floor whatever it is.

**A version offered while an older one chosen at the menu runs waits.**
Where the version that runs is older than a version marked good on the
ESP, the free slot holds that newer version: the writer writes nothing
over it, says why it waits, and asks no restart -- the machine starts the
newest version marked good at its next start, whatever its cause, and the
next pass writes (the coordinator's ruling of 2026-12-30).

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
never run again is not pushed.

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
`atomos-update-fallback.service` at its first failure -- nothing restarts a
check -- by the target it reaches, `atomos-update-check-failed.target`, which
wants the fallback (`OnFailure=` in the check's own `10-atomos-boot-check.conf`, written by the
unit module's `boot_check` where the machine takes updates), and
that unit starts the machine again where the boot is still counted and not
marked good: a try counted off, three as before. A daemon's own
`Restart=` hides no failure: its first failure fails the target and starts
the fallback, and the restart that follows is the daemon's, not the
check's. The trial window is left for a boot that hangs, where
nothing failed; a check that cannot be started at all -- masked, its unit
missing -- fails no unit, and waits it out ([decision
0078](../decisions/0078-the-tpm-anchored-minimum-version.md)).

## Example

A project that admits an administrator (`atomos admin init`); then, for
each new build of a machine, from the project's directory:

```
$ atomos publish gw.atomos.yaml --settings gw.settings.yaml --at gw.office.example.com
```

builds the machine's image with the settings it was installed with, holds
its UKI's signed `.osrel` -- its version and the digest of what it declares
-- to what its build recorded beside it, signs its manifest with your
administrator key, pushes it -- and each barrier it requires before it,
each held to its own build's declaration the same way -- to the machine,
and waits until the machine runs it and marked it good. `--image` names a
finished build instead.

## See also

- [Decision 0067](../decisions/0067-atomos-writes-its-own-updates.md) -- the updater, its two processes and its order of writing
- [Decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md) -- the slots, dm-verity and the boot counting
- [atomos-init](../boot/atomos-init.md) -- the version and the slot the running machine is told
- [Decision 0098](../decisions/0098-versions-pushed-without-a-management-server.md) -- the push, its receiver, its certificates and its chain of generations
- [`atomos publish`](../../manual/src/concepts/updates-and-boot-assessment.md#what-atomos-publish-hands-over) -- what an administrator runs
- [Migrations](../build/migrations.md) -- atomos's release, the component this module declares, moved one release at a time
