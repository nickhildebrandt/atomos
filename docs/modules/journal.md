# journal

## Summary

Everything an atomos machine runs logs to the journal — atomos's own services,
every service a module enables, the kernel, everything — and nothing keeps a log
file of its own beside it. That is the owner's rule (2026-10-17), and no field
turns it off. This module decides where journald keeps what it is told and for
how long: for the security evidence's period of the project's `retention`
(decision 0160), on the first pool, in a dataset of its own, where the machine has a
pool; in memory, at most 64 MiB, where it has none. Nothing is forwarded to a
syslog daemon, because there is none, and a build that would bring one — or
`logrotate` — stops.

## Parameters

A machine's file has no `journal` block; one written is refused at its line
(decision 0160). The journal is security evidence, and how long it keeps an
entry is that class's period, which the project's file writes once for
every machine of it:

```
retention:
  security_evidence: 90d  # the journal, incidents, the audit: attacks surface late (BSI)
```

| Field | Type | Default | What it means |
| --- | --- | --- | --- |
| `retention.security_evidence` (project) | days, `1d` to `3650d` | a choice, written in every project; the class's recommendation, `90d`; fewer days held as [`security-evidence-kept-short`](../warnings/security-evidence-kept-short.md) until acknowledged | Entries older than this are removed, in memory as on the pool, by the clock as the time service set it ([kept for its days](#kept-for-its-days)) |
| `diagnostics.debug` (image) | a list: `[everything]`, or components -- the sections that configure them, and `system` | none: normal detail, the standard | Whose services say their debug entries, into the diagnostic record ([detail for a search](#detail-for-a-search-the-diagnostic-record)) |
| `diagnostics.expires` (image) | a day, written as it is; at the build after its day, at most 90 days on | none: required with `debug` | The day the raised detail ends: atomos's programs say their normal detail from it on, and every command says it is past |

How much the journal takes is no field (decision 0100): journald's own bound,
a tenth of the pool that holds the state, at most 4 GiB, always 15 % of it
free; in memory, at most 64 MiB.

The journal is security evidence (decision 0160), and keeps an entry for that
class's period: long enough to look back at an attack found weeks after it
began, and what the journal knows about people — addresses, account names —
is kept no longer than that unless the project's `retention` says otherwise
for the law, or the works agreement, it operates under. The classes, their
recommended periods with their sources and the works council's part are the
manual's [retention](../../manual/src/concepts/retention.md).

| What decides | What follows |
| --- | --- |
| A pool in `pools` | The journal on the first pool, in the dataset `<pool>/atomos-journal`, mounted at `/var/log/journal`; `Storage=persistent`; as the machine stops, journald synchronised before it leaves the pool ([what a stop keeps](#what-a-stop-keeps)) |
| No pool | `Storage=volatile`: in memory, lost at every boot |
| Every machine | `RuntimeMaxUse=64M`; `SystemMaxFileSize=16M`, the files the journal's room on a full pool is proven for (decision 0094 as amended 2026-12-25); `Compress=yes`; `ForwardToSyslog=no`; `SplitMode=uid` ([who reads it](#who-reads-the-journal)); `Seal=no` ([not sealed](#not-sealed-not-tamper-evident)); `MaxRetentionSec=0`, `MaxFileSec=` a tenth of `retention.security_evidence` at most a month, and `atomos-time-retain-journal.service` hourly from its timer ([kept for its days](#kept-for-its-days)) |

The build says which, among the decisions at the end of every build:

```
journal      kept on the pool system, a tenth of   because it is the pool that holds the machine's
             it at most, 90 days                  state, and the journal has a dataset of its own
                                                  there, which atomos's standard bounds; the journal
                                                  is security evidence, and the project's
                                                  `retention.security_evidence` says 90 days
```

## Who reads the journal

Each person reads the entries of their own programs, with plain
`journalctl`, and the rest of the journal is for administrators
([Q-557](../QUESTIONS.md)): systemd's standard, `SplitMode=uid`, said in
`atomos.conf` rather than inherited. journald keeps the entries of every
person's programs -- of every user id outside systemd's system, dynamic and
container ranges -- in a file of their own, `user-<uid>.journal`, and gives
that person read access to it by an ACL; systemd's rule of `tmpfiles.d`
gives the group `adm` read access to every file of the journal by a default
ACL on its directory ([readable by `adm`](#cut-to-atomos)). journald splits
the journal so only where it keeps it on a disk: a journal kept in memory is
one file, which administrators alone read.

The claim `journal:read_by_whom` asks a machine that keeps its journal on a
pool for exactly that: two persons and the system each write a line, an
administrator of `adm` reads all three, and a person reads their own line and
neither the other person's nor the system's -- as ids no account of an
image's has, just below systemd's users of the moment, which journald still
counts as persons'. Its breaker tells journald to keep one file for
everybody (`SplitMode=none`) and restarts it; the person then reads nothing
of their own.

What none of them reads there is a person's content: no program of
atomos's says a document's name, a path below a person's home, a window's
or a document's title, the words a person searched, the clipboard's text or
a contact's data, at any priority -- an entry says that an app trashed a
file, never which, and an error of GLib's by its code's name, its text
withheld, since it names the file -- in one place,
`atomos_journal::foreign::said`, which every program that links GLib says
its errors in the journal through, the desktop kit's `journal::said` and
`atomos_gstreamer::said` reading each error's domain and code for it; and
what a library says through GLib's logging by its domain, level and place,
its text withheld at every level
([CONTRIBUTING §12d](../../CONTRIBUTING.md#12d-everything-logs-to-the-journal),
REQ-SEC-250). The names a resolver is asked are personal detail, as
[decision 0089](../decisions/0089-dns-threat-feeds.md) decides.

## Not sealed: not tamper-evident

**journald seals nothing** (`Seal=no`, said in `atomos.conf`), and a
machine's journal is **not tamper-evident** until atomos seals it itself
([Q-439](../QUESTIONS.md) as amended 2026-12-22; roadmap M4.123, a condition
of 1.0): whoever becomes root on the machine can change or remove an entry
without a trace. Every command says so of a machine that keeps its journal
on a pool ([`unbuilt-journal-sealing`](../warnings/unbuilt-journal-sealing.md),
operational: there is nothing to acknowledge and nothing to choose), and
`atomos journal verify <machine>` says the same -- of a machine without a
pool, that its journal is kept in memory and lasts one boot -- and exits
with 3, no verdict either way. What a machine shipped to its project's receiver
([telemetry](telemetry.md), decision 0122) stays as it was there, out of the
reach of an intruder who becomes root on the machine later.

journald's own Forward Secure Sealing was built (M4.46) and switched off by
the owner on 2026-12-22, with no interim sealing of atomos's own: a file it
sealed failed its verification after journald restarted, and under a clock
set wrong or stepped back ("Older entry after newer tag"), so that effects
turned red at random, and what it proved, an intruder with root could undo
within the epoch they arrived in. The sealing key, its unit, its dataset, the
escrow of the verification key and the verifier went with it (decisions
[0093](../decisions/0093-journal-verification-off-the-machine.md) and
[0095](../decisions/0095-journal-verification-in-rust.md), amended). The
sealer that replaces it reads journald's files with the reader atomos owns,
changes nothing in journald, and writes its seals as checkpoints of the one
log engine, verified by the device's public keys with no secret escrowed;
the manual's [journal integrity page](../../manual/src/concepts/journal-integrity.md)
explains the principle and what holds until then.

## Kept for its days

`retention.security_evidence` is kept by `atomos-time retain-journal`, not by journald
([decision 0295](../decisions/0295-the-journal-kept-by-the-clock-as-set.md)).
journald judges an archive's age by its oldest entry's stamp, which a clock
that started wrong -- a dead battery, a clock systemd raised only to its
build's date -- made wrong until the time service stepped it: measured on
2026-12-22, a step of 253 days forward made journald archive its file and
remove the archive at once by `MaxRetentionSec=90d`, the kernel's lines and
the boot's first units with it. So journald is told to keep nothing by age
(`MaxRetentionSec=0`), to begin a new file after a tenth of the days at
most (`MaxFileSec=`, never more than its own month: 2.4 hours for a day, nine
days for ninety) and to keep as many files as those days need in a hundred
journals, and the 256 files its most of 4 GiB is cut into by size besides
([files of 16 MiB](#files-of-16-mib)) (`SystemMaxFiles=`,
`RuntimeMaxFiles=`, 1 356 up to 304 days), and once an hour a
oneshot unit, root with no capability, no network and only journald's two
directories to write:

- dates each archived file by its newest entry, by the clock as the time
  service set it: an entry of a boot the steerer recorded set by its
  monotonic stamp and the offset between the wall clock and the monotonic
  clock at the boot's first step or setting after it, which the steerer
  said in the journal (the catalogue's `clock-stepped`, its step in
  `ATOMOS_STEP_NANOSECONDS`, and `clock-status-set`, the status in
  `ATOMOS_CLOCK_STATUS`, found by `MESSAGE_ID` through the file's hash
  table and taken only from an entry `atomos-time-steer.service` said by
  journald's native protocol under the account `atomos-time-steer`'s number
  -- `_SYSTEMD_UNIT`, `_TRANSPORT=journal` and `_UID` together, the last of
  which journald takes from the socket's credentials and no process can set
  but one with the right to change its user; root with every right can
  delete the journal itself, so this is no wall against it); an
  entry of a boot never set by the first such record that follows it in
  its sequence, of a later boot -- or not at all, while none follows; a
  file that cannot be read never by the moment its name says: one that
  could not be opened is kept, a damaged one dated only by the steerer's
  first record at or after the head of the next file of its kind, and
  kept, within journald's own share, until one comes;
- removes the archives whose newest entry was written more than `keep`
  days ago by that date, oldest first: an entry is kept its days and at
  most a tenth more; an active file is journald's, which archives it only
  when it writes to it -- one of an earlier boot past its days, a person's
  who no longer logs in, is named with what archives it
  (`journalctl --rotate`);
- judges by what keeps the clock, as the module tells it: the time
  service's steerer (`steered`) -- once the boot that writes the journal
  was recorded set, or the kernel says the clock is set; nothing
  (`unsettable`) -- by the stamps and the clock as it runs;
- holds what it cannot judge -- every file while the clock is not set, a
  file no record dates yet or stamped after the set clock -- and never
  removes it by its stamps; where
  the stamps say such files have passed their days it names them with the
  bytes they take and what to do, at warning level, and ends with exit code
  4, so the unit is failed and `journal:keep` fails until it is resolved.
  journald's share of the filesystem, a tenth and at most 4 GiB, bounds
  what is held, so the hold never fills the pool;
- says how the running boot's clock was set, each file it removes and why,
  and a pool's directory of the journal that is missing;
- says last, at info level, as the catalogue's message `journal-kept`,
  `the journal is kept for <days> days: every archived file past them is
  removed, and none is held` -- only where it read every directory and
  file of the journal, judged them, removed every archive past its days
  and held none, and the clock was not stepped meanwhile. Not where the clock is not set yet, though nothing is held
  then: nothing was judged. This verdict, not the unit's `Result=`, is
  what `journal:keep` reads: systemd 257 may count a run of a unit with
  `PrivatePIDs=yes` done while it still runs, kill it and record a
  success, and a run so cut short never says it.

With no step, every date is the stamp: an entry goes once its days have
passed, within the hour and at most a tenth of the days later. journald's
own bounds on its share of the disk and of memory stay journald's.

## What a stop keeps

A restart a machine orders itself -- the restore order's restart, an
update's, a trial's: a unit with `SuccessAction=reboot` -- ends with that
unit's own record that it ended, and the record is what an administrator
reads afterwards. Where the journal is kept on a pool, every record sent to
journald before it leaves the pool is in the journal the next start reads
(REQ-OBSERVE-391), within the two limits below.

As the machine stops, systemd's `systemd-journal-flush.service` asks journald
to leave the pool (`journalctl --smart-relinquish-var`) before the journal's
dataset is unmounted, and journald writes what it reads after that to
memory, which the restart empties. journald serves such a request before the
records waiting on its sockets: its Varlink server runs at systemd's normal
priority, the native socket PID 1 writes its records to five below it
(systemd v263, `src/journal/journald-varlink.c`, `journald-native.c`). A
journald behind its records -- 2 s on a loaded machine in a QEMU test,
2026-12-29 -- so left the pool with the records of the stop's first seconds
still waiting, a restore order's fetch, check and restart among them.

The module lays a drop-in over the unit's stop,
`20-atomos-synchronised.conf`: journald synchronised first
(`journalctl --sync`, which answers once every record sent before it is
written: `src/journal/journald-sync.c` follows each socket's queue to the
moment of the request), then asked to leave as the package asks it. Each
command is bounded by the unit's own `TimeoutSec=90s`, which systemd sets
anew for each command of a stop: where journald does not answer the
synchronisation within it, `journalctl` is ended, systemd says so on the
console, the request to leave is not made, and the stop -- and the
restart -- goes on; journald writes on to the pool until the machine's last
step ends it. Its active file is then left marked as in use, and the next
start sets it aside as uncleanly shut down (`system.journal~`) and begins
another, the records in it still read. A stop waits 90 s at most for a
journald that never answers, 180 s for one that answers the first command
alone. systemd's own unit for a
journal namespace, `systemd-journald-sync@.service`, synchronises at its
stop the same way (`ExecStop=journalctl --namespace=%i --sync`, v263's
`units/systemd-journald-sync@.service`).

The image's drop-in restates the package's stop after the synchronisation,
since the reset is the only way to run a command before it: the claim
`journal:synchronised_at_stop` asks that what systemd runs to stop the unit
is exactly the two, and that the package still ships that one command, so
that a package that stops otherwise is seen, never left out unseen.

What the synchronisation keeps is what reached journald's sockets. PID 1
hands journald each of its records with a send timeout of 10 ms
(`src/basic/log.c`): where journald is so far behind that a socket's queue
is full, the record is never queued, and no synchronisation brings it
into the journal.

What the stop says after journald has left goes to memory as before: the
last lines of a stop, the unmounts after the journal's, are on the console
alone. Where the journal is kept in memory, journald leaves nothing, and
the package's unit stands as shipped.

## Files of 16 MiB

journald writes files of 16 MiB at most (`SystemMaxFileSize=16M`), where its
own rule makes them an eighth of what it keeps, at most 128 MiB — 128 MiB on
every pool of about 10 GiB and more. That is a departure from journald's
default, for the journal's room on a full pool (decision 0094 as amended
2026-12-25; decision 0100 as amended the same day). A file journald makes
carries a hash table sized for the file at its most — 16 bytes for every 576
bytes of it — which it zeroes at once; every rotation makes the system's
file and each person's anew, and on a full pool OpenZFS charges each byte so
dirtied 24 times until its transaction group is synced. At 128 MiB a rotation
of three journals dirtied 14.30 MB in one group, was charged 343 MB against the
295 MB the journal had left above what it fills, and a file made there was
refused 3 times in 8 (QEMU, 2026-12-25, a pool of 12 GiB). At 16 MiB the same
rotation dirties 4.8 MB, charged 127 MiB, which the journal's least room of
128 MiB holds; a machine with more people's journals gets more room, a
rotation's worth for each (`atomos_journal::room::room`).

**The cost.** journald's most of 4 GiB is 256 files rather than 32. Each file
is removed whole once its days have passed (decision 0295), so a busy
machine's journal is kept in finer steps; journald's count of files counts
the 256 besides those the days need (above). `journalctl` merges the files
it reads, entry by entry: what that costs a reader is measured in
[the reader's cost](#the-readers-cost) below.

### The reader's cost

Measured, scaled (QEMU, 2026-12-26, build16, the guest's load 2.5 to 2.6):
journald took 900 to 3 400 lines a second in a guest on a loaded build
machine, so the journal was measured at an eighth of 4 GiB with the same
file counts -- 464 thousand entries, about 345 MB, kept once in 43 files of
8 MiB and once in 310 of 1 MiB, the ratio of journald's 128 MiB to these
16 MiB. Each was read whole (`journalctl -D <directory> -b -o cat`) five
times, the two by turns: 0.547 to 0.581 s for 43 files, median 0.565 s,
and 1.249 to 1.274 s for 310, median 1.251 s -- 2.2 times as long, about
2.6 ms more for each further file at that many entries, as `journalctl`
merges every file entry by entry. At journald's most, eight times the
entries, that is about 4.5 s against 10 s. The cost is accepted against a
journal write refused on a full pool (decision 0100 as amended
2026-12-25); what a read bounded by time or by boot costs, and how to make
it less -- fewer hash tables per file, or a read by time that opens only
the files of its span -- is open (roadmap M7.87).

## Detail for a search: the diagnostic record

The machine's one switch for detail ([decision 0352](../decisions/0352-one-switch-for-a-machine-s-diagnostic-detail.md)),
the image file's `diagnostics` block. Where it raises the detail of
components, this module's second step **gives each service of those
components systemd's own signal, `DEBUG_INVOCATION=1`**, in a drop-in of
this project's (`50-atomos-diagnostics.conf`), and opens the record their
debug entries go to. Without the block it writes nothing of this.

systemd sets the variable itself for a service it restarts after a failure
(`RestartMode=debug`); atomos uses the same variable for a service whose
detail the image raises, which is beyond that documented cause, and what
systemd's own daemons read as well as `atomos-journal`. Every process a
service starts inherits it. A component's services are the system
manager's units of the modules that configure it: every service the
module's steps name among their writes, such as the desktop's session and its shell's parts;
every unit named for a program of atomos's the module runs -- the program's own, each of its
instances (`<program>@.service.d`), and each whose name begins with the
program's and a dash (`<program>-.service.d`, systemd's drop-in for a
prefix of a unit's name) -- and each service of a package it runs.

| Component | Modules |
| --- | --- |
| `backup` | `backup` |
| `desktop` | `desktop` |
| `dns` | `unbound` |
| `dyndns` | `dyndns` |
| `firewall` | `firewall`, `ingress` |
| `kiosk` | `kiosk` |
| `networks` | `kea`, `networkmanager`, `networks`, `reflect`, `wireguard` |
| `pools` | `storage`, `zfs` |
| `services` | `services` |
| `ssh` | `ssh` |
| `telemetry` | `telemetry` |
| `threats` | `threats` |
| `time` | `time` |
| `updates` | `signer`, `updates` |
| `vault` | `keyring` |
| `workloads` | `k3s` |
| `system` | every other module, and the service manager |

**`system` raises the service manager besides**: it says its own debug
(`LogLevel=debug`, in `/etc/systemd/system.conf.d/50-atomos-diagnostics.conf`),
into this journal -- journald's namespaces take no line of the manager's
or of the kernel's.

**The record** is journald's namespace `atomos-record`, configured in
`/etc/systemd/journald@atomos-record.conf` -- a namespace's journald reads
nothing of `journald.conf` -- its socket wanted by `sockets.target`, since
it stops where nothing wants it. On a pool it is kept in a dataset of its
own, `<pool>/atomos-record`, mounted at `/var/log/atomos-record`, with a
quota and a reservation of a tenth of the journal's largest room, so that
it never takes the journal's room and the pool filled from above still
holds it; its directory beside the journal's, named by the machine's ID
(`/var/log/journal/<machine-id>.atomos-record`, which no unit of a build
can name), is a link to it, laid at every start by the state pool's
reserve unit before the record's journald starts (decision 0352, section
6); systemd refuses a link as a service's directory of logs, so the record's journald is given
the dataset's mountpoint in place of its package's `LogsDirectory=`
(`systemd-journald@atomos-record.service.d/50-atomos-record.conf`). It
is left out of the pool's backups. Without a pool it is kept in memory.
Compressed, never sealed, never handed to syslog, each person's detail a
file they read, and at most that room (`SystemMaxUse=409M` of 4 GiB,
`RuntimeMaxUse=6M` of 64 MiB). Its days are kept as the journal's are, by
`atomos-time retain-journal` and the clock as the time service set it
(decision 0295), at most 90 -- the longest raised detail lasts -- never by
journald's `MaxRetentionSec=`. An image without the block removes it: its
dataset at the next start, and the reserve unit takes the link beside
the journal's away. A directory there that is no link, as journald leaves
it where the link was missing, is never removed: the unit refuses it and
says so (`pool-record-place-refused`), and an administrator reads and
removes it. The shipper never reads it (decision
0122); `journalctl --namespace=atomos-record` does, on the machine. A person's session units are not raised here: their builders read
the same block where they write them.

The day ends the detail on the machine: each raised unit carries it
beside the signal (`ATOMOS_DIAGNOSTICS_EXPIRES`), with its first second
(`ATOMOS_DIAGNOSTICS_ENDS`) worked out by the build from the day the
configuration judged, so that the journal every program links keeps no
calendar of its own (decision 0107); every program of atomos's says its
normal detail from that second on, one started then and one
running across it alike. The service manager and the foreign daemons stay
raised until an image without the block is rolled out
(D-20261224-1421). A command that reads the configuration after the day
says `diagnostic-detail-past-its-date` and never refuses it; a build
judges the day against its own, so a file of a day gone by is refused only
there. The day is written as it is, never by a variable, which a command
would make anew on each build:

```yaml refused diagnostics.expires
# gw01.atomos.yaml
diagnostics:
  debug: [networks, time]
  expires: ${search-ends}
```

## Prerequisites

None to install: journald is systemd's, and every image has it.
[`storage`](storage.md) mounts the journal's dataset with the pool's others,
and the machine makes it with its pool at its first start. Until the pool is mounted,
journald keeps what it is told in memory and moves it there afterwards — what
happens at the very start of a boot is on the pool too.

## Declared ports

None.

## Hardening

**What each of its programs may do** is written from the program's
manifest, as its unit is, and laid beside the unit at
`/usr/share/doc/atomos/rights/<program>.md` ([decision
0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)):
[`atomos-time-retain-journal`](../rights/atomos-time-retain-journal.md).

journald is systemd's own and runs as systemd ships it. What this module adds:

- **The dataset is `noexec`**, besides `nodev` and `nosuid` as every mount
  here: nothing in the journal is ever run.
- **Its mount point is atomos's.** A configuration that mounts a dataset of
  its own at `/var/log/journal` is refused, as one over `/usr` is.
- **No syslog daemon and no log rotation.** Debian's systemd ships
  `/usr/lib/systemd/journald.conf.d/syslog.conf`, which has journald hand every
  line to a syslog daemon. A file of the same name in `/etc` takes its place —
  Debian's stays as it is ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians))
  — and says `ForwardToSyslog=no`. And the build looks through what is installed
  before anything is packed: a package that provides `system-log-daemon`, which
  every Debian log daemon does, or `logrotate` stops it, naming the package that
  asked for it.
- **journald's own rate limit** — 10,000 messages in 30 seconds for each
  service — is left as systemd sets it: a service that floods the journal loses
  its own lines, not anybody else's.

## Cut to atomos

**Checked:** 2026-10-23

What was read:

- the journal rule (§12d) against every program an image runs, again: what
  came since the first check — Caddy, PostgreSQL, Podman and its containers,
  the apps, the kiosk, `wpa_supplicant` — each asked where it writes on a
  booted machine ([who logs where](#who-logs-where));

- systemd's [`journald.conf(5)`](https://manpages.debian.org/trixie/systemd/journald.conf.5.en.html)
  as Debian 13 ships it (systemd 257), and Debian's
  `/usr/lib/systemd/journald.conf.d/syslog.conf`, which turns forwarding on;
- the [CIS Debian Linux 13 Benchmark](https://www.cisecurity.org/benchmark/debian_linux)
  1.0.0, section 6.1.1.1 — journald active, its files' access as systemd sets
  it, rotation per site policy, forwarding to syslog off, storage and
  compression configured — read through the controls of
  [ansible-lockdown's DEBIAN13-CIS](https://github.com/ansible-lockdown/DEBIAN13-CIS),
  which implements them;
- the BSI's [minimum standard for logging and detection](https://www.bsi.bund.de/DE/Themen/Oeffentliche-Verwaltung/Mindeststandards/PDCA/PDCA_node.html)
  2.1, which names ninety days as a storage period.

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | Nothing forwarded to syslog | There is no syslog daemon and none may be installed (§12d); CIS 6.1.1.1.4 |
| Security | The pool's dataset `noexec`, `nodev`, `nosuid`, its mount point atomos's | Nothing in the journal is run, and nobody mounts over it |
| Security | The journal's files as systemd's own rules make them: readable by `root`, `adm` and `systemd-journal`, and a person's own file on a pool by that person too (`SplitMode=uid`, Q-557) | CIS 6.1.1.1.2 asks for exactly that, and atomos changes nothing of it |
| Security | `retention.security_evidence` a choice written in every project, the security evidence's recommendation (decisions 0100, 0160) | Long enough to look back at an attack found weeks later; what the journal knows about people is not kept longer than the project says |
| Stability | At most 64 MiB in memory; on a pool journald's share, 15 % always free | A machine never runs out of memory or of its pool for its own log; CIS 6.1.1.1.3 leaves the numbers to the site, and these are atomos's |
| Stability | The journal's dataset keeps room of its own, a ZFS `reservation` of a tenth of the pool at most 4 GiB ([storage](storage.md), Q-287) | A pool another writer filled once left journald unable to make a new file, and the rest of the boot unkept; now the journal's share is the journal's |
| Stability | Kept on the first pool where there is one, in memory where not | CIS 6.1.1.1.5 asks for persistent storage; a machine without a pool has nowhere persistent, and says so in its summary |
| Speed | `ForwardToSyslog=no` | journald does half the work for a short line: 250 ms against 540 for 100,000 |
| Speed | `Compress=yes`, written rather than inherited | A sixth more processor time on long lines for a journal a third of the size; CIS 6.1.1.1.6 |
| Speed | journald's own rate limit, 10,000 lines in 30 seconds a service | A service that floods the journal loses its own lines and slows nothing else |

Not taken: CIS 6.1.1.2, sending the journal to a collector with
`systemd-journal-upload`. Where a machine's journal goes beyond itself, it
goes as the receiver of telemetry takes it, shipped by atomos-node
([decision 0122](../decisions/0122-the-journal-shipped-by-atomos-node.md)),
and a collector is a machine of its own.

What it costs: [measurement 0036](../measurements/0036-the-journal.md).

## Who logs where

Looked for on a built image and on a booted machine with every module that runs
a daemon (2026-10-17), and again with a package installed by hand on the running
machine; and again for every module since — the sites, the database, the
containers, the apps, the kiosk and the radio (2026-10-23). Every program
atomos installs, and what it does with what it has to say:

| Program | Where it writes | How |
| --- | --- | --- |
| The kernel, systemd, every unit | The journal | journald reads the kernel's ring buffer and every unit's standard output and error; the build refuses an image with a service, the machine's or a person's, whose stream leads elsewhere -- nowhere, a file of its own, a terminal or a connection its input is not -- read with every drop-in and its manager's defaults, a program a person types into or a peer speaks with keeping the terminal or connection its input is (STD-DIAG-04); a service of a package the project alone adds is told instead ([`stream-past-the-journal`](../warnings/stream-past-the-journal.md)), never mended behind the person's back; the journal's own daemon, whose words cannot go through itself, sends them nowhere and writes to the kernel's buffer |
| `sshd`, `login`, `systemd-logind` | The journal | syslog, which on a machine without a syslog daemon is journald's |
| NetworkManager, `pppd` through it, `wpa_supplicant` | The journal | syslog, at NetworkManager's `INFO` |
| Unbound | The journal | syslog: what it starts with, and what it refuses |
| Kea | The journal | its standard output, which the journal takes: every lease, and the names its program gives them |
| atomos's own programs: its services, the compositor, the desktop's apps | The journal | through `atomos-journal` ([decision 0256](../decisions/0256-one-standard-of-logging-and-diagnosis.md)): journald's native protocol, each entry with its priority, the program's name, the place in the source that said it and the `MESSAGE_ID` of the [catalogue's message](#the-catalogue-of-messages) it is an instance of (the programs not yet converted say free text, debts of `ci/journal-unidentified.tsv` that only shrink); at most 1,000 entries in 30 seconds from each line of the source, the rest counted and said as `entries-left-out` |
| `atomos-keyring` | The journal, and the console | its standard error, as text with each line's priority, which journald takes as the line's level: its units hand it to the console as well, where a vault that does not open says why, and only the stream reaches the console -- so they name it no journal's stream (`UnsetEnvironment=JOURNAL_STREAM`, which the unit builder writes for every unit whose errors reach the console, [systemd-unit](systemd-unit.md)) |
| `atomos-time` | The journal | through `atomos-journal`, as every program: its synchroniser, steerer and server natively -- each step, raise or refusal of the steerer's an entry of `clock-stepped`, `clock-raised` or a refusal's message, the step and the status as fields the retention reads back by `MESSAGE_ID`, and each kind of request the server refused at most once a minute with the count passed over; its oneshots (`wait`, `retain-journal`) on their standard error, whose units name them no journal's stream as every unit of a program that ends by itself (below), and `check` and `status`, run at a terminal, there too, each line beginning with its message's name ([time](time.md)) |
| `atomos-reflect` | The journal | through `atomos-journal`, natively: each pair it reflects as it starts, a network whose card is not there, a card changed, and at most every minute what it heard, sent, withheld and dropped over a budget, each an entry of its message with its fields ([reflect](reflect.md)) |
| Every program of atomos's in a process that ends by itself: the updater's, the pools helper, the ingress program's but its clients' service, the connection table's sizer, the feeds' fetch and loads, the node's cluster commands, the keyring's early key and its keeping, the time service's wait and retention; the search feed's instance for one connection and the USB gate's opening once a unit starts them | The journal | their standard error, as text with each line's priority and, for a converted program, its message's name before its text (`[pool-not-answered] ...`): journald learns the unit of a line sent by its socket from the sender's `/proc`, which a process that ended no longer has, and `journalctl -u` misses it; a stream's unit it takes from the stream's header where the unit runs as root, and reads at the first line for another user's, which loses it 2 to 16 times less often, about 4 times over both rounds measured (measurement 0431). Decided by the unit, not by the program: the unit builder names no journal's stream (`UnsetEnvironment=JOURNAL_STREAM`) to a unit any of whose processes ends by itself -- a oneshot, a batch run a timer starts, an instance for one connection, a command beside a unit's program -- and the build's audit refuses an image any of whose units runs a program of atomos's so with the variable left ([systemd-unit](systemd-unit.md), decision 0256 as amended 2026-12-26). The stream carries the priority and no other field: their entries hold no `MESSAGE_ID`, `CODE_FILE`, `CODE_LINE`, `CODE_FUNC` or field of the program's own, and are found by unit and by the message's name; they gain their `MESSAGE_ID` with roadmap M0.206 (native lines held until journald has read them, on systemd 258 or newer). A daemon that ends once idle -- the scan service, the device signer -- keeps its native lines: its last line may come without its unit until then |
| `atomos-init` | The kernel's log, which journald reads | `/dev/kmsg`, each line with its priority: it runs before journald |
| A helper that confines itself (decision 0139) | The journal | its standard error, as text with each line's priority and its message's name (`[helper-not-confined] ...`): its list of calls holds no socket's |
| `atomos-hardware-harness`, copied to a machine under test for one run and carried by no image (decision 0263) | The journal | an entry of the catalogue's `hardware-claim` for each record, by journald's native protocol and the harness's own send, which tells its controller when it fails: the claim, its verdict, its measures and the record whole |
| The kiosk's session | The journal | its unit's standard output and error |
| `dpkg` | The journal, under the name `dpkg` | its status logger: each package as it is unpacked, configured or removed. Its own log file is named in Debian's `dpkg.cfg`, which `dpkg` reads after every file of ours, so `/var/log/dpkg.log` is a link to `/dev/null` |
| `update-alternatives` | Nowhere | its log is a link to `/dev/null`; what changes is a package being configured, which `dpkg` says |
| `fontconfig`, when a package is configured | Nowhere | its script sends what `fc-cache` prints into `/var/log/fontconfig.log`, which is a link to `/dev/null` — found by the acceptance test, in a kiosk's image. A failure still fails the step, with fontconfig's own message |
| `apt` | Nowhere | its three logs are off (`Dir::Log::Terminal`, `History`, `Planner`, set empty); what it installed is in the journal from `dpkg`, and what it printed went to whoever ran it |
| `agetty`, `login`, `systemd-update-utmp` | Nowhere | a login record for each console, login and boot, written only into a file that is there: `wtmp`, `btmp` and `lastlog`, which `base-files`' script makes, are taken out of every image by the package step, with every other file under `/var/log` no package ships ([`apt`](apt.md), Q-145) |
| `sshd` | `/var/log/wtmp.db` | a login record at every SSH login, through libwtmpdb — **the one named exception** to everything logging to the journal (Q-145, CONTRIBUTING §12d) |

During the build, apt's and dpkg's output goes into the build's own log, and
nothing they would have written reaches the image ([`apt`](apt.md)).

## Tests

| Assertion | Why it is there |
| --- | --- |
| Without a pool: `Storage=volatile`, `RuntimeMaxUse=64M`, `SystemMaxFileSize=16M`, `Compress=yes`, `MaxRetentionSec=0`, `MaxFileSec=777600s`, `SystemMaxFiles=1356`, `RuntimeMaxFiles=1356`, and no mount; the retention's unit and timer, `atomos-time retain-journal 90 unsettable /run/log/journal`; with a pool, the pool's directory required and memory's `--optional=`; `MaxFileSec=` and `SystemMaxFiles=` at a day, a week, 304, 305 and 3650 days; the keeper `steered` on a machine whose clock the time service sets, `unsettable` on one nothing can set; the steerer's unit the retention reads is the time module's (`crates/atomos-modules/tests/journal.rs`) | Memory, bounded, for the security evidence's period by the clock as set; a file per tenth of the days |
| `atomos_time::retention` and `tests/retention.rs`: journal files journald's format holds (a boot set right, a boot a year behind stepped forward 253 days, a boot nothing set and one set after it in one file, written by systemd-journal-remote with their stamps, `atomos_testkit::stepped`; journald's own) -- the boot a year behind kept ten minutes after its step, removed two days after; each file dated by its newest entry (a file begun by a boot never set kept by its newest of a set boot); a boot never set dated by the first record that follows it in its sequence, never by one in another sequence or before it, and never earlier than written (property); such a file with none after it, or stamped after the set clock, held and named with its bytes, exit 4, also where no running boot is named; an active file of an earlier boot past its days named and kept, the running boot's own not; the running boot taken from the last directory holding a `system.journal`, none where it cannot be read; exactly the archives older than the days removed (property); a line of another unit saying a step no record; a step recorded in one of journald's directories dating the boot's beginning archived in the other; the state after a step dating the boot where the step's line was lost; a suspend dating an entry later, never earlier; an unreadable file never dated by its name -- kept where it could not be opened, under either dating, and where damaged dated only by the first record after the next file of its kind (unit partition and property, never early); the moment judged by read only after the clock is known set, and nothing removed where the clock was stepped either way since the judgement (slewed, the round goes on; property: every step beyond a slew seen); a boot recorded set judged however long the kernel has not called its clock synchronised; a clock not set holding everything and naming what its stamps would remove, with room, bound and what to do; the running boot's setting said, stepped or found right; a required directory missing warned of; a file unread said and kept; boundary at exactly the days kept; dating of entries before, in the window after and after a step's record, forward and back (properties for any step) | The days kept, by the clock as set; what cannot be judged held and said |
| The QEMU tests `a_machine_started_with_its_clock_a_year_behind_is_stepped_forward_once_and_slewed_after` and `..._days_ahead_is_stepped_back_once_...`: after the step the journal still begins with the boot's first line, the kernel's; journald's `MaxRetentionSec=` is 0, `MaxFileSec=` nine days, and the retention's timer active; the journal of a boot the time service set on 2026-12-01 (`atomos_testkit::stepped::SET`, journald's format, its record in it) put in the journal's directory is kept by the build's unit, its timer stopped meanwhile and started after, its days changed by a drop-in in `/run`, told as many days as it is old and thirty more, and removed -- alone, said -- by it told a day; that run says the running boot's clock was stepped by the steerer's step and ends `success`, as does the unit as built; `journalctl --verify` passes after it; the journal's files with their bytes kept as evidence | The record of a step survives it, on the machine as built, removed by the unit in its own sandbox |
| With a pool: `Storage=persistent`, the mount of `atomos-journal` from the first pool's label at `/var/log/journal`, `nodev,nosuid,noexec` | The first pool, and nothing run from it |
| With a pool, the flush unit's stop is `journalctl --sync` and then `journalctl --smart-relinquish-var`, the package's reset first; in memory, the unit as shipped (`journald_is_synchronised_before_it_leaves_the_pool_as_the_machine_stops`) | Every record sent before journald leaves the pool is written there ([what a stop keeps](#what-a-stop-keeps)) |
| `journal:synchronised_at_stop`'s script against a stand-in for `systemctl` and a package's unit of the test's own: it holds where systemd runs the synchronisation and then the package's stop, and fails on the package's stop alone, the two the other way round, the synchronisation alone, a command more, and a package that stops otherwise, with more or with nothing; its breaker and mender; no such claim in memory (`crates/atomos-config/tests/journal.rs`) | The claim asks what it says, and its breaker bites |
| The QEMU test `a_stop_keeps_every_record_sent_before_journald_leaves_the_pool_and_waits_for_it_ninety_seconds_at_most` (`crates/atomos-cli/tests/qemu/stop_kept.rs`): one machine with a pool, a unit its test image lays at boot (`Fitting::Laid`) whose stop, just before the flush unit's, gives journald 2 % of a processor, stops it, sends it 30 lines and lets it go; stopped three times by its power button, each image a refit of the one built. Under the package's stop laid back over the image's (the breaker), and its claim `journal:synchronised_at_stop` failed, lines are lost; as built, every line and systemd's record that the unit stopped are in the journal of the start before; journald never let go, the flush unit's stop runs its 90 s and the machine stops on | Every record sent before journald leaves the pool is kept, however far behind journald is, and the stop waits for it 90 s at most |
| The QEMU test `a_published_restore_order_puts_the_backup_in_place_across_two_starts_and_its_confirmation_destroys_what_was_kept_aside` ([backup](backup.md)): the restore order's fetch and check each said their line in the start before, beside systemd's records of their jobs and the restart's, and the next start says the order in place | A restart's records survive it, on the machine as built |
| The evidence's period and the bound in memory are written as journald reads them | `64MiB` is `64M` to journald |
| `/etc/systemd/journald.conf.d/syslog.conf` says `ForwardToSyslog=no` | Debian's file of that name is taken the place of, not changed |
| The first pool holds the dataset, the second does not | Made where the pool is made |
| A machine's `journal` block, `keep` or `size` (removed: the project's `retention` says the period, decision 0160, and journald's share is the standard's bound, decision 0100), a period that is not whole days, a mount over `/var/log/journal` are refused | Each says what it would have taken |
| An installed log daemon or `logrotate` stops the build, naming what depends on it; one removed, recommended or suggested does not | The rule, and nothing a package merely mentions |
| After a real install, `dpkg.log` and `alternatives.log` are links to `/dev/null`, `wtmp`, `btmp` and `lastlog` are gone, and nothing under `/var/log` is a file no package ships | The package step keeps to the rule |
| A machine with a pool: `SplitMode=uid` and `Seal=no` under their comments (`crates/atomos-modules/tests/journal.rs`) | Each person reads their own entries (Q-557); nothing sealed, said rather than inherited (Q-439 as amended) |
| `journal:read_by_whom`'s script against stand-ins for `setpriv`, `systemd-cat`, `journalctl` and the test daemon: it holds where journald splits by person, and fails with one file for everybody and where a person reads everything; its breaker and mender; no such claim in memory (`crates/atomos-config/tests/journal.rs`) | The claim asks what it says, and its breaker bites |
| `unbuilt-journal-sealing` for every machine that keeps its journal on a pool, operational, naming M4.123 and the receiver's copy where the machine ships its journal; none in memory (`crates/atomos-config/tests/journal.rs`) | Said openly, never held: nothing to acknowledge |
| `atomos journal verify <machine>` through the binary: of a machine with a pool the warning, of one without that its journal lasts one boot, and exit 3 either way (`crates/atomos-cli/tests/journal.rs`) | No verdict either way where nothing is sealed |
| The QEMU test `a_machine_with_a_pool_keeps_its_journal_there_across_a_restart_of_journald`: the journal on `<pool>/atomos-journal`, `journal:read_by_whom` answered at the first start, a line written before journald restarts read from the pool after it, beside one written after | Kept on the pool, across journald's restart |

| Claim | Level | What is asked |
| --- | --- | --- |
| `journal:no_log_files` | L3 | No regular file under `/var/log` but the journal's and `wtmp.db`, the one exception of Q-145 — asked by `atomos-testd`, which walks it ([`no-log-files`](../boot/testd.md#the-file-it-reads)) |
| `journal:kept` | L3 | With a pool, journald said it moved the journal to `/var/log/journal/`; without one, that it never kept a journal anywhere but in memory |
| `journal:read_whole` | L3 | journald never names one of the files in `journald.conf.d`, which it does only to say a line was not read |
| `journal:dataset`, `journal:noexec` | L3 | `/var/log/journal` is the dataset `<pool>/atomos-journal`, mounted `noexec` |
| `journal:read_by_whom` | L3 | With a pool: two persons and the system each write a line; an administrator of `adm` reads all three, a person their own and neither the other's nor the system's. Broken by `SplitMode=none` in a drop-in and journald restarted; mended by taking it away and restarting journald (Q-557) |
| `journal:synchronised_at_stop` | L2 | With a pool: what systemd runs to stop `systemd-journal-flush.service` (`systemctl show -P ExecStop`) is `/usr/bin/journalctl --sync` and then `/usr/bin/journalctl --smart-relinquish-var`, and nothing else, and the package's unit says `ExecStop=journalctl --smart-relinquish-var` alone. Broken by a drop-in in `/run` that puts the package's stop back alone; mended by taking it away (REQ-OBSERVE-391) |
| `journal:boot_kept` | L3 | A line said now, and synced, is in the kept journal under `/var/log/journal`, of this boot: journald writes there still. Broken by `journalctl --relinquish-var`, which sends it to memory; mended by `journalctl --flush` (Q-287) |
| `journal:not_forwarded` | L2 | What systemd makes of journald's configuration has `ForwardToSyslog` in effect as anything but `yes`: the last a file assigns, as later files override earlier ones |
| `journal:in_memory_at_most`, `journal:compressed`, `journal:files_at_most` | L2 | The same view has `RuntimeMaxUse=64M`, `Compress=yes` and `SystemMaxFileSize=16M` in effect — not only written somewhere in it, where a later file could say otherwise; the last broken by `SystemMaxFileSize=128M`, journald's own largest |
| `journal:keep` | L3 | The same view has `MaxRetentionSec=` in effect as 0, the retention's unit runs `atomos-time retain-journal` with `keep`'s days, its timer is active, and a run of the unit the claim starts says its own verdict, `the journal is kept for <days> days: every archived file past them is removed, and none is held`, read from the unit's lines after where the journal ended as the claim started it, by the test daemon -- never by the run's invocation, whose ID a line said after systemd counted the run done does not carry -- a run that could not remove a file, holds one its stamps say has passed its days, or finds the clock not set yet fails it. The run's verdict, not its `Result`: systemd 257 may count a run done while it still runs, kill it and record `success`, and a run so cut short never says it. Started by the claim because the timer runs the unit only at its hour; asked once the timer's start -- which waits for `time-sync.target`, as every timer on the calendar does -- is over, as its manager says it (`once-started`, 200 s at most). Broken by journald told to keep the days itself (`MaxRetentionSec=<keep>d`) |

**Its fault**: the kept machine of
`atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s` keeps its
journal on its pool, and loses its power while journald writes there — its
reset button, as `atomos test` presses it. In the boot after, the journal is
kept on the pool again and its configuration read whole. And it has its
writable layer and its pool filled and emptied (Q-265): the journal's
reservation keeps its room, so `journal:boot_kept` holds after it — journald
wrote the boot to the pool throughout.

Stopped short of, on purpose: journald does not say how long it keeps anything,
and waiting out the security evidence's period is not a test; and the limit it does say is the smaller
of the one it was given and what the filesystem leaves, so on a machine with
little memory it reports less than 64 MiB — which is the bound, and not the
number it was told. Both are asked of systemd's own view of the configuration
instead.

**The program that reads it** ([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
journald has no way to check a file but to start with it, so
`journald_reads_the_drop_ins_this_build_writes_without_a_word_about_them`
starts it — in a namespace of its own, with `/etc/systemd`, `/run` and
`/var/log` its own too — with a machine's drop-ins, and stops it two seconds
later. Of a machine without a pool and of one with a pool it says nothing
about the files; of a line it does not know, it names the file and the
line. The `mechanism` stage runs it.

## The catalogue of messages

Every image carries `/usr/lib/systemd/catalog/atomos.catalog`, the
catalogue of atomos's journal messages as systemd's message catalogue
writes it: for each, its 128-bit identifier, a subject, what it means and
what to do. It holds the messages of the programs an image runs; what is
said on the build host alone -- the build's and the test kit's -- is on the
documentation's [page of every message](../warnings/journal/README.md) and
in no image. The build compiles it with systemd's own into the image's
`/var/lib/systemd/catalog/database` ([the image's
caches](../build/image-caches.md)), so no start compiles it again, and
`journalctl -x` explains an entry of atomos's as it explains one of
systemd's:

```text
journalctl -x MESSAGE_ID=fdace22a75b84508b6bb5001fb225e10
```

Every message, its identifier, the program that says it, what it says and
what to do, is on [the journal's messages](../warnings/journal/README.md),
generated from the catalogue. The catalogue is written once, in
`atomos_journal::message`, a module for each program; every entry a
converted program says is an instance of one of its messages, and a test
or a reader matches an entry by its identifier, never by its words. Its
messages are the operational kind of the one catalogue of findings
([decision 0154](../decisions/0154-one-taxonomy-of-findings.md),
[the findings](../warnings/README.md)): what a machine met while it ran,
recorded and shown, never acknowledged. A message's name is never the
identifier of a finding of the configuration's catalogue: the two are one
name space, and where a message sees the state a finding says, it names
the finding instead of explaining it again.

## Pitfalls

**Every boot of an installation built today keeps its journal in memory.** Its
pool is the installer's to make, which is not built; the mount fails as the
pool's others do, journald keeps what it has in memory, and nothing is lost but
the boot before.

**The machine ID names the journal's directory**, and it lasts across boots:
`atomos-init` keeps it on the ESP the machine booted from
([Q-130](../planning/decided.md#q-130--the-machine-id-beside-the-pool-on-the-esp)),
so a machine that keeps its journal on a pool writes one directory, boot after
boot. One booted from no disk has an ID for the boot, and a directory each;
`journalctl` reads them all, and journald's share and the days hold for all
of them together.

**A person reads their own entries alone; the whole journal needs a member
of `systemd-journal` or `adm`, or root.** That is systemd's rule, and the
reason a person's account is given neither group by default. Where the
journal is kept in memory, a person reads none of it: journald splits it by
person only on a disk.

## Example

The smallest configuration there is: no pool, so the journal is in memory for
the boot, 64 MiB at most, for the security evidence's period on a machine that
runs that long.

```yaml
# kiosk01.atomos.yaml
description: Display in the entrance hall
```

A machine with a pool: the journal on `system`, kept for the security
evidence's period of its project's `retention`, and never more than 4 GiB of
it.

```yaml
# archive.atomos.yaml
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

Every command says of it that its journal is not tamper-evident until
atomos's own sealer is built (`unbuilt-journal-sealing`, operational).

## See also

- [`storage`](storage.md) — the pools, and the mount of the journal's dataset
- [`apt`](apt.md) — why apt and dpkg keep no log file
- [`hardening`](hardening.md) — what every daemon atomos enables is confined to
- [The test daemon](../boot/testd.md) — how a running machine is asked
