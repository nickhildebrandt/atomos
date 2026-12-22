# journal

## Summary

Everything an atomos machine runs logs to the journal — atomos's own services,
every service a module enables, the kernel, everything — and nothing keeps a log
file of its own beside it. That is the owner's rule (2026-10-17), and no field
turns it off. This module decides where journald keeps what it is told and for
how long: on the first pool, in a dataset of its own, where the machine has a
pool; in memory, at most 64 MiB, where it has none. Nothing is forwarded to a
syslog daemon, because there is none, and a build that would bring one — or
`logrotate` — stops.

## Parameters

```
journal:
  keep: 90d       # how long an entry is kept; a whole number of days
```

| Field | Type | Default | What it means |
| --- | --- | --- | --- |
| `keep` | days, `1d` to `3650d` | a choice, written on every machine; `90d` recommended | Entries older than this are removed, in memory as on the pool (`MaxRetentionSec=`) |

How much the journal takes is no field (decision 0100): journald's own bound,
a tenth of the pool that holds the state, at most 4 GiB, always 15 % of it
free; in memory, at most 64 MiB.

Ninety days because the BSI's minimum standard for logging and detection (2.1,
November 2024) names that period: long enough to look back at an attack found
weeks after it began, and what the journal knows about people — addresses,
account names — is kept no longer than that unless somebody decides otherwise
for the law they operate under.

| What decides | What follows |
| --- | --- |
| A pool in `pools` | The journal on the first pool, in the dataset `<pool>/atomos-journal`, mounted at `/var/log/journal`; `Storage=persistent` |
| No pool | `Storage=volatile`: in memory, lost at every boot |
| Every machine | `RuntimeMaxUse=64M`; `Compress=yes`; `ForwardToSyslog=no` |
| A pool, a vault opened at boot and an administrator to escrow to | `Seal=yes`, and the unit that makes the key pair at the first start ([sealed](#sealed)) |

The build says which, among the decisions at the end of every build:

```
journal      kept on the pool system, 90 days,   because it is the first pool, and the journal has a
             a tenth of the pool at most          dataset of its own there; the 90 days are atomos's
                                                  own, as `journal.keep` is not written
```

## Sealed

A journal kept on a pool is sealed with journald's Forward Secure Sealing
([Q-439](../QUESTIONS.md), [decision 0083](../decisions/0083-the-incident-assistant.md)),
so that an entry changed after it was sealed fails its verification.
The principle -- two keys, an epoch that only goes forward, what it proves
and what it does not -- is the manual's
[sealed journals](../../manual/src/concepts/sealed-journals.md); what this
module writes for it is:

- **`Seal=yes`** in `atomos.conf`, said rather than inherited, and
  **`SyncIntervalSec=1m`**: journald seals an epoch when the next entry
  comes in a later one, or when it syncs, every five minutes by default --
  so on a quiet machine the last entries stayed unsealed, and the sealing
  key unstepped, for up to five epochs. Synced each minute, a seal follows
  within the next epoch.
- **`atomos-journal-seal.service`**, at every start whose journal has no
  escrow in this machine's own directory
  (`ConditionPathExists=!/var/log/journal/%m/verification-key.vault`: an
  escrow under another machine ID does not count) -- the first, and one
  after a pair whose escrow was never written -- before journald moves the
  journal to the pool (`Before=systemd-journal-flush.service`), so that the
  first file on the pool is sealed: under `set -o pipefail`, `journalctl
  --setup-keys --force --interval=60s` makes the pair, the sealing key `fss`
  in `/var/log/journal/<machine ID>/`, and pipes the verification key into
  `atomos-keyring escrow /etc/atomos/journal-recipients <directory>
  /var/lib/atomos-journal-sealing`. The keyring moves `fss` into
  `/var/lib/atomos-journal-sealing` ([below](#the-sealing-key-is-never-snapshotted)),
  `0600`, and leaves a link in its place; encrypts the verification key to
  the keys listed -- every administrator the project admits and its
  recovery key, as the project's vault is -- writes the escrow
  `verification-key.vault` beside the journal, last (a project's vault of
  the one entry `journal-verification-key`), wipes the key, and says the
  escrow's SHA-256 on the console as well as in the journal
  (`StandardError=journal+console`). Whatever fails -- `journalctl` itself,
  a key it printed in a form not read, the move, the escrow -- the keyring
  takes away all it made, the sealing key, its link and the escrow, says so
  at the journal's critical level, and the next start makes a new pair.
- **`/etc/atomos/journal-recipients`**: the keys, one OpenSSH line each.
- **`libgcrypt20`**, in a step of its own: Debian 13's systemd 257 opens the
  library it seals and verifies with only when asked to (`dlopen`), so it is no
  dependency of systemd's, and atomos installs no recommended package --
  booted without it, `journalctl --setup-keys` failed with "Operation not
  supported".

**An epoch is a minute** where journald's default is fifteen: the entries an
intruder who became root changes without trace are those of the epoch they
arrived in. A tag of 64 bytes a minute in which something was written, and a
verification that steps through each epoch, measured on atomos's verifier at
about 5 us each -- ninety days of epochs in under a second
([measurement 0098](../measurements/0098-what-a-journal-s-verification-costs.md),
[`atomos_vault::sealing::INTERVAL`](../../crates/atomos-vault/src/sealing/mod.rs)).

**The sealing key is root's alone.** Debian's rules for the journal's
directory give the group `adm` read access by a default ACL to whatever is
made there -- the sealing key `journalctl` writes among it, measured on
Debian 13: with it, a reader could seal again, from the epoch they took it
in, what they later changed. The keyring writes it anew `0600` in a
directory that is root's alone (`0700`).

### The sealing key is never snapshotted

Every older state of the sealing key derives every later epoch's key. A
copy of it in a snapshot or a backup -- which keeps the key of its moment,
and which root on the machine can read or restore -- would let an intruder
seal again whatever was written since that copy, and sealing would prove
nothing. So the key lives where nothing snapshots it:

- **A dataset of its own**, `<first pool>/atomos-journal-sealing`, mounted
  at `/var/lib/atomos-journal-sealing`, root's alone, `noexec`, encrypted
  with the early key as the journal's is (journald reads the key as it
  moves the journal onto the pool, before the vault opens), and 16 MiB
  reserved: on a full pool ZFS could write no new copy of the key, and the
  key of an epoch gone would stay. journald reads `fss` at a path fixed in
  systemd -- `/var/log/journal/<machine ID>/fss` -- and `journalctl
  --setup-keys` writes it there whatever `--directory` says (measured on
  systemd 257), so the keyring moves it and leaves a link, which journald
  follows; the journal's own dataset, which backups take, holds the link
  alone.
- **Left out of every snapshot and backup**: ZFS has no property that
  forbids a snapshot, so atomos keeps the list, `Config::never_snapshotted`.
  `Config::backed_up` leaves those datasets out of each pool's list of the
  [backup](backup.md) (`/etc/atomos/backup/datasets/<pool>`), which is all
  its snapshots, sends, delegated powers and restores take: no ZFS command
  of the backup's is recursive, and the dataset sits right below the pool's
  root, which no list names, so nothing granted over a listed dataset
  reaches it. The build refuses a list that names it, the pool's root or a
  dataset further down. The claim `journal:sealing_key_never_snapshotted`
  holds the running machine to having no snapshot of it, no power of ZFS's
  delegated over it, and, where it is backed up, a list that leaves it out;
  its breaker takes a snapshot of it.
- **Not a tmpfs.** A key in memory alone is lost at every power loss: the
  machine would make a new pair -- and a new escrow -- at every start that
  followed one, and an escrow recorded once would no longer say which is the
  real one.

What ZFS still keeps is said in the manual's limits: the blocks a rewrite
frees are not overwritten at once (copy-on-write), and the last few
transaction groups can be rewound to.

**The unit runs as root** (§12b, `Root::JournalSealing`): journald, root,
reads the sealing key, and a user of the moment would leave it to whoever is
given its uid next. No capability, no socket of any family, its own PID
namespace, the journal's directory alone to write. Of the hardening baseline
it is spared `ProcSubset=pid` alone ([§15](../../CONTRIBUTING.md#15-exceptions)
item 13, `Exception::JournalSealing`): `journalctl --setup-keys` writes the
boot it was made in into the sealing key and reads it from
`/proc/sys/kernel/random/boot_id`, which that directive hides -- booted on
2026-12-15, no key was made without it. `ProtectProc=invisible` and
`ProtectKernelTunables` stay, and a test holds that no other unit of an image
lifts it.

**Verification runs off the machine, never on a schedule on it.** The
verification key derives every sealing key, old ones too: on the machine --
even for a scheduled check -- an intruder would take it and seal again what
they changed. Q-439's "its verification key in the project vault" is kept in
that sense: the escrow is a project's vault of one entry, encrypted to whom
the project's vault is, and travels with the journal.

**The escrow is held to the one the machine wrote.** Its recipients are
public keys in `/etc`, so whoever is root on the machine can write an escrow
of a key pair of their own and seal the whole journal again with it. The
escrow's SHA-256 leaves the machine as it is written, on its console --
where a virtual machine's host keeps the console's log, or the person
installing it reads it -- and `atomos_vault::sealing::opened` opens an
escrow only where its SHA-256 is the one recorded. No other channel exists
yet: the command line never reaches a machine after it is written (it keeps
no record past the build's), and the management server that takes the
SHA-256 at enrolment and keeps it is roadmap M17.2.

**What `journalctl --verify` passes is not yet proof.** It passes a file that
carries no seal at all, and one whose last entries came after its last seal.
atomos's own verifier (decision 0095, `atomos_vault::sealing`) proves a file
sealed only where it is put away, sealed continuously from its first entry
(`SEALED_CONTINUOUS`, the flag the correction of IACR ePrint 2023/867
verifies) and to its last object, every seal holding. Where it is verified:

- **The evidence of an incident** (roadmap M4.45) holds the escrow to its
  recorded SHA-256, opens it with an administrator's key
  (`atomos_vault::sealing::opened`) and judges every file with the verifier
  the key gives (`VerificationKey::verifier`, `Verifier::judged`) -- the
  interface built here for it.
- **Scheduled, by the management server**, with a key of its own added to
  the recipients then: roadmap M17.6, with the other claims asked of a device
  in operation.
- **At boot in the acceptance test**
  `a_machine_with_a_pool_seals_its_journal_and_a_changed_file_fails_its_verification`:
  the harness takes the escrow's SHA-256 from the machine's console, holds
  the escrow to it and opens it with the test project's administrator key;
  the machine's `journalctl --verify` passes every file put away with it,
  each sealed to its last entry and continuously. Then two controls that
  only the seal can fail: in a copy of a file put away, the lowest bit of an
  entry's time flipped -- `journalctl` still reads the entry, a microsecond
  off, and the verification fails at the tag that seals it, `Tag failed
  verification` -- and a key of another pair, which fails every file the
  same way. (A byte of an entry's text changed would fail the file's own
  hash as well, and prove nothing of the seal; and `journalctl --verify`
  without the key refuses a sealed file outright, so there is no keyless
  pass to compare with -- both measured on systemd 257.) The claim
  `journal:sealed` answers at every boot what holds without the key -- the
  sealing key root's in its own dataset and linked, no snapshot of that
  dataset, the escrow beside the journal, every file `SEALED_CONTINUOUS` --
  and `Seal=no` breaks it.
- **From the command line** (decisions 0093 and 0095):
  `atomos journal verify <machine> --from <dir> --escrow-sha256 SHA256:...`
  takes a copy of the machine's journal directory with its escrow, holds
  the escrow to the SHA-256 the console said, opens it with the
  administrator's key and verifies each file itself, as systemd 257's
  `journalctl --verify` checks one, running no program: systemd's FSPRG
  ported onto OpenSSL's `BIGNUM` (`atomos_cryptography::fsprg`) gives the
  key of every epoch from the verification key; the file is read as
  systemd reads it (`sealing::file`), every object walked and checked and
  every seal's HMAC computed (`sealing::verification`); every byte is
  untrusted. The verdict is `Verifier::judged`'s, every file verified up to
  its last seal whatever its name and state: `Sealed` to its end, `Empty`,
  `Active` -- the file journald still writes, under its stream's own name
  (`system.journal`, `user-<uid>.journal`, `sealing::active_stream`),
  proved to its last seal -- `Unsealed`, any other file with entries after
  its last seal, or `Unverified` and why. The copy comes to its worst
  file's conclusion and exits with its code: 0 proved; 3 incomplete, a file
  not proved to its end or no entry proved at all; 1 a file that could not
  be read; 4 a file that failed -- the codes `atomos scan` gives no verdict
  and a subject that is wrong. The key never leaves the process; nothing is
  fetched or cached.

**Where it is not built**: a machine whose image carries no keyring -- the
keyring comes with a vault opened at boot -- or whose project admits nobody
to escrow to keeps its journal unsealed, and every command says so
([`unbuilt-journal-sealing`](../warnings/unbuilt-journal-sealing.md)).

## Prerequisites

None to install: journald is systemd's, and every image has it. Where the
journal is sealed, the module installs `libgcrypt20` itself.
[`storage`](storage.md) mounts the journal's dataset with the pool's others,
and the machine makes it with its pool at its first start. Until the pool is mounted,
journald keeps what it is told in memory and moves it there afterwards — what
happens at the very start of a boot is on the pool too.

## Declared ports

None.

## Hardening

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
| Security | The journal's files as systemd's own rules make them: readable by `root`, `adm` and `systemd-journal` | CIS 6.1.1.1.2 asks for exactly that, and atomos changes nothing of it |
| Security | `keep` a choice written on every machine, ninety days the recommendation (decision 0100) | Long enough to look back at an attack found weeks later; what the journal knows about people is not kept longer than the file says |
| Stability | At most 64 MiB in memory; on a pool journald's share, 15 % always free | A machine never runs out of memory or of its pool for its own log; CIS 6.1.1.1.3 leaves the numbers to the site, and these are atomos's |
| Stability | The journal's dataset keeps room of its own, a ZFS `reservation` of a tenth of the pool at most 4 GiB ([storage](storage.md), Q-287) | A pool another writer filled once left journald unable to make a new file, and the rest of the boot unkept; now the journal's share is the journal's |
| Stability | Kept on the first pool where there is one, in memory where not | CIS 6.1.1.1.5 asks for persistent storage; a machine without a pool has nowhere persistent, and says so in its summary |
| Speed | `ForwardToSyslog=no` | journald does half the work for a short line: 250 ms against 540 for 100,000 |
| Speed | `Compress=yes`, written rather than inherited | A sixth more processor time on long lines for a journal a third of the size; CIS 6.1.1.1.6 |
| Speed | journald's own rate limit, 10,000 lines in 30 seconds a service | A service that floods the journal loses its own lines and slows nothing else |

Not taken: CIS 6.1.1.2, sending the journal to a collector with
`systemd-journal-upload`. Where a machine's journal goes beyond itself is the
forwarder Q-136 put off to the first need, and a collector is a machine of its
own.

What it costs: [measurement 0036](../measurements/0036-the-journal.md).

## Who logs where

Looked for on a built image and on a booted machine with every module that runs
a daemon (2026-10-17), and again with a package installed by hand on the running
machine; and again for every module since — the sites, the database, the
containers, the apps, the kiosk and the radio (2026-10-23). Every program
atomos installs, and what it does with what it has to say:

| Program | Where it writes | How |
| --- | --- | --- |
| The kernel, systemd, every unit | The journal | journald reads the kernel's ring buffer and every unit's standard output and error |
| `sshd`, `login`, `systemd-logind` | The journal | syslog, which on a machine without a syslog daemon is journald's |
| NetworkManager, `pppd` through it, `wpa_supplicant` | The journal | syslog, at NetworkManager's `INFO` |
| Unbound | The journal | syslog: what it starts with, and what it refuses |
| Kea | The journal | its standard output, which the journal takes: every lease, and the names its program gives them |
| `chrony` | The journal | syslog; the file atomos writes for it has no `logdir` and no `log` line, so nothing is written into `/var/log/chrony` — the directory its unit makes stays empty |
| atomos's own programs: its services, the compositor, the desktop's apps | The journal | through `atomos-journal` ([decision 0256](../decisions/0256-one-standard-of-logging-and-diagnosis.md)): journald's native protocol, each entry with its priority, the program's name, the place in the source that said it and, where it is one of the [catalogue's messages](#the-catalogue-of-messages), its `MESSAGE_ID`; at most 1,000 entries in 30 seconds from each line of the source, the rest counted and said as `entries-left-out` |
| `atomos-keyring` | The journal, and the console | its standard error, as text with each line's priority, which journald takes as the line's level: its units hand it to the console as well, where a vault that does not open says why, and only the stream reaches the console |
| `atomos-update`, `atomos-pools`, `atomos-ingress`, `atomos-feeds`, `atomos-search-feed` | The journal | their standard error, as text with each line's priority: each ends when its work is done, and journald learns the unit of a line sent by its socket from the sender's `/proc`, which a process that ended no longer has; the stream's unit it knows as the stream is opened |
| `atomos-init` | The kernel's log, which journald reads | `/dev/kmsg`, each line with its priority: it runs before journald |
| A helper that confines itself (decision 0139) | The journal | its standard error, as text with each line's priority: its list of calls holds no socket's |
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
| Without a pool: `Storage=volatile`, `RuntimeMaxUse=64M`, `Compress=yes`, `MaxRetentionSec=90d`, and no mount | Memory, bounded, ninety days |
| With a pool: `Storage=persistent`, the mount of `atomos-journal` from the first pool's label at `/var/log/journal`, `nodev,nosuid,noexec` | The first pool, and nothing run from it |
| `keep` and the bound in memory are written as journald reads them | `64MiB` is `64M` to journald |
| `/etc/systemd/journald.conf.d/syslog.conf` says `ForwardToSyslog=no` | Debian's file of that name is taken the place of, not changed |
| The first pool holds the dataset, the second does not | Made where the pool is made |
| `keep` that is not days, `size` (removed: journald's share is the standard's bound, decision 0100), a mount over `/var/log/journal` are refused | Each says what it would have taken |
| An installed log daemon or `logrotate` stops the build, naming what depends on it; one removed, recommended or suggested does not | The rule, and nothing a package merely mentions |
| After a real install, `dpkg.log` and `alternatives.log` are links to `/dev/null`, `wtmp`, `btmp` and `lastlog` are gone, and nothing under `/var/log` is a file no package ships | The package step keeps to the rule |
| A pool, a vault opened at boot and keys to escrow to: `Seal=yes`, the recipients listed, and the sealing unit early, root, no socket, before the flush | Sealed from the first file on the pool |
| The sealing unit lacks `ProcSubset=` alone of the baseline, says why and declares it (`X-AtomosWholeProc=`), and is the one unit of the image the module confines without it; the build's audit holds every other unit of every image to it | §15.13, and no wider |
| Where it seals, a step installs `libgcrypt20`; where it does not, none does | systemd 257 opens it only when asked to seal |
| No keyring, or nobody to escrow to: no `Seal=`, no unit, no list | Nothing sealed with a key nobody can verify with |
| `atomos-keyring escrow`, over a pipe: the escrow opens with each recipient's key and no other, the key is nowhere in it in the clear, `fss` made `0600`; what is no key leaves `fss` alone; a key not escrowed takes `fss` away | The key leaves the machine encrypted, or the pair goes |
| The oracle `journalctl_and_atomos_verify_a_journal_sealed_with_the_escrowed_key_and_fail_a_changed_one`: journald in a namespace of its own seals with the pair `journalctl --setup-keys` made and the keyring escrowed; atomos's verifier and `journalctl --verify`, with the key the administrator opens, both pass every file put away, both fail the file an entry's time was flipped in, and both fail every file with another key | The whole chain, by the programs that run it and by atomos's own verifier |
| The oracle `journalctl_agrees_with_atomos_on_every_file_journald_sealed_and_every_change_to_one`, against journalctl 257.13 alone: journals journald seals with epochs of one and two seconds, rotated, compact and wide, keyed and unkeyed, compressed; every file as left and without its final seals, with its key and with keys of another seed and other epochs; and every file changed -- every header byte, bits across every object, types, flags, sizes, header fields, cut short, words swapped, epochs moved near, far and to where they wrap -- each change also sealed again by the tests' own resealer. The two agree on whether a file fails and at which tag, and on what a pass covers; where they part as decision 0095 says, the departure is named and counted; more than 8,000 files a run | The verifier is systemd's, check for check, behind the seal too |
| The QEMU test `a_machine_with_a_pool_seals_its_journal_and_a_changed_file_fails_its_verification`: the same on a booted machine, the escrow opened by the harness with the test project's administrator key, every file put away verified, a byte flipped in one failing it and the others still passing (booted 2026-12-15) | On the machine as built |

| Claim | Level | What is asked |
| --- | --- | --- |
| `journal:no_log_files` | L3 | No regular file under `/var/log` but the journal's and `wtmp.db`, the one exception of Q-145 — asked by `atomos-testd`, which walks it ([`no-log-files`](../boot/testd.md#the-file-it-reads)) |
| `journal:kept` | L3 | With a pool, journald said it moved the journal to `/var/log/journal/`; without one, that it never kept a journal anywhere but in memory |
| `journal:read_whole` | L3 | journald never names one of the files in `journald.conf.d`, which it does only to say a line was not read |
| `journal:dataset`, `journal:noexec` | L3 | `/var/log/journal` is the dataset `<pool>/atomos-journal`, mounted `noexec` |
| `journal:sealed` | L3 | Where the journal is sealed: the sealing key `0600` and root's, the escrow beside it a project's vault, and every file of the machine's journal carrying journald's `SEALED` flag. Broken by `Seal=no` in a drop-in, journald restarted and the file rotated; mended by taking it away, restarting and rotating, and removing the file begun unsealed. Not built, and why, where the machine does not seal |
| `journal:sealing_key_never_snapshotted` | L3 | Where the journal is sealed: no snapshot of `<pool>/atomos-journal-sealing`, no power of ZFS's delegated over it (`zfs allow` says nothing, of it or of its pool), and where the machine is backed up, its pool's list of the backup's there and not naming it. Broken by a snapshot of it, mended by destroying that snapshot. Not built, and why, where the machine does not seal |
| `journal:boot_kept` | L3 | A line said now, and synced, is in the kept journal under `/var/log/journal`, of this boot: journald writes there still. Broken by `journalctl --relinquish-var`, which sends it to memory; mended by `journalctl --flush` (Q-287) |
| `journal:not_forwarded` | L2 | What systemd makes of journald's configuration has `ForwardToSyslog` in effect as anything but `yes`: the last a file assigns, as later files override earlier ones |
| `journal:in_memory_at_most`, `journal:compressed`, `journal:keep` | L2 | The same view has `RuntimeMaxUse=64M`, `Compress=yes` and the days in effect — not only written somewhere in it, where a later file could say otherwise |

**Its fault**: the kept machine of
`atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s` keeps its
journal on its pool, and loses its power while journald writes there — its
reset button, as `atomos test` presses it. In the boot after, the journal is
kept on the pool again and its configuration read whole. And it has its
writable layer and its pool filled and emptied (Q-265): the journal's
reservation keeps its room, so `journal:boot_kept` holds after it — journald
wrote the boot to the pool throughout.

Stopped short of, on purpose: journald does not say how long it keeps anything,
and waiting ninety days is not a test; and the limit it does say is the smaller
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
what to do. `systemd-journal-catalog-update.service` compiles it with
systemd's own at the first boot of an image, and `journalctl -x` then
explains an entry of atomos's as it explains one of systemd's:

```text
journalctl -x MESSAGE_ID=fdace22a75b84508b6bb5001fb225e10
```

| Name | Identifier | Priority | Said by |
| --- | --- | --- | --- |
| `entries-left-out` | `fdace22a75b84508b6bb5001fb225e10` | warning | every program of atomos's, when a line of its source said more than 1,000 entries in 30 seconds: the count, at that line |
| `hardware-claim` | `7d7c86db3e4546c5a5ce95cbb7efa89f` | info, warning or error, by the verdict | the hardware test harness ([decision 0263](../decisions/0263-the-hardware-test-harness.md)), for each claim it measured on the machine: the claim, its verdict, its measures and the record whole |

The catalogue is written once, in `atomos_journal::message`; a test or a
reader matches an entry by its identifier, never by its words. Its
messages are the operational kind of the one catalogue of findings
([decision 0154](../decisions/0154-one-taxonomy-of-findings.md),
[the findings](../warnings/README.md)): what a machine met while it ran,
recorded and shown, never acknowledged. A message's name is never the
identifier of a finding of the configuration's catalogue: the two are one
name space.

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

**`journalctl` needs a member of `systemd-journal` or `adm`, or root.** That is
systemd's rule, and the reason a person's account is not given either by
default.

## Example

The smallest configuration there is: no pool, so the journal is in memory for
the boot, 64 MiB at most, ninety days for a machine that runs that long.

```yaml
# kiosk01.atomos.yaml
description: Display in the entrance hall
```

A machine with a pool: the journal on `system`, kept a year, and never more than
4 GiB of it.

```yaml
# archive.atomos.yaml
pools:
  - name: system
    disks: 2
    datasets:
      - name: srv
        path: /srv
journal:
  keep: 365d

acknowledge:
  - warning: data-without-backup
    because: the page shows the machine alone, without the hub its site would have
  - warning: unbuilt-journal-sealing
    because: the journal is sealed once the keyring escrows its key, and is kept unsealed until then
```

## See also

- [`storage`](storage.md) — the pools, and the mount of the journal's dataset
- [`apt`](apt.md) — why apt and dpkg keep no log file
- [`hardening`](hardening.md) — what every daemon atomos enables is confined to
- [The test daemon](../boot/testd.md) — how a running machine is asked
