# journal

## Summary

Everything an atomos machine runs logs to the journal — atomos's own services,
every service a module enables, the kernel, everything — and nothing keeps a log
file of its own beside it. That is the owner's rule (2026-10-17), and no field
turns it off. This module decides where journald keeps what it is told and for
how long: on the first pool, in a subvolume of its own, where the machine has a
pool; in memory, at most 64 MiB, where it has none. Nothing is forwarded to a
syslog daemon, because there is none, and a build that would bring one — or
`logrotate` — stops.

## Parameters

```
journal:
  keep: 90d       # how long an entry is kept; a whole number of days
  size: 2GiB      # how much of the pool it may take; only with a pool
```

| Field | Type | Default | What it means |
| --- | --- | --- | --- |
| `keep` | days, `1d` to `3650d` | `90d` | Entries older than this are removed, in memory as on the pool (`MaxRetentionSec=`) |
| `size` | a binary size, at least `64MiB` | journald's own: a tenth of the pool, at most 4 GiB, always 15 % of it free | The most the journal takes of the pool (`SystemMaxUse=`). Refused on a machine without a pool: there the journal is in memory, at most 64 MiB, which is not a field |

Ninety days because the BSI's minimum standard for logging and detection (2.1,
November 2024) names that period: long enough to look back at an attack found
weeks after it began, and what the journal knows about people — addresses,
account names — is kept no longer than that unless somebody decides otherwise
for the law they operate under.

| What decides | What follows |
| --- | --- |
| A pool in `storage` | The journal on the first pool, in the dataset `<pool>/atomos-journal`, mounted at `/var/log/journal`; `Storage=persistent` |
| No pool | `Storage=volatile`: in memory, lost at every boot |
| Every machine | `RuntimeMaxUse=64M`; `Compress=yes`; `ForwardToSyslog=no` |

The build says which, among the decisions at the end of every build:

```
journal      kept on the pool system, 90 days,   because it is the first pool, and the journal has a
             a tenth of the pool at most          dataset of its own there; the 90 days are atomos's
                                                  own, as `journal.keep` is not written
```

## Prerequisites

None to install: journald is systemd's, and every image has it.
[`storage`](storage.md) mounts the journal's subvolume with the pool's others,
and a virtual machine's pool is made with it by the build; an installation's is
made by the installer, which is not built yet. Until the pool is mounted,
journald keeps what it is told in memory and moves it there afterwards — what
happens at the very start of a boot is on the pool too.

## Declared ports

None.

## Hardening

journald is systemd's own and runs as systemd ships it. What this module adds:

- **The subvolume is `noexec`**, besides `nodev` and `nosuid` as every mount
  here: nothing in the journal is ever run.
- **Its mount point is atomos's.** A configuration that mounts a subvolume of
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
| Security | The pool's subvolume `noexec`, `nodev`, `nosuid`, its mount point atomos's | Nothing in the journal is run, and nobody mounts over it |
| Security | The journal's files as systemd's own rules make them: readable by `root`, `adm` and `systemd-journal` | CIS 6.1.1.1.2 asks for exactly that, and atomos changes nothing of it |
| Security | Ninety days unless `keep` says otherwise | Long enough to look back at an attack found weeks later; what the journal knows about people is not kept longer by default |
| Stability | At most 64 MiB in memory; on a pool journald's share, 15 % always free | A machine never runs out of memory or of its pool for its own log; CIS 6.1.1.1.3 leaves the numbers to the site, and these are atomos's |
| Stability | The journal's dataset keeps room of its own, a ZFS `reservation` of `size` or a tenth of the pool at most 4 GiB ([storage](storage.md), Q-287) | A pool another writer filled once left journald unable to make a new file, and the rest of the boot unkept; now the journal's share is the journal's |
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
| `dnsmasq` | The journal | syslog: what it starts with, every lease it hands out |
| `chrony` | The journal | syslog; the file atomos writes for it has no `logdir` and no `log` line, so nothing is written into `/var/log/chrony` — the directory its unit makes stays empty |
| `atomos-keyring` | The journal, and the console | its standard error, each line with its priority — `<2>` the reason the machine stops, `<3>` an error, `<4>` a warning, `<6>` what it gave or kept — which journald takes as the line's level; the unit hands it to the console as well, where a vault that does not open says why |
| `atomos-dyndns` | The journal | its standard error, each line with its priority — `<3>` an error, `<4>` a warning, `<6>` what it did — which journald takes as the line's level ([dyndns](dyndns.md)) |
| PostgreSQL | The journal | its standard error: `log_destination = 'stderr'` and no collector of its own, so nothing is written into `/var/log/postgresql`, which Debian's own way of starting it would have ([postgres](postgres.md)) |
| The kiosk's session | The journal | its unit's standard output and error |
| `make-ssl-cert`, at the start of a machine with ssl-cert | The journal | its unit's standard output and error, `atomos-snakeoil.service`; it keeps no file of its own, and debconf, which it asks, keeps its answers in memory ([`apt`](apt.md#what-a-package-makes-for-one-machine)) |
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
| `size` and `keep` are written as journald reads them | `2GiB` is `2G` to journald |
| `/etc/systemd/journald.conf.d/syslog.conf` says `ForwardToSyslog=no` | Debian's file of that name is taken the place of, not changed |
| The first pool's filesystem holds the subvolume, the second's does not | Made where the pool is made |
| `keep` that is not days, `size` without a unit or under 64 MiB, `size` without a pool, a mount over `/var/log/journal` are refused | Each says what it would have taken |
| An installed log daemon or `logrotate` stops the build, naming what depends on it; one removed, recommended or suggested does not | The rule, and nothing a package merely mentions |
| After a real install, `dpkg.log` and `alternatives.log` are links to `/dev/null`, `wtmp`, `btmp` and `lastlog` are gone, and nothing under `/var/log` is a file the base image did not have | The package step keeps to the rule |

| Claim | Level | What is asked |
| --- | --- | --- |
| `journal:no_log_files` | L3 | No regular file under `/var/log` but the journal's and `wtmp.db`, the one exception of Q-145 — asked by `atomos-testd`, which walks it ([`no-log-files`](../boot/testd.md#the-file-it-reads)) |
| `journal:kept` | L3 | With a pool, journald said it moved the journal to `/var/log/journal/`; without one, that it never kept a journal anywhere but in memory |
| `journal:read_whole` | L3 | journald never names one of the files in `journald.conf.d`, which it does only to say a line was not read |
| `journal:dataset`, `journal:noexec` | L3 | `/var/log/journal` is the dataset `<pool>/atomos-journal`, mounted `noexec` |
| `journal:boot_kept` | L3 | A line said now, and synced, is in the kept journal under `/var/log/journal`, of this boot: journald writes there still. Broken by `journalctl --relinquish-var`, which sends it to memory; mended by `journalctl --flush` (Q-287) |
| `journal:not_forwarded` | L2 | What systemd makes of journald's configuration has `ForwardToSyslog` in effect as anything but `yes`: the last a file assigns, as later files override earlier ones |
| `journal:in_memory_at_most`, `journal:compressed`, `journal:keep`, `journal:size` | L2 | The same view has `RuntimeMaxUse=64M`, `Compress=yes`, the days and the size in effect — not only written somewhere in it, where a later file could say otherwise |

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
later. Of a machine without a pool and of one with a pool and a size it says
nothing about the files; of a line it does not know, it names the file and the
line. The `mechanism` stage runs it.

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
`journalctl` reads them all, and the size and the days hold for all of them
together.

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
storage:
  pools:
    - name: system
      disks: 2
      subvolumes:
        - name: srv
          path: /srv
journal:
  keep: 365d
  size: 4GiB
```

## See also

- [`storage`](storage.md) — the pools, and the mount of the journal's subvolume
- [`apt`](apt.md) — why apt and dpkg keep no log file
- [`hardening`](hardening.md) — what every daemon atomos enables is confined to
- [The test daemon](../boot/testd.md) — how a running machine is asked
