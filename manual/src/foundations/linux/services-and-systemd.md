---
type: explanation
---

# Services and systemd

A server runs dozens of programs that have to start in the right order, start
again when they fail, stop cleanly and leave a record of what they did. The
program that does this is the **service manager**, process 1 of the running
system, and on Debian it is **systemd**. This page explains the units
systemd manages, how it orders them at boot, what happens to a service over
its life, and how it keeps the journal.

This page builds on
[The kernel, processes and files](kernel-processes-and-files.md).

## From scripts to units

The first Unix systems started their daemons from a shell script, `/etc/rc`.
System V init, which Linux distributions used for twenty years, split that
script into one per service and ran them in a fixed order of numbered
*runlevels*. It had three weaknesses that grew with the machines: the order
was written by hand as numbers, nothing watched a daemon after it started,
and a daemon that forked into the background could escape any record of
which processes belonged to it.

systemd, begun in 2010 and Debian's default since Debian 8 in 2015, replaces
the scripts with **unit files**: short declarations of *what* a service is,
from which systemd works out *how* to start it. Debian 13 ships systemd 257.

```text
[Unit]
Description=A small web server
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/bin/example-server --port 8080
Restart=on-failure
User=example

[Install]
WantedBy=multi-user.target
```

The file has three sections. `[Unit]` says what the unit is and how it
relates to others, `[Service]` how to run it, and `[Install]` where it is
hooked in when it is enabled.

## Kinds of unit

A unit is named by its file, and the suffix says its kind:

| Kind | What it stands for |
| --- | --- |
| `.service` | a process or group of processes systemd starts and watches |
| `.socket` | a socket systemd listens on, starting its service at the first connection |
| `.target` | a named point in the start, a group of other units |
| `.timer` | a time at which another unit is started, the successor of `cron` |
| `.mount` | a file system mounted at a path |
| `.path` | a path watched for a change |
| `.slice`, `.scope` | a group of processes and the resources it may hold |
| `.device` | a device the kernel announced, as udev names it |

Units are read from `/usr/lib/systemd/system`, where packages put theirs,
and from `/etc/systemd/system`, where the administrator puts theirs. A
*drop-in*, a file in `<unit>.d/` beside it, changes single settings of a unit
without replacing the file, which lets a system harden a package's service
while the package keeps its own unit.

## Ordering and dependencies

{{#diagram services-and-systemd}}

systemd separates two questions that init scripts mixed up:

- **Whether** a unit is needed. `Wants=` pulls another unit in; `Requires=`
  pulls it in and stops this unit if the other one fails or stops. `Upholds=`
  starts the other unit again whenever it is found stopped.
- **When**, relative to others. `After=` and `Before=` order two units that
  are both being started, and say nothing about whether either is.

At boot systemd starts the **default target**, usually `multi-user.target`
or, with a screen, `graphical.target`, and gathers everything it wants,
recursively, into one *transaction*. It sorts the transaction by the
ordering relations and starts every unit whose predecessors are done, in
parallel. A machine with many services therefore boots in the time its
longest chain takes, not in the sum of all.

Socket activation goes one step further: systemd creates a service's
listening socket itself, early, and starts the service only when the first
client connects. Clients can connect before the service runs, and the
kernel queues them.

Some targets are fixed points that other units wait for:

| Target | Reached when |
| --- | --- |
| `local-fs.target` | the local file systems are mounted |
| `network-online.target` | the network is configured, as far as something says it is |
| `multi-user.target` | the system is ready for logins and services |
| `graphical.target` | a graphical login is ready too |
| `boot-complete.target` | every unit that says the boot worked has succeeded |

## The life of a service

{{#diagram services-and-systemd-states}}

A service is *inactive* until something starts it. While its program starts
it is *activating*; once systemd considers it started it is *active*. When
systemd considers it started depends on its `Type=`:

- `simple` and `exec`: as soon as the program was started, or executed;
- `notify`: when the program itself says *ready* over a socket, by
  `sd_notify`, the most precise of them;
- `oneshot`: when the program has finished, for a task rather than a
  daemon;
- `forking`: when the first process exited and left a daemon behind, the old
  way, kept for old programs.

A service that exits with an error, is killed by a signal or stops answering
its *watchdog* in time becomes *failed*. `Restart=` decides whether systemd
starts it again, and `RestartSec=` and the start limits how often, so that a
service that fails at once is not started in a tight loop.

Every service runs in a **control group** of its own, a kernel object that
holds all its processes, however they fork. systemd can therefore stop a
service completely by killing every process in its group, count its memory
and processor use, and hold it to limits such as `MemoryMax=` and
`TasksMax=`. The same groups are how
[Isolating a process](isolating-a-process.md) confines a service.

## The journal

systemd's journal daemon, `systemd-journald`, collects everything services
write to their standard output and error, the kernel's messages and what
programs send it directly, as *structured* entries: each with the time, the
unit, the process, the priority and any fields of the program's own. It
keeps them in indexed binary files, in `/var/log/journal` when that
directory exists and in `/run/log/journal` in memory otherwise, and
`journalctl` reads them, filtered by unit, priority, boot or time. On a
disk, it keeps each user's entries in a file of their own
(`SplitMode=uid`), which that user may read; the system's file, and with it
the whole journal, is for the groups `systemd-journal` and `adm`.

The journal can also *seal* its files: at the end of every interval, an
*epoch*, it writes a tag
computed from a key that it then advances and forgets. An attacker who later
takes the machine cannot recompute the tags of earlier entries, so a changed
past is detectable with the verification key kept elsewhere. This is
*forward-secure sealing*.

## Caveats

- **A unit's defaults are permissive.** A unit that says nothing about it runs
  as root, sees the whole file system, may use every system call and reach
  every network. The sandboxing options exist, but each has to be written.
- **`After=` is not `Wants=`.** Ordering a unit after another does not start
  the other, and wanting it does not order it. Many boot races come from a
  unit that has one relation and needs both.
- **"Network online" is vague.** `network-online.target` is reached when the
  network manager says it is, which may be before the one address a service
  needs is up. A service that needs a particular address or route has to
  wait for that, or tolerate its absence.
- **Restarting hides faults.** A service that crashes and is restarted every
  few seconds looks up to a casual glance. The journal and the restart
  counter show it.
- **The journal is not tamper-proof on its own.** Sealing makes a changed past
  detectable, not impossible, and only for someone who checks with the key.
  Entries an attacker writes after taking the machine are sealed like any
  others.
- **The manager is in the trusted base.** systemd runs as root with every
  right, and a flaw in process 1 or in what it parses is a flaw of the whole
  machine.

## Where atomos uses it

- Every service on an atomos machine runs under systemd, and every unit
  atomos writes comes from one place in atomos, which applies the whole
  hardening baseline and gives no module a way to leave any of it out; a
  daemon a package ships gets a hardening drop-in of its own.
- An atomos machine has no `/etc/fstab`: its file systems and ZFS datasets
  are mounted by mount units atomos writes.
- An update is kept only when `boot-complete.target` is reached in time, the
  units that say a boot works being required by it, as
  [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  explains.
- An atomos machine that keeps its journal on a pool splits it by person,
  so that each person reads the entries of their own programs, and does
  not seal it yet: the journal is not tamper-evident until atomos seals it
  itself, as [Journal integrity](../../concepts/journal-integrity.md)
  explains.
- A project never writes a unit: a service runs because a module that needs
  it describes it. [Choose where a program of your own
  runs](../../guides/services/choose-where-a-program-runs.md) is the guide to
  declaring a service of the project's, and [Workloads and the entries that
  keep their data](../../concepts/workloads.md) explains the other way a
  program of a project's runs, from an image in the cluster.

## Specifications

- [systemd.unit(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html),
  unit configuration
- [systemd.service(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html),
  service unit configuration
- [systemd.special(7)](https://www.freedesktop.org/software/systemd/man/latest/systemd.special.html),
  the special targets
- [sd_notify(3)](https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html),
  the readiness protocol
- [systemd-journald.service(8)](https://www.freedesktop.org/software/systemd/man/latest/systemd-journald.service.html)
  and the [journal file format](https://systemd.io/JOURNAL_FILE_FORMAT/)
- [cgroup-v2](https://docs.kernel.org/admin-guide/cgroup-v2.html),
  *Control Group v2*, the Linux kernel's documentation
- G. A. Marson and B. Poettering,
  [*Practical Secure Logging*](https://eprint.iacr.org/2013/397),
  ESORICS 2013, the scheme behind sealing

## Related

- [Isolating a process](isolating-a-process.md), what a unit's sandboxing
  options do
- [Users, permissions and capabilities](users-and-permissions.md), who a
  service runs as
- [D-Bus and Varlink](d-bus-and-varlink.md), how systemd is asked to act
- [A/B updates and boot counting](../boot/ab-updates.md), the boot that
  `boot-complete.target` judges
