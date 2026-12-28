# What the programs atomos's images install take when they run

Two packages can each be installed and still not run together: two DNS
servers that both bind port 53 on every address, two time daemons that both
discipline the clock, two programs that both rewrite `/etc/resolv.conf`. The
conflict detection of roadmap M3.165 judges such pairs on what each program
takes: its sockets (`listen:`), its bus names (`dbus:`) and the exclusive
controls of state that have no file, port or name of their own
(`control:` -- the clock, a link's configuration, netfilter written at run
time, the resolver's configuration, the hardware watchdog, the journal).

Much of that is in no metadata. What a daemon binds follows from its
configuration and from defaults its documentation may or may not state: of
two resolvers one binds the wildcard on 53 and Unbound the loopback only;
connman runs a DNS proxy on 127.0.0.1; chrony steps the clock and refuses to
start where it may not. So atomos measures it: it runs each program of the
packages its example images install as its unit would, with the
configuration its package ships, and records what the program held and what
it attempted. The result is the **program behaviour catalogue**, two tables
in
[`crates/atomos-config/data`](../../crates/atomos-config/data/):

| Table | What it holds | Written by |
| --- | --- | --- |
| `program-behaviour.tab` | Facts, one a row: per package and program, why it was selected, how its start ended, every socket it held, every bus name it took, every privileged operation it attempted, and what its units and its control file declare | `program-behaviour.py generate`, on a build VM; never by hand |
| `program-controls.tab` | Which control of roadmap M3.165 each program takes, one row each, with its evidence: `observed`, or `unobservable:` and why | By hand, held to the first table |

The catalogue judges nothing. The conflict judgement (roadmap M3.167) and the
configuration readers (M3.168) read it; a reader's prediction for a packaged
configuration is held to what was observed here. Its observer -- the
generator's `observe`, which runs one package's programs in a root that is
there, given as its layers -- is the oracle a module's declared claims are
held to: the root an image's module configured, observed as the image would
run it (roadmap M3.166).

**What it measures** is what atomos's images install, not Debian's archive
(re-scoped 2026-12-24, block conflictrescope: people's own Debian additions
fell with the owner's decision of 2026-12-23 06:53 and with the Debian exit). Until
the Debian path ends (roadmap M24.29) those are the Debian packages of the
[examples](../../examples/), at the archive state the repository's lock
pins; from then on the recipes' outputs take their place, keyed by the
signed base-line index (M24.7) as they are keyed by the lock now.

## The facts

Every row is `package`, `version`, `program`, `fact`, `value` and `run`,
tab-separated, each field in the one escape of a table's column
(atomos-tsv's): a backslash, a tab, a line feed and a carriage return as
`\\`, `\t`, `\n` and `\r`, every other character as itself, in UTF-8. The
run names a run line of the table's header: its identifier, its date, the
archive state, the settle on an idle machine (the load lengthens it, below),
the generator's measurement and the generator's SHA-256 (its first 16
digits). The facts:

| Fact | Value | Example |
| --- | --- | --- |
| `selected` | Each criterion the package met (below) | `capabilities chronyd-restricted.service SYS_TIME` |
| `role` | A relation of the control file to a role virtual of Debian's virtual package list (`time-daemon`, `mail-transport-agent`, `httpd`, `ssh-server`, `resolvconf`, `dhcp-client`, `dbus-system-bus`), with its version range | `conflicts time-daemon` |
| `unit-conflicts` | A unit's `Conflicts=`, but the targets of shutdown and rescue every unit names | `chronyd-restricted.service` conflicts `systemd-timesyncd.service` |
| `outcome` | How the start ended: `running`, `completed` (a oneshot), `exited 0`, `does-not-start` with why, or `not-started` with why | `does-not-start ended 1: ... adjtimex(0x8001) failed : Operation not permitted` |
| `listen` | A socket the program held after it settled | `tcp ipv6 [::]:22 dev=- v6only=1 reuseport=0` |
| `listen-declared` | What a socket unit binds, as systemd.socket(5) says | `tcp ipv6 [::]:22 dev=- v6only=0 reuseport=0` |
| `bus` | A bus name the program took, with its bus | `system org.freedesktop.NetworkManager` |
| `bus-declared` | A name an activation file or a policy's `own` names | `system activation org.freedesktop.nm_dispatcher by NetworkManager-dispatcher.service` |
| `attempt` | A privileged operation the trace shows | `clock clock_adjtime EPERM`, `netfilter nftables NFT_MSG_NEWTABLE`, `rtnetlink RTM_NEWLINK dev=lo`, `sysctl kernel.pid_max`, `resolver /etc/resolv.conf`, `watchdog /dev/watchdog` |

An inet socket is written with the protocol, the family, the address or
wildcard, the port, the device it is bound to (`SO_BINDTODEVICE`),
`IPV6_V6ONLY` and `SO_REUSEPORT`. That is not yet all a `listen:` key holds
(roadmap M3.163, M3.165's note of 2026-12-24): UDP's `SO_REUSEADDR`, which
systemd sets on every inet socket a socket unit binds, with that socket's
owner (PID 1's, uid 0, not the unit's `User=`), and an abstract socket's
type are still to be recorded. A port the kernel
chose -- a bind(2) to port 0, a listen(2) or a send on a socket never bound
-- is drawn anew every run from the ephemeral range, and is said as
`ephemeral`: that the program takes one is the fact, not its number. A Unix
or abstract socket is written by its
name; a process id in a name is written `<pid>`, so that two runs of one
version say the same. A program's last words, kept beside a failed start,
have their times, process ids and addresses taken out for the same reason.

**The attempt is the fact.** The observation runs without privileges, so a
call that sets the clock or writes netfilter of the machine fails with
`EPERM`; the trace still shows it was made. A refused clock adjustment is
recorded as `clock ... EPERM`, and the program that gave up because of it as
`does-not-start`. Writes a namespace's own objects allow -- its own
netfilter tables, its own links -- succeed and are recorded the same way.

## How the table is made

### 1. The archive state

The table is of one archive state: the one `ci/oracles/packages.lock` pins
(decision 0077). The generator fetches trixie's, trixie-updates' and
trixie-security's release files, checks each with gpgv against Debian's
keyring, and computes their state as atomos's engine does
(`atomos_engine::upstream::state_of`). Where it is not the lock's it
refuses: the procedure is to raise the lock and generate at once after it.
The table's header holds the lock's own lines: a release file of
trixie-updates or trixie-security that Debian signed again since the pin is
dated anew and indexes the same, and its date is no part of the state.

```console
$ cargo xtask oracle update
$ python3 -I crates/atomos-config/data/program-behaviour.py generate \
      --work /srv/work/<scratch>
```

atomos-conformance's rule C-BEHAVIOUR-1 (CONTRIBUTING §13), in the lint stage, holds the table and the
lock to one state -- the table's header is the lock's own `archive`,
`release` and `index` lines -- so a raise of the lock that leaves the table
behind fails it: a raise is a generation, about six minutes on a build VM
that has strace. Two raises of the lock in one batch of QA's are
one raise: the table is generated once, on the batch's top, at the state its
lock names. A package whose version the table already measured keeps its
rows while they are of the generator's measurement; `--all` measures every
package again, and `--only` the packages it names -- refused where it would
leave another without rows of its version and of this measurement.

**The measurement.** The generator says what it measures as a number,
`MEASUREMENT`, and every run line names the measurement its rows were
measured by, beside the generator's digest. A change of the generator that
changes what it records of a program raises the number: the generator then
measures again every package whose rows are of an older one, and rule C-BEHAVIOUR-1
fails a table that still holds a run of an older measurement -- so that a
new kind of attempt, learned by the generator, is not missed in the rows of
packages whose version did not move. A change that records nothing new --
a refactoring, a faster way to the same facts -- leaves it, and a run is
not spent on it. Which of the two a change is, is said in the change: the
test `the_catalogue_reads_its_measurement_beside_its_code` holds the number
beside a digest of the generator's code (its syntax tree as Debian 13's
Python 3.13 dumps it, docstrings and
comments left out), fails when the code changes and the number does not,
and says which of the two to write.

A run stopped -- by a fault of the generator, by the machine -- is run
again whole: it measures tens of packages, and nothing of a stopped run is
kept.

### 2. The selection

The packages the example images install, and nothing else of the archive:

- **What each machine installs, by name**, is
  [`crates/atomos-modules/data/example-installs.tab`](../../crates/atomos-modules/data/example-installs.tab):
  a line a machine of every project under `examples/`, with every name a
  step of its plan declares it installs (Q-090). atomos-modules' test
  `the_list_of_what_each_example_machine_installs_is_its_plan_s` derives
  the plans and holds the list to them byte for byte, so a module or an
  example that installs something else fails it until the list is written
  again (`cargo xtask build golden --package atomos-modules --test installs`) -- and the catalogue
  is generated again at the next raise of the lock.
- **What those names install** is each machine's names resolved in the base
  (below), as its image installs them: apt's simulation, Depends and
  Pre-Depends only, in the base mounted read-only. apt stands in for
  atomos's own resolver (`atomos_engine::resolve`, [the
  packages](packages.md)), which installs an image step by step: the two
  agree on what a name depends on, and may choose differently between the
  alternatives of a relation or the providers of a virtual package. With
  the base's own packages -- every image's root -- they are the
  candidates, each at the version the archive's index names, or the run
  stops: the base and the index are of one state.

Each candidate's `.deb` is fetched, held to the index's SHA-256, and read:
it is selected for each criterion it meets.

| Criterion | Met by |
| --- | --- |
| `capabilities <unit> <caps>` | A unit that keeps a network or kernel capability: root with a bounding set that holds one, or another user given one by `AmbientCapabilities=` |
| `root-unbounded <unit>` | A unit run as root with no bounding set, or a bounding set of every capability |
| `socket-unit <unit>` | A socket unit |
| `bus-name <bus> <name>` | An activation file or a policy's `own` or `own_prefix`, on the system or the session bus |
| `role-virtual <virtual>` | A provided role virtual |
| `system-service <unit>` | Any other system service |

The last criterion goes beyond roadmap M3.165's list. A service of no
privilege binds what its configuration says -- a web application on 8080, an
exporter on 9100 -- and a `listen:` claim is a claim whoever holds it
(decision 0275), so it is selected too, and said apart.

A unit, activation file or policy file that does not read is reported with
its file and line, and the generator stops: it never guesses what a malformed
file meant.

### 3. The roots

Each selected package runs in a root it is installed in as an image installs it: on
Debian's essential and required packages, the root every image starts from
(the [`apt`](../modules/apt.md) module's `ROOT`), and systemd, which every
image boots; the package installed by apt with `Depends` and `Pre-Depends`
only, Recommends off, maintainer scripts run, no service started
(`policy-rc.d`). apt fetches what the package needs first, with the network;
it installs -- and runs the maintainer scripts -- in a network namespace of
its own, without one, in a root entered by `pivot_root(2)`. The root is
given what a machine has and no package ships, the same on every build VM:
the name `localhost` -- the namespace's and `/etc/hostname`'s -- and
Debian's hosts file before apt runs, so that a maintainer script that asks
`hostname --fqdn` is answered as on a machine, never with the build VM's
name; and after it, a resolver configuration naming 192.0.2.53, a
documentation address nothing answers -- but where a package made one of
them a link of its own, as systemd-resolved does. A
program that does not start under that policy -- Unbound without
`dns-root-data` -- is recorded as not starting, never as listening on
nothing. A package apt or dpkg refuses is recorded as `not-installable`,
with apt's last error; a root that could not be laid for the machine's
sake -- the mirror out of reach, a copy past its deadline -- is tried once
more and then stops the run, so that no fault of a machine's is recorded
as a fact of a package's.

The base is laid once a run, by mmdebstrap without privileges, and its
release files are checked to be the ones the state was computed from. Each
package's root is a reflink copy of the base (a third of a second on XFS)
with the package installed in it. An overlay over the base would be cheaper
still, but dpkg renames across its layers and fails (`EXDEV`). A root of its
own per package, rather than one root holding everything, is what keeps a
package's dependencies its own: one package's configuration never decides
how another program starts.

### 4. The observation

Each program -- a system unit, a user unit, a D-Bus activation file's program
the bus would start itself -- runs in user, mount, network, PID, IPC and UTS
namespaces of its own, which an unprivileged user may make; nothing of it
runs with a privilege of the machine:

- the root as an overlay of the package's root with an upper layer that is
  thrown away, `/proc`, a read-only `/sys`, a fresh `/run` and `/tmp`, the
  usual character devices, the root's tmpfiles applied as at boot;
- a loopback and a dummy `eth0` with `192.0.2.1/24` and `2001:db8::1/64`
  (RFC 5737 and RFC 3849 documentation addresses) and a fixed MAC, so that its
  link-local address is the same every run;
- a mount and a PID namespace of the program's own inside those, its root
  entered by `pivot_root(2)` with the old root detached and its own `/proc`:
  a program that runs as root there holds `CAP_SYS_CHROOT`, with which it
  could climb out of a `chroot(2)`, and could reach the observer's files
  through another process's `/proc/<pid>/root`; neither leads anywhere;
- a private system bus and a private session bus, each watched for
  `NameOwnerChanged`;
- a socket at `/dev/log` that takes the program's syslog.

The program is started as its unit starts it: the units it requires of its
own package first -- waited for where it is ordered after them (`After=`),
a oneshot until it ends and another for the settle, and started with it
where it is not, as systemd orders them -- then `ExecStartPre`, `ExecStart` and `ExecStartPost` with
the unit's prefixes and specifiers, its `User=` and `Group=`, its
`AmbientCapabilities=`, its environment and environment files, its runtime,
state, cache, logs and configuration directories. A user unit runs as a
person, `uid` 1000, on the session bus. A template runs as the instances its
package names (`DefaultInstance=`, another unit's dependency, a shipped
link). It runs under `strace`, and after it settled `ss` lists every
socket a process of its PID namespace holds, whether or not the
trace shows a call of that process's: a daemon's child that holds what its
parent bound and only waits is the program's too. A bus name is the
program's that sent the `RequestName` naming it whole; one only a unit it
requires asked for is that unit's, measured as its own program.

**The settle follows the load.** A program is given six seconds on a
machine no busier than its processors, and as many times longer as the
load average is beyond them, up to six times: 31 s at a load of 334 on 64
processors. On a shared build VM a program's start waits for a processor,
and a listener up after a fixed settle came and went between two runs
(measurement 0198, nine packages); the settle follows the load at each
program's start, read from the machine's load average.

The trace is strace's, not the audit subsystem's: audit rules are the
initial namespace's to set, which takes `CAP_AUDIT_CONTROL` of the machine,
and would record every process of the machine; ptrace(2) needs nothing but
the tracee, and strace decodes what the table says -- the netlink messages
by their type, the netfilter subsystems' by theirs, the socket options --
where audit records a syscall's raw arguments. strace's seccomp filter keeps
it to the calls named: the launcher is root of its user namespace, so strace
loads the filter without setting `no_new_privs`, and a set-user-ID helper a
program runs keeps its privilege.

What is not applied: the unit's sandboxing directives (`ProtectSystem=`,
`PrivateNetwork=`, `RestrictAddressFamilies=` and the like). They only
narrow what a program may do, so a program observed without them is observed
taking at least what it takes with them. A program that needs systemd itself
as PID 1, or a peer on the network, ends early or does less; its outcome
says so.

## The controls

`program-controls.tab` is written by hand, as plain text: a row per package,
program and control, tab-separated, with its evidence; a program is named as
its unit is, the table's escapes taken out (a unit `a\x2db.service` is
written so, though the table writes its backslash doubled). The generator
does not read it; atomos-conformance's rule C-BEHAVIOUR-1 holds it to the table both
ways, in the lint stage, over what the index holds:

- an attempt in the table with no row fails, and the finding says the row
  to write;
- a row that says `observed` and whose attempt the table does not hold fails;
- a row whose attempt no namespace can show says `unobservable:` with why,
  and where the control is written down; one that says so while the table
  holds its attempt fails, as does an attempt of a kind the rule does not
  map -- a kind the generator learns is mapped in the rule first.

Both go beyond roadmap M3.165 point 5, which asks for an attempt with no row
to fail the generator. The check is the lint stage's rather than the
generator's, so that it holds the table as it is committed -- after a merge,
after a hand's edit -- and not only as it was written; and it holds the
reverse too, so that a row whose attempt a new generation no longer shows
does not stay as evidence of nothing. The reverse is only as good as the
settle: an attempt made after it is not in the table, which is why the
settle follows the load.

The rows are never derived from capabilities: `CAP_NET_ADMIN` says a program
may write the firewall, not that it does. An attempt maps to a control as:

| Attempt | Control |
| --- | --- |
| `clock` | `clock` |
| `netfilter` | `netfilter` |
| `rtnetlink` | `link@` |
| `link` (an interface's ioctl) | `link@` |
| `resolver` | `resolver-configuration` |
| `watchdog` | `device@watchdog` |
| `tpm` | `device@tpm` |
| `rfkill` | `device@rfkill` |
| `journal` | `journal` |

A control ending in `@` takes its instance -- an interface -- from the
program's configuration. Four are written by hand only, with no attempt
that shows them: `wireless-supplicant@` (a supplicant's nl80211 commands are
generic netlink, whose commands strace does not decode, to a wireless device
the namespace does not have), `wired-supplicant@` (a supplicant's EAPOL,
IEEE 802.1X on a wired interface, begins only when an authenticator
answers, and the namespace has none), `power` and `screen`. The functions a network
offers (`dns@<net>`, `dhcpv4@<net>`, `ntp@<net>`) are not rows: they follow
from the listens. Nor are writes under `/proc/sys`: a sysctl is an
ownership key of its own (`sysctl:`, decision 0275), which the table records
as an attempt for the judgement to read.

## What a run costs

The table of the archive state of 2026-12-24 (`1c6eeb8f`; [measurement
0198](../measurements/0198-the-program-behaviour-catalogue-generated.md),
its amendment): the 9 machines of the examples install 660 packages with
the base's, of which 27 are selected; a run took 332 s on an idle build VM
and 410 s on a loaded one -- the base 8 s, the resolution 11 to 30 s, the
selection 8 s, the observation 305 to 363 s, nearly all of it systemd's
own units, one after another in one package's root -- and wrote 49,608
bytes. The two runs measured the same rows. Before the re-scope the
catalogue selected 1,706 of 1,807 of Debian's packages, a run took 66
minutes and its table was 902 kB; what an image does not install is no
longer measured.

Two runs of the archive selection differed in 28 to 29 of the 1,706
packages: names a program draws at random (a socket's, a temporary
file's), ports it draws, last words with a number the generator does not
yet take out, and a few whose facts depend on timing. With the settle
following the load (above) three were of timing, and four D-Bus helpers
that exit when idle were seen running or exited as the load lengthened the
settle. A raise's review reads such rows as noise until the generator says
them alike.

## What it does not see

- **What only a peer starts.** What a program does once a peer answers
  is not seen: a DHCP client that gets no offer writes no resolver
  configuration, and a supplicant that meets no authenticator takes no
  port (`wired-supplicant@`'s row says `unobservable:`). A time daemon
  that reaches no server is seen adjusting the clock only where it tries
  at its start, as chrony does.
- **What only systemd as PID 1 gives.** A program that asks systemd's own
  bus, a socket-activated one handed no socket, one that needs a cgroup
  delegated to it: each says how it ended.
- **What a package's configuration does not enable.** A daemon whose
  packaged configuration starts nothing records nothing; what it would take
  configured otherwise is the configuration readers' to predict (M3.168).
- **A package no example installs.** The catalogue is of atomos's images,
  not of the archive: a package a project adds of its own is that
  project's to tend (the owner, 2026-12-23 06:53).
- **A package in the image's company.** Each package runs in a root of its
  own (above), not in the image's whole set: a program whose behaviour
  another package of its image changes -- a configuration it reads, a
  plug-in it loads, its very binary -- is observed without it. Two of the
  images' central daemons are seen so: `nginx.service` is not started,
  its unit being `nginx-common`'s and its binary `nginx`'s, and Unbound
  does not start without `dns-root-data`, which gw01 and the studio's
  router install beside it. One root per machine is planned (roadmap
  M3.269).
- **An example's change, until the lock is raised.** The table is not tied
  to the list it was measured from: a module that comes to install
  another daemon is measured at the next raise of the lock, when §13 has
  the table generated again. The judgement's block (roadmap M3.167), the
  table's first reader, ties them.
- **A dependency's change.** A package is measured again when its own
  version changes. A new version of what it depends on -- `dns-root-data`
  under Unbound -- leaves its rows as they are until `--all`.
