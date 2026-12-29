# 0365 -- The lock's record is reached by its compositor alone: the program is laid executable only, and the kernel starts it undumpable

**Date:** 2026-12-25 · **Status:** accepted 2026-12-25 -- the
coordinator's ruling on lane lockrecord's independent review: it lands as
the strict improvement it is, and the seat at a restart, which it leaves
open, is the brief 02-seatrestart's (the brief lockrecord, from the
security review of greetermode at foldw, 2026-12-24: roadmap M22.109's
"Open", which stays open for that); amended 2026-12-28 ("The seat at a
restart", below: the race shown on a machine and closed by the system
bus's policy -- the coordinator's ruling of that day on lane
seatrestart's measurement, which amends the ruling of 2026-12-25 that
named atomos's broker) ·
**Amends:** the security review's S3 as greetermode built it
(`atomos_compositor::lock_record`, roadmap M22.17 and M22.109 as amended
2026-12-23) · **Paragraphs:** §3, §12 ·
[the desktop module](../modules/desktop.md)

## Context

A desktop's session unit is started again whenever its compositor ends --
a crash, a kill by any process of the person's, a logout. So that no end
is a way past the lock, the compositor keeps whether its session is locked
in one byte of a sealed memfd that systemd holds in the unit's file
descriptor store and hands to the next compositor (S3). The compositor
writes the byte in place -- locked before a lock engages, unlocked once an
unlock is released -- and the next one starts unlocked only where it reads
exactly the unlocked byte.

The compositor runs as its person. Every other program of that person may
signal it, and could reach its memory and descriptors unless it is
undumpable: `/proc/<pid>/fd/<n>` opens the file behind a descriptor anew,
for writing, to whoever may read the process's state
(`PTRACE_MODE_READ_FSCREDS`), and Yama's `ptrace_scope` guards only
attaching, never that. The compositor makes itself undumpable by a call,
`prctl(PR_SET_DUMPABLE, 0)`, as its first step -- but systemd hands the
record in at descriptor 3 before the program's first instruction. Between
the `execve(2)` and that call another process of the person's can open the
record anew, write it unlocked, keep it open for writing, and kill the
compositor at any later lock: the session comes back unlocked. The review
saw the call after the read; on develop the call already comes first, and
the moment stays all the same, since it lies before the program runs at
all. A test holds that moment open -- the compositor's dynamic loader
waits on a named pipe `LD_PRELOAD` names, after the exec and before any
instruction of the program's own -- and the attack succeeds there, every
time, on a program its person may read.

## Decision

1. **The fact is held by the service manager, written by the compositor
   alone.** The record stays in the unit's descriptor store: systemd's
   copy is PID 1's (its `/proc/1/fd` and `pidfd_getfd(2)` are root's), the
   store is told only by the unit's main process (`NotifyAccess=main`),
   and nothing of the person's can empty it while the unit runs.
2. **Undumpable from the exec, by a property of the file.** The
   compositor's program is laid `0711`, owned by root: executable, not
   readable, by the person it runs as. The kernel starts a program its
   user may not read undumpable (`fs/exec.c`, `would_dump`; `prctl(2)`,
   `PR_SET_DUMPABLE`), before its first instruction: `/proc/<pid>/fd`,
   `/proc/<pid>/mem`, `ptrace(2)` and `pidfd_getfd(2)` are refused to the
   person's other processes from the exec on. The mode is declared with
   the program (`[package.metadata.atomos]`'s `undumpable`,
   `atomos_programs::Program::mode`), laid by every writer of a program --
   the build's desktop, a module's mode less the bits it withholds, and the
   release's bundle -- and claimed on the running machine: the mode
   (`desktop:compositor/undumpable`, with a breaker that binds a readable
   copy over it) and the owner, root (`desktop:compositor/owner`, with a
   breaker that binds a copy of the same mode another user owns over it),
   for an owner reads by the owner's bits whatever the others' are. The
   moment before the exec is closed by the kernel too: systemd's executor
   holds the stored descriptor after it takes the person's credentials and
   before the `execve(2)`, and the kernel's change of credentials
   (`commit_creds`) sets that process's dumpability to `fs.suid_dumpable`,
   which the hardening claim `core_dumps/setuid` holds at 0. At 1 the
   process stays dumpable there, and the exec too starts the compositor
   dumpable whatever its mode, so it fails closed (3. below): the
   protection depends on `fs.suid_dumpable` not being 1. The program is open source and stripped:
   not reading it hides nothing and costs nothing; its panics' backtraces
   name no symbols either way.
3. **Checked where it matters, failing closed.** The compositor reads
   `PR_GET_DUMPABLE` as its first step, before it makes itself undumpable
   (`lock_record::FromExec`). A record handed to a compositor the kernel
   started dumpable is in doubt -- it may have been written, or be held
   open for writing, by another -- and the compositor serves no session on
   it (`Unkept::Exposed`): systemd starts it again until its start limit,
   and the session's `OnFailure=` puts the consoles on the screen. A first
   start is handed nothing, and makes its record after the call.
4. **What a record says.** Only the unlocked byte, read whole, starts
   unlocked; nothing, another byte, a read that fails, a record that
   cannot be taken, or a record in doubt starts locked or serves nothing.
   No record at all is a first start: the unit's first in its run, the
   record stored before any client is served and kept by systemd for the
   whole run, so that no lock engages before it exists. That departs from
   the brief's "no record means locked" on purpose: a run of the unit
   begins with no record whatever came before -- a boot, or an
   administrator's start after the unit was stopped or failed past its
   start limit -- and it begins as the session's login does, unlocked
   where the desktop logs its person in at boot. Ending a run is open to
   the person's programs (killing the compositor five times in ten
   seconds trips the start limit, and the consoles take the screen); a
   new run is not: starting the system unit again needs an
   administrator.

## Alternatives

- **A new write-sealed memfd for each change** (`F_SEAL_WRITE`, replaced
  with `FDSTOREREMOVE` and `FDSTORE`): a change becomes a message on PID
  1's notification socket, which any process may fill; between the removal
  and the new store the store is empty, and a crash there is a first start
  -- unlocked. Weaker than one byte written in place.
- **The login daemon or another system service holds the fact:** a
  message per change to a service that must tell the compositor from the
  person's other processes, which share its user, and that loses the fact
  at its own restart; the session's PAM session is systemd's, not the
  daemon's. The service manager already is a holder that is not the
  person.
- **A set-group-ID program** (ssh-agent's way to be undumpable): the unit
  runs with `NoNewPrivileges=yes` and `RestrictSUIDSGID=yes`, under which
  the bit changes nothing.
- **Undumpable by the call alone** (as built): leaves the moment above.

## What the person's programs can still do

Kill the compositor: it comes back as its record says. Stop it
(`SIGSTOP`) while it holds the session's control: the screen stays as it
was, nobody else takes the control, and the session is refused service,
not opened. Start a compositor of their own while the session's holds the
control: it is handed no record, its notifications would not be the
unit's main process's (`NotifyAccess=main`), and logind refuses it the
control (held on the machine, the control's refusal:
`no_program_of_hers_reaches_the_lock_s_record`). Restart the session's
unit, reset its failure or start it anew after its start limit -- each an
administrator's, refused to the person, as systemd asks whether the caller
may manage units before it looks at the unit's state (tried on the
machine on the running unit, each refused as `Access denied`): a new run,
which begins with no record, is not hers to begin.

**Not closed by this decision -- the seat at a restart** (shown and closed
by the amendment of 2026-12-28, "The seat at a restart" below). logind lets any
process of the session's owner take control of a session nobody controls
(`TakeControl` without force: the caller's user, and no controller). At a
restart the session is a new one, and the compositor reaches
`TakeControl` some tens of milliseconds after its exec. The race needs no
more than logind's own signals: a program of the person's subscribes to
logind's `SessionNew`, kills the compositor, and calls `TakeControl` on
the new session the moment it is announced, before the successor reaches
it; a compositor of its own on that control then holds the seat with no
record at all -- an open session on the screen -- and the successor is
refused the control. Stopping the successor (`SIGSTOP`, which its user may
send whatever the dumpability) only widens the moment; the unit,
`Type=simple` with no watchdog, never ends the stopped one. This is argued
from logind's and the kernel's rules and the independent reviews' reading
of them, not yet shown on a machine: the machine's test shows the
held-control case alone, a second compositor refused while the session's
holds the control. The ways to close it, since the compositor runs as its
person (D-20261222-2216): its own account for the compositor's process;
the session's control asked only through a bus policy that knows the unit
(atomos's own system bus, decision 0228); or, short of either, the
compositor refusing to serve but in its unit's cgroup and the watchdog
R22.39 asks for, which narrow the race without closing it to a compositor
the person brings. The coordinator's ruling (2026-12-25): the brief
02-seatrestart first reproduces the race red in QEMU, then puts
`TakeControl` behind atomos's broker; until it lands, roadmap M22.109
stays open.

## The seat at a restart (amended 2026-12-28)

Lane seatrestart showed the race on a desktop machine and closed it. The
coordinator ruled on its measurement the same day, and that ruling amends
the ruling of 2026-12-25, which named atomos's broker.

**Shown.** A program of `ada`'s, run over her login, listens on the system
bus for logind's `SessionNew`, kills her compositor, and asks logind for
the new session's control the moment it is announced. logind gave it the
control 0.37 to 0.5 s after the kill, then the card's device (`TakeDevice
226:0`). The successor was refused with `EBUSY` and ended. Two runs showed
this, with logs kept by the lane; no `SIGSTOP` was needed.

**Where the compositor runs.** It runs in its session's scope,
`/user.slice/user-<uid>.slice/session-c<N>.scope`, not in
`atomos-desktop.service`'s group: pam_systemd moves the process that opens
the session there. This was read from the run's journal, and it is
`atomos_peer::session`'s measurement 0042. A check by the unit's control
group, as the 2026-12-25 ruling worded it, would refuse the compositor
itself. The scope is root's and not delegated, so no other process of the
person's can enter it.

**Closed by the system bus's policy.** The `bus` module writes
`/etc/dbus-1/system.d/atomos-session-control.conf`
([docs/modules/bus.md](../modules/bus.md)), read after logind's own file.
It lets `TakeControl` reach logind on the object
`/org/freedesktop/login1/session/self` alone. logind takes that object to
be the caller's own session, found from the caller's control group, so a
process takes control of the session it is in and of no other. `auto` is
not let through: to a caller in no session it is the person's graphical
session.

This needs no account for the compositor, and no wait for the broker.
`dbus-daemon` reads the file today; atomos's broker compiles the same file
(decision 0228, "The policy", with `send_path`) once 07-busimages1 puts it on
the system bus.

The compositor asks for its session as `self` (`GetSession("self")` for its
path, and `TakeControl` on `self`; `atomos_peer::session::OWN_SESSION`).
The session that `XDG_SESSION_ID` names is no longer read, since no other
session is one it could control. It is the one program atomos ships that
takes a session's control: the greeter's and the kiosk's sessions are each
served by it. Setup has no session and no compositor (it is the console's
installer, `atomos-setup`, and names no `login1`), and the consoles' holder
takes no control either.

Measured on the machine under the policy:

- The program of `ada`'s is refused `AccessDenied` by the bus.
- A program in the compositor's place, in the session's scope, is refused
  by its session's path.
- The same program is given the control and the card when it asks by
  `self`.

**What else of the control a program of the person's reaches.** Nothing.
logind answers its session controller alone for every other method of the
control (`logind-session-dbus.c`: `ReleaseControl`, `TakeDevice`,
`ReleaseDevice`, `PauseDeviceComplete`, `SetType`, `SetDisplay`,
`SetTTY`). The QEMU test asks each of `ReleaseControl`, `SetType` and
`TakeDevice` as `ada`, on the session her compositor holds, and asserts
logind's `NotInControl`, with the compositor serving on.

**What it rests on.** `self` is a session's own only while that
session's scope holds nothing the person's other processes can steer: today
the compositor, which forks nothing (no `Command` and no `spawn` in
`atomos-compositor`'s program, and its unit no `ExecStartPre=` or
`ExecStartPost=`), and its `(sd-pam)`, which systemd's change of
credentials leaves undumpable (`fs.suid_dumpable` 0, §2 above). A helper
the compositor forks one day -- Xwayland among them -- is born in the
scope, and must be undumpable as the compositor is, or the block that
brings it says how its control is kept.

It rests, second, on no process of the person's opening a session of its
own on the seat, in whose scope `self` would name a seat's session. Today
that holds three ways: no file of an image raises a privilege (decision
0325: no `su`, no set-user-ID program at all), so the person reaches
`pam_systemd` through no PAM stack of their own choosing; logind's
`CreateSession` is root's alone; and an SSH session has no seat, as sshd
accepts no environment from its client (the `ssh` module writes its whole
`sshd_config` with no `AcceptEnv`, and `PermitUserEnvironment no`), so no
`XDG_SEAT` or `XDG_VTNR` reaches `pam_systemd` from there. What notices a
break: the build's audit refuses an image with a file that raises a
privilege (`atomos-engine`'s
`a_file_that_raises_a_privilege_is_refused_whatever_raises_it`), and the
QEMU desktop test asserts that `ada`'s SSH session, from which every
program of hers there runs, is on no seat
(`desktop_lock_record::nothing_of_the_control_is_another_program_s_of_hers`).
A block that brings back a set-user-ID PAM program, or lets an SSH session
name a seat, reopens the race and has to say how the seat is kept.

**What waits.** The successor need not wait for a held control to end (the
brief's step 3). At a restart the session is a new one, and its scope holds
only the successor, so no other holder can exist. logind also says nothing
when a control ends: its session has no controller property.

## Consequences

- The `bus` module writes `/etc/dbus-1/system.d/atomos-session-control.conf`
  on every image (`atomos_peer::session::control_policy`), and the
  compositor asks for its session and its control as `self`
  (`atomos_peer::session::OWN_SESSION`); `XDG_SESSION_ID` is not read
  (amended 2026-12-28).
- Every image claims `bus:session_control`: an account's `TakeControl` on
  another session's object is refused `AccessDenied` by the bus, broken by
  the file moved out of the bus's directory and its configuration read
  again (the coordinator's ruling on review 1, 2026-12-29), so that a
  machine whose image lost the file, or reads it before logind's, fails
  `atomos test` wherever it runs.
- `atomos-programs` declares `undumpable`; the engine lays each program
  with its mode; the compositor is the one program declared so.
- A compositor started from a readable copy is a test's, never an
  image's: the program tests that hand a record lay the program as the
  image lays it for its person.
- The rulebook's R22.39 says "after a crash the compositor restarts into
  the locked state", whatever the state was; S3 as built restarts as the
  record says. That difference is the owner's to settle (lane lockrecord's
  report): restarting always locked would make the record a mark of a
  restart alone, sealed against writing, at the price of the passphrase
  after every crash and logout.
