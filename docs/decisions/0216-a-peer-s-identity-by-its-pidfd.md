# 0216 — A peer's identity by its pidfd, one crate

**Date:** 2026-12-21 · **Status:** proposed (the coordinator, 2026-12-21:
"create `atomos-peer` now as M22.2's first slice, by `git mv` from
atomos-wake") · **Paragraphs:** §3, §5 · rulebook R22.35 · roadmap M22.2,
M12.35, M12.63 · decisions [0138](0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md),
[0201](0201-the-location-service.md)

> **Superseded in part 2026-12-23** (Nick, 07:20, 08:02 and 08:22;
> D-20261223-0720-3, D-20261223-0802, D-20261223-0822): the service manager
> each person had (`user@.service`), and every unit it ran, go completely;
> a person's session, apps, sound and helpers live in the person's user
> slice, and the system's own service manager starts them. What this
> record builds or plans as a unit under `/usr/lib/systemd/user`, or as a
> unit of a person's own manager, is interim until the blocks systemd263
> and appunits move it.

## Context

Rulebook R22.35 asks a privileged D-Bus or Varlink method to check its
caller through a pidfd -- never a bus name or a pid alone. The wake broker
(decision 0138) did, in a module of its own program crate: the kernel names
the peer by `SO_PEERPIDFD`, its process number is read from the pidfd's
`fdinfo`, logind's record says the person is logged in, the process must be
listed in the `cgroup.procs` of the one unit the broker allows, and the
pidfd must still be unreadable afterwards -- a process that ended while it
was judged, whose number another may have taken, was never what was judged.

The location service (decision 0201) needs the same judgment of its
callers, the portal's and the shell's units: the socket's group alone cannot
tell them from every other process of the person, who share the person's
groups (the review of 2026-12-21). A program's library is no other program's
dependency (§5d rule 4), and a second copy would be a second way to judge
one thing.

## Decision

1. **`atomos-peer`**, a library crate of its own, holds the judgment: the
   readers of a pidfd's `fdinfo`, logind's record of a person and a control
   group's processes, moved from atomos-wake unchanged; `user_of` (the
   peer's user, `SO_PEERCRED`); `judged` (the peer by its pidfd, judged and
   still there); `judged_pidfd` (the same for a pidfd had otherwise -- one
   a bus hands over as a message's sender's, `ProcessFD`, for the portals'
   D-Bus services, M22.10) and `judged_process` (a process of a person
   against the units allowed). A service names what it allows as `UserUnit`s -- a slice
   and a unit of the person's own service manager -- and the first of them
   that lists the process lets it pass; a list that does not read refuses.
2. **It decides no policy.** Which units may call is each service's: the
   wake broker allows its alarm service, the location service the callers
   its settings name. The files are read under `Roots`, the machine's or a
   test's own.
3. **It depends on `atomos-syscall` alone**, and on nothing from the build
   side.

## Alternatives

- **The location service judges by its own copy**: two ways of one
  judgment, which drift.
- **The location service links atomos-wake's library**: one program's
  library would be another's dependency (§5d rule 4).
- **A uid check alone** (`SO_PEERCRED`): the portal and an application of
  the person run as one user; it tells them nothing apart.
- **The keyring's `peer.rs` moved in too**: it asks a different question --
  which system unit is this, among many, by the pid `SO_PEERCRED` names and
  `/proc/<pid>/cgroup` -- and its move onto a pidfd needs M22.2's breakers
  for pid reuse and a transient impostor. It stays for M22.2.

## Consequences

- Within one user the judgment is a hurdle, not a boundary: the person's
  service manager is delegated its subtree, and an unconfined process of
  the person can move itself into an allowed unit's group while that unit
  runs. The boundary between an application and a service is the
  application's confinement (M22.2's integration review, SE-18).
- R22.35's "not transient, its fragment under /usr" cannot be judged by a
  system service of a person's unit: the unit file and its drop-ins are
  the person's service manager's and home's, and the manager that knows a
  unit transient is the person's own process. For a person's units,
  `atomos-peer` judges the person, the unit's group and the process alive
  -- a departure from the rule, said in decision 0201 -- and nothing more.
- M22.2 builds on it for system units, whose fragment, drop-ins and
  transience the system's manager says: a transient unit refused, the
  fragment and drop-ins under `/usr`, and the keyring moved onto it.

## Amended 2026-12-22: every caller named and judged by it

The architecture review of 2026-12-22 (round 1, A4) found four other ways
of judging a caller beside this crate: the keyring read
`/proc/<pid>/cgroup` by the number `SO_PEERCRED` gave -- the reuse of a
process's number this decision exists to close, in the process that hands
out the vault's secrets --; `atomos-varlink` handed its services a
`Peer` of `SO_PEERCRED` alone; the Console's host service asked the
person's manager `GetUnitByPIDFD`; and the polkit agent's model read the
cgroup file with a parser of its own. `atomos-peer` is now the one way to
name a caller and to read where its process runs for a judgment of it:

1. **`User`, `Caller` and `Judged`**, by what each establishes. A
   `User` is the user at the other end of a socket as the kernel named it
   when the process there connected (`SO_PEERCRED`), and nothing more: a
   service that judges the user alone takes it and opens nothing of the
   process. A `Caller` names the process too, by its pidfd
   (`SO_PEERPIDFD`), both kept by the kernel from `connect(2)`; each
   judgment of it -- `judged` (a unit of the person's manager),
   `judged_session` (a logind session), `system_unit` (a unit of the
   system's manager) -- takes the caller and closes its pidfd as it ends,
   and leaves a `Judged` caller: the user, the process's number while it
   was judged (for the journal), and the verdict. A process that ended
   since is no error in naming it -- its user still speaks for the
   connection, as decision 0136 point 6 says -- but every judgment of the
   process refuses it (`Refusal::Gone`: no task, which Linux 6.12 answers
   `EINVAL` and later kernels `ESRCH`). Only the kernel makes a `User`
   and only a judgment a `Judged`: each service's handler of a
   connection's requests takes the one it judges by as a parameter its
   type requires -- the power service's and the Network Manager's record
   of a connection holds its `User`; the scan service's conversation and
   each answer of it take the `User` admitted; the search feed's grant
   and the forecast service's conversation take the `User`; the Secret
   Service's own socket (decision 0242) admits the person's `User` and
   places the process by `Caller::placed`, the unit of the person's own
   manager it runs in; the keyring's three sockets answer a `Judged` caller;
   the wake broker and the location service take a connection in for a
   `Judged` caller, the login daemon reads its caller's role from one.
   The stream functions `user_of`, `judged` and `judged_session` became
   these; `judged_pidfd`, `judged_process` and `judged_session_process`
   stay for a pidfd a bus hands over and for a process number a test or
   polkitd names.
2. **`unit::group`** is the one reader of `/proc/<pid>/cgroup`: the
   unified hierarchy's path, each component checked. It places a process
   in a unit of the system's manager (`Group::system`: the slices from the
   root, then the unit whose own group it is -- a group below a unit, one
   a unit that delegates made, a person's manager's among them, is no
   system unit at all, failing closed), in a unit of a person's own
   manager (`Group::manager`), or in a logind session's scope
   (`Group::session`, as `sd_pid_get_session(3)`). What a process is
   counted to rather than granted as is `Group::holder`: the system unit
   whose group, or a group below it, holds the process -- how the test
   daemon's `bpf-unheld` places every process of the machine's, by its
   pidfd (`unit::holder`), where it read the last component by the bare
   number before.
3. **The keyring's sockets** (give, keep, the early unit) judge the system
   unit by `Caller::system_unit`: the process the pidfd names, its group
   read under a root of processes (`/proc`, a test's own directory in a
   test), and the process still there after. `peer.rs` is deleted. It
   read the last component of the path: a person's unit named as a system
   unit -- `user@1000.service/app.slice/ssh.service` -- read as
   `ssh.service`; it is no system unit now. The process must be in the
   unit's own group, as systemd's process that fetches a credential is,
   and as the old reading required by the last component's name.
4. **`atomos-varlink`** knows no caller: a `Connection` lends its socket
   (`AsFd`), and each service names the caller by `User::of`. The power
   service, the Network Manager, the scan service, the search feed and
   the forecast service (decision 0206) judge by the user as their decisions say, and open no pidfd; a
   judgment of the unit or the session, which none of them makes yet,
   would take a `Caller`. **An acknowledged departure from the brief**
   (the coordinator, 2026-12-22): the brief had `atomos-varlink` hand over
   the peer's pidfd; the protocol crate stays free of the judgment
   instead, and each service judges its caller by `atomos-peer` itself.
5. **The Console's host service** places its caller by `unit::placed`
   (the pidfd the bus hands over) and asks the person's manager to
   describe that unit by its name (`GetUnit`, then its `ControlGroup`,
   which must be the caller's group -- the manager's own slices and the
   unit, never a group of the unit's name the caller made elsewhere in
   the person's tree, which `GetUnitByPIDFD` ruled out by asking the
   manager --, then its `Transient`, `FragmentPath` and `DropInPaths`),
   the process still there after. *Amended 2026-12-27* (block
   peercaller, roadmap M22.414): `unit::placed` is gone; the Console's
   host service, as every service of the person's that the bus hands a
   caller's pidfd, reads it by `unit::whereabouts`, which takes the
   bus's user and pidfd as plain values with the user the service serves
   -- the service's own, which it names, as a service names the units it
   allows to `Caller::judged` -- and says where the caller runs: a unit
   of the person's manager, a session's scope of theirs, or elsewhere.
   What each service then lets ask it stays its own (point 2).
6. **The polkit agent** places a request's subject by `unit::group`; its
   model's `placement` is deleted (decision 0244, point 4, amended alike).

Point 2 of the decision stands: the crate decides no policy. Which users,
units or sessions may ask stays each service's -- 0136's table of
accounts, 0202's seat, 0224's bound per user, the keyring's tables.

- **Alternatives:** `atomos-varlink` handing the `Caller` itself (a
  dependency of the protocol crate on the judgment, for one line in each
  service); the Console's host keeping `GetUnitByPIDFD` (the manager reads
  the same group of the same process, so it is a second way to one answer,
  and a call on the bus besides);
  `Caller::of` failing for a process gone (a Varlink call sent whole by a
  program that ended before it was accepted -- `varlinkctl --oneway` --
  would be refused by services that judge the user alone).
- **Not here:** the transient impostor and the fragment under `/usr` for
  system units (M22.2); the D-Bus broker's credentials of a connection,
  which it reports to others rather than judges (decision 0228); the
  Console app's check of its host service, which asks the person's manager
  `GetUnitByPIDFD` -- an app in a sandbox of its own (M22.3) may not see
  the host's process in its `/proc`, and whether an app may keep that call
  to the manager at all is decision 0227's and M22.3's to settle; and the
  CI driver's reading of its own control group (`atomos-ci`), which judges
  no caller and places no other process; and the `EXTERNAL` authentication
  of `atomos-dbus`'s peer-to-peer connections (decision 0242), which holds
  the user a client claims to the one the kernel names (`SO_PEERCRED`), as
  the D-Bus Specification has every server do -- the protocol's own
  handshake, as the broker's is, before any service judges the caller.

## Amended 2026-12-22: consent in place of a person's unit's identity

Within one user the group is a hurdle, not a boundary, so a person's unit
is never granted a sensitive resource by its name or its group: the person's
consent alone, through the trusted prompt, grants it (the owner, decision
[0274](0274-one-permission-model-one-store-two-ways-to-grant.md); rulebook
R22.35 annotated). The judgment by pidfd still tells the permission
service which subject asks: a mediator, itself a `Judged` caller, hands
over the asker's pidfd, whose unit `unit::group` reads and
`Placement::app` tells as an app's, a person's own unit or a terminal's
program. It grants nothing by itself.
