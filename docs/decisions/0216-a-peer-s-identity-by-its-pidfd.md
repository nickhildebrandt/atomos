# 0216 — A peer's identity by its pidfd, one crate

**Date:** 2026-12-21 · **Status:** accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed (the coordinator, 2026-12-21:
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
  runs *(measured 2026-12-30, attack-r19-4: from any unit of hers, not
  from her login, which reaches one by `systemd-run --user`; see "the
  hurdle as measured" below)*. The boundary between an application and
  a service is the application's confinement (M22.2's integration
  review, SE-18).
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
   the process still there after.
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

## Amended 2026-12-23: one typed admission rule (proposed by block admission, archreview-r4 R4-2, for the coordinator to accept)

The architecture review of 2026-12-22 (round 4, R4-2) counted twelve hand
judges of "who may call what" across the services -- a uid table, a seat
file, per-uid bounds, a unit, a session's leader --, each its own code.
Point 2 above, "it decides no policy", left each service to write its
judgment; they wrote it twelve ways.

1. **Point 2 now reads: it decides policy by one typed rule.** A service
   states who may ask as data -- a list of `Rule`s -- and one function,
   `Caller::admitted`, judges it; the first rule that admits the caller is
   the verdict, its index, and an `Admitted` caller (its user, the rule,
   its process's number where a rule read it) is what the service's
   handler takes. The kinds: `AnyUser`; `User(uid)` (root, an account of
   the image's); `PersonUnit(UserUnit)` (a unit of the person's own
   manager, the person logged in -- a hurdle, as above); `Session(kind,
   Role)` (an open session of a class and PAM service, its `Leader` alone
   or any `Member`); `ActiveLocalSession` (the person in front of the
   machine, point 3 below); `ActiveLocalUser` (a user one of whose
   sessions, whichever, is in front as `ActiveLocalSession` judges a
   session: the realtime grant's sound server, decision 0253 as the
   coordinator ruled on 2026-12-28). A rule of the user alone --
   `AnyUser`, `User`, `ActiveLocalUser` -- reads nothing of the process,
   so a connection whose process ended still speaks for its user (0136
   point 6); a rule that reads the process judges it by its pidfd
   and refuses it gone. The rules are ordered by what they admit: a rule
   appended to a list takes no admission away, `AnyUser` admits whatever
   any rule admits, a `Member` whatever a `Leader` does, `ActiveLocalUser`
   whatever `ActiveLocalSession` does; a rule put first takes none away
   either, but from a connection whose process ended,
   which a rule that reads the process refuses (a property test holds
   each, REQ-PERM-168 and REQ-PERM-169). The caller is borrowed, so that a service that judges each call
   anew -- the power service, as who is in front changes while a
   connection lasts -- holds its pidfd as long as the connection.
2. **Who states their rule through it** (2026-12-23): the power service
   (`[User(0), ActiveLocalSession]`, decision 0202 as amended), the
   Network Manager (its table of decision 0136 point 6 as `User` rules of
   its accounts, then root, then `AnyUser`; the rule's index is the row),
   the wake broker and the location service (`PersonUnit`), the login
   daemon (`[User(root), Session(greeter, Leader), Session(desktop,
   Leader)]`) and the compositor's bus callers (`PersonUnit`, through
   `admitted_pidfd`, the same judgment of a pidfd a bus hands over). The
   scan service, the search feed and the forecast service admit every user
   and keep what they are asked per user: `AnyUser`, stated by the type
   they take, `User`, which opens nothing. `judged`, `judged_session` and
   `judged_pidfd` are gone; `judged_process` takes rules, for a process
   number a test names (the QEMU tests); `judged_session_process` takes
   one kind, for the polkit agent's session.
3. **The person in front, as polkitd places a subject.** One function,
   `admission::placed_session`, places a process's control group in a
   session as polkitd does (decision 0244, point 6): the session whose
   scope it is, or for a unit of the person's own manager their display
   session. The polkit agent places a subject by it; `ActiveLocalSession`
   finds the process's group in the control groups' file system (below
   `user-<uid>.slice`, at most 4,096 groups, no `/proc` read) and admits
   it where that session is the person's, `STATE=active`, on a seat and
   `REMOTE=0` -- polkit's `allow_active`, without the remote session
   polkit lets pass where it has a seat. A person in front of no seat is
   refused from their sessions' scopes and records alone, before any group
   of their own manager is read, so that nobody makes a service read the
   4,096 groups but the person in front (REQ-PERM-172). A group of the
   manager that is no unit's -- a slice, the manager's own -- is no
   session's.
4. **logind's state is read here alone, exactly as sd-login reads it**
   (makeshift B3-29; Nick, 2026-12-23 07:20, D-20261223-0720-2): a
   person's `STATE=` and `DISPLAY=`, a session's `UID=`, `CLASS=`,
   `SERVICE=`, `SCOPE=`, `LEADER=`, `STATE=`, `SEAT=` and `REMOTE=`, of
   the systemd atomos builds (systemd 263, D-20261223-0720; each module's
   documentation names `session_save()`, `user_save_internal()` and the
   sd-login readers by file and line). The power service's seat file
   reader is gone; the settings daemon finds the person's graphical
   session by `logind::display_of` instead of logind's `Display` over the
   bus (archreview-r17 R17-21), its other calls staying D-Bus. Point 3
   (atomos-syscall alone) stands: logind over `org.freedesktop.login1`
   would need a bus client here, which would amend it.
- **`Polkit(action)`, one kind with its first service** (the coordinator's
  ruling of 2026-12-23, 22:42, on the review of block admission): polkit's
  authorisation of an action is polkitd's, over the system bus, with its
  agent's prompt (decision 0244, Q-364). It is one kind of the rule, whose
  verdict judges nothing itself and hands the action back to the service,
  which asks polkitd through its own client; atomos-peer stays off the bus
  (point 3). The kind is built with its first service, the Network
  Manager's machine-wide changes (roadmap M21.31), not before.
- **Not a kind of the rule:** a system unit's identity -- installed, not
  transient, its fragment under `/usr` (R22.35) -- is the system manager's
  to say over its bus, through 03-systemdclient's one typed client, beside
  which its one function lives (archreview-r18 R18-24); until then the
  keyring places its caller by `Caller::system_unit`, as point 3 of the
  first amendment says. The signer's table of (unit, operation)
  (`atomos_signer::admission`, sealerkey) is folded into this rule by
  whichever block lands second.
- **Alternatives:** a rule judged once at the connection for every service
  (the power service would keep a person's admission after they switched
  away); a session found by `/proc/<pid>/cgroup` (a system service under
  `ProtectProc=invisible` sees no person's process); `Judged.pid` made
  optional for the user's rules (every placement's caller would carry an
  option that is never empty).

## Amended 2026-12-27: the gap judged again, once the judgment is one call

Block 02-oneinstalled made "as the image installed it" one judgement,
`atomos_systemd_client::unit::Unit::installed`, over the manager's own
description of a unit, giving one type, `Installed`, which only it makes:
the Console and its host service and the permission model's remembered
app and service (decision 0274, point 3) take it. The compositor's
privileged callers keep their own check of decision 0219, point 3, whose
path through a person's manager block 00-sessionaccounts deletes (the
coordinator's ruling on simpler-r20-3, 2026-12-30). An `Installed` says
which manager's unit it is (`Installed::manager`): the image's units lie
in `/usr/lib/systemd/system`
for the system's manager and in `/usr/lib/systemd/user` for a user's, and
neither manager reads the other's, so the file's directory says it, and a
file elsewhere in `/usr`, or a drop-in outside its manager's directory,
is no unit the image installed. Each grant holds it to its manager: a
service of the image is a system unit, an app and the Console a person's
own manager's.

atomos-peer, which cannot prove the unit, grants nothing (the
coordinator's rulings of 2026-12-27, after S1): its `Placement::claim` --
`Placement::granted` before -- reads the unit's name as the app's own
unit's, as before, and yields a `Claim` that proves nothing by itself --
its former `Installed`; a scope, an instance or a launcher's unit bearing
the app's name makes none. atomos-systemd-client turns a claim into the
proof a grant takes, `InstalledApp`, where the manager's description of
the claimed unit is of that unit, passes the judgement and is a person's
own manager's (`Unit::granted`), else it says why (`NotGranted`);
`InstalledApp` has no public constructor and no field a caller could fill,
and records, as `Installed` does, that the judgement ran on the
description its caller handed in -- a `Unit`'s fields are public, so the
proof is as good as the manager asked. Its first caller is the Console's
host service, which starts a shell only for the Console's `InstalledApp`.
An instance of an app's unit (`app-<AppID>@<uid>.service`) is no app's own
unit on either side -- no claim, and an app subject told by it is never
remembered -- until 12-appunits widens both together with its user's
check; one table of cases is asked of both. Point 3 stands, by the
coordinator's ruling of the same day: the edge runs from
atomos-systemd-client to atomos-peer, and atomos-peer links nothing of a
manager's. Bluetooth's pairing, the claim's one other user on this
block's base, which took the claim alone -- a grant by name, which a unit
file the person writes under Settings' name passes; a departure the
coordinator ruled on 2026-12-27 (D-20261227-1045) --, left with Bluetooth
as block bluetoothout removed it (decision 0406): no grant takes a claim
alone. `Placement`'s fields stay public
until the row that gives atomos-bus its own constructor (M22.700).
Whether the
Consequences' gap -- a system service judges a person's unit by its group
alone -- still has its reason, now that the judgment costs one call
(`GetAll` of the unit's object):

- **Its cost no longer holds.** One question to the person's manager on
  the person's bus, the description read by the one reader
  (`atomos_systemd_client::unit::described`) and judged by a function
  that asks nothing: the Console's host service makes it for every
  shell it starts.
- **Its trust still holds.** The person's manager is the person's own
  process and describes a unit as its files were last loaded. A process
  of the person's that runs unconfined may write a unit file, start it,
  delete the file and reload the manager, which then describes the
  image's file for the process started from the person's -- as it may
  move itself into the unit's group while the unit runs (this record's
  hurdle). The description holds against an app, whose confinement writes
  no unit file or drop-in of the person's, reloads no manager and moves
  no process; it adds no boundary against the person's own processes,
  and the process's own file (`/proc/<pid>/exe`) would add none either: a
  unit of the person's may start the image's program under a drop-in's
  environment. The description decides, and a person's unit is still
  granted by consent alone (R22.35 as annotated, decision 0274).
- **The gap closes by the move, not by a second question.** The system
  services that judge a person's unit by its group (the wake broker, the
  location service, the Secret Service) are not made to ask the person's
  manager: D-20261223-0802 and -0822 move every program of a person into
  units of the system's own manager (01-sessionunits, 12-appunits), whose
  description is root's word and whose units the same judgement holds
  whole, as M22.2 asks; work that serves only the per-person manager is
  not started (D-20261224-0210). Until those blocks land, the gap stands
  as this record's Consequences say, with this reason alone.
- **When it is asked.** At each call it judges, after the bus has named
  the caller's process by a pidfd and before the call runs; never kept;
  the process judged again by its pidfd after the answer, as far as the
  caller goes: the Console's host service, that it is still there. The
  unit's
  invocation (`InvocationID`, also `GetUnitByPIDFD`'s third answer) binds
  nothing more: systemd names a process by the group it is in, so a
  process left over from an earlier start of the unit's name, or moved
  into its group, is named with the invocation that runs now.

## Amended 2026-12-29: a person's own service serves its person alone (proposed by block personbound, coretech-r46 B1, for the coordinator to accept)

Admission was the one judge of who may call a service, and could not say
"the caller is this service's own person": four services judged that by
hand beside it -- the compositor (its caller's user against its own), the
session manager (its own `GetConnectionCredentials` call and verdict), the
console host (`same_user`) and the Secret Service's bus path --, and
`unit::app_of` refused another user's process for the notification
daemon, the portal and the shell, which called no admission.

1. **The bound is a property of a person's own service's rule set, never a
   kind of the rule.** A service states its rules with the person it serves,
   `PersonService { person, rules }`, and is judged by
   `PersonService::admitted` (a socket's caller) or
   `PersonService::admitted_pidfd` (a bus's sender, its user the bus's
   `UnixUserID`). Once a rule admits a caller, one whose user is not the
   person is refused (`Refusal::Unserved`), naming the rule by its index and
   the kind of user -- root or another --, never a value the caller sent.
   A kind beside the others would admit more, not fewer, as the first rule
   that admits is the verdict; the bound narrows every rule of the list
   alike and changes no verdict on the person's own callers, so point 1's
   order holds within it (a property test over rule lists, callers' users
   and the person served holds it).
2. **Who states their rules so:** the compositor (`PersonUnit` of the
   portal, the user the bus names its sender's -- no longer its own), the
   session manager (`SystemUnit` of the shell's top bar), the console
   host, the Secret Service (on its bus and its socket), the notification
   daemon, the portal and the shell's dock (`AnyUser`, which reads no file:
   any process of the person, then placed or told as an app by
   `unit::app_of`, which no longer judges the user). A service of the
   machine's -- the realtime grant, whose callers are each person's sound
   server and compositor -- states no person and is judged by
   `Caller::admitted` and `admitted_pidfd` as before.
3. **What it holds:** a process of another user that reaches a person's
   own service -- root's, or another's wherever a bus or a socket lets it
   connect -- is refused whichever rule admits it: a portal unit of root's
   own manager calling the
   compositor's screenshot, a top bar in root's session slice asking the
   session manager to power off. The Secret Service refuses every bus call
   of a process it does not serve (`AccessDenied`), where it had answered
   it as a program it could not tell.

## Amended 2026-12-30: the person's manager anchored by PID 1 (attack-r19-1)

The hurdle this record names -- the person's unit judged by her own
service manager -- assumed the manager asked is hers. It was not anchored:
every program that asked "the person's manager" asked whoever holds
`org.freedesktop.systemd1` on her session bus, and that bus lets any
program of hers take the name (dbus-daemon's and the broker's session
policy own any name; systemd's user manager asks for it allowing
replacement, unqueued). Attack-r19 had a program of ada's take it in a
guest and answer that a transient unit of the portal's name was
installed; the compositor believed it (finding attack-r19-1).

1. **The person's manager is the process PID 1 names for her.** The
   holder of systemd's name on her session bus is asked only where its
   process -- the pidfd the bus hands for it (`GetConnectionCredentials`'
   `ProcessFD`) -- is the main process the system's manager, asked on the
   system bus, runs as `user@<uid>.service` (`MainPID`), uid the asking
   program's own. The two are compared by pidfs identity (the inode and
   device of each pidfd, `atomos_syscall::process::pidfd_identity`), never
   by number; then `MainPID` is read again and the opened main process
   found still running, so that a manager that ended and a number taken
   again are never what was judged. `MainPID` 0, no `user@<uid>.service`
   loaded, and every other failure are refused, each with a word of its
   own (`atomos_systemd_client::anchor::Refusal::word`: `impostor`,
   `manager-unheld`, `manager-untold`, `manager-unloaded`,
   `manager-stopped`, `manager-unasked`, `manager-changed`,
   `manager-unidentified`, `manager-unmade`) in each caller's refusal
   field. Anchored at every judgement, never cached.
2. **One anchoring, in the one typed client.** `atomos_systemd_client::
   anchor` drives the anchoring as questions and answers (sans-IO), so
   that a synchronous caller, the compositor's event loop and the
   Console's GDBus each carry it on their own transport. Its answer is a
   `UserInstance`, which only the anchoring makes; every manager call is
   addressed by `manager::Instance` -- the system's manager by its
   well-known name, the person's by the anchored unique name alone, which
   no other connection can take -- so that no call to the person's
   manager is built that names the well-known name. On the session bus
   only the bus's own answer to the anchoring's questions is read.
3. **Its callers.** The compositor (its privileged interfaces' judgment,
   the session's start and its end), the Console's host service (every
   caller identified, the shells started, watched and inspected; a manager
   re-executed under a new unique name is followed once a call anchors
   it) and the Console (its check of the host service's owner). The
   system-bus callers (the bus's launcher, the keyring, login, the power
   service, the settings daemon, init and testd) address the system's
   manager, whose name the system bus's policy gives root alone.

- **Alternatives:** the manager's private socket,
  `/run/user/<uid>/systemd/private`: it lies in her own runtime
  directory, which she can replace, so it needs the same anchor (its
  peer's pidfd held to `MainPID`) and gains nothing over the bus but a
  second transport; the program's file judged through its pidfd
  (`/proc/<pid>/exe`, 02-oneinstalled): it says which program runs, not
  that the image's unit started it -- a program of hers may run the
  image's own `systemd --user` binary and take the name.
- **The system bus at its fixed place:** every anchoring opens the
  system bus at `/run/dbus/system_bus_socket`
  (`atomos_dbus::address::SYSTEM_BUS`) and reads no variable, never
  `DBUS_SYSTEM_BUS_ADDRESS`: a process of the person's may set her
  manager's environment (`systemctl --user set-environment`), so that a
  program it starts next would ask a bus of hers, where a stand-in of
  PID 1 names her impostor -- one program of hers speaking for another
  (the coordinator's ruling of 2026-12-31, coretech-r126). The tests hand
  the anchoring a bus of their own as its caller's parameter, never by
  the variable, and no test reaches the machine's system bus.
- **What the anchor does not hold:** the class decision 0219 already
  names -- her manager's environment set (`LD_PRELOAD`) -- within one
  user, closed by an app's confinement, not here.
- **Not here:** the end of the person's own manager (12-appunits), after
  which `user@.service` and this anchor go: the compositor's callers with
  00-sessionaccounts, the Console and its host with 12-appunits, the
  function with the last caller; a well-known name bound to its unit by
  the broker (06-buslauncher).

## Amended 2026-12-30: the hurdle as measured (attack-r19-4)

Attack-r19's second probe found every write of ada's to a `cgroup.procs`
of her manager's subtree answered "I/O error", and asked whether the
hurdle this record names holds. Measured again on the claims' own guest
(the desktop machine of `desktop_session`; kernel 6.12, systemd 257;
cgroup2 mounted `nsdelegate,favordynmods,memory_recursiveprot`; her
`user@<uid>.service` delegated `cpu memory pids`, its subtree hers;
NoNewPrivs 0, Seccomp 0, AppArmor unconfined):

- **From a unit of hers** (any process her manager runs, `systemd-run
  --user` among them) a process moves itself and other processes of hers
  into a group she made under `session.slice`, into the group of another
  running unit of hers (`atomos-search.service`) and into a sibling's:
  each write succeeds. Into `session.slice` itself the kernel answers
  EBUSY -- cgroup v2's rule that a group with groups enabled below it
  holds no process --, which bars no unit's group.
- **From her login** (`session-<n>.scope` under `user-<uid>.slice`, root's)
  the write is refused EACCES: the kernel requires write access to the
  common ancestor's `cgroup.procs`, and `user-<uid>.slice` is root's. A
  login reaches her manager's subtree by asking it for a unit
  (`systemd-run --user`), which is the step above.
- **The "I/O error" was the probe's own.** systemd expands `$$` in a
  command line to a lone `$` (`ExecStart=`'s escape, which `systemd-run`
  applies too); the kernel refused `$` as a process number with EINVAL;
  and dash's `echo` reports every write error as "I/O error". Written
  without the expansion (`systemd-run --expand-environment=no`) and by a
  program that says the error number (coreutils' `printf`), the moves
  succeed as above.

So the hurdle is as this record states it: within one user the unit's
group is a hurdle, not a boundary -- a process of hers in her manager's
subtree joins an allowed unit's group while it runs. The refusal the
probe saw was no defect, so no kernel or systemd update can take away
anything the judgment relies on: it never relied on the group being
closed, and the boundary between an app and a service stays the app's
confinement. No claim holds the measurement: it would hold that the
hurdle is low, which nothing relies on.
