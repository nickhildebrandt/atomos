# 0216 — A peer's identity by its pidfd, one crate

**Date:** 2026-12-21 · **Status:** proposed (the coordinator, 2026-12-21:
"create `atomos-peer` now as M22.2's first slice, by `git mv` from
atomos-wake") · **Paragraphs:** §3, §5 · rulebook R22.35 · roadmap M22.2,
M12.35, M12.63 · decisions [0138](0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md),
[0201](0201-the-location-service.md)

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
