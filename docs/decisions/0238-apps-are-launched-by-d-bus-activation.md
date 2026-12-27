# 0238 -- An app is launched by D-Bus activation, never as a transient unit a launcher makes

**Date:** 2026-12-21 · **Status:** amended; accepted (the coordinator's
decision of 2026-12-21 on QA's line, whose contract stage refused Files's
`StartTransientUnit`) · **Paragraphs:** §3 · rulebook R22.34, R22.35,
R22.46 · roadmap M22.3, M22.23, M22.134 · **Builds on:**
[0216](0216-a-peer-s-identity-by-its-pidfd.md) (a peer's unit, not
transient, its fragment under `/usr`) · **Amended by:**
[0239](0239-every-app-is-activatable-by-its-own-unit.md),
[0298](0298-development-environments.md) (2026-12-24: an environment's
exports are entries like any other)

> **Amended 2026-12-23** (Nick, voice, 02:14, D-20261223-0214, on the
> coordinator's amendment of 01:25): the dock and the search show and
> start every valid desktop entry, through the one launcher, not only an
> app D-Bus activates; where this record offers only activatable apps,
> that is interim until the block foreignlaunch.
>
> **Amended 2026-12-24** ([decision 0298](0298-development-environments.md)):
> a development environment's exports are desktop entries like any other,
> shown and started by the one launcher, the environment entry form
> starting each in its environment (the block envexports, roadmap M22.246).
>
> **Amended 2026-12-27** (block sessionunits, roadmap M22.238, on
> D-20261223-0720-3, -0802 and -0822): activation reaches an app as a unit
> of the system's service manager in the person's slice, which only a
> caller the system's manager authorises may start; what asks the
> manager's authorisation and what does not is the table of the amendment
> below, which the blocks sessionunits2 and appunits build on.

## Context

Files's first slice (M22.23) opened a file by expanding its app's `Exec`
key into command lines and asking the person's systemd user manager to
start each as a transient unit (`StartTransientUnit`), with an environment
and working folder Files chose. The Console's host-spawn service is the
one program §3 lets start a transient unit (its check,
`check_no_external_commands`, and the breaker
`breaker_commands_transient_unit`), so the contract stage refused Files's
launcher. Widening the exception would have let a second program make
units of any command line, which the rulebook does not want: an app's
identity, which a service judges by its unit (R22.35, decision 0216), is
trustworthy only where the unit is not transient and its fragment lies
under `/usr`.

## Decision

1. **A file is opened in an app by D-Bus activation**, as the Desktop Entry
   Specification ("D-Bus Activation") has it: the launcher calls
   `org.freedesktop.Application.Open(uris, platform_data)` on the app's
   well-known name -- its desktop file ID without `.desktop` -- at the
   object path made of it, with the activation token in the platform data
   (`activation-token`, and `desktop-startup-id` for GTK 3, as GIO writes
   both).
2. **The bus starts an app that does not run** through the user unit its
   D-Bus service file names (`SystemdService=`), installed with the app,
   its fragment under `/usr`, confined as M22.3 confines every app. The
   launcher makes no unit and hands the app no command line, environment or
   working folder.
3. **One way for every launcher.** Files is the first; the dock and the
   shell launch an app the same way when they come.
4. **Only an activatable app is offered.** A launcher offers an app whose
   desktop entry says `DBusActivatable=true`: Files takes the type's
   default where it is activatable, else the first of the type's apps that
   is, and otherwise says it could not open the file. No atomos app is
   activatable yet -- none of the ten desktop entries says so, and none has
   a D-Bus service file or a unit of its own, which come with M22.3's
   sandbox -- so row M22.134 makes every one of them activatable.

## Consequences

- Files's model loses the `Exec` key's expansion and the unit's name, and
  the fuzz target `read_desktop_exec` with them; the model keeps the bus
  name and object path an ID makes (`launch::bus_name`,
  `launch::object_path`), and the program the call (`launcher::open_in`).
- §3's check needs no new exception: a breaker plants the call in Files's
  launcher (`breaker_commands_transient_unit_in_files`) and the check sees
  it.
- Until M22.134, Files opens a file in no atomos app; an activatable app
  from elsewhere -- a GNOME app installed on the machine -- opens.
- An app that ignores `Open`'s files, or is reached under a name its
  desktop file ID does not make, opens nothing: the specification asks
  both of every activatable app.
- Decision 0235's reason for GIO's Unix half named the desktop entry's unit
  and command; the entry is still read through `GDesktopAppInfo`, now for
  its `DBusActivatable` key.

## Alternatives

- **Widen the exception to Files's launcher.** Two programs would make
  units of command lines, and an app's unit, being transient, would say
  nothing a service could trust (R22.35). Refused by the coordinator.
- **GIO's own launch** (`g_app_info_launch_uris`). For an activatable app
  GIO sends the same `Open`; for any other it forks the app as a child of
  Files with Files's environment, which is what the port refuses (F4).
  The explicit call has one path and is tested whole.
- **A unit per app made now, before M22.3.** The unit's confinement is
  M22.3's sandbox; a unit without it would be the transient unit's
  weakness under another name.

## Amendment (2026-12-21, block shell1): the dock and the search come

The shell's dock and search are the second launcher, and launch as point 3
asks: `org.freedesktop.Application.Activate(platform_data)` on the app's
well-known name, the token under both keys. There is one launcher for
both, `atomos-desktop-kit::launch` -- the bus name and object path an ID
makes, whether an entry is activatable, `Activate` and `Open` over one
call -- and Files's model `launch` moved into it; Files keeps the window's
part (`launcher::activatable` for a type, `launcher::open_in`; since
decision 0239 and its amendment `atomos-activation`'s `for_content_type`
and `ask`). The kit's copy is written from the Desktop Entry and D-Bus
Specifications, as the model's was, and is Apache-2.0 as the kit is (decision 0103). The shell's
earlier transient-unit launch, its `Exec` expansion and its unit names are
gone; an entry that is not activatable is shown neither in the dock nor in
the search, and a launch of one is refused before the bus is asked. §3's
check holds the shell too: a breaker plants the call in the shell's launch
module (`breaker_commands_transient_unit_in_shell`). The testkit's fake
activatable app (`atomos_desktop_testkit::activation`) serves both
programs' window tests.

*Superseded in part by decision 0239:* the one launcher is the crate
`atomos-activation`, written from the Desktop Entry, D-Bus and GIO
Specifications alone (Apache-2.0); the kit's `launch` is removed, and the
shell and Files launch through the new crate (`activatable`, `ask`).

## Amendment (2026-12-27, block sessionunits): activation into units of the system's manager, and what asks its authorisation

A person's programs leave the person's own service manager
(D-20261223-0720-3, D-20261223-0802, D-20261223-0822): each becomes a unit
of the system's manager, run as the person (`User=`) in a root-owned slice
inside the person's `user-<uid>.slice`. The activation point 3 asks for is
then a start of such a unit by the person's bus, which no longer runs in
the person's manager -- dbus-daemon's own activation cannot do it, since it
asks for `SystemdService=` the systemd on its own bus, the person's manager
(dbus-daemon(1), "INTEGRATING SESSION SERVICES"; measured by the block
sessionbusaccount, ~/tcc/offload-logs/sessionbusaccount-report.md). Who
may ask the system's manager what is the line along which the move is cut
in two blocks: what no caller asks goes first (sessionunits), what a
person's process asks goes with the authority's entries that admit it
(sessionunits2, after the authority block). Read in systemd's sources,
v257 (the images' 257.13) and v263 alike:

| What happens | Who asks the system's manager | Authorisation | Where in systemd |
| --- | --- | --- | --- |
| A unit started, stopped or restarted over D-Bus (`StartUnit`, `StopUnit`, `RestartUnit`, the `Unit` object's `Start`, ...) | the caller | `org.freedesktop.systemd1.manage-units` unless the caller is root | `src/core/dbus-unit.c` `bus_unit_method_start_generic` -> `bus_verify_manage_units_async_full` (`src/core/dbus-util.c`) |
| A transient unit made (`StartTransientUnit`) | the caller | the same action | `src/core/dbus-manager.c` `method_start_transient_unit` -> `bus_verify_manage_units_async_full` |
| A process attached to a unit (`AttachProcessesToUnit`) | the caller | the same action, but for a unit that delegates to the caller's own user, which passes without it | `src/core/dbus-manager.c` `method_attach_processes_to_unit`, `src/core/dbus-unit.c` `bus_unit_method_attach_processes` |
| A unit frozen or thawed (`FreezeUnit`, `ThawUnit`) | the caller | the same action | `src/core/dbus-unit.c` `bus_unit_method_freeze`/`_thaw` -> `bus_unit_method_freezer_generic` |
| A unit pulled in by another's `Wants=`, `Upholds=`, `BindsTo=`, `Requires=`, or a link in a `.wants/` directory of a unit that starts | no caller: the manager adds the jobs to the transaction of the unit that starts | none | `src/core/transaction.c` `transaction_add_job_and_dependencies` |
| A unit started again after it ended (`Restart=`), stopped because a unit it is bound to stopped | no caller | none | `src/core/service.c` `service_enter_restart`; `src/core/unit.c` `unit_check_binds_to` |
| A person's own login session ended (`TerminateSession`, the session's `Terminate`) | the person, of logind | `org.freedesktop.login1.manage`, passed without asking for the session's own user | `src/login/logind-session-dbus.c` `bus_session_method_terminate` (`bus_verify_polkit_async_full` with the session's uid as the good user) |
| A unit's properties read, a user's display session read | anybody | none | `src/core/dbus-unit.c` property getters; `sd_uid_get_display(3)`, `/run/systemd/users/<uid>` |

So the units a session's own unit (`atomos-desktop.service`, started at
boot by `multi-user.target`) and the person's login (`user-runtime-dir@<uid>.service`,
which logind starts at the person's first login and stops after the last)
pull in -- the shell's parts, the session manager, and the sound stack of
decision 0220 -- start, start again and stop with no caller to admit. What
a program of the person's starts by asking -- the bus's activation of an
app or of a session service by its name (dconf's, the Secret Service's, the
alarms', the search's), the person's restart of their own units, a Console
tab's unit, a launcher's transient unit, `FreezeUnit` of an app -- each
needs an entry of atomos's own authority that names verb, unit and
caller, and moves with it (the blocks sessionunits2 and appunits, after
the block authority). Nothing of point 3 changes: the launcher's call is
`Activate` or `Open` on the app's name; only who starts the unit that
answers it does.
