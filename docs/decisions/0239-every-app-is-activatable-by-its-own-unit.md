# 0239 -- Every app is D-Bus activatable, by its own unit under `/usr`, and launched by one launcher

**Date:** 2026-12-21 · **Status:** proposed (lane dbusactivate, row M22.134)
· **Paragraphs:** §3, §5 · rulebook R22.35, R23 · roadmap M22.134, M22.3,
M22.24, M22.23 · **Amends:**
[0238](0238-apps-are-launched-by-d-bus-activation.md) (its refusal of a
unit per app before M22.3, and where the launcher's call lives) ·
**Builds on:** 0238 (a file opened by
`org.freedesktop.Application.Open`),
[0216](0216-a-peer-s-identity-by-its-pidfd.md) (a peer's unit, not
transient, its fragment under `/usr`),
[0138](0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md)
(the Clocks started for their name by their unit)

> **Superseded in part 2026-12-23** (Nick, 07:20, 08:02 and 08:22;
> D-20261223-0720-3, D-20261223-0802, D-20261223-0822): the service manager
> each person had (`user@.service`), and every unit it ran, go completely;
> a person's session, apps, sound and helpers live in the person's user
> slice, and the system's own service manager starts them. What this
> record builds or plans as a unit under `/usr/lib/systemd/user`, or as a
> unit of a person's own manager, is interim until the blocks systemd263
> and appunits move it.

## Context

Decision 0238 made D-Bus activation the one way the desktop launches an
app, and left every atomos app unreachable by it: no desktop entry said
`DBusActivatable=true`, the Calculator and the Archive Manager ran
`NON_UNIQUE` -- registering no name on the bus, so no launcher could reach
them -- and only the Clocks had a file of the session bus, written for the
alarm service's stand-in for the notification daemon. The apps' units
(`app-<identifier>.service`, started by the session) were written under
`/etc/systemd/user`, which R22.35 does not take for the image's, and the
Console's host service admitted only instances of a template,
`app-atomos-de.ts13.atomos.Console@.service`, that M22.3's launcher was to
make -- a launcher decision 0238 no longer has.

The Desktop Entry Specification ("D-Bus Activation") asks of an
activatable app that its desktop file ID be its well-known name, that it
serve `org.freedesktop.Application` at the object path made of that name,
and that a D-Bus service file start it; systemd's conventions for desktop
environments name an app's unit `app-[<launcher>-]<ApplicationID>[@<RANDOM>].service`
and ask a D-Bus-activated app to name its unit by `SystemdService=`.
GIO serves the interface for every `GApplication` registered under its
identifier, and GTK hands the activation token in a call's platform data
to the next window the app presents (`xdg-activation-v1`).

## Decision

1. **One launcher, a crate of its own** (`atomos-activation`, Apache-2.0,
   on GLib and GIO alone): the bus name and object path a desktop file ID
   makes, whether an installed entry says it is activatable, and
   `Activate`, `Open` and `ActivateAction` with the activation token under
   `activation-token` and `desktop-startup-id`, on the session bus or on a
   connection handed to it. Files calls it, the Clocks' alarm service
   calls it for a ringing alarm, the shell's dock and search call it, and
   the test kit calls an app by it; no GTK, so that a service without a
   display asks an app as an app does. Files's model no longer holds the
   name and path, and its program no longer holds the call (amending
   0238's consequences): one implementation for every launcher.
2. **The app's side is GIO's**, reached by every app through the kit's
   `program::application`: an app registers under its identifier, its
   `Open` opens what it is handed where its entry names types of files (or,
   as the Console, folders), its `Activate` presents a window, and each
   action its entry names is an action of the app. A launch whose command
   line asks work of its own -- the Archive Manager's batch, the
   Calculator's `--mode` or `--equation`, the Text Editor's `--standalone`
   -- runs apart (`program::separate`, `G_APPLICATION_NON_UNIQUE`, set
   before the application registers), as upstream runs it in a process of
   its own; every other launch, and every start by the bus, is the one
   instance. The Archive Manager's activation presents the window it has,
   as upstream's `fr_application_activate` does, rather than opening an
   empty one each time.
3. **The test kit holds every app to it** (`activation::violations`, in
   `conformance::violations`): the entry `data/<identifier>.desktop.in`
   says `DBusActivatable=true`; the application is registered under its
   identifier, not apart, at the object path the identifier makes; asked
   `Activate` with a token over the bus it shows a window, and an app that
   opens no files refuses `Open` as unsupported; each action the entry
   names is the app's; an entry that names types belongs to an app that
   opens files.
4. **One unit per app, written from one list.** The desktop module writes,
   for each app of `atomos_config::schema::desktop::APPS`, its unit
   `app-<identifier>.service` -- `Type=dbus`, `BusName=<identifier>`, in
   `app.slice`, the person's alone (`ConditionUser=`), under the
   unprivileged baseline an app lays on itself (no new privileges, no other
   personality, no realtime scheduling, no set-user programs, native system
   calls, and the dynamic loader's variables unset, so that the manager's
   environment has the loader load no library into a unit a service trusts
   by its name; the module paths GLib, GTK, GStreamer and Mesa read stay
   M22.3's, whose sandbox builds the environment) --
   and its file of the session bus,
   `/usr/share/dbus-1/services/<identifier>.service`, whose
   `SystemdService=` names that unit and whose `Exec=` nothing runs. No
   transient unit, no template, no generic launcher. The Clocks' file is
   one of them.
5. **The person's units are under `/usr/lib/systemd/user`**, systemd's
   directory of a distribution's user units, which only the image writes:
   a service judging an app by its unit (R22.35) takes the unit's file for
   the image's. The Console's host service admits the Console's app unit,
   `app-de.ts13.atomos.Console.service`, by its name.

## Provenance

`atomos-activation` and its tests (`tests/bus_names.rs`) were written
from the Desktop Entry Specification's "D-Bus Activation" and the D-Bus
Specification's rules for valid names alone, by a writer given only those
specifications and the interface the crate must have -- not Files's
model, from which the first version of this call came, nor any GNOME
source (`nautilus-mime-actions.c`, GIO's `gdesktopappinfo.c` and
`gapplication*.c`). The coordinator ruled so on 2026-12-22, as the
repository is public within minutes of a landing: no relicensing of GPL
code on assertion. One function came out as the replaced Files model's
did, line for line: `object_path`, the specification's sentence -- a `/`,
then the name with every `.` a `/` and every `-` a `_` -- put as the
shortest Rust says it, one `match` over the characters. The rule leaves
its expression no room, and that function of the Files model was itself
the specification's, not GNOME's: GIO builds the path in C, by a loop over
a copied string. Changed since by this lane's own review, from nothing
but the specifications: a request holding a NUL character is refused
before any call, rather than sent with that string empty. What remains of GNOME code in Files -- the choice of
the app a type opens in, from `nautilus-mime-actions.c` -- stays GPL and
is recorded in Files's `ATTRIBUTION.md`.

The shell's block (shell1, decision 0238's amendment) had meanwhile moved
Files's model launch into the kit as `atomos-desktop-kit::launch`,
Apache-2.0 on assertion -- the relicensing the coordinator's ruling
refuses. That module is removed with this decision, not adopted: the
shell launches through `atomos-activation` as Files does. The one thing
the shell needed beyond the crate above, whether an installed entry is
activatable (`activatable`: the entry's `DBusActivatable` key and the
name its ID makes), was written by a fresh writer given only the Desktop
Entry Specification and that signature, with two tests of an entry built
in memory; the test of an entry installed under `XDG_DATA_HOME`, which
GIO finds by its ID, is this lane's own.

## Consequences

- The session's stand-in for the dock -- every app started with the
  session, and again two seconds after it ends -- starts the same unit the
  bus starts, so a launcher's call reaches the app that runs, and starts
  it where it does not. The unit runs the program without
  `--gapplication-service`: started by the bus for `Open`, an app also
  shows its first window: the Text Editor replaces its empty new
  document with the file handed, and Files's home window, gone nowhere
  yet, goes to the folder handed within a launcher's wait of its start
  -- one window, as upstream's service shows. The Archive Manager and
  the Console show their first window beside the one asked: an empty
  Archive Manager, a Console in the unit's working directory. When the dock lands and the session no
  longer starts every app, the unit gains a switch that asks for the
  service with no window. (*Amended 2026-12-27*, block desktopgrammar and
  the coordinator's ruling on joining it with appsondemand, roadmap
  M3.223.) The switch is declared once, beside the help and the version
  every command line takes (`atomos_arguments::APP_SERVICE`,
  D-20261223-0659-4): every app's command-line tree takes that one
  declaration, and the unit's writer, the tests that start an app as its
  unit does and the kit read its name there. Its name is GLib's own,
  `--gapplication-service`, because GLib reads the apps' words today and
  starts a `GApplication` service by that word alone; the own application
  library changes the one declaration when it takes the hand-over to the
  app's instance (05-uiapplication1). The conformance check every app
  runs holds its tree to taking the word its unit starts it with
  (`atomos_desktop_testkit::command_line::unserved`), so that an app
  added is held to it without a line of its own.
- Until the compositor speaks `xdg-activation-v1` (M22.5) the token a
  launcher hands reaches GTK and goes no further.
- Files, the Console, the Camera and the System Monitor are in `APPS`
  and the release's desktop list (M22.124's first step), with Files's
  thumbnailer under `/usr/libexec/atomos`: every app of the kit in the
  image has its unit and its file of the session bus, and its entry's
  `DBusActivatable=true` holds there. The image carries the index GIO
  finds an app for a type by, `/usr/share/applications/mimeinfo.cache`,
  which the build writes over every entry there, the kit's and the
  packages', as `update-desktop-database` does: without it Files found no
  app for a text file in the image -- the window tests name their apps in
  a `mimeapps.list` instead. The QEMU acceptance opens a text
  file from Files -- selected and opened in its window -- and the Text
  Editor, started by the bus by its own unit, shows it. The Console's
  host service was not yet in the image (M22.24), and the Console there
  said its shell failed to start (amended 2026-12-25, below). The
  Camera reaches a camera through the Camera portal alone (R22.22),
  which the image does not serve before
  M22.92: started with the session, it opens no device, and no camera's
  light comes on at login. M22.92 needs the stand-in's end first -- a
  Camera started at every login, and again two seconds after it is
  closed, would keep a camera the person once allowed it on for good.
- The Text Editor's window tests run their application apart, so that the
  program the shell tests launch is the instance on the private bus; the
  conformance check says so, and the shell test asks that program
  `Activate`, `Open` and `ActivateAction` by the launcher.
- 0238 refused a unit per app before M22.3, as the transient unit's
  weakness under another name. That weakness was the transient unit's
  origin: made at run time from a command line, it says nothing a service
  could trust (R22.35). The unit here is the image's -- a fragment under
  `/usr`, written from one list, the same unit the session already started
  each app by -- so a service judging a peer by its unit can trust it;
  what it lacks until M22.3 is the sandbox, which M22.3 lays on this very
  unit, not on a second one. Waiting for M22.3 would have kept every app
  unreachable by the one launch 0238 chose.
- The Clocks' alarm service (decision 0138) asks the Clocks' `Activate`
  by the launcher, on its own connection, with no token: no person's
  input started it. The Clocks' object path is the launcher's, not a
  constant of their interface.
- M22.3's `app-atomos-<id>@` template and M22.24's
  `app-atomos-de.ts13.atomos.Console@.service` are superseded: an
  activated app is the one instance of its one unit. Every service that
  tells an app by its unit reads that name: the portal through
  `atomos_peer::unit` (decision 0227), the Console's host service through
  `atomos_console_model::unit`.

## Alternatives

- **The service switch in the unit now.** The apps would start with
  no window, so the session's stand-in for the dock would show nothing;
  it is the unit's line once the dock exists -- the one switch every
  app's tree takes, declared beside the help and the version, by GLib's
  name while GLib reads the words (*Amended 2026-12-27*, see
  Consequences).
- **A template unit per app with an instance per launch.** D-Bus
  activation starts a named unit, and a `GApplication` is one instance;
  a template would be a second name for the same thing.
- **The units under `/etc/systemd/user`, as before.** R22.35 judges a
  unit by a fragment under `/usr`; a unit the image writes elsewhere could
  not be told from one written later.
- **An app's `NON_UNIQUE` kept, with a second, activatable process for
  the bus.** Two processes of one app would race for its files and
  settings; upstream's apps are unique for the same reason.

## Amendment (2026-12-23, block camerafeatures): the app for a type

The crate also names the app that opens a content type,
`for_content_type`: the type's default where it is `activatable`, else
the first of the type's other applications that is, none where none is.
Files opens a file by it, its search provider a result, and the Camera
its gallery's last capture (decision 0266); Files's own `activatable` for
a type is gone into it, so that the choice of app is made once. Its
provenance is the crate's: four lines composing GIO's public
`g_app_info_get_default_for_type` and `g_app_info_get_all_for_type` as
GIO's reference documents them, over the crate's `activatable`, written
in the crate by the camerafeatures lane from those references, not from
Files's code or any GNOME source; its test installs entries and a
`mimeapps.list` under `XDG_DATA_HOME` as the crate's other test of
installed entries does.

## Amendment (2026-12-25, block consolehost): the Console's host in the image

The Console's host service is in every image that carries the Console
(roadmap M22.411): the Console's manifest needs it, and the desktop module
writes its unit beside the apps', a unit of the person's service manager
that owns `de.ts13.atomos.ConsoleHost` and is started by its own crate's
file of the session bus (`SystemdService=atomos-console-host.service`), as
this decision has an app's started; it admits the Console's own unit, as
before. The Console there opens the person's shell, and the QEMU
acceptance types a command into it. Started by the bus without
`--gapplication-service` (this decision's open item), the Console shows a
window of the person's home before the folder's that `Open` asks for; the
acceptance asks only for the folder's shell and types into the folder's
window, shown last, naming keys that reach the home's shell instead, so it
holds unchanged when the open item ends the home's window.
## Amendment (2026-12-26, block appproviders): an app the search starts ends by itself

The shell's search reaches an app as a launcher does: by its name, which
the bus starts the app's unit for where it does not run (decision 0262).
Once the unit runs the program with `--gapplication-service` -- block
appsondemand, which ends the session's stand-in for the dock -- the app
the bus starts for a search answers it, draws no window, and ends by
itself: each app that answers the search -- the Calculator, the Clocks,
Settings -- sets GIO's inactivity timeout where it runs as a service
(`atomos_desktop_kit::program::ends_idle_as_a_service`), and holds
itself while it answers each call, so that it ends that idle time after
the last. The idle time is each upstream's own: the Calculator's search
provider's ten seconds and the Clocks' ten seconds as a service, which
each search renews, and Settings' search provider's minute. Without it,
GIO would end a service as the first call's answer let it go, and the
bus start it again for the next keystroke. A result activated, or the
search launched, runs the app's own action, which opens its window. The
window tests start each of the three as its unit will, `APP_SERVICE_OPTION`
named once in `atomos_peer::unit`, on a bus of their own: a search there
shows no window and ends by itself; an activated result shows one. Until
appsondemand lands, the unit runs the bare program and the session starts
every app at login, so a search finds the app running and starts nothing.

## Amendment (2026-12-25, block appsondemand): no app starts at login

The session's stand-in for the dock ends (roadmap M22.430, rulebook
R22.63). The session's target, `atomos-desktop.target`, wants no unit: it
binds the graphical session, which starts the session's infrastructure --
the Clocks' alarm service, the Secret Service -- and no app. What a target
starts is said by a unit's kind alone, so that no list a builder fills
can start an app at login. An app's unit is started by the session bus
for a launcher's call, a file opened in the app, or another program's
activation, and runs the program with `--gapplication-service`, as the
Consequences above planned: started by the bus, an app shows the window
its call asks and no other -- the Archive Manager and the Console no
longer show an empty first window beside it, and Files no longer takes a
folder asked within a launcher's wait into the home window an activation
made, a heuristic that goes with it. `Restart=always` and its two seconds
go: an app the person closed stays closed, and one that ended by a fault
is said in the journal by its service manager and not started again
(D-20261223-0423-2: detect and warn), until the session's one restart
form is decided (an open question of the owner's). The Camera, no longer
started at every login, keeps no camera on that the person once allowed
it, which M22.92 waited for. Measured on the test laptop before this
change (QA's idle-lit records of 2026-12-24): the empty session idles at
298 mW median, the session with the ten apps it started at 498-507 mW.

## Amendment (2026-12-26, block documentnames): no document on the command line

Point 3 holds one more thing: the entry's `Exec` names the program and
its options and none of the field codes a launcher replaces by files or
URLs -- `%f`, `%F`, `%u`, `%U`, and the deprecated `%d`, `%D`, `%n`,
`%N`, which some launchers still fill (the Desktop Entry Specification,
"The Exec key"); `%%`, a percent sign, is none. journald writes a
process's command line into every entry the process says (`_CMDLINE`),
and no setting of `journald.conf(5)` leaves it out, so an entry that took
documents there would let a launcher that spawns it put a person's
document's name into the journal, against D-20261225-0413; `Open` hands
them instead (point 2). Files's and the Text Editor's `%U` and the
Archive Manager's `%F` are gone. Requirement REQ-SEC-239, roadmap
M22.439, [measurement 0416](../measurements/0416-a-document-s-name-and-the-command-line.md).
