# 0227 -- The portal front end is atomos's own: a caller told by its unit, Settings read from dconf, Trash by descriptor

**Date:** 2026-12-21 · **Status:** superseded in part 2026-12-26 by 0398
(its Settings read from dconf: the portal serves the desktop's settings
file); amended; accepted (roadmap M22.42, its
first slice; the rest in M22.98, M22.99 and M22.107) · **Paragraphs:** §3,
§4, §5, §7 · Q-592 · builds on [decision 0150](0150-atomos-dbus.md) ·
**Amended by:** [0298](0298-development-environments.md) (2026-12-24: the
caller kind "environment", handed a file's own path only where it sees the
same file there); the owner's D-20261226-1638 (2026-12-27: `contrast`
always 0); block envportals (2026-12-30: four monitors served) ·
**Superseded in part by:** [0398](0398-a-person-s-preferences-one-typed-file-per-program-written-whole-and-watched-no-service.md)
(2026-12-26: the Settings part; the readers of dconf's profile and
databases, GVDB and GVariant go with 05-prefsdesktop)

> **Superseded in part 2026-12-23** (Nick, 07:20, 08:02 and 08:22;
> D-20261223-0720-3, D-20261223-0802, D-20261223-0822): the service manager
> each person had (`user@.service`), and every unit it ran, go completely;
> a person's session, apps, sound and helpers live in the person's user
> slice, and the system's own service manager starts them. What this
> record builds or plans as a unit under `/usr/lib/systemd/user`, or as a
> unit of a person's own manager, is interim until the blocks systemd263
> and appunits move it.
>
> **Amended 2026-12-24** ([decision 0298](0298-development-environments.md)):
> a process beneath a development environment's unit,
> `atomos-environment-<uid>-<name>.service` in `user-<uid>-app.slice`, is a
> caller kind of its own, "environment" -- the subject `environment:<name>`
> of [decision 0274](0274-one-permission-model-one-store-two-ways-to-grant.md)
> as amended -- and no longer the host (the block envidentity, roadmap
> M22.248).
>
> **Amended again 2026-12-24** (the coordinator's ruling of 08:35 on the
> review of block envrecord, finding 2; [decision
> 0298](0298-development-environments.md) as amended): the portal hands an
> environment a file's own path only where the environment sees the same
> file at that path, and the document store's path otherwise. Same means
> the same device and inode, read by resolving the path inside the
> environment's own mount namespace and compared with the file the portal
> holds -- never the path's spelling: an environment sees the person's home
> and `/run/media` at their own paths, but its `/tmp` and the rest of its
> tree are its own, so a file the person picks in the machine's `/tmp`, or
> on a dataset the environment does not see, is another file or none under
> the same path inside. The first draft of this amendment handed every file
> as a plain path, reasoning from the home alone; that is withdrawn
> ([`REQ-ENV-35`](../specification/environments.md)).

> **Amended 2026-12-27** (the owner, voice, 2026-12-26 16:38,
> D-20261226-1638; roadmap M22.630): atomos offers no high-contrast style,
> so `org.freedesktop.appearance`'s `contrast` is always 0, no preference,
> and the theme's name is the person's as stored -- never GNOME's
> `HighContrast`, which GNOME's back end names where `high-contrast` is
> set. The key is still served: programs from outside atomos read it.

> **Amended 2026-12-30** (block envportals, roadmap M22.44 in part,
> [`REQ-ENV-39`](../specification/environments.md)): the portal serves
> `org.freedesktop.portal.NetworkMonitor` (version 3),
> `org.freedesktop.portal.ProxyResolver` (version 1),
> `org.freedesktop.portal.MemoryMonitor` (version 1) and
> `org.freedesktop.portal.PowerProfileMonitor` (version 1), because GLib
> takes those four from the portal once `GIO_USE_PORTALS=1` is set and the
> portal's name has an owner -- measured on GLib 2.84.4: before this,
> every network monitor read "no network" forever, every proxy lookup
> failed and with it every `GSocketClient` connection, and the memory and
> power monitors stayed silent. The network's state is the kernel's links
> and routes through one route-netlink subscription; a proxy lookup
> answers `direct://` while no managed proxy setting exists; low memory is
> three pressure-stall triggers, armed by atomos's one trigger
> (`atomos_hardware::pressure::Trigger`, the coordinator's ruling of
> 2026-12-30), privileged because systemd opens their file -- the kernel
> judges a trigger by its file's opener (`file->f_cred`), and wakes a
> privileged one for its stall alone, so its first wake-up warns and a
> machine at rest tells no program memory is low (measured on a build VM
> on 2026-12-30: no wake-up of a privileged trigger with no stall, where an
> unprivileged one woke twice; the trigger's own documentation); the
> power saver is `atomos-power`'s
> profile ([decision 0202](0202-atomos-s-own-power-service.md)). Their methods carry
> nothing a caller may not know of the machine it runs on, so each is
> answered for every caller the portal can tell -- the host, an app, an
> environment -- and a caller it cannot tell is refused (`AccessDenied`)
> and said in the journal (`PORTAL_CALLER_REFUSED`), never answered
> silently. Their properties, like every interface's `version`, are read
> without a caller's question.
>
> What the portal's unit must give it for these four (the coordinator's
> rulings of 2026-12-30 05:40; for block 00-sessionaccounts, which writes
> the unit):
>
> - **`AF_NETLINK`** among its `RestrictAddressFamilies=`, beside
>   `AF_UNIX`: the kernel's links and routes are read and asked on route
>   netlink sockets.
> - **The power service's socket**, `/run/atomos-power/de.ts13.atomos.Power`,
>   reachable (`AF_UNIX`; its `/run` not hidden over that path).
> - **The machine's memory pressure file, handed by systemd** (the
>   coordinator's ruling of 2026-12-30 on the block's second fix round,
>   option (ii)): `OpenFile=/proc/pressure/memory:memory-pressure-low:graceful`,
>   `…:memory-pressure-medium:graceful` and
>   `…:memory-pressure-critical:graceful` -- three lines, as the kernel
>   takes one trigger an open file; `graceful`, so that on a kernel without
>   pressure stall information the unit still starts, every other portal
>   served, and the portal says each level it cannot warn of -- with
>   `ProcSubset=pid` kept and nothing of `/proc` lifted: the manager opens
>   the file before the unit's `/proc` shows its processes alone and hands
>   each descriptor by its name (`LISTEN_FDNAMES`), which the portal takes
>   at its start (`atomos_portal::memory::handed`) and arms
>   (`atomos_hardware::pressure::Trigger::arm_handed`, its opener
>   privileged). Shown on a build VM under the baseline
>   (`ProtectControlGroups=yes` among it): a descriptor handed by
>   `OpenFile=` arrives open to be read and written, and the trigger is
>   armed through it. A descriptor that is not of `/proc`, names no level
>   or comes twice is closed and said. Started without those lines, the
>   portal says `PORTAL_MEMORY_UNWATCHED` once a level, and its remedy
>   names them.
>
> **Why the machine's pressure and not the person's slice** (the
> coordinator's ruling 1 asked for the person's own group first; measured
> on build VMs, Linux 6.12, the block's second fix round). A group's
> `memory.pressure` says that the group's own tasks waited, not that
> memory is short: a person's idle programs whose memory a neighbouring
> group took (420 MB to 153 MB) showed no microsecond of their own stall
> and their trigger woke nothing; one reading its working set meanwhile
> stalled 0.48 s in 25 s and woke its trigger once; a trigger on the group
> told the person's own thrashing program (11 wake-ups in 35 s), which the
> program knows without it. GLib's `GMemoryMonitor` asks the machine's
> question -- let caches go so as to leave room for others --, which an
> idle program's caches answer, so the group's file would warn least where
> the warning helps most. Reaching it is no reason either way: the
> baseline's `ProtectControlGroups=yes` refuses opening a group's file to
> write (`EROFS`, measured), and `OpenFile=` would hand it as it hands the
> machine's file now.

> The network is read from the kernel alone, not from the Network
> Manager's model where that runs (the coordinator's ruling of 2026-12-30
> 05:40): the model holds no connectivity and no metered yet; connectivity
> is "full" or "local" until the model's check (roadmap M21.14) gives a
> verdict, which the portal then takes -- limited, captive and metered
> with it. GLib itself is held to these answers: an oracle test runs
> Debian's GLib against the portal (`glib_`, `ci/oracles.tsv`).

## Context

The owner decided on 2026-12-20 (Q-592, P4) that atomos has its own portal
front end in Rust in place of xdg-desktop-portal, with the identity of the
caller taken from the bus and not from `.flatpak-info`. A portal is the one
door through which an app reaches what lies outside its sandbox: the
person's settings, the trash, a file the person picks, a link opened in
another app. Its front end is the program that owns
`org.freedesktop.portal.Desktop` on the person's session bus, tells which
app asks, and answers or hands the question to a dialog.

xdg-desktop-portal does this for Flatpak. It tells an app by the
`.flatpak-info` file Flatpak lays into the sandbox, read through
`/proc/<pid>/root`, and lets an unconfined program name itself through
`org.freedesktop.host.portal.Registry`. atomos's sandbox (roadmap M22.3) is
not Flatpak's, and an app is an `app-atomos-<id>@<n>.service` unit of the
person's own service manager (since decision 0239 its one unit
`app-<id>.service`). The front end also links GLib, and its Trash
portal has had faults of the class this decision closes (CVE-2026-40354:
a trash record written through a link).

What GTK does matters here. Read from GTK's source: GTK 4.18, Debian's,
uses a portal whenever the portal's `version` property answers, also
outside a sandbox. When the Settings portal answers, GTK takes a key the
answer leaves out as its own built-in default, not as the person's dconf
value. So a Settings portal must answer whole or not at all.

## Decision

**One program, `atomos-portal`, a user service of the person's in
`session.slice`.** It owns `org.freedesktop.portal.Desktop` and its one
object `/org/freedesktop/portal/desktop`, and answers in order on one
thread over `atomos-dbus`'s synchronous client (decision 0150): no
executor, no GLib, no zbus. Its introspection names exactly the interfaces
it serves, so GTK uses only those. Each call is first read on its own
(`request::read`, fuzzed): every call the portal does not serve is refused
with the error the D-Bus specification names for it, and a body that does
not decode is refused as arguments that do not fit. Neither ends the
program. Every value the portal sends is one `atomos-dbus`'s writer has
already accepted inside the containers of the answer around it (below).

**Who asks is told by the unit the caller runs in.** For each call that
needs it, the portal asks the bus `GetConnectionCredentials` about the
sender. It takes the user, which must be the portal's own, and the pidfd
(`ProcessFD`, which `dbus-daemon` 1.16 and atomos's own broker of M22.37
hand over). `atomos-peer` reads the process's group file, the unified
line of `/proc/<pid>/cgroup`, below `user@<uid>.service`, and checks that
the process behind the pidfd is still there
([decision 0216](0216-a-peer-s-identity-by-its-pidfd.md)).

- A process whose unit is `app-atomos-<id>@<n>.service` below `app.slice`
  is the confined app `<id>`, also where the unit sits in slices of its
  own there, as systemd places a template's instance with no `Slice=`
  (`app.slice/app-app\x2datomos\x2d<id>.slice/...`, the slice of the
  template's prefix, escaped). *Amended by decision 0239 (2026-12-22):*
  an app runs in its one unit, `app-<id>.service` directly in
  `app.slice`, `<id>` its desktop file ID without `.desktop`, a D-Bus
  well-known name (`atomos_app_id::AppId`); that unit is the
  confined app `<id>`, and an app's unit in a slice of its own is refused
  below. The form alone is read: a unit of the person's own named so is
  the app it names, which restricts and grants nothing. *Amended
  2026-12-23 (below, "An app's unit by systemd's convention"):* every
  unit systemd's convention names as the app `<id>`'s, directly in
  `app.slice`, is that app -- an instance or a scope of the app's too.
- **It fails closed.** Anything else whose first slice is `app.slice` --
  a scope `systemd-run --scope` started there, another launcher's
  instance or scope of an app; a terminal's shell alone excepted, below --
  and an app's unit anywhere else is refused (`AccessDenied`), never
  taken for the host: it is no placement of the form the image's units
  have (decision 0239), so the portal cannot say whose it is. *Amended
  2026-12-23 (below, "An app's unit by systemd's convention"):* another
  launcher's instance or scope of an app, directly in `app.slice`, is now
  that app; what stays refused is a unit named as no app's, an app ID
  that is no well-known name, and an app's unit in a slice of its own or
  outside `app.slice`. A process of the manager in no unit
  is refused too. Two consequences are meant. `systemd-run --user` with no
  `--slice` places its unit in `app.slice`, so a tool started so is
  refused; the host's own tools run in a terminal's shell, the login
  session's scope or `session.slice`. *Amended by decision 0239:* the
  units the desktop image starts its apps in -- `app-<id>.service` in
  `app.slice`, written by `atomos-modules` -- are the apps' own units the
  portal tells; the portal is still laid into the image (M22.107) only
  once M22.3 confines them.
- A terminal's shell is the host, though the Console's host service starts
  it in `app.slice`, as GNOME Terminal does: its unit
  `app-atomos-console-shell-<32 hexadecimal digits>.service`, whose name
  `atomos-peer` defines once and the host service names its units by. A
  program started from a terminal runs in the person's own session and may
  do all the person may (the owner's Q-575, roadmap M22.3).
- *Amended by decision 0298 (2026-12-24):* a process anywhere beneath a
  development environment's unit is the caller kind "environment", the
  subject `environment:<name>`, never the host. *Amended again
  2026-12-24:* what the portal hands it -- a chosen file, a link's target
  -- is the file's own path only where the path, resolved inside the
  environment's mount namespace, reaches a file of the same device and
  inode as the one the portal holds (the person's home, `/run/media`);
  otherwise it is the document store's path, bound into the environment
  under `/run/user/<uid>/doc` -- a file in the machine's `/tmp` with a
  namesake inside, or on a dataset the environment does not see
  (`REQ-ENV-35`).
- Every other process of the person is the host: unconfined, and able to
  do all the person may.
- A bus that hands over no pidfd is refused. A process number alone may
  belong to another process by the time it is read, so it is not trusted.
- A group file whose path climbs (`..`) is refused, never read as the
  host. A process in a control group namespace of its own sees the groups
  outside it that way. So the portal must run in the person's own
  namespace, never with `ProtectControlGroups=private`, which M22.107's unit
  holds to.
- The unit's name is the image's: one function writes it and one reads it
  back, in `atomos_peer::unit` (*amended 2026-12-23*, below: `app_unit`
  and `app_named`, beside `APP_SLICE`), where every service that tells an
  app reads it, one reading (decision 0239: `app-<id>.service`); the units
  `atomos-modules` writes are held to it in the image, where the desktop
  acceptance reads the Text Editor's process as that app.

Within one user, the group is a hurdle and not a boundary
([decision 0216](0216-a-peer-s-identity-by-its-pidfd.md)).
An unconfined process that moves itself into an app's unit only restricts
itself, and being the host grants nothing a process of the person's could
not do anyway. A confined app cannot leave its unit only as long as its
sandbox gives it no write to the person's delegated group tree
(`/sys/fs/cgroup/user.slice/...`) and no call to the person's service
manager (`org.freedesktop.systemd1`), which could start it elsewhere: M22.3
must hold both, and its breakers must show it.

**Settings, version 2, read from dconf without GLib.** *(Superseded in
part 2026-12-26 by [decision 0398](0398-a-person-s-preferences-one-typed-file-per-program-written-whole-and-watched-no-service.md):
the portal reads and watches the desktop's settings file, which the
Settings alone write, and serves it under the same names; this section's
readers of dconf's profile and databases go with 05-prefsdesktop, and
stand until it lands.)*

- The portal reads dconf's profile in dconf's order: the mandatory
  profile, `DCONF_PROFILE`, the runtime profile, `/etc/dconf/profile/user`,
  then the data directories. It reads the databases as GVDB files and
  their values as `GVariant`.
- Locks follow dconf's rule (`dconf_engine_read`): the last database but
  the first that locks a key decides, and the key is read from that
  database on.
- The compiled schemas (`gschemas.compiled`) give each key's default,
  per-desktop default, range and choices. A stored value outside what the
  schema allows is served as the default, as GSettings serves it. An alias
  is put in its target's place.
- It serves the ten schemas xdg-desktop-portal-gnome serves, each key
  whole.
- It derives `org.freedesktop.appearance` as GNOME's back end derives it:
  `color-scheme`, `accent-color` from libadwaita's colours, `contrast`,
  `reduced-motion` and `button-placement`. *Amended 2026-12-26 (below):
  `button-layout` and `button-placement` are the desktop's.*
- When dconf says on the bus that it wrote (`ca.desrt.dconf.Writer.Notify`),
  the portal reads the settings again and sends `SettingChanged` once for
  each value that differs. It heeds the notice only from the holder of
  dconf's name, `ca.desrt.dconf`: its match rule names that sender, and it
  follows the name's holder by the bus's `NameOwnerChanged`, taken only
  from the bus itself. A notice from anybody else, broadcast or sent to
  the portal, is passed over. Where more came while the portal waited for
  an answer than its connection keeps (16 MiB, 256 descriptors) and some
  was let go, it asks who holds the name again and reads the settings
  again; so it does right after it follows dconf, which a write before
  then would otherwise be lost to.
- What this does not hold yet: the bus is `dbus-daemon`, which lets any
  app ask dconf to write (`ca.desrt.dconf.Writer.Change`) as often as it
  likes, each write heeded, and lets an app take dconf's name while
  dconf's service does not run. Both close with the broker of M22.37,
  which gives an app neither; until then the notice's sender is trusted
  as the bus names it.
- A database that cannot be read, is larger than 16 MiB or is damaged --
  its lock table included -- holds nothing and keeps its place in the
  profile; it is said in the journal once, until what is said of it
  changes, and every other database is read whole. A truncated person's
  database loses the person's values, never the site's values or locks.
  dconf reads a database it cannot open so, one at a time; one that opens
  but is damaged inside, dconf still serves what of it reads, where the
  portal reads none of it: it does not guess which of a damaged file's
  values still hold. A profile that cannot be read is said, and the
  settings are served as the schemas' defaults.
- A stored value larger than 64 KiB, or one D-Bus cannot carry inside the
  eight containers an answer may put around it (a dictionary entry alone,
  arrays nested past 32, containers past 64), is served as the key's
  default. A GVDB file whose full names would take more than 8 MiB
  together is refused: items share their keys' bytes, so a small file
  could otherwise name long chains of long names.
- Where the compiled schemas cannot be read, the Settings portal is not
  served at all: not introspected, no `version`, every call refused as an
  unknown interface. GTK takes a key the portal's answer leaves out as its
  own default, not the person's, so a toolkit is better told of no Settings
  portal and reads the person's settings itself.

**Trash, version 1, by descriptor.** The file is the descriptor the app
hands over, never a name it says.

- The portal learns the file's path from the kernel (`/proc/self/fd/N`).
  It opens the file's directory by that path with no link followed anywhere
  on the way (`openat2` with `RESOLVE_NO_SYMLINKS`). It moves the file only
  where the name in that directory is still the same file, by device and
  inode.
- It opens the trash below the data directory with no link followed
  either: `Trash`, then its `files` and `info`, each made `0700` where it
  is not there and opened by `openat2` with `RESOLVE_NO_SYMLINKS`. A link
  planted as the trash sends neither the file nor its record elsewhere.
  The data directory itself is the person's, its path taken as the session
  says it.
- It writes the trash record first, exclusively and with no link followed,
  and moves the file with `RENAME_NOREPLACE`. The layout is that of the
  freedesktop.org Trash specification 1.0, under `$XDG_DATA_HOME/Trash`.
- A confined app may trash only a file it opened for reading and writing,
  or one it holds by `O_PATH` that the kernel lets it write through that
  descriptor. The host may trash what the person may remove.
- A descriptor opened for writing alone, or `O_PATH` with `O_NOFOLLOW`, is
  refused, as xdg-desktop-portal refuses it.
- Removing a name needs the right to write its directory, and the portal
  checks the file's: a sandbox that binds one file writable into an app
  lets that app have the file trashed from a directory it may not change,
  as xdg-desktop-portal does. M22.3 binds directories, not single files,
  where an app may write.
- The portal answers on one thread. A descriptor on a file system that
  hangs -- a dead NFS mount, or FUSE, which M22.3 gives no app -- stalls
  every portal until it answers. A worker with a deadline comes with the
  request objects of M22.98.

**The interface with the compositor's portals, written once.** The
compositor's privileged interfaces (roadmap M22.10, the screen-capture
portals among them) accept a capture only from the unit
`session.slice/atomos-portal.service`. The process that calls
the compositor must itself run in that unit, and it is this program's.
Every capture flashes, and the compositor refuses a capture within 500 ms
of the last (`LimitsExceeded`).
The front end's unit is named for that agreement. The compositor judges
the front end by its pidfd, and the front end judges apps by theirs, both
through `atomos-peer`.

## What waits, and why

**The slice of Q-592 this decision builds is narrower than the row
asked.** Q-592's P1 listed the front end's core, the permission store,
Settings, FileChooser, OpenURI with OpenDirectory and Trash. This
decision builds the core -- dispatch, Properties, introspection and the
caller told by its unit -- and the two portals that need no dialog,
Settings and Trash. The coordinator accepted the rest's deferral
(2026-12-21) and held roadmap M22.42 below 100 % until M22.107's QEMU
claim passes: a slice is done when it is shown on a machine, not when its
tests pass on a build machine.

- **Request and session objects, the permission store, FileChooser, OpenURI
  and OpenDirectory: roadmap M22.98.**
  - No consumer exists yet. A file chooser needs its dialog, and no row
    builds one.
  - Opening a URI or a directory starts another app, which is the
    launcher's job (M22.3). The portal starts no program (§3).
  - What a confined app is handed back are documents of the document store
    (M22.43).
  - Sessions are first needed by ScreenCast (M22.44).
  - Built now, all of this would be code with no caller (§5c).
- **Translated defaults and a trash on another file system: M22.99.**
  - A default the schema marks for translation (`clock-format`) is served
    as written.
  - A file on a removable disk is refused for now. Its trash is the disk's
    own top directory, chosen by GLib's rule of mount points.
- **The portal laid into the desktop image, with its QEMU claim: M22.107.**
  - Once laid, every GTK app reads its settings through the portal.
  - It needs the image's program flag, its user unit and its bus file,
    laid as the Clocks' alarm service is.

## Alternatives

- **xdg-desktop-portal with a back end of atomos's own.** It would keep
  Flatpak's identity, the host registry and GLib in the one process every
  app reaches. Refused by the owner's P4.
- **GIO's GSettings inside the portal.** It would read the settings in two
  lines, but brings GLib into a program that otherwise needs none. The
  dconf and GVDB formats are small, stable and fuzzed here.
- **The identity from the broker alone.** The broker of M22.37 could say
  which app a connection is. The unit is what the image starts each app in
  (decision 0239), and the bus's pidfd names it today, under `dbus-daemon` as
  under the broker. When the broker comes, it hands over the same pidfd.

## Tests

- Unit tests and property tests for every reader: `GVariant`, GVDB, the
  profile, the schemas, a control group's unit, and a trashed file's names.
- The fuzz target `read_portal_input`.
- Unit and property tests of the request reader.
- Integration tests on a bus of the test's own (atomos's broker since
  2026-12-22, a private `dbus-daemon` before):
  - the versions and the introspection;
  - every refusal;
  - the settings as GSettings reads them, over fixtures compiled by
    `glib-compile-schemas` and `dconf compile`;
  - a change said once for each value, and a notice from anybody but
    dconf's name's holder passed over;
  - a truncated person's database read as empty, the site's values and
    lock kept; defaults where the profile does not read;
  - no Settings portal where the schemas do not read;
  - the trash and its record;
  - files that cannot be told or removed;
  - a caller in an app's unit told as that app, refused a read-only file
    and given a written one;
  - a caller in the apps' slice that is no app refused, and one that
    cannot be told.
- The oracle: every key of the test schemas as the portal reads it,
  compared with `gsettings get` over GLib's dconf back end on the same
  database, schemas and desktop.
- The program's own run against a fake bus: its refusals, its end, a call
  that asks no answer given none, and a body that does not read refused.
- Trash cases by descriptor as an app opens them, and links planted in the
  trash or as the trash, passed over and never followed.
- `atomos-peer`'s `placed` with real pidfds, for a live process and for
  one that ended.

## Amended 2026-12-22: the host is asked for a sensitive resource

"Every other process of the person is the host" stands for the Settings
and Trash portals. For a sensitive resource the owner's permission model
([decision 0274](0274-one-permission-model-one-store-two-ways-to-grant.md))
holds: a host process is a person's own unit or program, granted by the
person's consent alone, and every portal that asks once asks the one
permission service, which keeps no table in the person's home (roadmap
M22.98's store moves to M22.174). The permission service refuses a
mediator in a unit of the person's own manager, whose group any process of
the person's may join; which unit the front end takes instead -- a system
unit with `User=` (R22.51) is recommended -- is the owner's open question
(0274's question 3, tied to N2), and the compositor's agreement on its
unit moves with the answer.

## Amended 2026-12-23: an app's unit by systemd's convention

*Lane appunitname (archreview-r3 R3-3, archreview-r10 R10-15,
archreview-r31 E-10); the coordinator's to accept.* An app's unit is named
and read by systemd's "XDG Unit Naming Convention for Apps"
(`docs/DESKTOP_ENVIRONMENTS.md` at systemd v263, the version the images
are to ship): `app-<AppID>[@<RANDOM>].service` or
`app-<AppID>-<RANDOM>.scope`, the AppID holding no raw `-` (escaped
`\x2d`), and a `<launcher>-` after `app-` that new code sets none of and a
parser reads past. It is read at v263, the newest stable systemd, which
atomos is to build from the release (the owner, 2026-12-23 07:20,
D-20261223-0720, in place of Q-490's Debian 257; the lines ship Debian's
257 until 01-systemdrecipe lands); 257's copy of the page reads the same
grammar, with the launcher not yet discouraged. v263 reads such a name
itself (`unit_name_to_app_id`, new in v263) and, in a person's own
manager, places a unit so named that sets no `Slice=` in
`app.slice/app-<AppID>.slice` -- a slice of its own, which the reader
below refuses: no unit of atomos's is placed so (the image's units say
`Slice=app.slice`), and from v263 on no person's manager runs
(D-20261223-0822 and the brief 12-appunits, row claimed, not yet
written).

- **One writer.** `atomos_app_id::app_unit` names an app's own unit,
  `app-<AppID>.service` -- no launcher, no instance: the image's unit per
  app is single and not transient, for which the convention leaves the
  `<RANDOM>` out. The desktop module's units and the session bus's files
  (decision 0239), the Console's admission of its own unit (roadmap
  M22.24) and every test that starts or stops an app by its unit take it
  from there; a test that holds the written name to the specification
  spells it, as its oracle. The
  A person's app as a unit of the system's manager (`User=`, in the
  person's root-owned slice; D-20261223-0822 and the brief 12-appunits,
  row claimed, not yet written) is the convention's instance
  `app-<AppID>@<uid>.service`, the instance the person's user ID, named by
  `atomos_app_id::app_unit_for`, which 12-appunits only calls; an app's
  ID is short enough that this name, of the longest user ID, is a unit's
  name too (`AppId`), and `app_named` reads it back to the app. The
  former template `app-atomos-<id>@<n>.service` carried a launcher
  segment, `atomos`, which the convention now tells new code not to set.
  What the segment was to tell -- an app of atomos's against another
  launcher's -- is told by what a name cannot say: the unit's file under
  `/usr` and its transience (decision 0216, R22.35) and the slice it runs
  in.
- **One reader.** `atomos_app_id::app_named` reads a unit's name back
  to the AppID it names, exactly as systemd v263's `unit_name_to_app_id`
  does, every name it takes and refuses alike; its tests hold it to
  systemd's own cases of that function. `Placement::app` reads a process
  of the apps' slice through it: a unit it reads as an app's, directly in
  `app.slice`, whose AppID is a D-Bus well-known name
  (`atomos_app_id::AppId`, decision 0239), is that app -- the image's
  own unit, an instance, a launcher's unit or a scope of the app's, such
  as the scope `app-org.chromium.Chromium-<pid>.scope` Chromium moves
  itself into where a person's service manager answers on the bus.
  Everything else in the apps' slice stays refused, as above: a unit read
  as no app's, an AppID that is no well-known name (`app-chromium-<pid>.scope`
  reads as `chromium`), an app's unit in a slice of its own, and a unit
  read as an app's outside `app.slice`.
- **Why the whole convention is read, not only the image's own form.**
  Within one user a name is a hurdle, not a boundary (above, and decision
  0216): any process of the person's can make the exact form
  `app-<id>.service` as well as an instance or a scope, so reading the
  image's form alone refuses nothing an attacker needs, while it would
  refuse an app the convention names -- a launcher's, or an app that
  moves itself. Being read as an app holds the process to what the app
  may. What the person granted the app for good it has only where its
  unit is as the image installed it -- not transient, its file and every
  drop-in under `/usr`, `atomos_systemd_client::unit::Unit::installed`, the one
  judgement R22.35 makes of the Console's units too --: a transient unit
  named as the app, as `systemd-run --user --scope --slice=app.slice
  --unit=app-org.example.Maps-1` makes one, is the app asked "only this
  time" (decision 0274, `atomos_permissions::subject::Subject::app`), and
  neither the person's grant of the app nor the project's reaches it.
  Within one user a process may still move itself into the group of the
  app's installed unit; the boundary is a placement only the system can
  make (the person's apps as units of the system's manager in a
  root-owned slice, `app-<AppID>@<uid>.service`; D-20261223-0822 and the
  brief 12-appunits, row claimed, not yet written), from which the same
  reader serves.
- The permission service's subjects follow (decision 0274): an `app:` id
  is an `AppId`, an app is told from its unit's description
  (`Subject::app`), remembered only where `Unit::installed` judges the
  unit the image's, and a unit `app_named` reads as an app's is refused as
  a `unit:` or `transient:` subject.

## Amended 2026-12-23: the request and session objects (roadmap M22.98, its first part)

Every portal that waits for a person, or serves a caller over time, answers
through the XDG Desktop Portal specification's request and session
objects: the file chooser and opening a link (M22.98's rest), the
location, the camera, a background app, a USB device and global shortcuts
(M22.175), the screenshot and the screen cast (M22.44). They are built
once, before any of them, as one module each that every asking portal
calls.

- **One reader of every call.** `call::read` (the `request::read` above,
  renamed: `request` names the request objects now) reads a call of the
  portal's object, of a request's object or of a session's, each with its
  own interfaces, and refuses the rest by the D-Bus specification's error
  names as before. Whether a request or a session lives, and whose it is,
  is the state's to say, never the reader's.
- **The path** (`handle`): `<root>/<caller>/<token>`, the caller's unique
  name without its colon and with each dot an underscore, below
  `/org/freedesktop/portal/desktop/request` or `.../session`. The token is
  the caller's `handle_token` or `session_handle_token`: an element of an
  object path, one to 255 bytes -- the longest name D-Bus allows any of
  its names --, anything else refused as invalid arguments, a token of
  another type too. Where a caller names none, the portal issues `t<n>`,
  counted for that caller alone -- no caller learns from its tokens how
  many others asked --: never a live path, nor a token issued to that
  caller before (a token the caller named itself and ended may be issued
  later: its object is gone, and nothing of it follows); the
  specification asks for no randomness, since a path is its caller's
  alone. A unique name with an underscore, which no broker atomos runs
  gives, is refused: its element would be that of the name with a dot in
  its place. A token whose path is live is
  refused (`org.freedesktop.portal.Error.Exists`): the specification
  promises the caller the path its token makes, which xdg-desktop-portal's
  path with a random suffix breaks.
- **Live before it is returned.** `Requests::open` and `Sessions::open`
  return the path only once the object lives; the asking portal replies
  with it.
- **Whose.** A request or a session is bound to its caller: the
  connection's unique name, and, for a session's use by a portal's method,
  the app that connection was told as by its pidfd (`caller::Caller`).
  From any other connection its object is not there, the same answer as
  for a path nothing lives at (`UnknownObject`), so that no app learns
  whether another has one open -- where xdg-desktop-portal answers
  `AccessDenied` and so says that it does. A portal's method that names a
  session another caller holds, or one told as another app, is refused
  (`AccessDenied`), as for none. The object's own methods -- `Close`,
  introspection, `version` -- are its connection's whatever app it is told
  as now, as xdg-desktop-portal judges them by the sender alone: they
  grant nothing.
- **Signals to the caller alone.** `Response(u, a{sv})` (0 success, 1
  cancelled, 2 ended otherwise) and `Closed(a{sv})` carry the caller's
  unique name as their destination, which the bus delivers to that
  connection alone; atomos's broker lets nobody eavesdrop. The signal is
  made before the object ends.
- **The caller's `Close`** ends the object and hands the asking portal its
  value back, to end what it waited for; no `Response` and no `Closed`
  follow, as the specification says of a request and xdg-desktop-portal
  does for a session.
- **The end with its caller.** The bus's `NameOwnerChanged` of a unique
  name whose new owner is empty, from the bus alone (`handle::departed`;
  a client's copy is passed over), ends every request and session of that
  connection (`Objects::departed`); a session survives no reconnection.
  Where messages were let go while the portal waited for an answer --
  telling a caller is such a wait --, `Objects::resync` asks the bus about
  each owner of a live object and ends those gone.
- **One of each, by construction.** `Requests` and `Sessions` are made
  only as the two halves of one `handle::Objects<P, S>`, their
  constructors private to the crate; `P` and `S` are one type each whose
  cases are the asking portals' values. `Objects` also carries the glue
  every asking portal needs -- `departed`, `resync`, and `answer` for a
  call of a request's or a session's object --, so the program and the
  tests share one implementation of it. Two registries would issue one
  caller two `t1`s, take one token twice and give it twice its limit;
  with one, two portals' handles of one caller lie at two paths, and an
  equal token is refused as live (a test holds both).
- **A limit nobody switches on:** at most 64 requests and 64 sessions a
  caller (`LimitsExceeded`), against a client that opens objects without
  end (CONTRIBUTING §12).
- **Not yet in the program.** No asking portal is served, so none is made:
  `service::Portal` comes to own the one `Objects` with the first asking
  portal -- `handle::follow`, `Objects::departed`, `Objects::resync` and
  `Objects::answer`, as the tests' asking portal uses them
  (`tests/common/asking.rs`). Until then a call of a request's or a
  session's path finds no object, and introspection names neither
  interface.
- **What M22.98 still holds:** the FileChooser and OpenURI with
  OpenDirectory, and the Trash's worker with a deadline, which this
  decision tied to the request objects. The permission store is not built
  (decision 0274).

Tests: state transitions of a request (opened, responded, closed by its
caller, its caller gone) and of a session (opened, used, closed, ended by
the portal, its caller gone, reconnected), oracle the specification's
Request and Session pages; the token's boundary (empty, 255 and 256 bytes,
characters outside `[A-Za-z0-9_]`, another type); breakers on atomos's
broker -- a second connection following another's request path receives
no `Response`, its `Close` and a session's method from it are refused, a
forged departure ends nothing, a session told as another app is refused --
and `read_portal_input` fuzzing the call reader and the options' tokens.

## Amended 2026-12-26: the name an app gives, and the host's

*Lane sessionidentity (archreview-r3 R3-3, roadmap M22.385); the
coordinator's ruling of 2026-12-26.* A service of the person's that is
handed an app's name by its caller -- the notification daemon's
`desktop-entry` hint and `AddNotification`'s `app_id`, the dock's
`LauncherEntry` URI -- judges the caller first, by the pidfd the bus hands
and the unit it runs in (`atomos_peer::unit::app_of`, the one reader the
portal and the permission model tell an app by), and then the name:

- **An app is never taken at its word.** A process in an app's own unit
  is that app, and a name it gives is taken only where it is its own; a
  notification that names another app is refused (`AccessDenied`), and
  the dock merges its progress into its own entry alone.
- **The host's name is no boundary.** A program outside every app's own
  unit is the host: unconfined, with every right the person has (above),
  so what a name would let it do it may as well do itself. The
  notification daemon takes the app such a program names -- the Clocks'
  alarm service, a unit of the session's, names the Clocks for its
  notifications' actions. The dock lets such a program set nothing: an
  entry's progress is shown on an app's icon, and only an app's own unit
  speaks for it (the owner's Q-629 b).
- **Another user's process is nobody's.** `app_of` takes the user the bus
  named and refuses one other than the person's before anything is read:
  the manager it reads is the person's alone, and would name another
  user's process the host. *(Since 2026-12-29: admission refuses it, the
  person's-user bound of [0216](0216-a-peer-s-identity-by-its-pidfd.md) as
  amended that day, before `app_of`, which reads the app of a caller
  admitted and judges no user.)*

Tests: a caller whose unit is app X posting as app Y, refused; the host
posting as the app it names; a `LauncherEntry` update for another app,
ignored; the same process named as another user's, refused by `app_of`
(since 2026-12-29 by admission's bound).

## Amended 2026-12-26: the window's controls are the desktop's

*Block closebutton, roadmap M22.317, carrying the owner's "the close
button always top right; of the look only the background picture can be
set" (D-20261223-0742), whose word is literal: the close button stays at
the top right in a language written right to left too.* The portal no
longer forwards the person's `org.gnome.desktop.wm.preferences`
`button-layout`. It serves every app that reads it the desktop's layout in
place of what the person, a site or a vendor's default for a desktop set:
the close button alone at the window's top right (`settings::controls`).
GTK lays a header bar's start at its left in a language written left to
right and at its right in one written right to left, so the layout is
`:close` in the one and `close:` in the other; the session's direction is
its language's as GTK 4 reads it (`LC_ALL`, `LC_CTYPE`, `LANG`; the
languages Pango 1.56 writes in the Arabic, Hebrew, Thaana, Syriac and N'Ko
scripts). `org.freedesktop.appearance` `button-placement` is derived from
the same controls. Both are served whether or not the image's compiled
schemas have the key, so that no image's content moves the button either.
Since they never change, no `SettingChanged` ever names them: a write of
the person's `button-layout` is said to no app.

Why the key is served rather than left out: GTK takes its own default
where the portal serves no value, and GTK's default
(`menu:minimize,maximize,close`) shows minimise and maximise beside the
close button, as any GTK window shows it where nothing serves the key.
Serving the desktop's layout keeps the rule for every atomos app on GTK until atomos's
own UI library lays the controls out itself.

The one program that departs, named: Chromium, the images' browser as
Debian builds it (156.0.8078.159). It draws its own frame and orders its
caption buttons by GTK's `gtk-decoration-layout`
(`ui/gtk/settings_provider_gtk.cc`); it loads GTK 4 only where
`XDG_CURRENT_DESKTOP` names GNOME (`ui/gtk/gtk_compat.cc`), which no
atomos session does, so it runs on GTK 3. GTK 3.24 asks the Settings
portal only inside a sandbox or with `GTK_USE_PORTAL=1`, and otherwise
reads GSettings itself (`gdk/gdk.c` `gdk_should_use_portal`). So
Chromium's buttons follow the person's own `button-layout`, and, as
Chromium mirrors its frame in a language written right to left, its close
button stands at the top left there. No lock in dconf is built for it:
dconf leaves atomos (D-20261226-2224-2). Its carrier is 03-chromiumbuild,
the images' own build of Chromium with `use_gtk=false`, which reads no
GSettings; its acceptance holds the close button at the top right and no
other, whatever a GSettings key says. Until it lands, no text says the
rule holds for every window.

Tests: the settings' unit tests (a schema whose default and whose default
for the desktop named lead with the close button; no schema at all; each
direction; Arabic, Hebrew and the languages Pango's table names, and the
precedence of the locale variables), the portal's tests on atomos's broker
(the vendor's default for the desktop named; a person's write of another
layout, told by dconf by its key's path, said to no app and read back as
the desktop's; an Arabic and a Hebrew session told `close:`), and the
desktop test kit's window test, in which GTK draws a header bar in German,
Arabic and Hebrew with the layout the portal tells each: the close button
right of every other part, the header bar's start and end swapping sides.

## Amended 2026-12-26: the Trash is the desktop's one, on every file system

The archreview-r45 finding F2-3 (row R45-8): Files, the Trash portal and
the Image Viewer's Save plan each kept a trash writer of its own, with
three rules for a file on another file system. The trash is now one leaf
crate, `atomos-trash` (Apache-2.0, without a toolkit), which Files and the
portal link and the Image Viewer's Save is to call; it builds the
trash-on-another-file-system half of M22.99.

- **Where a file goes.** The portal still judges the descriptor as above
  and opens the file's directory as above. The trash is then
  `atomos-trash`'s choice, as Files makes it: the person's own trash for a
  file on the data directory's file system, else the trash of the file's
  own file system at its top directory -- `$topdir/.Trash/$uid` where the
  administrator made `.Trash` a sticky directory, else
  `$topdir/.Trash-$uid` -- and none on a file system that is no person's
  disk (`atomos_trash::mounts::may_keep_trash`, by its type and options),
  where the file is not trashed. "A file on
  a removable disk is refused for now" no longer holds.
- **One name at a time, no `openat2`.** The file's directory is opened
  from `/` one name at a time, each `O_PATH` and `O_NOFOLLOW`; `Trash`,
  `.Trash`, `$uid`, `.Trash-$uid`, `files` and `info` each from their
  parent's descriptor with `O_NOFOLLOW`. `openat2`'s resolution is refused
  (`ENOSYS`) under the `RestrictSUIDSGID=` of a person's unit, which the
  portal's will carry (M22.107). The record is synced, with its name in
  `info`, before the move; it is written, and read in a listing, by the
  key file's one reader and writer (decision 0342), its path by the one
  percent-encoding (decision 0366), as the portal wrote it. After
  the move both directories' entries are synced by the one directory
  sync (`replacement::directory_synced`), which opens a directory for
  reading, so the folder the portal holds only as `O_PATH` too.
- **The name a file has in the trash** is its own name's bytes, numbered
  as GIO numbers it; the portal named a file that is no UTF-8 by a lossy
  text before.

Tests: the specification's cases in `atomos-trash` (the home trash; a top
directory's trash made with its mode and owner; a `.Trash` passed over
where it is not sticky or is a link; a name taken; restores that never
replace; nothing in a trash followed), a property over generated names,
and `read_trash_info` fuzzing the information reader; the portal's own
cases as before, their errors the trash's.
