# 0227 -- The portal front end is atomos's own: a caller told by its unit, Settings read from dconf, Trash by descriptor

**Date:** 2026-12-21 · **Status:** amended; accepted (roadmap M22.42, its
first slice; the rest in M22.98, M22.99 and M22.107) · **Paragraphs:** §3,
§4, §5, §7 · Q-592 · builds on [decision 0150](0150-atomos-dbus.md) ·
**Amended by:** [0298](0298-development-environments.md) (2026-12-24: the
caller kind "environment", handed a file's own path only where it sees the
same file there)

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
  well-known name (`atomos_peer::unit::names_a_bus`); that unit is the
  confined app `<id>`, and an app's unit in a slice of its own is refused
  below. The form alone is read: a unit of the person's own named so is
  the app it names, which restricts and grants nothing.
- **It fails closed.** Anything else whose first slice is `app.slice` --
  a scope `systemd-run --scope` started there, another launcher's
  instance or scope of an app; a terminal's shell alone excepted, below --
  and an app's unit anywhere else is refused (`AccessDenied`), never
  taken for the host: it is no placement of the form the image's units
  have (decision 0239), so the portal cannot say whose it is. A process of the manager in no unit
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
- The unit's name is the image's: `atomos_peer::unit::APP_SLICE`,
  `APP_PREFIX` and `APP_SUFFIX` are where every service that tells an app
  reads it, one reading (decision 0239: `app-<id>.service`); the units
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

**Settings, version 2, read from dconf without GLib.**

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
  `reduced-motion` and `button-placement`.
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
