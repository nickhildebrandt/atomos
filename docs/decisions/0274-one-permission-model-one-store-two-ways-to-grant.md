# 0274 -- One permission model: one store, two ways to grant, identity by subject kind

**Date:** 2026-12-22 · **Status:** proposed (the owner's decision, voice
2026-12-22 ~08:50, "like Android and iOS, clean, without duct tape", and
~12:45, secrets as one of the resources; amended by the owner, voice
2026-12-22 ~22:29 and ~22:31: on a machine with persons the person at it
alone allows, and no project sets or presupposes a person's privacy;
roadmap M22.173 to M22.175); in the owner's register D-20261222-0416 (the owner, 2026-12-22 04:16) ·
**Paragraphs:** §3, §5, §12 · rulebook R18.6, R18.7, R21.2, R21.5, R22.14,
R22.22, R22.35, R22.37, R22.51, R22.58 · **Builds on:**
[0201](0201-the-location-service.md), [0216](0216-a-peer-s-identity-by-its-pidfd.md),
[0219](0219-the-compositor-s-privileged-interfaces.md),
[0223](0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md),
[0227](0227-the-portal-front-end-is-atomos-s-own.md),
[0244](0244-the-polkit-agent-asks-polkit-s-socket-activated-helper.md) ·
**Amended by:** [0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md),
[0298](0298-development-environments.md) (2026-12-24: the subject kind
`environment:<name>`), [0316](0316-a-person-s-credentials.md); the block privacykeys (2026-12-28, roadmap M22.237:
the kinds `session:` and `terminal:` for `program:` and `unlinked:`, the
account's identifier, containment, the verdict of `atomos-access`);
[0457](0457-one-optional-ai-interface-over-the-model-context-protocol.md)
(2026-12-31: section 1's resource `operate` for AI clients, in two grades,
and the grants of a foreign window's picture and of reading the clipboard);
[0406](0406-bluetooth-leaves-atomos-1-0.md) (2026-12-27: no `bluetooth` resource)

> **Amended 2026-12-31** by [decision 0457](0457-one-optional-ai-interface-over-the-model-context-protocol.md)
> (the owner's D-20261231-1818: one optional AI interface serves the whole
> system; the coordinator's rulings of 2026-12-31 19:5x on the study
> 00-aiinterface, its points N1 and N4): **section 1** gains the resource
> `operate`, an AI client's operating of a target, per client and per
> target -- an app, a web origin, the desktop, the clipboard -- in two
> grades, `read` and `act`, asked at the first use on the protected dialog,
> whose `read` question says that a client can send on what it reads; its
> mediators are the compositor, which hands a window's socket with its
> lease and grade, the app's own runtime, which enforces the grade and
> asks the permission service before an act of effect `changes` or more,
> and the permission service (0457 points 6 and 7). Two grants of their
> own, whose questions say why: a foreign window's picture, which cannot be
> masked, and reading the clipboard (N4); a picture of an own library's
> window comes under `read`, its secrets masked, and writing the clipboard
> is an act of effect `changes` on the desktop. The clipboard stays the
> focused window's for every other program. The person's switch for the AI
> interface lives in this store, off until the person turns it on by their
> own act on the protected dialog or Settings' protected page, never by a
> settings write (N1); a widening write that carries an AI lease is
> refused, and a module removed takes its `operate` rows with it. Section
> 2's *only this time* for AI clients -- whether a subject other than an
> app that declares itself an AI client may answer *always* -- and the
> confirmation of `destroys`, `sends`, `grants` and `pays` each time wait
> for the owner (ai-1; 0457's N2 and N3): no amendment of section 2 is
> made before he has answered.

> **Amended 2026-12-27** by [decision 0406](0406-bluetooth-leaves-atomos-1-0.md)
> (the owner, D-20261227-1045): the resource `bluetooth` is gone with
> Bluetooth -- nothing can be granted that no machine has -- and with it
> the row of what Bluetooth had today; admitting a device stands on Q-594
> alone, 0226 superseded.

> **Amended 2026-12-24** by [decision 0316](0316-a-person-s-credentials.md),
> point 2 (accepted; the coordinator's ruling of 2026-12-24 04:10 on C1,
> the owner's D-20261224-0120-4: nobody but the person reads their
> passwords, an administrator neither): the `secrets` resource takes no
> project grant, on any machine -- with persons or without -- and for no
> subject, a service of the image included; the project's table holding a
> line that names it is refused at the build, as section 2 refuses a
> sensor. *Allow always* for `secrets` is the person's
> grant of one asked item to one app's identity, kept until withdrawn and
> falling when that identity changes; used, owner and never items are never
> granted (0316 point 2, the owner's D-20261224-0557-2).

> **Superseded in part 2026-12-23** (Nick, 07:20, 08:02 and 08:22;
> D-20261223-0720-3, D-20261223-0802, D-20261223-0822): the service manager
> each person had (`user@.service`), and every unit it ran, go completely;
> a person's session, apps, sound and helpers live in the person's user
> slice, and the system's own service manager starts them. What this
> record builds or plans as a unit under `/usr/lib/systemd/user`, or as a
> unit of a person's own manager, is interim until the blocks systemd263
> and appunits move it.
>
> With that, its question 3 (N2) is answered by D-20261223-0720-3 and
> D-20261223-0822: a person's mediators are units of the system's manager
> in the person's slice, which the person's processes cannot join.
>
> **Amended 2026-12-23** (Nick, voice, 06:40, D-20261223-0640-3): the
> local network is a permission of each app, which the person grants and
> takes back -- amending Q-595's fixed declaration in the app's profile,
> as section 1 below still says (the block appnetgrant).
>
> **Amended 2026-12-24** ([decision 0298](0298-development-environments.md);
> the owner, 2026-12-23 06:52 and 08:22, D-20261223-0652 and
> D-20261223-0822-2): section 3 gains the kind `environment:<name>`, told
> by a development environment's unit below `user-<uid>-app.slice` and
> asked before `program:<path>`, which cannot tell an environment's
> `/usr/bin/x` from the host's; granted by the person's consent alone, and
> forgotten at the environment's `remove`. The kind is read by
> `atomos-peer` from the unit in the block envrunner (roadmap M3.202, the
> base, on any image); the mediators judge by it in the block envidentity
> (roadmap M22.248, the desktop part).
>
> **Amended 2026-12-28** (the block privacykeys, roadmap M22.237; the
> owner, voice 2026-12-22 ~22:29 and ~22:31, D-20261222-2229 and
> D-20261222-2231; the owner, 2026-12-28 ~03:20, D-20261228-0320-3;
> permissionseverywhere section 16 as the brief carries it):
> - **Section 2:** on a machine with persons the project's table cannot
>   hold a grant of a camera, a microphone, the location or the screen,
>   nor anything of an app's: its one way in, `Table::set`, which its
>   reader takes too, refuses one (`Refused::Privacy`), so no table of such
>   a machine that holds one can be made; a machine without a person keeps
>   the service's declared device as the project's declaration. The
>   schema refuses at its line the one key that presupposed a person's
>   privacy, `location.lookup: none` (decision 0201's amendment of the same
>   day).
> - **Section 3:** a command in a terminal is told by its tab
>   (`terminal:<tab>`, the 128 bits the tab's shell's unit is named by)
>   and an SSH or a console login, a greeter, by its logind session
>   (`session:<id>`); `program:<path>` and `unlinked:<path>` go, as no
>   identity: any process of the person's may run any path. Neither new
>   kind is remembered, as nothing names a tab or a session again. The
>   development environment's kind (0298) is asked before `terminal:`, as
>   it was before `program:`.
> - **Section 4:** a person's table and history are named by the account's
>   immutable random identifier (`<account>`, `<account>.history`), never
>   by the uid a later account may be given.
> - **Section 5:** a containment on the machine (decision 0161) is the
>   decision's first step: a set of a subject's resources withdrawn, each a
>   forced refusal, never a removed grant, so it narrows and never widens.
>   The decision's outcome is ordered as every asker's verdict is --
>   refused, asked, only this time, allowed -- and is made the verdict, with
>   the person's presence, of `atomos-access` (decision 0297): no question
>   without the person present, refused at once otherwise.
> - **Remembered answers:** every permission question offers "allow once"
>   and "allow always" (D-20261228-0320-3). The person's table keeps
>   "always" for every subject whose name names it again -- an app as the
>   image installed it, a unit of the person's, an environment (a kind the
>   crate gains with the environment's runner, roadmap M3.202) --, so the
>   remembered "allow" of permissionseverywhere's narrower form, for apps
>   and services alone, is not taken; only such a subject's key
>   (`table::Lasting`) reaches a table. A transient unit, a session, a
>   terminal's tab and an app told by a unit the image did not install are
>   named by nothing again: the table keeps no answer of theirs, and their
>   second answer lasts while they do -- held per subject
>   (`Once::hold`, granted as `Granter::Held`, the record's source
>   Temporary) and ended with the subject (`Once::ended`) --, its button
>   saying so in plain words, "Allow while this tab is open", never
>   "always" (the coordinator's ruling of 2026-12-28 on the block's
>   review; the permission service ends it at the subject's end,
>   12-consentservice). "Don't allow" of such a subject is kept nowhere,
>   and it is asked again.

**Amended 2026-12-23** by [decision
0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)
(Q-417): the permission service's interface, now
`de.ts13.atomos.Permissions`, and the location service's, now
`de.ts13.atomos.Location` -- built from atomos's one namespace,
`de.ts13.atomos`, and the former names read nowhere (decision 0082).
## Context

The owner decided one permission model for every sensitive resource, apps
and services alike: two ways to grant -- a prompt at the first use,
remembered and changeable in Settings, and a fixed grant in the project
file, built into the signed image and given by identity -- and never a
grant read from anything a person's processes may write. One mechanism, one
store, one code path; the standard interfaces stay, and no program is
patched. An in-use indicator in the top bar, and an access history.

**What the workspace holds on 2026-12-22, per resource** (develop
`3f0965eb9`, and the worktrees in flight):

| Resource | What exists | What is missing |
|---|---|---|
| Location | `atomos-location` (0201): `Watch(application, grant, ...)` trusts the grant its caller, the portal, names; `Uses()` for an indicator; callers by unit from `/etc/atomos/location` | No store, no prompt; the portal does not serve `Location` (M12.67); the shell reads no `Uses()`; services cannot call it |
| Camera | The Camera app asks `org.freedesktop.portal.Camera` (0223); indicator decided from the PipeWire graph (0223 point 7, M22.93) | No Camera portal of atomos's (M22.44), no store, no indicator |
| Microphone | The Sound Recorder and the Camera record through `pulsesrc` on pipewire-pulse | Nothing at all: every client of the person's PipeWire is unrestricted (desktop-quality SE-11) |
| Screen | The compositor's `Screenshot` interface accepts the portal's unit alone and flashes each capture (0219, R22.37) | No consent, no ScreenCast (M22.44) |
| Background, autostart | Nothing; the kit apps are restarted by their units | The Background portal (M22.45) |
| Notifications | `atomos-notifications`, the app by its own word; Do Not Disturb; per-app switches decided (R21.2) in the daemon's own state | Not in any image; a second store if built as R21.2 says |
| Bluetooth | Nothing: atomos 1.0 has no Bluetooth (0406) | Nothing (M22.105 not in 1.0) |
| Devices | Nothing | The Usb portal (M22.45) |
| Files | The Trash portal by descriptor (0227) | The document store (M22.43), the file chooser (M22.98) |
| Secrets | The person's Secret Service in worktree secretservice (0242, proposed) waits for "the one store" | Per-app access |
| Shortcuts | Nothing | GlobalShortcuts "with consent stored per app" (M22.82) |

Five stores were on their way: the portal's (M22.98, "kept by the
person's own service"), the notification daemon's switches (R21.2), the
shortcuts' consent (M22.82), ScreenCast's restore tokens (M22.44) and the
callers' lines of `/etc/atomos/location`. Three indicators were on their
way, each from its own source: `Uses()`, the PipeWire graph, the
compositor's flash.

**Prior art, read at its source** (xdg-desktop-portal `main` 383383e,
gnome-control-center and gnome-shell `main`, Android 15, iOS 18): the
portal's permission store is a GVDB per table in the person's home
(`$XDG_DATA_HOME/flatpak/db/<table>`), which every process of the person
may write; it trusts a host process's id from a unit name the process may
choose ("no security guarantees for host apps", `xdp-app-info-host.c`)
and grants every host process every entitlement; the Device portal's
microphone row is read by nothing since 1.19. GeoClue takes an app's
`DesktopId` from the app. GNOME's Settings has no microphone page.
KWallet removed its per-application list in 6.30 as "fundamentally not
reliable". Android and iOS hold a grant to a code-signed identity in a
store the app cannot write, ask once with "only this time", show an
indicator, and keep seven days of history.

## Decision

### 1. The resources

| Resource (`word`) | Android 15 / iOS 18 | Standard interface | Mediator |
|---|---|---|---|
| `location` | Location (fine / coarse); Location (precise toggle) | portal `Location`; `de.ts13.atomos.Location` for services | the portal; `atomos-location` |
| `camera` | Camera; Camera | portal `Camera`, PipeWire | the portal, which sets the PipeWire client's node permissions |
| `microphone` | Microphone; Microphone | PipeWire (pulse, native) | the PipeWire access agent of the permission service |
| `screen` | MediaProjection; ReplayKit | portal `Screenshot`, `ScreenCast` | the portal, the compositor behind it (0219) |
| `background` | background start, foreground services; Background App Refresh | portal `Background` | the portal |
| `notifications` | POST_NOTIFICATIONS; Notifications | `org.freedesktop.Notifications`, `org.gtk.Notifications` | `atomos-notifications` |
| `devices` (per device) | USB host permission; AccessorySetupKit | portal `Usb` | the portal |
| `files` (per document) | Photos and videos (partial); Photos (limited) | document portal, file chooser | the document store (M22.43) |
| `secrets` (per owner) | Keystore per app; keychain access groups | Secret Service, portal `Secret` | the person's Secret Service (0242) |
| `shortcuts` | Accessibility (input); Input monitoring (macOS) | portal `GlobalShortcuts` | the portal |

**Not resources here, and why.** Contacts, calendars, call log, phone,
SMS, health, body sensors, activity recognition, HomeKit, focus, speech
recognition and tracking: atomos has no service that holds them; one that
comes adds its word. Local network (iOS 14, Android 16): an app's network
is declared in its profile (Q-595), a fixed declaration, not consent.
Wallpaper, inhibit, realtime (0253): no privacy at stake, refused only by
the profile. The clipboard: Wayland gives it to the focused window alone,
and it is emptied on lock (the owner, 2026-12-22 ~09:00). Admitting a new
device to the machine is no app's grant: Q-594 stands (0226, which said
the same of Bluetooth's pairing, went with Bluetooth, decision 0406), and
`devices` is an app's use of a device the machine already has.

### 2. Two ways to grant, and no third

- **The person's consent**, asked at the first use through the trusted
  prompt (6): *Allow always*, *Only this time*, *Don't allow*, and for the
  location a precise/approximate choice (iOS's "Precise" switch). Always
  and never are kept in the person's table; only this time is held while
  the app's instance runs, never written. *(Amended 2026-12-28: of a
  subject nothing names again, the second answer is held while the
  subject lasts and said so, "Allow while this tab is open", and never is
  kept nowhere -- the amendment's remembered answers.)* Each is changed on the privacy
  pages of Settings, per resource and per app or service.
- **The project's grant**, built into the signed image as
  `/etc/atomos/permissions` (the whole root is the verity image, decision
  0061), given by the subject's identity, with no prompt -- and bounded by
  the machine (the owner, voice 2026-12-22 ~22:29 and ~22:31: "always the
  person in front allows it, never the company or the project ahead of
  time"; a project "can never set or presuppose a privacy setting").
  - **On a machine with persons** -- one whose configuration has users'
    accounts that log in at the machine itself, in a desktop session or at
    the console, and are no service's -- the person at it alone allows an
    app anything, and anybody a sensor: the location, a camera, a
    microphone, the screen (`Resource::senses`). The project
    grants the image's services what is no sensor, and nothing else; a
    project that grants or denies an app anything, or anybody a sensor, is
    a build error saying why (`Refused::Privacy`, the class the build
    reports with its message). So no service has a sensor there.
  - **On a machine without a person** -- one whose configuration has no
    such account: a kiosk with no login, a machine whose accounts are all
    services', a doorbell its administrators reach by SSH alone (a remote
    shell is no person in front of the sensor) -- the project declares what
    its apps and services reach, as of any device. A machine with a desktop
    session and services is a machine with persons, so none of its
    services has a sensor.
  - The project only grants, on either: what it does not grant a service
    does not have, and an app is asked for. A person's word does not undo
    a grant: the privacy page shows it as the project's.

**Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of
machine cannot be known and nothing is built on it): the two machines were
explained by kinds -- "a desktop, a laptop" and "a camera appliance, a
server" --; they are defined by the configured fact instead, whether
users' accounts log in at the machine itself (a desktop session or the
console) and are no service's. A remote shell over SSH -- an
administrator's, which the owner's default of 2026-12-16 gives wherever a
machine provides services -- is no person in front of the sensor and makes
no machine one with persons (the coordinator, 2026-12-23, on roleout's
review), so a doorbell's service can be granted its camera.

**Never a grant from anything a person may write**: no unit file, no
drop-in, no environment, no file in the home. A grant written into a
person's unit is not read anywhere, because nothing reads a grant from a
unit; the QEMU claim of M22.175 proves it on a running machine.

### 3. Identity, by subject kind (`atomos_permissions::subject`)

| Kind | Told by | Granted by |
|---|---|---|
| `app:<id>` | its sandbox: the unit it runs in below `app.slice`, as `atomos_peer::unit` -- the one reader of an app's unit's name, never spelt a second time -- reads it (0227, as 0239 amends it), never its word, never `.flatpak-info` or a Registry call; remembered only in its own unit, `app-<id>.service`, as the image installed it for a person's own manager -- not transient, its file and every drop-in in `/usr/lib/systemd/user` (`atomos_systemd_client::unit::Unit::installed`, R22.35, whose `Installed` alone makes a remembered app, **amended 2026-12-27**, the manager and the own unit **2026-12-28**, the unit an app's claim is made for, so that the two cannot differ) --, and told by any other unit of its name -- a transient scope a person made, `app-org.example.Maps-1.scope`, an instance `app-<id>@<n>.service` until 12-appunits widens both sides -- held "only this time" alone *(amended 2026-12-28: or while the scope lasts, the amendment's remembered answers)*, given neither the person's grant of the app nor the project's (`Subject::app`; **amended 2026-12-23**, decision 0227's amendment) | the person; on a machine without a person, the project |
| `service:<unit>` | its system unit: in `/usr/lib/systemd/system`, not transient, the pidfd alive (R22.35 whole, M22.2) -- made only from its unit's `Installed` of the system's manager, the same judgement over the description its mediator read (`Subject::service`, **amended 2026-12-27**; a user manager's unit refused **2026-12-28**) | the project alone, never a sensor on a machine with persons; never asked |
| `unit:<unit>` | a unit of the person's own manager that is no app's -- an image's user unit, or one the person started with `systemd-run --user` (the manager reads units from the image alone, R22.51) -- by its name, never a name `atomos_peer::unit` reads as an app's or a terminal's | the person's consent alone |
| `transient:<unit>` | a unit the person's manager made at a call (`systemd-run --user`, `StartTransientUnit`), as the unit's `Transient` property says and never as its name looks: any later call may make one of that name doing anything else, so it is held "only this time" alone *(amended 2026-12-28: or while it lasts)*, never remembered | the person's consent alone, for the instance |
| `environment:<name>` | *(amended 2026-12-24, decision 0298)* a development environment of the person's: any process beneath its unit `atomos-environment-<uid>-<name>.service` in `user-<uid>-app.slice`, as `atomos-peer` reads it from the unit -- the subtree, so that a sandboxed child of a program inside, and a container inside, are the environment too --, asked before `terminal:<tab>` *(amended 2026-12-28: before `program:<path>`, which is gone)* | the person's consent alone; forgotten at the environment's `remove` |
| `session:<id>` | *(amended 2026-12-28)* a process in a logind session's scope -- an SSH or a console login, a greeter --, `session-<id>.scope` as `atomos_peer::unit::Group::session` reads it, by logind's ID (letters and digits); never remembered, as logind gives the ID again after a boot | the person's consent alone, for the session |
| `terminal:<tab>` | *(amended 2026-12-28)* a command in a Console tab, by the tab: the 128 bits its shell's unit `app-atomos-console-shell-<tab>.service` is named by, read by `atomos_peer::unit`; which process of the tab asks is the kernel's word (its session and the tab's foreground process group, the presence's third clause), never the executable's path, which any process of the person's may run; never remembered | the person's consent alone, for the tab |

**Amended 2026-12-27** (block 02-oneinstalled): an asking subject is made
only from what the kernel and a service manager say of the asking process
-- `Subject::app` from the unit's description, `Subject::service` from its
`Installed`, `Subject::unit`, `Subject::session` and `Subject::terminal` by
the names the manager, logind and a terminal's shell's unit give --, never
from a bare `<kind>:<name>`, which made a remembered app or a
project-granted service of any name; a subject is read back from text
only as a table or a history reads its own lines (`Table::read`), a
reading the crate keeps to itself.

A person's unit, transient or not, session and terminal are told by what
the person's processes may change -- a group the person may join, a name
the person may give --, so the project's table cannot hold them
(`Origin::Project` refuses), and the decision never gives them a project's
grant.

**The service tells the subject itself.** A mediator never names who asks:
it hands the permission service the asking process's pidfd (a descriptor
over the Varlink socket), and the service reads the subject from it with
`atomos-peer` -- an app's unit, a system unit, a person's unit, a logind
session, a terminal's tab *(amended 2026-12-28: no longer a program's
executable)* -- and whether a person's unit is transient from the person's
manager, which says it in the unit's `Transient` property. A mediator
names only the resource, the object and what is asked.

### 4. One store, one format, one place (`atomos_permissions::table`, `history`)

- **The format**: one grant a line, `<subject> <resource> <answer>` and
  for a resource per object `<object>` -- `app:org.gnome.Maps location
  approximate`, `app:org.example.Mail secrets allowed
  app:org.example.Wallet`, the owner of secrets a subject the person's
  table may hold;
  the lines in key order and each key once, so a table has one text and is
  written again byte for byte (fuzzed by `read_permissions_table`). The
  same format holds the project's and each person's table; who may be in
  which is checked at reading, not by trust in the writer.
- **The place**: the project's in the image (`/etc/atomos/permissions`);
  each person's in the permission service's own state directory,
  `/var/lib/atomos-permissions/<account>` (*amended 2026-12-28*: the
  account's immutable random identifier, never the uid), mode 0700, owned by the service's
  user -- written whole (a new file, synced, renamed over) by that service
  alone. The project's lies in `/etc`, which the verity image carries and
  a tmpfs overlays (decision 0061): only root changes it on a running
  machine, and a boot reads it again from the signed image.
- **The history** beside it, `<account>.history`: who had what, how much and
  when, never what the resource gave; seven days, the uses of one key in
  one minute one record with a count. A key keeps its newest 128 records
  and the history the 128 keys used last, so a program that starts and
  stops its stream thousands of times drops only its own oldest minutes,
  never another's use of the morning.
- **Not the GVDB permission store** of xdg-desktop-portal: it lives in the
  person's home, writable by every process of the person; its tables are
  strings no reader checks; and no program of the person's reads it on
  atomos, whose portal front end is its own (0227).

### 5. One decision (`atomos_permissions::decision`)

*(Amended 2026-12-28, the amendment above: a containment's withdrawal is
the first step; after the person's answer comes the person's answer held
while its subject lasts, then only this time; and the person is asked only
where present, refused at once otherwise. The order as built: containment,
the project's grant, a service's refusal, the person's answer, held while
it lasts, only this time, a question.)*

In order, the first that answers deciding: the project's grant -- a
service's that is no sensor on a machine with persons, an app's or a
service's on a machine without a person; a service the project did not
grant is denied; the person's answer; only this time for the asking
instance; else the person is asked. The prompt that asks comes with the
protected dialog (trusteddialog's blocks, the owner's ~22:27 and ~22:28):
until it is built, a mediator refuses what the decision would ask, and the
manual says so.
Nothing is given beyond what was asked -- an approximate request of a
precise grant is approximate. **An approximate grant stays approximate**: a
precise request of it is given the approximate position, and the person is
not asked; the grant widens only in Settings, confirmed by the prompt
there. iOS's temporary full-accuracy request is not built. Every mediator
asks this decision, through
the permission service, and none decides itself; the property tests hold
its invariants over any tables.

### 6. One service, one prompt (roadmap M22.174)

- **`atomos-permissions`, a system service** (not a unit of the person's
  manager, whose group the person may join, decision 0216), speaking
  `de.ts13.atomos.Permissions` over Varlink (one protocol per layer), socket
  activated: `Decide`, `Ask`, `Change`, `Uses`, `History`. The mediators
  that may call it are named by the build in its settings and judged by
  their unit through their pidfd, with R22.35 whole, whatever form the
  owner chooses for them (question 3). A mediator in a unit of the
  person's own manager is refused: any process of the person's could join
  its group, call `Decide` for a granted subject or raise a prompt under
  another's name. Which form the portal front end (decision 0227's user
  unit, M22.107) and the person's Secret Service take -- system units with
  `User=` (R22.51), or another the person's processes cannot join -- is
  the owner's open question N2, and the service is built to judge either.
- **The prompt is the compositor's trusted prompt** (R18.6), as the polkit
  agent's is (0244): a program the compositor starts from its absolute path,
  every output dimmed, the secure badge, the keyboard its alone, never in a
  capture (R22.37), not shown while the session is locked. The service
  knows it by the pidfd of the process the compositor started -- handed to
  the service by the compositor, which the service judges by its unit --,
  never by its scope, which a host tool may share (0227), and accepts a
  reply only from the prompt it asked.
- **Narrowing is anybody's, widening the person's**: a grant taken back --
  to being asked again, to never, or a precise location to an approximate
  one -- is accepted from any process of the
  person -- Settings, the quick settings -- since it grants nothing
  (`decision::narrowed`); a grant widened in Settings, and a denial lifted
  to being asked again, are confirmed through the same trusted prompt. So
  Settings, an app of the person's, never holds the power to grant, and
  no program wears the person down with prompts once denied.
- **Live revocation**: a grant taken back ends what it gives at once -- the
  portal drops the PipeWire client's node permissions, the location
  service ends the session, the Secret Service refuses the next call.

### 7. In-use indicator and history

The permission service is the one source of "in use": each mediator tells
it when a granted use begins and ends -- for the camera and the
microphone from the PipeWire graph, never the app's word (0223 point 7) --
and the shell's top bar reads `Uses()`: an icon per resource in use, the
apps behind it on hover, the screen's capture also flashing (R22.37). The
history records each use's start, counted per minute (point 4); Settings
shows seven days per resource and per app, as Android 15 and iOS 18 do.

### 8. R22.35, annotated

A person's own unit is granted by the person's consent alone, never by its
name or its unit (the rule's text carries the annotation). A system service
of the image keeps R22.35 whole.

## Threat model

The adversary is a malicious process running as the person.

- **A confined app** (the case the model is for): it cannot write a table
  (the project's is the image's, the person's the service's); it cannot
  name another identity (its unit is the launcher's, and the sandbox gives
  it no write to the person's control groups and no call to the service
  manager, 0227); it cannot answer the prompt (the trusted prompt takes no
  synthetic input -- the compositor serves no virtual-input protocol -- and
  no client may draw over it); it reaches a resource only through its
  mediator.
- **An unconfined process of the person's** -- a terminal's program, a unit
  the person wrote, malware the person ran: it cannot write a table, forge a
  reply (the prompt runs in the session's scope, which is not delegated -- a
  host tool may share it, so the service knows the prompt by its pidfd, not
  its scope -- and Yama's ptrace scope, 1 where a desktop session is configured (Q-577) and 2
  elsewhere, keeps it from tracing anything but its own descendants: neither
  the prompt nor the service), or hand a service an environment. What it
  can, stated so: while the apps' control groups are delegated to the
  person's manager it may move into a running app's unit and use that app's
  grants (the owner's open question N2, which recommends apps in groups the
  person cannot write); a grant to `unit:x` reaches every process the
  person runs in a unit of that name, so for that subject consent is a
  hurdle, not a boundary (a terminal's command and a session keep no
  grant beyond their own, amended 2026-12-28); and it reaches the microphone through the
  person's unrestricted PipeWire socket until that socket is restricted
  (question 2 below).
- **A compromised mediator** gets what the subjects whose pidfds it holds
  are granted -- it hands their resources on --, never another's: the
  service tells the subject itself. It never widens a grant.
- **A compromised system service** has its own grants, the project's.
- **The disk offline**: whoever writes the disk writes any table; the
  person's tables are as safe as the disk's encryption, and the project's
  as the image's signature. The readers only refuse a table not in its one
  form, so that an altered file is never misread (the fuzz targets'
  roundtrip), not so that it is never altered.

## Alternatives

- **xdg-desktop-portal's permission store, as M22.98 planned it**: a store
  every process of the person may write, which the owner's rule rules out.
- **A store per resource**, as the five on their way: five formats, five
  privacy pages, five ways to be wrong.
- **The mediators deciding themselves from a shared library**, without a
  service: the person's table must then be readable and writable by each
  mediator, so by the person's own units -- the same hole.
- **The project's grant overridable by the person**: a project that
  declares a camera for a kiosk with no login means it, and there is no
  person there to undo it.
- **A project's sensor grant on a machine with persons**, with an
  acknowledgement shown to the person (permissionseverywhere's
  recommendation; Android's device owner may force-allow, Apple's MDM only
  deny camera and microphone): the owner refused it (~22:29), and then any
  project setting of a person's privacy, a denial too (~22:31).
- **"Only this time" written with an expiry**: a file that says "until"
  outlives a crash and a clock step; memory ends with the instance.
- **GeoClue's or the portal's host app id**: the asker's word.

## Consequences

- Built now (M22.173): `atomos-permissions`, the model -- the vocabulary,
  the table and history formats with their fuzz targets, the decision and
  its property tests. Nothing calls it yet.
- M22.174: the service, its prompt, the privacy pages, the build writing
  `/etc/atomos/permissions` from the project file (question 1 below) --
  refusing a person's privacy on a machine with persons --, and the QEMU
  claims that a service the project grants on a machine without a person
  has the location without a prompt, that no service has it on a machine
  with persons, and that a grant written into a person's unit is ignored.
- M22.175: every mediator on the one decision -- the portal's `Location`,
  `Camera`, `Screenshot`, `ScreenCast`, `Background`, `Usb` and
  `GlobalShortcuts`, the location service (its `grant` taken from the
  decision, its `Uses()` folded into the service's), the Secret Service,
  the notification daemon (R21.2's switches become `notifications`
  grants), the PipeWire access agent -- and the QEMU claims that a denied
  app gets nothing and that a person's own unit is asked.
- Rows that change, each amended where it stands: M22.98 keeps the
  request and session objects and loses its store to this; M22.82's and
  M22.44's consent and restore tokens are `shortcuts` and `screen` grants;
  M22.93's camera indicator is one case of 7; M12.67's prompt is this
  prompt; M22.81's location callers are the permission service's subjects;
  M22.107's portal front end takes the unit form question 3 settles;
  M12.65's and R21.2's per-app notification switches are `notifications`
  grants in the one store, asked at first use.
- Reversing it is replacing one crate and one service; the mediators each
  ask one call.

## Questions for the owner

1. **The project file's spelling.** Q-030 and Q-193 decided a service's
   positive `devices:` grant with one vocabulary (`gpu`, `audio`,
   `microphone`, `camera`, `serial`, `tpm`, `kvm`, `tun`), not yet built.
   A service's location or camera is the same kind of thing said twice if
   `permissions:` stands beside `devices:`. Recommended: one list per
   service, the resources of 1 and Q-193's device words in it
   (`permissions: [camera, location: approximate]` -- on a machine without
   a person; on one with persons the build refuses a sensor, and no key
   names a person's app's privacy at all, ~22:31), `devices:` not built
   under its own name. This changes Q-241 (a), which gives services `audio`
   alone, "can record too", and keeps `microphone` and `camera` for the
   browser: the services' words would be `audio` and `microphone` apart,
   where the device files allow it, and `camera`.
2. **The person's own programs and the microphone.** R18.4 keeps the
   terminal fully usable, and the person's PipeWire socket is unrestricted
   for host clients (SE-11). The owner's rule asks consent of a person's
   own unit or process. Recommended: every client of the person's but the
   session's own components (the shell, Settings' sound page) on the
   restricted socket, so a terminal's `arecord` is asked once, like an app.
3. **The unit form of the person's mediators** (tied to N2, the evening
   list's 9.2). The portal front end (0227, M22.107) and the person's
   Secret Service are units of the person's manager today, whose groups
   any process of the person's may join -- so the service refuses them as
   mediators. Recommended: system units with `User=` (R22.51), whose
   groups the person's processes cannot join; whichever form the owner
   chooses, the service judges the mediator by that unit, and the form
   follows the answer to N2.
