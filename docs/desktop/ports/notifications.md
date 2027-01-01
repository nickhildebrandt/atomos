# Porting specification: the notification daemon

`atomos-notifications`, the daemon of rules R21.2 and R21.3: the queue, the
unread count and Do Not Disturb, in a process without GTK, on disk within a
second of a change. Ported from gnome-shell main (commit 9f080c59),
`js/ui/notificationDaemon.js` (717 lines), and so licensed
GPL-3.0-or-later (CONTRIBUTING §11, the crate's `ATTRIBUTION.md`). The
banners and the list that show what it holds are the desktop shell's
(`atomos-shell`), and are not part of this crate.

## Map

| Upstream | Here |
|---|---|
| `FdoNotificationDaemon` (`Notify`, `CloseNotification`, `GetCapabilities`, `GetServerInformation`, `NotificationClosed`, `ActionInvoked`) | `service.rs`, the `org.freedesktop.Notifications` arms |
| `GtkNotificationDaemon` (`AddNotification`, `RemoveNotification`), `GtkNotificationDaemonNotification` | `service.rs`, the `org.gtk.Notifications` arms |
| `GtkNotificationDaemonAppSource.activateAction` / `open` | `service.rs`, `announced`: `org.freedesktop.Application.ActivateAction` and `Activate`, sent without a reply asked, the activation token the shell handed in their platform data |
| `FdoNotificationDaemon._emitActivationToken`, which asks Mutter for a token in the shell's own process | `service.rs`, `announced`: `ActivationToken` with the token the shell asked the compositor for and handed with `Invoke` |
| `MessageTray.Source`'s list, its count, `NotificationClosedReason` | `store.rs` |
| the body's markup, which St parses as Pango markup | `markup.rs`: reduced to `b`, `i`, `u`, the specification's set, before it is kept |
| GNOME keeps nothing across a restart of gnome-shell; `org.gnome.desktop.notifications` holds the switches | `record.rs`: the store on disk, written whole and renamed |
| -- | `de.ts13.atomos.Notifications1`, the desktop shell's own interface: `List`, `State`, `Dismiss`, `BannerDone`, `Invoke(u id, s action, s activation_token)`, `SetDoNotDisturb`, `MarkRead`, and the signals `Added`, `Removed`, `StateChanged`, answered and sent to the owner of `de.ts13.atomos.DesktopShell` alone |
| upstream's in-process `Main.messageTray`, which no other process reaches | `service.rs`, and `main.rs` with atomos-dbus's follower of a name's owner (`atomos_dbus::owner::Followed`): the desktop shell's connection is the owner of `de.ts13.atomos.DesktopShell`, asked of the bus at the start and followed by its `NameOwnerChanged` |
| -- | `pacing.rs`: when the record is written, at most once a second |

## The interfaces, exactly

- **`org.freedesktop.Notifications`**, Desktop Notifications Specification
  1.2. `GetServerInformation` says `atomos`, `atomos`, the version
  (decision 0068) and `1.2`. Capabilities: `actions`, `body`,
  `body-markup`, `icon-static`, `persistence` -- upstream's, without
  `sound`: the daemon plays none (below).
- Hints read: `urgency` (a byte, 0 to 2; anything else is normal),
  `desktop-entry` (a trailing `.desktop` dropped), `resident`, `transient`,
  `image-path`. `image-data` is not read (below). The action `default` is a
  notification's default action, as upstream's `actionId === 'default'`.
- A notification replaces another only where both are the same sender's
  and the same application's: upstream replaces any number it holds, so
  one app could overwrite another's.
- `CloseNotification` closes the caller's own notifications alone, for the
  same reason. `NotificationClosed`, `ActivationToken` and `ActionInvoked`
  go to the sender alone, as upstream's `emitSignalToDestination`.
- **The activation token** (1.2's `ActivationToken(UINT32 id, STRING
  activation_token)`): a window takes the focus only for an act of the
  person's that the compositor vouches for with an xdg-activation token
  (decision 0116). The person acts in the desktop shell's banner or list,
  and the daemon is no Wayland client, so the desktop shell asks the
  compositor for a token for the notification's app as the person
  presses, and hands it with `Invoke(id, action, activation_token)`, an
  empty string where it has none (uiportshell4's token step, under
  "Waiting for"). The compositor grants the desktop shell's components a
  token whenever they ask, so that a token stands for the person's press
  is the desktop shell's to keep; the daemon's is to send none but the one
  the desktop shell handed for the act it invokes. It makes and keeps no token, and its `Debug` never
  prints one: it sends `ActivationToken` with the token it was handed
  right before `ActionInvoked`, as the specification orders, to the
  sender alone; for a GLib notification, restored from disk or not, the
  token goes into the platform data of `ActivateAction` or `Activate`,
  under `activation-token` and `desktop-startup-id`, as GIO writes both
  (decision 0238). No token goes without an `ActionInvoked` or an
  application's activation: not for a notification of the
  specification's opened that has no default action, asked for an action
  it does not have or restored from disk, not for one dismissed, closed
  or whose banner is gone, nor where the desktop shell handed none.
  Upstream's shell is the daemon too and asks Mutter for a token in its
  own process at every action.
- `AddNotification` replaces, and `RemoveNotification` removes, only a
  notification the same connection added, as `Notify` and
  `CloseNotification` do: another connection's `AddNotification` with the
  same application's and notification's names adds one of its own beside
  it, and its `RemoveNotification` is answered and removes nothing.
  Upstream keys them by the application's identifier alone. Both names are
  cut to 255 bytes, as they are kept, before a notification is looked up
  by them, so that one sent with longer names is replaced and removed by
  the same names.
- A notification restored from disk belongs to no sender: a unique bus
  name lasts as long as its connection, and the next bus -- the next
  session -- gives the same names to other processes, which would
  otherwise close or replace what an app sent before, and hear its
  signals, while the app itself, under a new name, could not. So no app
  replaces or closes a restored notification, and no
  `NotificationClosed` or `ActionInvoked` goes for it; the person
  dismisses it through the desktop shell, and a GLib notification's action still
  activates its application by the application's own name.
- **`org.gtk.Notifications`**, as GLib's `GNotification` sends it: `title`,
  `body`, `icon` (a serialized `GIcon`: `themed` takes its first name,
  `file` its path; any other kind, none), `priority` (`low` and `urgent`;
  `normal` and `high` are normal), `default-action` and
  `default-action-target`, `buttons`. An action and its string target are
  kept in GLib's detailed form, `app.name::target`; a target of another type
  is dropped, the action kept.
- Bounds: summary 512 bytes, body 4096, names 255 -- a GLib
  notification's own identifier among them -- three actions, 32
  notifications for each application and 256 in all, the oldest closed
  first as `UNDEFINED`. A record read from disk is held to the same bounds,
  and one that holds a number twice is refused. Every field bounded, a
  store of 256 notifications fits the record's 4 MiB whatever they hold,
  so that no sender can make the next start refuse the record, Do Not
  Disturb with it.

## The desktop shell's interface, and who may use it

`de.ts13.atomos.Notifications1` gives whoever calls it every app's bodies --
one-time codes among them -- and the power to invoke another app's action,
dismiss its notifications and turn Do Not Disturb. So it answers one
connection alone: the one that owns the well-known name
`de.ts13.atomos.DesktopShell` on the session bus now. The daemon asks the bus who
owns it (`GetNameOwner`) as it starts, after adding a match rule for the
bus's `NameOwnerChanged` with `arg0='de.ts13.atomos.DesktopShell'`, and follows
each change, by atomos-dbus's one follower of a name's owner; a signal of
that name from any sender but the bus is not the bus's word, and changes
nothing. Its one reaction to a change: the new owner alone is answered and
signalled from then on, and nobody while nobody owns the name. A call of the interface -- any of its
methods, `List` and `State` as much as `Invoke` -- from another connection,
or while nobody owns the name, is refused with
`org.freedesktop.DBus.Error.AccessDenied`, "... is answered to the owner of
de.ts13.atomos.DesktopShell alone", and neither changes nor discloses anything.
Its signals, `Added` with a notification's whole content among them, are
sent with that owner as their destination, so the bus delivers them to it
alone and a peer's match rule does not see them; while nobody owns the
name, none is sent.

The desktop shell will own `de.ts13.atomos.DesktopShell` when its notification list
lands. Until then nobody does, and the interface answers nobody. On
today's session bus, where every process is the same user's, any of them
could take the name before the desktop shell does: the check holds against a
process that comes after the desktop shell, not against one that races it. That
hole closes for confined apps when atomos's bus broker refuses them the
names under `de.ts13.atomos` (Q-629 b), as roadmap M22.12 records; a
process of the person's own that is not confined is the person's, as it is
on any desktop.

## The record

`$XDG_STATE_HOME/atomos/notifications`: a line naming the format,
`next`, and one line a notification, fields separated by tabs, a field's
backslash, tab, carriage return and newline escaped. At most 4 MiB; one
larger, or one not of the format, is said, and the daemon starts empty and
writes over it at the next change. A GLib notification's own name is a
field of its own; who sent a notification is not written (above), and
neither is a transient notification. Every other field is kept as it is
held, each within its bound already, so a record written and read back is
the store that was written, its senders forgotten (the property test
`a_store_written_and_read_back_is_unchanged`).

The record is written whole -- to a file beside it, synced, renamed, the
directory synced -- at most once a second (`pacing.rs`): a change asks for
a write at the later of now and a second after the last write, and the
changes until then go with it, so a burst costs two writes, the first at
once and the next a second later, however long it is. The reply does not
wait for the write. Writing at every change, before the reply, made the
disk's work a peer's to decide: one that sent notifications in a loop had
the daemon write and `fsync` megabytes without end. Nor does such a peer
hold back the write or a stop: the daemon handles 64 messages at the most
(`pacing::TURN`) before it looks at its pacer and its stop signals again.
A write that fails -- a full disk -- is said once, leaves what waited
waiting, and is tried again a second later, each second, until it
succeeds, which is said too. What waits is written before the daemon ends
in order: on `SIGTERM` -- systemd's stop, at the end of the session -- and
`SIGINT`, which it reads from a `signalfd` in its loop (the compositor's,
`atomos-event-loop`) and ends on with success, the signals still blocked as it
exits; and when its bus goes away. That last try is said whether or not
earlier ones were, as what it does not write is lost. Only a crash or
`SIGKILL` loses what came in the last second -- M22.12's "persisted within
1 s" -- or a disk that refuses the record to the end.

A body is bounded after its markup is reduced, never before: reduced, then
cut where a character, an entity or a tag ends, the tags left open closed
within the bound. Cutting first let reduction grow a body to five times its
bound, and a store read back from disk was cut again -- 4,096 `<` came back
as 1,024, and a cut inside an entity showed "&am". Of a body as sent, 64
KiB are read at most. Reduction costs a body's length, in time and in what
it writes: it looks no further than a tag's or an entity's longest for its
end, and a tag that is open already is not opened again --
`<b><b>x</b></b>` shows and is written as `<b>x</b>` -- so at most three
are open at once and mending a crossing closes and reopens three at the
most. Every tag opened again, `<b><u>` 5,000 times, `<i>` 5,000 times and
`</b>` 5,000 times -- 65,000 bytes -- wrote 262 MB before it was cut; each
byte now writes five at the most.

## Tests

- `store.rs`: 14 tests and two property tests (the bounds hold whatever
  the calls; bounding twice is bounding once); an activation token none
  where empty, kept whole and never printed.
- `markup.rs`: 10 tests and two property tests (the result is well formed,
  reduced once and five times its input at the most; a body bounded once
  is bounded already, within its bound).
- `record.rs`: 8 tests and two property tests (an escape round-trips; a
  store written and read back is unchanged, its senders forgotten); a
  store of the longest fields fits a record.
- `pacing.rs`: 5 tests and a property test (writes a second apart, no
  change waiting longer; a failed write tried again; a turn bounded).
- `tests/service.rs`: 21 tests and a property test, each interface's
  methods and signals, every refusal, the desktop shell's interface refused
  to every other connection, its signals to its owner alone, its owner
  followed by the bus's word alone, a GLib notification replaced and
  removed by its own sender alone and by its names past their bound, a
  restored notification belonging to no sender, and the activation token:
  the specification's signal, to the sender alone right before its
  action, none without an action or a token, a GLib application's
  platform data, and any token carried unchanged (the property test).
- `tests/activation.rs`: 2 pair tests on `atomos-wayland`'s reference
  compositor, the desktop shell and the app its clients over socket pairs: the
  token the desktop shell asked for the person's press, carried through
  the daemon, gives the app's window the keyboard; an action the desktop
  shell then invokes without a token hands the app none, not even the
  earlier one, and the keyboard stays where the person left it.
- `tests/program.rs`: 14 tests on a bus of the test's own, atomos's broker
  (Debian's `dbus-daemon` until 2026-12-22): serving,
  keeping across a restart, a burst written whole without a stop,
  `SIGTERM` right after a burst losing nothing, a flood of calls stopped a
  turn or two in with what it handled written, the desktop shell's name owner
  alone answered and signalled -- a bystander's match rule sees nothing --
  and its change of hands followed, a record it cannot read, one it cannot
  write said once and written when the disk is back, and tried once more
  as it stops, a name owned by another, no bus and no state, its command
  line -- it takes no word of its own, answers `--help` and `--version`
  and refuses any other word with 2, as its tree in `atomos-arguments`'
  model says --, what it links, and the activation token on the wire: the
  sender hears it right before the action, a bystander nothing.
- The fuzz target `read_notification_record`: the record, the markup and
  its bound.

## Improvements

- **F** A notification replaces or closes only its own sender's, through
  either interface.
- **F** The desktop shell's interface answers and signals the desktop shell's connection
  alone (upstream has no such interface: its tray is in its own process).
- **F** The list, the count and Do Not Disturb survive a restart of the desktop
  shell and of the session (upstream: only the switches do). Do Not
  Disturb is none of the record: it is the person's setting of the
  desktop's, `do_not_disturb` (decision 0340; roadmap M22.617), which the
  daemon reads, watches and writes through atomos-preferences (decision
  0398) under the desktop shell's identifier, so that the shell's toggle
  and the Settings change one value; where the project locks it, the
  shell's `SetDoNotDisturb` is refused naming the lock's holder. Where
  the preferences cannot be opened -- a refused preset among them -- the
  daemon serves on with Do Not Disturb off, its initial value, says the
  fault once each time it changes, and opens them again on its watch's
  next word.
- **F** Markup is reduced before it is kept, so the desktop shell never parses an
  app's markup beyond three tags.
- **D** `image-data` and `sound-file` are not served: the image would be
  decoded in the sandbox (R18.2), which does not exist yet, and the sound
  waits for the sound theme. Upstream shows and plays both.
- **D** GLib's `high` priority is shown as normal: the specification has
  three urgencies, and the store keeps three.

## Waiting for

- The broker (Q-629 b) refusing confined apps the names under
  `de.ts13.atomos`, `de.ts13.atomos.DesktopShell` among them. A notification's
  app is its sender's already (roadmap M22.385): the bus hands the
  sender's pidfd (`GetConnectionCredentials`' `ProcessFD`), `atomos-peer`
  reads the unit its process runs in, and a process of an app's own unit
  notifies as that app alone -- a `Notify` whose `desktop-entry` or an
  `AddNotification` whose `app_id` names another is refused with
  `AccessDenied`; a process of the person's outside every app's unit names
  its own app, as it may run as any (decision 0227: within one user the
  group is a hurdle, not a boundary).
- A machine with a desktop session: D-Bus activation of the daemon
  (`org.freedesktop.Notifications.service`) and its place in the bundle.
- The desktop shell's banner and list (R21.2's second point), Settings' per-app
  switches and the lock screen's count.
- uiportshell4's token step: the desktop shell asks the compositor for an
  activation token on the person's press of a banner or a list row alone,
  for the notification's app, and hands it with `Invoke`; an `Invoke` that
  no press made carries none; both held by breakers there. Until then no
  caller hands a token, and the click brings no window forward.
