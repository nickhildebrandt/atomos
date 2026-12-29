# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 9f080c5995282071e9c42c5e1e44ff40330c0cde | 9f080c5995282071e9c42c5e1e44ff40330c0cde | GPL-2.0-or-later |

This crate, the notification daemon of the atomos Desktop -- the list, Do
Not Disturb and the unread count, held in a process without GTK -- is a
port of **GNOME Shell**'s notification daemon to Rust: the behaviour of the
tree the manifest follows (<https://gitlab.gnome.org/GNOME/gnome-shell>).
GNOME is named here as the origin only; the product is the notification
daemon of the atomos Desktop.

What is ported, class by class, is in `docs/desktop/ports/notifications.md`:
`js/ui/notificationDaemon.js` (`FdoNotificationDaemon`,
`GtkNotificationDaemon`, `GtkNotificationDaemonAppSource` and
`GtkNotificationDaemonNotification`), and of `js/ui/messageTray.js` the
parts it relies on -- a source's list and count, `NotificationClosedReason`,
Do Not Disturb letting critical notifications through. The interfaces it
serves are written from their specifications -- the Desktop Notifications
Specification 1.2 and GLib's `GNotification` -- not taken from GNOME's
interface definitions; the crate carries no file of GNOME's, no asset and
no translation.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, `meson.build`). This
crate takes it under **GPL-3.0-or-later**, as its "or later" allows, and as
decision 0103 requires of every crate that ports GNOME; the text is in
`LICENSES/GPL-3.0-or-later.txt`. The fuzz target that feeds it
(`fuzz/targets/read_notification_record.rs`) carries the same licence.

### Authors

- GNOME Shell: the GNOME Shell developers, as its repository's history and
  `gnome-shell.doap` name them. Its JavaScript files, the two above among
  them, carry no copyright lines of their own.

## What atomos changed

- A notification is replaced or closed only by the connection that sent
  it, through either interface, and its signals go to that sender alone;
  one restored from disk belongs to no sender. Upstream replaces any
  number it holds, so one app could overwrite another's.
- A notification's app is the one its sender's process runs as, told by
  the bus and the kernel, never by the sender's word (decisions 0216,
  0227 and 0274).
- The desktop shell's own interface, `de.ts13.atomos.Notifications1`,
  answers and signals the owner of `de.ts13.atomos.DesktopShell` alone;
  upstream has no such interface, its tray being in its own process.
- The list, the count and Do Not Disturb survive a restart of the desktop
  shell and of the session: the store is kept on disk, written whole at
  most once a second and within a second of a change (roadmap M22.12).
  Upstream keeps only the switches.
- A body's markup is reduced to bold, italic and underline before it is
  kept, and bounded after it is reduced, so that the shell never parses
  an app's markup beyond three tags.
- Everything is bounded: a notification's fields, those of one
  application and those kept in all, the oldest closed past a bound.
- `image-data` and `sound-file` are not served, and GLib's `high` priority
  is shown as normal (the porting record's improvements, D).

## Not taken

None.

## Files

- own -> `src/caller.rs`
- own -> `src/command_line.rs`
- own -> `src/lib.rs`
- own -> `src/main.rs`
- own -> `src/markup.rs`
- own -> `src/pacing.rs`
- own -> `src/record.rs`
- `gnome-shell:js/ui/notificationDaemon.js` -> `src/service.rs` -- `FdoNotificationDaemon`'s and `GtkNotificationDaemon`'s methods and signals, and an action activated in its application; each sender reaches its own notifications alone, the shell's interface answers the owner of `de.ts13.atomos.DesktopShell` alone, and `image-data` is not read: the porting record's improvements, rulebook R22.35
- `gnome-shell:js/ui/messageTray.js` -> `src/store.rs` -- a source's list and count, `NotificationClosedReason`, and Do Not Disturb letting critical notifications through; held in a daemon without GTK, bounded, and a restored notification of no sender: rulebook R21.2 and R21.3, desktop-quality ST-4
