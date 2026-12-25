# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 9f080c5995282071e9c42c5e1e44ff40330c0cde | 9f080c5995282071e9c42c5e1e44ff40330c0cde | GPL-2.0-or-later |

This crate, the notification daemon of the atomos Desktop -- the list, Do
Not Disturb and the unread count, held in a process without GTK -- is a
port of **GNOME Shell**'s notification daemon to Rust: the behaviour of its
`main` branch at commit `9f080c59`
(<https://gitlab.gnome.org/GNOME/gnome-shell>), checked against **48.7**,
the version Debian 13 ships. GNOME is named here as the origin only; the
product is the notification daemon of the atomos Desktop.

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

## Authors

- GNOME Shell: the GNOME Shell developers, as its repository's history and
  `gnome-shell.doap` name them. Its JavaScript files, the two above among
  them, carry no copyright lines of their own.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, `meson.build`). This
crate takes it under **GPL-3.0-or-later**, as its "or later" allows, and as
decision 0103 requires of every crate that ports GNOME; the text is in
`LICENSES/GPL-3.0-or-later.txt`. The fuzz target that feeds it
(`fuzz/targets/read_notification_record.rs`) carries the same licence.
