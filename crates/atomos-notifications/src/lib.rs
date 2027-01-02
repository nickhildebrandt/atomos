// SPDX-License-Identifier: GPL-3.0-or-later

//! The atomos Desktop's notification daemon: a process without GTK that
//! holds every notification, Do Not Disturb and the unread count, so that
//! the shell's UI shows them and a crash of the UI loses none of them (the
//! rulebook's R21.2 and R21.3, desktop-quality ST-4).
//!
//! It serves both interfaces apps send through -- the Desktop
//! Notifications Specification's `org.freedesktop.Notifications` and GLib's
//! `org.gtk.Notifications` -- and one of atomos's own that the shell reads
//! and acts through, answered to the shell alone ([`service`]) -- each
//! object served from its interface's one description, the crate
//! atomos-notifications-interface's. A notification is of the app its
//! sender runs as, told by the bus and the kernel ([`caller`]). What it
//! holds is the [`store`], each body's markup reduced to what the desktop
//! shows ([`markup`]), and kept on disk ([`record`]) within a second of a
//! change and at most once a second ([`pacing`]).
//!
//! The program (`src/main.rs`) speaks D-Bus through `atomos-dbus`, the
//! client of every atomos program that links no GLib (decision 0150), on
//! the session bus its user service is started on.
//!
//! A port of gnome-shell's `js/ui/notificationDaemon.js`, and of the parts
//! of `js/ui/messageTray.js` it relies on, to Rust without GJS or GTK
//! (`ATTRIBUTION.md`, `docs/desktop/ports/notifications.md`): what GNOME
//! does -- the three tags it shows, Do Not Disturb letting critical
//! notifications through, a resident notification staying after its
//! action -- is followed, the interfaces checked against their
//! specifications, and each module says where it departs.
//!
//! It takes no word of its own; its command line's tree, by which the
//! program reads its words before anything else, is [`command_line`].

#![forbid(unsafe_code)]

pub mod caller;
pub mod command_line;
pub mod markup;
pub mod pacing;
pub mod record;
pub mod service;
pub mod store;
