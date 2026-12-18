// SPDX-License-Identifier: Apache-2.0

//! What every app of the atomos Desktop is built on, so that each is built
//! the one way ([the desktop's rulebook](../../../docs/desktop/rules.md)):
//!
//! - [`program`]: what an app is -- its identifier, name, translation
//!   domain, stylesheet and origin -- and the `adw::Application` made of it,
//!   with the actions every app has (`app.quit`, `app.about`,
//!   `app.shortcuts`, `window.close`) and their keys;
//! - [`translation`]: the app's messages, looked up in its own domain by the
//!   C library, as GtkBuilder looks up an interface definition's;
//! - [`settings`]: the app's GSettings, opened without GLib's abort where a
//!   schema is missing;
//! - [`about`]: the about dialog, naming the version and commit the program
//!   was built from and the upstream project it ports;
//! - [`shortcuts`]: the keyboard shortcuts dialog, which libadwaita 1.7 does
//!   not have and GTK 4.18 deprecated;
//! - [`journal`]: a line for the journal, as every atomos program says one.
//!
//! The kit is atomos's own work and derives from no GNOME code, so it is
//! Apache-2.0 while the apps that port GNOME are GPL-3.0-or-later (decision
//! 0110); it depends on nothing of this project but `atomos-version` and
//! `atomos-journal`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod about;
pub mod journal;
pub mod program;
pub mod settings;
pub mod shortcuts;
pub mod translation;
