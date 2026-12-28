// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop's session manager (decision 0209, roadmap M22.94):
//! the subset of GNOME's `org.gnome.SessionManager` that GTK and the shell
//! ask, one process without GLib, speaking D-Bus through `atomos-dbus`.
//!
//! - **The apps' inhibitions**: what `gtk::Application::inhibit` asks --
//!   and so the kit's `inhibit::Inhibitor` (M12.40) -- held for the
//!   session, and forwarded to logind as `block` inhibitors with atomos's
//!   own mapping (decision 0209), the session's end to `shutdown`, suspend
//!   to `sleep`, idle to `idle`: so the machine's own sleep and power-off, the
//!   settings daemon's idle and suspend among them (decision 0215), honour
//!   an app's work through the one input they read, logind's inhibitors.
//! - **The session's end**: logout, power-off and restart, asked of the
//!   person in the shell's end-session dialog with the busy apps listed
//!   where an app holds the end off, and made by logind.
//!
//! It is not gnome-session: no client registers, nothing is autostarted,
//! the session has no phases -- the session's programs are units of the
//! system manager, which starts and stops them.
//!
//! A library for what else links it: the program's own `main` and the
//! tests in `tests/`.
//!
//! - [`inhibition`]: the inhibitions held, their bounds and cookies.
//! - [`ending`]: the session's end, and when the person is asked.
//! - [`logind`]: what it asks of logind.
//! - [`interface`]: its objects on the session bus.
//! - [`program`]: its connections and its loop.
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.

#![forbid(unsafe_code)]

pub mod command_line;
pub mod ending;
pub mod inhibition;
pub mod interface;
pub mod logind;
pub mod program;
