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
//! - **The machine's actions**: whether it may power off, restart or
//!   suspend, logind's word as gnome-session main answers it, and a
//!   suspend asked of logind at once -- the shell's power menu asks the
//!   session manager alone, as gnome-shell main does.
//!
//! It is not gnome-session: no client registers, nothing is autostarted,
//! the session has no phases -- the session's programs are units of the
//! system manager, which starts and stops them.
//!
//! A library for what else links it: the program's own `main`, the tests
//! in `tests/`, and the afl target `drive_session_manager`, which hands
//! what its callers send to [`interface::handled`] and to
//! [`holding::Holding::heard`] -- the service's own handling of the
//! inhibitions, logind standing in -- and holds the inhibitions of
//! [`inhibition::Held`] to their bounds after each.
//!
//! - [`caller`]: who may ask the machine's suspend, power-off or restart.
//! - [`inhibition`]: the inhibitions held, their bounds and cookies.
//! - [`holding`]: what each message does to the inhibitions, without a
//!   socket, and what the service sends for it.
//! - [`ending`]: the session's end, and when the person is asked.
//! - [`logind`]: what it asks of logind.
//! - [`interface`]: its objects on the session bus.
//! - [`program`]: its connections and its loop.
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.

#![forbid(unsafe_code)]

pub mod caller;
pub mod command_line;
pub mod ending;
pub mod holding;
pub mod inhibition;
pub mod interface;
mod journal;
pub mod logind;
pub mod program;
