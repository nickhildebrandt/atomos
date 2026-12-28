// SPDX-License-Identifier: GPL-3.0-or-later

//! The greeter of the atomos Desktop (roadmap M22.17): GNOME's login
//! screen -- gnome-shell's `js/gdm/` in gdm mode, 48.7 as Debian ships it,
//! checked against `main` -- as a GTK 4 program of its own, which the
//! compositor in greeter mode starts as its one client.
//!
//! - It speaks to the login daemon, `de.ts13.atomos.Login`, over the connection
//!   the compositor made and handed it (`atomos_login_client::connection`):
//!   it never connects by itself, as the daemon answers a session's leader
//!   alone (`docs/desktop/login.md`).
//! - What it shows and asks is the model's state machine
//!   (`atomos_greeter_model::conversation`), which [`greeter`] drives: the
//!   people, a person's prompt, the daemon's notes, a failure, a wait, the
//!   session started.
//! - The window ([`window`]) is GNOME's login screen: the top bar with the
//!   clock and the accessibility and power menus ([`power`]), the list of
//!   people, and the prompt (`atomos_login_client::prompt`, which the lock
//!   screen shares), whose entry is emptied on every change of what is
//!   shown.
//!
//! - Its command line takes no word ([`command_line`]): `--help` and
//!   `--version` are answered, and any other word refused.
//!
//! The program is `src/main.rs`, which reads its words by its tree and
//! then runs [`program::run`]. The rest is a library so that the window
//! tests in `tests/` (a `harness = false` target on a headless display)
//! drive the same greeter the program runs, and its tests hold the words
//! the compositor starts it with to its tree.

#![forbid(unsafe_code)]

pub mod clock;
pub mod command_line;
pub mod greeter;
pub mod messages;
pub mod power;
pub mod program;
pub mod window;
