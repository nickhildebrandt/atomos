// SPDX-License-Identifier: GPL-3.0-or-later

//! The greeter's model, without a screen: what GNOME's login screen
//! (gnome-shell's `js/gdm/`, 48.7 as Debian ships it, checked against
//! `main`) decides without GTK, GLib or a socket, ported to Rust over the
//! login daemon's interface, `io.atomos.Login` (roadmap M22.17;
//! `docs/desktop/login.md`).
//!
//! - [`people`]: the persons the daemon lists, and the order the list
//!   shows them in;
//! - [`reply`]: the daemon's calls, and each reply read for the call it
//!   answers -- bounded, and refused whole where it is not the interface's;
//! - [`conversation`]: the login screen as one state machine -- the list,
//!   "Not listed?", a person's authentication as GDM's prompt leads it,
//!   each failure, the wait after failures counted down, the session
//!   started -- and the screen each state shows, the entry empty on every
//!   change of it;
//! - [`text`]: every message, untranslated, as gnome-shell and
//!   gnome-desktop write it or as the port adds it.
//!
//! **What the person types is never here.** The model knows that an answer
//! was given, never what it was: the program takes it from the entry, writes
//! it to the daemon's connection in memory that is wiped
//! (`atomos_varlink::message::secret_call`), empties the entry, and tells
//! the model. No state of the model can carry an old answer, because none
//! can carry an answer at all.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod conversation;
pub mod people;
pub mod reply;
pub mod text;
