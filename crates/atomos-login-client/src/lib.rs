// SPDX-License-Identifier: GPL-3.0-or-later

//! The login daemon's client of the atomos Desktop: what the greeter (roadmap
//! M22.17) and the lock screen (M22.109) both are to the daemon,
//! `io.atomos.Login`, so that each is built the one way.
//!
//! - [`connection`]: the connection a session's leader -- the compositor --
//!   hands on at descriptor 3, watched on GLib's main loop: each call
//!   sent as far as the socket takes it, each reply handed over as it
//!   came, an answer written into memory that is wiped, and whatever the
//!   daemon gets wrong the connection's end. A client never connects by
//!   itself.
//! - [`prompt`]: GNOME Shell's prompt of a login conversation (`AuthPrompt`
//!   and `UserWidget`, gnome-shell 48.7) on GTK 4 and libadwaita: the
//!   person, the entry -- a password entry whose text is kept in a
//!   [`password_buffer`], or one that shows what is typed --, the spinner
//!   and the message line, emptied on every screen.
//! - [`password_buffer`]: a password entry's text kept as a secret, in
//!   memory that is wiped, and never handed to GTK while it is hidden: the
//!   one place a client holds what a person types for the daemon.
//!
//! What a client shows and asks is the model's
//! (`atomos_greeter_model`): its screens, and the daemon's replies read
//! and bounded for the call they answer. Its words are the program's: the
//! prompt is given the way to word them in the program's own domain.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod connection;
pub mod password_buffer;
pub mod prompt;
