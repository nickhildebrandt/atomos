// SPDX-License-Identifier: GPL-3.0-or-later

//! The Console's model, without a screen: what GNOME Console (kgx, `main`
//! at 51.0) decides without GTK or VTE, ported to Rust.
//!
//! A terminal shows what programs write, and programs write escape
//! sequences that set what the window shows around them -- its title, its
//! directory, its links. VTE frames those sequences; what is inside each
//! is text an untrusted party chose, which a program on another host or a
//! file `cat` shows can write as well as the shell. Upstream hands it to
//! GLib and shows it as it came. Here each is read first, by a function
//! the program asks and an afl.rs target fuzzes (the rulebook, R22.6):
//!
//! - the [`title`] a program gives the terminal (OSC 0 and 2);
//! - the [`location`] of the shell's working directory (OSC 7);
//! - the [`link`]s a program marks (OSC 8) or the terminal finds in its
//!   text, and what opening one opens;
//! - the processes of a terminal's session and the [`status`] they give it:
//!   another user's rights, another machine, a container;
//!
//! and beside them what upstream decides in its widgets: the [`zoom`]'s
//! steps, whether a [`paste`] is shown before it runs, the
//! [`quoting`] that makes a dropped file safe text for the shell, the
//! [`search`] pattern of the text typed, and what the program is started
//! with: its [`command_line`] -- its tree, the terminal a start asks for,
//! and the command taken off before GLib reads the rest.
//!
//! The [`interface`] of the host's service, which starts a terminal's shell
//! outside the app's sandbox, is named here too, so that the service and
//! the app read its names from one place; and the units each holds the
//! other to ([`mod@unit`]).
//!
//! The crate says nothing to a person: it returns values, and the program
//! (`atomos-console`) chooses upstream's message for each.

#![forbid(unsafe_code)]

pub mod command_line;
pub mod interface;
pub mod link;
pub mod location;
pub mod origin;
pub mod paste;
pub mod quoting;
pub mod search;
pub mod status;
pub mod title;
pub mod unit;
pub mod zoom;
