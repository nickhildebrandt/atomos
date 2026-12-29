// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-terminal.c`; ported to Rust, the test kept as upstream's, a
//! function without GTK.
//!
//! Whether a paste is shown to the person before it reaches the shell.
//!
//! Upstream asks before a paste that holds both `sudo` and a line break
//! (`kgx_terminal_accept_paste`, `kgx-terminal.c`): text copied from a web
//! page that runs a command with root's rights as it is pasted, with no
//! chance to read it -- the paste dialog shows it and says "Make sure you
//! know what the command does". Upstream tests the text with its leading
//! white space removed, which changes neither condition; the test is kept
//! as it is, a substring test, so that `sudo` inside a word asks as well:
//! asking once too often costs a click, asking once too rarely runs a
//! command (D1 of the port asks whether every paste of several lines
//! should ask while the shell has not turned bracketed paste on).

/// Whether pasting `text` asks first.
#[must_use]
pub fn asks(text: &str) -> bool {
    text.contains("sudo") && text.contains('\n')
}
