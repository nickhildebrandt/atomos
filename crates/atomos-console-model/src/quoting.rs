// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-drop-target.c`; ported to Rust, every item quoted, an address
//! without a path too.
//!
//! What a file dropped on a terminal becomes: its path quoted for the shell
//! (upstream's `add_file` and `emit_list`, `kgx-drop-target.c`).
//!
//! Upstream quotes a dropped file's path with `g_shell_quote` and gives an
//! item that has no path -- a URI GIO cannot map to a file, such as an
//! `sftp:` address -- as it came, unquoted. A URI may hold `;`, `$`, `(`
//! and `)`, so a dropped address could be a command line waiting for
//! Return. Here every item is quoted (F4 of the port).
//!
//! The items are joined by spaces, and a space ends them, so that a second
//! drop adds to the first (upstream's "consecutive list drops").

/// `text` quoted for a POSIX shell, as `g_shell_quote` quotes it: in single
/// quotes, each single quote in it written `'\''`.
#[must_use]
pub fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// The text that dropping `items` -- each a path, or an address where it
/// has none -- types into the terminal.
#[must_use]
pub fn dropped<'a>(items: impl IntoIterator<Item = &'a str>) -> String {
    items.into_iter().fold(String::new(), |mut text, item| {
        text.push_str(&quoted(item));
        text.push(' ');
        text
    })
}
