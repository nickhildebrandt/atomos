// SPDX-License-Identifier: Apache-2.0

//! How a unit file says a word so that systemd reads back exactly that
//! word: a command line's words, an assignment's, a list of paths and a
//! value said as it is -- each escaped for what systemd does to the
//! directive it is in, and nothing else changed. The one escaping of every
//! writer of units: the unit module's builder and [`crate::unit_text`].

use std::fmt::Write as _;

/// A command as systemd reads it back: the same words, in the same order.
#[must_use]
pub fn command_line(argv: &[String]) -> String {
    argv.iter()
        .map(|part| word(part))
        .collect::<Vec<_>>()
        .join(" ")
}

/// One word of a command line, escaped so that systemd hands the program
/// exactly this word.
///
/// systemd does five things to a command line that a list of words does not
/// want: it splits it on whitespace, takes quotes away, resolves C escapes,
/// replaces `%` specifiers when it loads the unit and `$` variables when it
/// starts it, and reads a `;` on its own as the end of one command and the
/// start of the next. Each of them is undone here, and nothing else is
/// changed, so a word nobody would have to escape is written as it is.
fn word(text: &str) -> String {
    if text == ";" {
        return "\\;".to_owned();
    }
    quoted(text, true)
}

/// A word as systemd reads one that it unquotes and resolves C escapes in: a
/// command's, and an `Environment=` assignment.
///
/// Quoted when it holds a space or is empty, with every quote, backslash and
/// control character escaped and `%` doubled. `$` is doubled only where
/// systemd expands variables, which is a command line and not an assignment.
#[must_use]
pub fn quoted(text: &str, expanded: bool) -> String {
    let quoted = text.is_empty() || text.contains(' ');
    let mut out = String::with_capacity(text.len() + 2);
    if quoted {
        out.push('"');
    }
    for c in text.chars() {
        match c {
            '\\' | '"' | '\'' => {
                out.push('\\');
                out.push(c);
            }
            '%' => out.push_str("%%"),
            '$' if expanded => out.push_str("$$"),
            // A line break would end the directive; any control character is
            // written as the escape systemd resolves back into it. `\x` names
            // a byte, so the ones beyond ASCII are named as characters.
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    if quoted {
        out.push('"');
    }
    out
}

/// Paths, or the names of directories, as `ReadWritePaths=` and
/// `StateDirectory=` and its siblings read them.
///
/// Each is unquoted, and a backslash takes the meaning away from the
/// character after it, so a quote, a backslash or a colon -- which separates a
/// directory from its link -- is escaped. Quoted whenever it holds a space or
/// anything escaped: a directory's name is read a second time, and there an
/// escaped single quote is refused unless it was inside double ones. Neither
/// resolves C escapes the way a command does, so a control character cannot be
/// written at all, and the unit module's check of what a unit can say
/// refuses it.
#[must_use]
pub fn listed(paths: &[String]) -> String {
    let mut out = String::new();
    for (n, path) in paths.iter().enumerate() {
        if n > 0 {
            out.push(' ');
        }
        let quoted = path.contains([' ', '\\', '"', '\'', ':']);
        if quoted {
            out.push('"');
        }
        for c in path.chars() {
            match c {
                '\\' | '"' | '\'' | ':' => {
                    out.push('\\');
                    out.push(c);
                }
                '%' => out.push_str("%%"),
                c => out.push(c),
            }
        }
        if quoted {
            out.push('"');
        }
    }
    out
}

/// A value as it is, said so that systemd reads back exactly it: every `%`
/// doubled, which systemd would otherwise read as a specifier when it loads
/// the unit (`%n` the unit's name, `%h` a home; systemd.unit(5),
/// "Specifiers"), and, where `expanded` -- a command line, which systemd
/// expands variables in when it starts it (systemd.service(5), "Command
/// lines") -- every `$` doubled as well. Nothing else is changed: the
/// value's words, quotes and prefixes are its own.
#[must_use]
pub fn literal(text: &str, expanded: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '%' => out.push_str("%%"),
            '$' if expanded => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out
}
