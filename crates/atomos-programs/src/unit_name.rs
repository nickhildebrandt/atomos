// SPDX-License-Identifier: Apache-2.0

//! A text escaped into a part of a unit's name as systemd escapes it
//! (systemd-escape(1); `unit_name_escape` and `unit_name_path_escape`,
//! systemd 257): the one escape a program of atomos's names a unit after a
//! string or a path by, so that the name it writes is the one systemd
//! gives.

use std::fmt::Write as _;

/// What a text is escaped as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// A string, as `systemd-escape` escapes one.
    Text,
    /// A path, as `systemd-escape --path` escapes one: an empty part and a
    /// `.` dropped, the slashes at its ends too; the root, or nothing left,
    /// `-`.
    Path,
}

/// `text` escaped as systemd escapes it into a part of a unit's name, by
/// `mode`: every `/` a `-`; a `.` that begins it, and every byte that is
/// neither an ASCII letter, a digit, `:`, `_` nor `.`, as `\x` and two
/// lowercase hexadecimal digits -- a `-` and a `\` among them, and each
/// byte of a character beyond ASCII. None for a path with a `..` part,
/// which systemd refuses as not normalized; a text always has one.
#[must_use]
pub fn escaped(text: &str, mode: Mode) -> Option<String> {
    match mode {
        Mode::Text => Some(bytes_escaped(text)),
        Mode::Path => {
            let parts: Vec<&str> = text
                .split('/')
                .filter(|part| !part.is_empty() && *part != ".")
                .collect();
            if parts.contains(&"..") {
                None
            } else if parts.is_empty() {
                Some("-".to_owned())
            } else {
                Some(bytes_escaped(&parts.join("/")))
            }
        }
    }
}

/// systemd's escape of each byte of `text` (`do_escape`).
fn bytes_escaped(text: &str) -> String {
    let mut name = String::with_capacity(text.len());
    for (index, byte) in text.bytes().enumerate() {
        if byte == b'/' {
            name.push('-');
        } else if (index == 0 && byte == b'.')
            || !(byte.is_ascii_alphanumeric() || b":_.".contains(&byte))
        {
            let _ = write!(name, "\\x{byte:02x}");
        } else {
            name.push(char::from(byte));
        }
    }
    name
}

#[cfg(test)]
mod tests {
    use super::{Mode, escaped};

    /// Requirement: a unit's name escaped as systemd names the unit
    /// (systemd.unit(5), "String Escaping for Inclusion in Unit Names").
    /// Technique: partition. Oracle: reference -- systemd-escape(1)'s own
    /// examples, and what `systemd-escape` 257.13 (Debian 13) printed for
    /// the rest on 2026-12-27.
    #[test]
    fn a_text_and_a_path_are_escaped_as_systemd_escape_writes_them() {
        for (text, mode, written) in [
            // systemd-escape(1)'s examples.
            (
                "Hall\u{f6}chen, Meister",
                Mode::Text,
                "Hall\\xc3\\xb6chen\\x2c\\x20Meister",
            ),
            ("/tmp//waldi/foobar/", Mode::Path, "tmp-waldi-foobar"),
            ("My Container 1", Mode::Text, "My\\x20Container\\x201"),
            // A space, a `\`, a byte beyond ASCII and a `.` that begins
            // the last part: escaped but the `.`, which begins no name.
            (
                "/sys/subsystem/net/atomos-cards/.a b\\\u{f6}",
                Mode::Path,
                "sys-subsystem-net-atomos\\x2dcards-.a\\x20b\\x5c\\xc3\\xb6",
            ),
            (
                "/sys/subsystem/net/atomos-cards/pci-0000:00:09.0",
                Mode::Path,
                "sys-subsystem-net-atomos\\x2dcards-pci\\x2d0000:00:09.0",
            ),
            // A `.` that begins the name, in a text and in a path.
            (".hidden-x/y", Mode::Text, "\\x2ehidden\\x2dx-y"),
            ("/.x", Mode::Path, "\\x2ex"),
            // Empty parts and `.` dropped; the root, a relative path.
            ("/a/./b//c/", Mode::Path, "a-b-c"),
            ("/", Mode::Path, "-"),
            ("a/b", Mode::Path, "a-b"),
            ("", Mode::Text, ""),
        ] {
            assert_eq!(
                escaped(text, mode).as_deref(),
                Some(written),
                "{text:?} as {mode:?}"
            );
        }
        // Not normalized: systemd refuses it.
        assert_eq!(escaped("/a/../b", Mode::Path), None);
    }
}
