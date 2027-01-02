// SPDX-License-Identifier: Apache-2.0

//! Where a value is written in a file's text: the place an origin says it
//! at (docs/boot/testd.md, "origin"), found in the text the test wrote --
//! never a number the code printed before.

use atomos_config::error::Location;

/// The line and column, counted from one, at which `value` is written after
/// `key` -- on the first line that writes it so, past the spaces between
/// them. The texts the tests write are ASCII, so a byte is a column.
pub(crate) fn written(text: &str, key: &str, value: &str) -> Location {
    text.lines()
        .enumerate()
        .find_map(|(index, line)| {
            let after = &line[line.find(key)? + key.len()..];
            let at = line.len() - after.trim_start().len();
            line[at..].starts_with(value).then(|| Location {
                line: u64::try_from(index + 1).expect("a line number"),
                column: u64::try_from(at + 1).expect("a column"),
            })
        })
        .unwrap_or_else(|| panic!("no {key} {value} in:\n{text}"))
}

/// The line of `source` that holds `text` first, counted from one.
pub(crate) fn line_of(source: &str, text: &str) -> u64 {
    let index = source
        .lines()
        .position(|line| line.contains(text))
        .unwrap_or_else(|| panic!("no line holds {text:?}"));
    u64::try_from(index + 1).expect("a line number")
}
