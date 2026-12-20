// SPDX-License-Identifier: GPL-3.0-or-later

//! A fixture table an oracle made: a row a line, its fields divided by
//! tabs, a text written as a JSON string so that a tab, a line end or a
//! character no editor shows is written plainly, and `#` beginning a
//! comment line.

/// The rows of a table: every line but a comment, with its line in the
/// file, from one, and its fields.
pub(crate) fn rows(table: &'static str) -> Vec<(usize, Vec<&'static str>)> {
    table
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.starts_with('#'))
        .map(|(index, line)| (index + 1, line.split('\t').collect()))
        .collect()
}

/// The text a field holds as a JSON string, on the line given.
pub(crate) fn text_of(field: &str, line: usize) -> String {
    serde_json::from_str(field)
        .unwrap_or_else(|error| panic!("line {line}: {}", atomos_journal::said(&error)))
}
