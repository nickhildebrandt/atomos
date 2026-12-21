// SPDX-License-Identifier: GPL-3.0-or-later

//! The rows of a fixture: a tab-separated table under `tests/fixtures/`,
//! its lines starting with `#` comments.

/// Each row of a fixture with its line, from 1; every row has `fields`
/// fields, or the test fails naming the line.
pub(crate) fn rows(text: &'static str, fields: usize) -> Vec<(usize, Vec<&'static str>)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.starts_with('#'))
        .map(|(index, line)| {
            let row: Vec<&str> = line.split('\t').collect();
            assert_eq!(
                row.len(),
                fields,
                "line {} has {fields} fields: {line}",
                index + 1
            );
            (index + 1, row)
        })
        .collect()
}

/// A field read as a number, or the test fails naming the line.
pub(crate) fn number<T: std::str::FromStr>(line: usize, field: &str) -> T {
    field
        .parse()
        .unwrap_or_else(|_| panic!("line {line}: {field:?} is a number"))
}
