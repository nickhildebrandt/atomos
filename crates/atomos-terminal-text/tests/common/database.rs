// SPDX-License-Identifier: MIT OR Apache-2.0

//! A file of the crate's Unicode Character Database, read by the tests
//! themselves, apart from the generator the table is made by: each line's
//! range of code points and the value it gives them.

/// Each line of `file` in `data/character-database/`, comments and blank
/// lines aside: its first code point, its last and its value, the field
/// after the range, in the file's order.
pub(crate) fn ranges(file: &str) -> Vec<(u32, u32, String)> {
    let path = format!(
        "{}/data/character-database/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{path} reads"));
    let mut ranges = Vec::new();
    for line in text.lines() {
        let data = line.split('#').next().unwrap_or_default().trim();
        let Some((range, value)) = data.split_once(';') else {
            continue;
        };
        let range = range.trim();
        let (first, last) = range.split_once("..").unwrap_or((range, range));
        let hexadecimal = |text: &str| u32::from_str_radix(text, 16).expect("a code point");
        let value = value.split(';').next().unwrap_or_default().trim();
        ranges.push((hexadecimal(first), hexadecimal(last), value.to_owned()));
    }
    ranges
}
