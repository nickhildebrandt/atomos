// SPDX-License-Identifier: Apache-2.0

//! A value written in git-config(1)'s grammar, and text put after a file's
//! so that the file reads as it did.

/// A value no configuration of Git's holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a value holding a NUL character, which no value of Git's configuration holds")]
pub struct Unquotable;

/// `value` in double quotes, as git-config(1) reads it back as it is: the
/// backslash and the quote escaped, a line feed `\n`, a tab `\t` and a
/// backspace `\b`, every other character as it is. In quotes, `#` and `;`
/// begin no comment and white space at either end is kept.
///
/// # Errors
///
/// [`Unquotable`] for a value holding a NUL character.
pub fn quoted(value: &str) -> Result<String, Unquotable> {
    if value.contains('\0') {
        return Err(Unquotable);
    }
    let mut written = String::with_capacity(value.len() + 2);
    written.push('"');
    for character in value.chars() {
        match character {
            '\\' => written.push_str("\\\\"),
            '"' => written.push_str("\\\""),
            '\n' => written.push_str("\\n"),
            '\t' => written.push_str("\\t"),
            '\u{8}' => written.push_str("\\b"),
            other => written.push(other),
        }
    }
    written.push('"');
    Ok(written)
}

/// `text`, then `more`, so that every assignment `text` makes reads as it
/// did: a line feed where `text` does not end in one, and an empty line --
/// a value whose last line ends in a backslash goes on with the next line,
/// and only the empty one ends it as the end of the file did. An empty
/// `text` is `more` alone.
#[must_use]
pub fn appended(text: &str, more: &str) -> String {
    if text.is_empty() {
        return more.to_owned();
    }
    let mut written = String::with_capacity(text.len() + more.len() + 2);
    written.push_str(text);
    if !text.ends_with('\n') {
        written.push('\n');
    }
    written.push('\n');
    written.push_str(more);
    written
}
