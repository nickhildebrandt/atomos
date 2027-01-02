// SPDX-License-Identifier: Apache-2.0

//! The words of a line of the backup's: one space apart, and a client's
//! word as a refusal says it.

/// Whether a line's words are not one space apart, or a space stands before
/// the first or after the last: what no line of the backup's grammar is.
pub(crate) fn is_spaced(line: &str) -> bool {
    line.starts_with(' ') || line.ends_with(' ') || line.contains("  ")
}

/// The word a request was asked with, as a refusal says it: `nothing` for
/// none.
pub(crate) fn asked_word(word: &str) -> String {
    if word.is_empty() {
        "nothing".to_owned()
    } else {
        printable(word)
    }
}

/// A word of a client's as a refusal says it on the wire: as it is where it
/// is printable ASCII, which every request it answers is, and every other
/// character escaped as Rust writes it, so that the refusal stays the one
/// line of printable ASCII the answer's grammar takes ([`crate::Answer`]).
/// It is not the journal's escaping: an entry carries a peer's words as
/// fields of its own, whatever their bytes (coretech-r87 E-7).
#[must_use]
pub fn printable(word: &str) -> String {
    word.chars()
        .map(|character| {
            if character.is_ascii_graphic() {
                character.to_string()
            } else {
                character.escape_default().to_string()
            }
        })
        .collect()
}
