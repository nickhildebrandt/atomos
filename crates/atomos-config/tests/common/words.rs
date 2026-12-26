// SPDX-License-Identifier: Apache-2.0

//! The form of a word of the language (docs/schema/rules.md, S-WORD-7 and
//! S-WORD-8), which the glossary's test and the schema registry's both
//! hold the language to.

/// Whether `word` is one word in `snake_case`, as S-WORD-7 and S-WORD-8
/// write a key or a value: lowercase letters and digits, joined by single
/// underscores, beginning with a letter.
pub(crate) fn key_form(word: &str) -> bool {
    word.starts_with(|first: char| first.is_ascii_lowercase())
        && word.split('_').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|letter| letter.is_ascii_lowercase() || letter.is_ascii_digit())
        })
}
