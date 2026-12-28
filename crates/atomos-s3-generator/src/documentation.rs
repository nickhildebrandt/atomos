// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `codegen/src/v1/dto.rs`, `codegen/src/v1/rust.rs`; another's
//! prose set apart as plain text, in ASCII.
//!
//! Documentation of the generated items: an attribute a line, which
//! prettyplease writes as `///` or `//!`, and another's prose set apart as
//! plain text, so that nothing in it is read as Markdown or as a link.
//! s3s's generator writes the model's prose as it is (`rust.rs`'s
//! `codegen_doc`, for each item `dto.rs` writes), its HTML mended word by
//! word; here the prose of AWS's error table is kept, and the model's HTML
//! is not copied. Documentation is written in ASCII: a Unicode space of
//! the prose is made a plain one, and any other character outside
//! printable ASCII is refused, never dropped -- the pins amend such a text.

use proc_macro2::TokenStream;
use quote::quote;

/// `text` as documentation of the item after it; nothing for no text.
#[must_use]
pub(crate) fn outer(text: &str) -> TokenStream {
    let lines = lines(text);
    quote!(#(#[doc = #lines])*)
}

/// `text` as documentation of the module it is in.
#[must_use]
pub(crate) fn inner(text: &str) -> TokenStream {
    let lines = lines(text);
    quote!(#(#![doc = #lines])*)
}

/// Each line of `text` after a space, as `///` is written; an empty line
/// empty.
fn lines(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split('\n')
        .map(|line| {
            if line.is_empty() {
                String::new()
            } else {
                format!(" {line}")
            }
        })
        .collect()
}

/// Whether `text` is written in ASCII as it is: printable ASCII and
/// white space, a Unicode space among it.
#[must_use]
pub(crate) fn writable(text: &str) -> bool {
    unwritable(text).is_none()
}

/// The first character of `text` that is neither printable ASCII nor
/// white space.
fn unwritable(text: &str) -> Option<char> {
    text.chars()
        .find(|character| !(character.is_whitespace() || character.is_ascii_graphic()))
}

/// Another's prose as a block of plain text: each paragraph's white space,
/// a Unicode space too, made single spaces, the paragraphs a blank line
/// apart, fenced by more backticks than any run of them in it.
///
/// # Errors
///
/// The first character that is neither printable ASCII nor white space,
/// which documentation in ASCII does not write.
pub(crate) fn plain_block(text: &str) -> Result<String, char> {
    if let Some(character) = unwritable(text) {
        return Err(character);
    }
    let paragraphs: Vec<String> = text
        .split("\n\n")
        .map(|paragraph| paragraph.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|paragraph| !paragraph.is_empty())
        .collect();
    let body = paragraphs.join("\n\n");
    let longest = body
        .split(|character| character != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let fence = "`".repeat(longest.max(2) + 1);
    Ok(format!("{fence}text\n{body}\n{fence}"))
}

#[cfg(test)]
mod tests {
    use super::{inner, outer, plain_block, writable};

    #[test]
    fn no_text_is_no_attribute_and_a_line_is_one() {
        assert!(outer("").is_empty());
        assert!(inner("").is_empty());
        assert_eq!(
            outer("a\n\nb").to_string(),
            "# [doc = \" a\"] # [doc = \"\"] # [doc = \" b\"]"
        );
        assert_eq!(inner("a").to_string(), "# ! [doc = \" a\"]");
    }

    #[test]
    fn prose_is_fenced_its_paragraphs_kept_and_its_spaces_made_single() {
        assert_eq!(
            plain_block("Access  Denied\nnow.\n\n\n\n ``a`` [b] <c>\n"),
            Ok("```text\nAccess Denied now.\n\n``a`` [b] <c>\n```".to_owned())
        );
        assert_eq!(
            plain_block("a ```` b"),
            Ok("`````text\na ```` b\n`````".to_owned())
        );
    }

    /// A no-break space, an ideographic one and a line separator made plain
    /// spaces; a letter outside ASCII, a zero-width space and a control
    /// character refused by themselves, the text never shortened.
    #[test]
    fn a_unicode_space_is_made_a_space_and_any_other_character_outside_ascii_refused() {
        let spaces = "not\u{a0}signed.\u{3000}Sign\u{2028}it.";
        assert!(writable(spaces));
        assert_eq!(
            plain_block(spaces),
            Ok("```text\nnot signed. Sign it.\n```".to_owned())
        );
        for (text, refused) in [
            ("not signed.\u{c2}", '\u{c2}'),
            ("S\u{e3}o Paulo", '\u{e3}'),
            ("a\u{200b}b", '\u{200b}'),
            ("a\u{7}b", '\u{7}'),
        ] {
            assert!(!writable(text), "{text:?}");
            assert_eq!(plain_block(text), Err(refused), "{text:?}");
        }
    }
}
