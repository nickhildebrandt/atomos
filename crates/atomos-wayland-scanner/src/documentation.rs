// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-scanner`: `src/util.rs`; its documentation attributes,
//! rewritten to keep the protocol's prose as plain text.
//!
//! A protocol's prose as Rust documentation.
//!
//! The XML's descriptions are plain text, laid out by their authors with
//! line breaks, indentation and lists of their own -- not Markdown, which
//! rustdoc reads documentation as. Taken as Markdown, a text reads
//! otherwise than it was written: `[0, 1]` is a link, `<x>` a tag, an
//! indented line code, two lines one. So the generated documentation is
//! what the text is: its summary, one line, as a sentence -- the names in
//! it set as code, Markdown's own characters escaped -- and below it the
//! text as written, in a block of plain text, its indentation from the XML
//! taken off and its own kept. Nothing the author wrote is reflowed or
//! reinterpreted, and no lint of Markdown has anything to say of it.

use std::fmt::Write as _;

use proc_macro2::TokenStream;
use quote::quote;

use crate::protocol::Description;

/// The documentation of something with a `<description>`, and of what has
/// only a summary: the summary as its first line, then the text, then each
/// of `notes` as a paragraph of its own.
#[must_use]
pub(crate) fn documented(
    description: Option<&Description>,
    summary: Option<&str>,
    notes: &[String],
) -> String {
    let mut documentation = String::new();
    let summary = description
        .map(|description| description.summary.as_str())
        .or(summary);
    if let Some(summary) = summary.filter(|summary| !summary.is_empty()) {
        documentation.push_str(&sentence(summary));
    }
    if let Some(text) = description
        .map(|description| plain(&description.text))
        .filter(|text| !text.is_empty())
    {
        paragraph(&mut documentation, &block(&text));
    }
    for note in notes {
        paragraph(&mut documentation, note);
    }
    documentation
}

/// `text` as documentation of the item after it, an attribute a line,
/// which prettyplease writes as `/// line`; nothing for no text.
pub(crate) fn outer(text: &str) -> TokenStream {
    let lines = lines(text);
    quote!(#(#[doc = #lines])*)
}

/// `text` as documentation of the module it is in, an attribute a line,
/// which prettyplease writes as `//! line`.
pub(crate) fn inner(text: &str) -> TokenStream {
    let lines = lines(text);
    quote!(#(#![doc = #lines])*)
}

/// Each line of `text` as a documentation attribute's value: after a space,
/// as `///` is written; an empty line empty.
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

/// A summary as a line of Markdown: its names set as code, every other
/// character Markdown would read as markup escaped.
#[must_use]
pub(crate) fn sentence(summary: &str) -> String {
    summary
        .split(' ')
        .map(|word| {
            let (before, rest) = word.split_at(word.find(is_name_character).unwrap_or(word.len()));
            let end = rest.rfind(is_name_character).map_or(0, |at| {
                at + rest[at..].chars().next().map_or(0, char::len_utf8)
            });
            let (name, after) = rest.split_at(end);
            if is_code(name) {
                format!("{}`{name}`{}", escaped(before), escaped(after))
            } else {
                escaped(word)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether `word` is a name, which Rust's documentation sets as code: one
/// with an underscore in it (`wl_surface`), names of two letters or more
/// joined by dots (`wl_surface.attach`, not `e.g`), or one in camel case
/// (`XWayland`).
fn is_code(word: &str) -> bool {
    let underscored = word.contains('_')
        && word
            .chars()
            .any(|character| character.is_ascii_alphabetic());
    let dotted = word.contains('.')
        && word.split('.').all(|part| {
            part.len() >= 2
                && part
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '_')
                && part.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
        });
    let camel = word.bytes().any(|byte| byte.is_ascii_lowercase())
        && word.bytes().skip(1).any(|byte| byte.is_ascii_uppercase());
    underscored || dotted || camel
}

fn is_name_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

/// `text` with every character Markdown reads as markup escaped.
fn escaped(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if matches!(
            character,
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '#' | '|' | '~' | '&'
        ) {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

/// `text` as its author laid it out, without the XML around it: the lines
/// before the first and after the last that hold anything dropped, each
/// line's trailing white space dropped, and the indentation every line
/// with anything on it shares taken off.
#[must_use]
pub(crate) fn plain(text: &str) -> String {
    let expanded: Vec<String> = text
        .lines()
        .map(|line| expand_tabs(line.trim_end()))
        .collect();
    let lines: Vec<&str> = expanded.iter().map(String::as_str).collect();
    let first = lines.iter().position(|line| !line.is_empty());
    let last = lines.iter().rposition(|line| !line.is_empty());
    let (Some(first), Some(last)) = (first, last) else {
        return String::new();
    };
    let lines = &lines[first..=last];
    let indentation = lines
        .iter()
        .filter(|line| !line.is_empty())
        .map(|line| &line[..line.len() - line.trim_start().len()])
        .reduce(common_prefix)
        .map_or(0, str::len);
    lines
        .iter()
        .map(|line| line.get(indentation..).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `line` with each tab replaced by the spaces to the next column that is
/// a multiple of eight, as a terminal shows it.
fn expand_tabs(line: &str) -> String {
    let mut expanded = String::with_capacity(line.len());
    let mut column = 0;
    for character in line.chars() {
        if character == '\t' {
            let spaces = 8 - column % 8;
            expanded.extend(std::iter::repeat_n(' ', spaces));
            column += spaces;
        } else {
            expanded.push(character);
            column += 1;
        }
    }
    expanded
}

fn common_prefix<'a>(left: &'a str, right: &str) -> &'a str {
    let length = left
        .chars()
        .zip(right.chars())
        .take_while(|(left, right)| left == right)
        .map(|(character, _)| character.len_utf8())
        .sum();
    &left[..length]
}

/// `text` as a block of plain text: fenced by more backticks than any run
/// of them in it, so that nothing in it ends the block.
#[must_use]
pub(crate) fn block(text: &str) -> String {
    let longest = text
        .split(|character| character != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let fence = "`".repeat(longest.max(2) + 1);
    format!("{fence}text\n{text}\n{fence}")
}

/// `text` after what `documentation` holds, a blank line between.
fn paragraph(documentation: &mut String, text: &str) {
    if !documentation.is_empty() {
        documentation.push_str("\n\n");
    }
    let _ = write!(documentation, "{text}");
}

#[cfg(test)]
mod tests {
    use super::{block, documented, inner, outer, plain, sentence};
    use crate::protocol::Description;

    #[test]
    fn no_text_is_no_attribute_and_a_line_is_one() {
        assert!(outer("").is_empty());
        assert!(inner("").is_empty());
        assert_eq!(
            outer("a\n\nb").to_string(),
            "# [doc = \" a\"] # [doc = \"\"] # [doc = \" b\"]"
        );
    }

    #[test]
    fn a_summary_sets_its_names_as_code() {
        assert_eq!(sentence("create new wl_surface"), "create new `wl_surface`");
        assert_eq!(
            sentence("see wl_surface.attach, then commit"),
            "see `wl_surface.attach`, then commit"
        );
        assert_eq!(sentence("run XWayland"), "run `XWayland`");
        assert_eq!(sentence("(wl_output)"), "(`wl_output`)");
    }

    #[test]
    fn a_summary_escapes_what_markdown_reads_as_markup() {
        assert_eq!(sentence("a [0, 1] range"), "a \\[0, 1\\] range");
        assert_eq!(sentence("x < y * 2"), "x \\< y \\* 2");
        assert_eq!(
            sentence("_private"),
            "`_private`",
            "a name with an underscore"
        );
        assert_eq!(sentence("e.g. 1.0"), "e.g. 1.0", "no names, though dotted");
    }

    #[test]
    fn plain_text_loses_the_xml_s_indentation_and_keeps_its_own() {
        let text = "\n      First line.\n\n      - an item\n        continued\n    ";
        assert_eq!(plain(text), "First line.\n\n- an item\n  continued");
    }

    #[test]
    fn indentation_is_shared_by_whole_characters() {
        let text = "\u{a0}\u{a0}a\n\u{a0}\u{2007}b";
        assert_eq!(plain(text), "\u{a0}a\n\u{2007}b");
    }

    #[test]
    fn tabs_become_the_spaces_to_the_next_stop() {
        assert_eq!(plain("\tx\n\t  y"), "x\n  y");
        assert_eq!(plain("ab\tc"), "ab      c");
    }

    #[test]
    fn plain_text_of_nothing_is_empty() {
        assert_eq!(plain("\n   \n\t\n"), "");
    }

    #[test]
    fn a_block_is_fenced_past_any_backticks_in_it() {
        assert_eq!(block("a"), "```text\na\n```");
        assert_eq!(block("a ```` b"), "`````text\na ```` b\n`````");
    }

    #[test]
    fn documentation_is_the_summary_the_text_and_the_notes() {
        let description = Description {
            summary: "attach a buffer".to_owned(),
            text: "\n  Set a buffer.\n  ".to_owned(),
        };
        assert_eq!(
            documented(Some(&description), None, &["A destructor.".to_owned()]),
            "attach a buffer\n\n```text\nSet a buffer.\n```\n\nA destructor."
        );
        assert_eq!(documented(None, Some("a summary"), &[]), "a summary");
        assert_eq!(
            documented(None, None, &["only a note".to_owned()]),
            "only a note"
        );
        let empty = Description {
            summary: String::new(),
            text: "  ".to_owned(),
        };
        assert_eq!(documented(Some(&empty), None, &[]), "");
    }
}
