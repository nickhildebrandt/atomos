// SPDX-License-Identifier: Apache-2.0

//! A crate root's attributes written in §5d rule 6's order (C-FORM-2): its
//! `//!`, then §3's `unsafe_code` attribute, then the rest that applies to
//! the whole crate, each kind told apart by the rule's own reading
//! ([`crate::form::said`]) of the file as syn parses it.
//!
//! Each inner attribute moves whole, with the comment lines between it and
//! the one before -- the first with the comment lines right above it, the
//! licence's line apart -- its `//!` lines first, as they were written, a
//! blank line, then the rest, `unsafe_code`'s first. What is no order to
//! write is said, to be mended by hand: a lint level a root sets but §3's,
//! which is set on its item (rule 23) -- the rest put in order around it,
//! itself among the rest that applies to the whole crate -- and, among
//! attributes out of order, one that shares its line with another or with
//! code, the root then left as it is.

use super::{Fixed, Lines};
use crate::form::{self, Said};
use crate::syntax;

/// The crate root at `path`, whose text is `text`, with its attributes in
/// their order; nothing for a file that is no root, or whose attributes
/// stand in it and set no lint level. A lint level is said, to be moved
/// onto its item by hand, where it stands once the rest is in order: the
/// order is the rule's, which reads the attributes but the levels, and a
/// level moves among the rest that applies to the whole crate.
pub(super) fn fixed(path: &str, text: &str) -> Option<Fixed> {
    if !form::is_root(path) {
        return None;
    }
    let file = match syntax::read(path, text.as_bytes(), form::ROOTS_ID) {
        Ok(file) => file,
        Err(unread) => return Some(unmended(unread)),
    };
    let lines = Lines::of(text);
    // Each attribute's kind, a level among the rest, and whether it is one.
    let pieces: Vec<(Said, bool, std::ops::Range<usize>)> = file
        .attrs
        .iter()
        .map(|attribute| {
            let said = form::said(attribute);
            (
                said.unwrap_or(Said::Other),
                said.is_none(),
                form::bytes(attribute),
            )
        })
        .collect();
    let read: Vec<Said> = pieces
        .iter()
        .filter(|(_, level, _)| !level)
        .map(|(kind, _, _)| *kind)
        .collect();
    if read.windows(2).all(|pair| pair[0] <= pair[1]) {
        let left = levels(path, text, &file);
        return (!left.is_empty()).then_some(Fixed {
            text: None,
            unmended: left,
        });
    }
    // Each moves as whole lines: nothing before it on its first, nothing
    // but a comment after it on its last.
    let mut spans = Vec::new();
    for (kind, _, bytes) in &pieces {
        let (first, last) = (lines.line_of(bytes.start), lines.line_of(bytes.end - 1));
        let end = lines.start(last) + lines.lines[last].len();
        let after = text[bytes.end..end].trim();
        if !text[lines.start(first)..bytes.start].trim().is_empty()
            || !(after.is_empty() || after.starts_with("//"))
        {
            return Some(unmended(form::finding_at(
                path,
                text,
                bytes.start,
                form::ROOTS_ID,
                "shares its line with another attribute or with code, and stands out of a crate \
                 root's order: write it on its own line, then the order of §5d rule 6, by hand"
                    .to_owned(),
            )));
        }
        spans.push((*kind, first, last));
    }
    let (written, moved) = ordered(&lines, &spans);
    // The levels said where they stand in what is written: their first
    // line's new place, and as far into it as before.
    let placed = Lines::of(&written);
    let left = pieces
        .iter()
        .zip(&spans)
        .zip(&moved)
        .filter(|(((_, level, _), _), _)| *level)
        .map(|(((_, _, bytes), (_, first, _)), line)| {
            let into = bytes.start - lines.start(*first);
            said_level(path, &written, placed.start(*line) + into)
        })
        .collect();
    Some(Fixed {
        text: Some(written),
        unmended: left,
    })
}

/// Each lint level the crate root at `path`, whose text is `text` and
/// whose reading is `file`, sets: to be moved onto its item by hand.
fn levels(path: &str, text: &str, file: &syn::File) -> Vec<crate::Finding> {
    file.attrs
        .iter()
        .filter(|attribute| form::said(attribute).is_none())
        .map(|attribute| said_level(path, text, form::bytes(attribute).start))
        .collect()
}

/// The lint level at byte `at` of the crate root at `path`, whose text is
/// `text`, said: to be moved onto its item by hand.
fn said_level(path: &str, text: &str, at: usize) -> crate::Finding {
    form::finding_at(
        path,
        text,
        at,
        form::ROOTS_ID,
        format!("{}: move it onto its item by hand", form::LEVEL),
    )
}

/// What the fixer says of a root it leaves as it is: `finding`.
fn unmended(finding: crate::Finding) -> Fixed {
    Fixed {
        text: None,
        unmended: vec![finding],
    }
}

/// Whether `line` is a comment that goes with the attribute below it: a
/// plain comment, neither the crate's documentation nor the licence's line.
fn is_comment(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("//") && !line.starts_with("//!") && !line.contains("SPDX-License-Identifier")
}

/// `lines` with the inner attributes `spans` -- each its kind, its first
/// line and its last -- in their order; and the line each one's first
/// stands on in what is written, by the order of `spans`.
fn ordered(lines: &Lines<'_>, spans: &[(Said, usize, usize)]) -> (String, Vec<usize>) {
    let lines = &lines.lines;
    // Each piece's lines: from the first that is not blank after the piece
    // before -- a comment between goes with the attribute below it -- to
    // its own last; the first's from the comments right above it.
    let mut pieces: Vec<(Said, usize, usize, usize)> = Vec::new();
    let mut floor = spans.first().map_or(0, |(_, first, _)| *first);
    while floor > 0 && is_comment(lines[floor - 1]) {
        floor -= 1;
    }
    let head = floor;
    for (index, (kind, _, last)) in spans.iter().enumerate() {
        let top = (floor..=*last)
            .find(|line| !lines[*line].trim().is_empty())
            .unwrap_or(floor);
        pieces.push((*kind, top, *last, index));
        floor = last + 1;
    }
    pieces.sort_by_key(|(kind, _, _, _)| *kind);
    let mut written: Vec<&str> = lines[..head].to_vec();
    let mut moved = vec![0; spans.len()];
    let mut documented = false;
    for (kind, top, last, index) in &pieces {
        if documented && *kind != Said::Documentation {
            written.push("");
            documented = false;
        }
        documented |= *kind == Said::Documentation;
        moved[*index] = written.len() + (spans[*index].1 - top);
        written.extend(&lines[*top..=*last]);
    }
    written.extend(&lines[floor..]);
    (written.join("\n"), moved)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::fixed;
    use crate::fix::Fixed;
    use crate::{Finding, Tree, check, form, syntax};

    /// A library's root.
    const ROOT: &str = "crates/atomos-a/src/lib.rs";

    /// `text` mended as a library's root: its new text, or `None`, and the
    /// messages of what was left.
    fn mend(text: &str) -> Option<(Option<String>, Vec<String>)> {
        fixed(ROOT, text).map(|Fixed { text, unmended }| {
            (
                text,
                unmended
                    .into_iter()
                    .map(|finding| finding.message)
                    .collect(),
            )
        })
    }

    #[test]
    fn the_documentation_comes_first_then_unsafe_code_then_the_rest() {
        // Oracle: rule 6's order, written by hand; a comment goes with the
        // attribute below it, and the licence's line stays first.
        let text = "// SPDX-License-Identifier: Apache-2.0\n\n#![cfg(feature = \"qemu\")]\n\
                    // Why forbid.\n#![forbid(unsafe_code)]\n\n//! A.\n//! More.\n\nfn f() {}\n";
        assert_eq!(
            mend(text),
            Some((
                Some(
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! A.\n//! More.\n\n\
                     // Why forbid.\n#![forbid(unsafe_code)]\n#![cfg(feature = \"qemu\")]\n\nfn f() {}\n"
                        .to_owned()
                ),
                Vec::new()
            ))
        );
    }

    #[test]
    fn a_root_in_order_a_module_and_a_lint_level_are_left_as_they_are() {
        assert_eq!(mend("//! A.\n\n#![forbid(unsafe_code)]\n"), None);
        assert_eq!(
            fixed("crates/atomos-a/src/a.rs", "#![cfg(unix)]\n//! A.\n"),
            None
        );
        let (text, left) = mend("#![warn(missing_docs)]\n//! A.\n").expect("a root");
        assert_eq!(text, None);
        assert_eq!(
            left,
            [format!("{}: move it onto its item by hand", form::LEVEL)]
        );
        let (text, left) = mend("fn (").expect("a root");
        assert_eq!(text, None);
        assert_eq!(left.len(), 1, "no Rust");
    }

    /// Verifies: CONTRIBUTING §5d rule 6 (C-FORM-2). Technique: partition --
    /// a lint level beside attributes out of order, and two levels. Oracle:
    /// rule 6's order written by hand; the level said at the line it stands
    /// on once written.
    #[test]
    fn a_lint_level_is_said_and_the_rest_is_put_in_order_around_it() {
        let level = format!("{}: move it onto its item by hand", form::LEVEL);
        assert_eq!(
            mend("#![warn(missing_docs)]\n#![cfg(unix)]\n//! A.\n"),
            Some((
                Some("//! A.\n\n#![warn(missing_docs)]\n#![cfg(unix)]\n".to_owned()),
                vec![level.clone()]
            ))
        );
        let fixed = fixed(
            ROOT,
            "#![cfg(unix)]\n#![allow(dead_code)]\n//! A.\n#![deny(warnings)]\n",
        )
        .expect("a root");
        assert_eq!(
            fixed.text.as_deref(),
            Some("//! A.\n\n#![cfg(unix)]\n#![allow(dead_code)]\n#![deny(warnings)]\n")
        );
        assert_eq!(
            fixed
                .unmended
                .iter()
                .map(|finding| (finding.line, finding.message.as_str()))
                .collect::<Vec<_>>(),
            [(4, level.as_str()), (5, level.as_str())]
        );
    }

    #[test]
    fn a_comment_above_the_first_attribute_goes_with_it_and_the_licence_stays() {
        assert_eq!(
            mend("// Why cfg.\n#![cfg(unix)]\n//! A.\n")
                .and_then(|(text, _)| text)
                .as_deref(),
            Some("//! A.\n\n// Why cfg.\n#![cfg(unix)]\n")
        );
        assert_eq!(
            mend("// SPDX-License-Identifier: Apache-2.0\n#![cfg(unix)]\n//! A.\n")
                .and_then(|(text, _)| text)
                .as_deref(),
            Some("// SPDX-License-Identifier: Apache-2.0\n//! A.\n\n#![cfg(unix)]\n")
        );
    }

    #[test]
    fn attributes_out_of_order_on_one_line_are_said() {
        // Partition: an attribute after another on its line, and one with
        // code after it on its line.
        for text in [
            "#![cfg(unix)] //! A.\n",
            "#![cfg(unix)] #![forbid(unsafe_code)]\n",
            "#![cfg(unix)]\n#![forbid(unsafe_code)] fn f() {}\n",
        ] {
            let (written, left) = mend(text).expect("a root");
            assert_eq!(written, None, "{text}");
            assert_eq!(
                left,
                [
                    "shares its line with another attribute or with code, and stands out of a crate \
                  root's order: write it on its own line, then the order of §5d rule 6, by hand"
                ],
                "{text}"
            );
        }
    }

    #[test]
    fn an_attribute_over_lines_and_a_block_comment_move_whole() {
        let text = "#![cfg_attr(\n    unix,\n    doc = \"x\"\n)]\n/*! A.\nMore. */\n";
        assert_eq!(
            mend(text).and_then(|(text, _)| text).as_deref(),
            Some("/*! A.\nMore. */\n\n#![cfg_attr(\n    unix,\n    doc = \"x\"\n)]\n")
        );
    }

    /// The lines a generated root's head is made of.
    const LINES: &[&str] = &[
        "//! A.",
        "//! More.",
        "#![forbid(unsafe_code)]",
        "#![cfg(feature = \"qemu\")]",
        "#![cfg(unix)]",
        "#![warn(missing_docs)]",
        "// A comment.",
        "",
    ];

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property, oracle the rule itself: whatever a root's head, mended
        /// the rule finds no order in it -- a lint level alone, which the
        /// fixer says too --, the attributes are the same ones, and mending
        /// it again moves nothing.
        #[test]
        fn a_mended_root_passes_holds_the_same_attributes_and_is_mended_once(
            chosen in proptest::collection::vec(proptest::sample::select(LINES), 0..10),
        ) {
            let text: String = chosen
                .iter()
                .flat_map(|line| [*line, "\n"])
                .chain(["fn after_the_mended_head() {}\n"])
                .collect();
            let mended = fixed(ROOT, &text);
            let written = mended
                .as_ref()
                .and_then(|fixed| fixed.text.clone())
                .unwrap_or_else(|| text.clone());
            let mut tree = Tree::new();
            tree.insert(ROOT, written.as_str());
            let levels: Vec<Finding> = check(&[form::ROOTS], &tree, crate::Scope::Whole)
                .into_iter()
                .filter(|finding| finding.message == form::LEVEL)
                .collect();
            prop_assert_eq!(
                check(&[form::ROOTS], &tree, crate::Scope::Whole).len(),
                levels.len(),
                "{}",
                written
            );
            // Each level the rule finds, the fixer said, at the same line.
            prop_assert_eq!(
                mended.map_or_else(Vec::new, |fixed| fixed
                    .unmended
                    .iter()
                    .map(|finding| finding.line)
                    .collect::<Vec<_>>()),
                levels.iter().map(|finding| finding.line).collect::<Vec<_>>(),
                "{}",
                written
            );
            // Each attribute's text, as syn finds it in the file.
            let attributes = |text: &str| -> Vec<String> {
                let file = syntax::read(ROOT, text.as_bytes(), form::ROOTS_ID).expect("Rust");
                let mut said: Vec<String> = file
                    .attrs
                    .iter()
                    .map(|attribute| text[form::bytes(attribute)].to_owned())
                    .collect();
                said.sort();
                said
            };
            prop_assert_eq!(attributes(&written), attributes(&text));
            prop_assert_eq!(
                fixed(ROOT, &written).and_then(|fixed| fixed.text),
                None,
                "{}",
                written
            );
        }
    }
}
