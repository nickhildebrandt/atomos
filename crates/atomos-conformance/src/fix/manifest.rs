// SPDX-License-Identifier: Apache-2.0

//! A member manifest's order written: its sections in §5d rule 2's order
//! and each table of dependencies in the order of its names (C-MANIFEST-1,
//! [`crate::manifests::section_rank`] and
//! [`crate::manifests::dependency_order`]), and every other table's keys in
//! the Rust Style Guide's (C-FORM-1, [`crate::form::Table::wanted`]), each
//! table read by the rule's own reading of the manifest
//! ([`crate::form::tables`]).
//!
//! What moves is text, never a value written again: a section with its
//! body, a key of a table's body with its value and the comment lines
//! right above it, a key of an inline table with its value. Each moves
//! into the place the order gives it, the blank lines and the separators
//! between staying where they stand, as a derive's names do
//! ([`crate::order`]). A section the rule does not name, beside sections
//! out of order, and a table written by dotted keys in another's body are
//! said, to be mended by hand.
//!
//! The text written is read again and held to the manifest's own reading:
//! a mending under which the document would read otherwise -- a line that
//! looked like a comment or a header and was part of a string -- is not
//! written, and said.

use super::{Fixed, Lines};
use crate::Finding;
use crate::form::{self, Table, Written};
use crate::manifests::{SHAPE, headers, section_rank};

/// C-FORM-1's id, which a table out of order outside the dependencies is
/// said under.
const FORM: &str = "C-FORM-1";

/// The manifest at `path`, whose text is `text`, with its sections and the
/// keys of its tables in their order; what could not be moved said.
pub(super) fn fixed(path: &str, text: &str) -> Fixed {
    let (read, count) = match form::read_manifest(path, text.as_bytes()) {
        Ok((_, document)) => (
            text.parse::<toml::Table>().ok(),
            form::tables(text, document.get_ref()).len(),
        ),
        Err(unread) => {
            return Fixed {
                text: None,
                unmended: vec![unread],
            };
        }
    };
    let mut unmended = Vec::new();
    let mut current = sectioned(path, text, &mut unmended).unwrap_or_else(|| text.to_owned());
    let mut left: Vec<String> = Vec::new();
    // Each round puts one table in order, or leaves it said: no more
    // rounds than tables.
    for _ in 0..count {
        let next = {
            let Ok((_, document)) = form::read_manifest(path, current.as_bytes()) else {
                break;
            };
            let tables = form::tables(&current, document.get_ref());
            let Some(table) = tables
                .iter()
                .find(|table| table.disordered() && !left.contains(&table.name))
            else {
                break;
            };
            // Where each header stands, as the manifest's reading has it:
            // a table's body ends at the next.
            let mut opened: Vec<usize> = tables
                .iter()
                .filter_map(|each| match each.written {
                    Written::Header(start) => Some(start),
                    Written::Inline | Written::Dotted => None,
                })
                .collect();
            opened.sort_unstable();
            reordered(&current, table, &opened).map_err(|()| said(path, &current, table))
        };
        match next {
            Ok(text) => current = text,
            Err((name, finding)) => {
                left.push(name);
                unmended.push(finding);
            }
        }
    }
    if current == text {
        return Fixed {
            text: None,
            unmended,
        };
    }
    if current.parse::<toml::Table>().ok() != read {
        unmended.push(Finding {
            path: path.to_owned(),
            line: 0,
            column: 0,
            rule: SHAPE,
            message: "the manifest put in order would read otherwise than it does: a section or \
                      a key it moves is not whole on its lines -- a line of a string that reads \
                      as a header or a comment, a header written apart from its line's start; \
                      move its sections and keys by hand"
                .to_owned(),
        });
        return Fixed {
            text: None,
            unmended,
        };
    }
    Fixed {
        text: Some(current),
        unmended,
    }
}

/// What is said of `table` of the manifest at `path`, whose text is
/// `text`, where its keys cannot be moved: its name, and the finding.
fn said(path: &str, text: &str, table: &Table) -> (String, Finding) {
    let rule = if table.named { SHAPE } else { FORM };
    let at = table.keys.first().map_or(0, |key| key.start);
    (
        table.name.clone(),
        form::finding_at(
            path,
            text,
            at,
            rule,
            format!(
                "the keys of {} are written by dotted keys in another table's body, or share \
                 their lines with one another: write them in the order {} by hand",
                table.name,
                table.wanted().join(", ")
            ),
        ),
    )
}

/// Whether `line` is a comment of TOML's, alone on its line.
fn is_comment(line: &str) -> bool {
    line.trim_start().starts_with('#')
}

/// The first of the comment lines right above `line` of `lines`, or `line`
/// itself where none is; never above `floor`.
fn attached(lines: &[&str], line: usize, floor: usize) -> usize {
    let mut top = line;
    while top > floor && is_comment(lines[top - 1]) {
        top -= 1;
    }
    top
}

/// `limit`, the line after a piece that starts at `top`, less the blank
/// lines that end it.
fn trimmed(lines: &[&str], top: usize, limit: usize) -> usize {
    let mut end = limit;
    while end > top + 1 && lines[end - 1].trim().is_empty() {
        end -= 1;
    }
    end
}

/// `lines` with the pieces `[tops[k], ends[k])` written in the slots in the
/// order `order` gives -- the piece of `order[k]` into the slot of `k` --
/// what lies before the first, between two and after the last as it is.
fn slotted(lines: &[&str], tops: &[usize], ends: &[usize], order: &[usize]) -> String {
    let mut written: Vec<&str> = lines[..tops[0]].to_vec();
    for (slot, piece) in order.iter().enumerate() {
        written.extend(&lines[tops[*piece]..ends[*piece]]);
        let gap = tops.get(slot + 1).copied().unwrap_or(lines.len());
        written.extend(&lines[ends[slot]..gap]);
    }
    written.join("\n")
}

/// `text` with its sections in §5d rule 2's order, each with its body and
/// the comment lines right above its header; `None` where they stand in
/// it, or where a section the rule does not name stands among them, which
/// is said.
fn sectioned(path: &str, text: &str, unmended: &mut Vec<Finding>) -> Option<String> {
    let found = headers(text);
    let ranks: Vec<Option<usize>> = found
        .iter()
        .map(|(header, _)| section_rank(header))
        .collect();
    let known: Vec<usize> = ranks.iter().flatten().copied().collect();
    if known.windows(2).all(|pair| pair[0] <= pair[1]) {
        return None;
    }
    if let Some(at) = ranks.iter().position(Option::is_none) {
        unmended.push(Finding {
            path: path.to_owned(),
            line: found[at].1,
            column: 0,
            rule: SHAPE,
            message: format!(
                "the sections stand out of §5d rule 2's order beside [{}], which it does not \
                 name: move them by hand",
                found[at].0
            ),
        });
        return None;
    }
    let lines = Lines::of(text).lines;
    let tops: Vec<usize> = found
        .iter()
        .enumerate()
        .map(|(at, (_, line))| {
            let floor = at.checked_sub(1).map_or(0, |before| found[before].1);
            attached(&lines, line - 1, floor)
        })
        .collect();
    let ends: Vec<usize> = tops
        .iter()
        .enumerate()
        .map(|(at, top)| {
            let next = tops.get(at + 1).copied().unwrap_or(lines.len());
            trimmed(&lines, *top, next)
        })
        .collect();
    let mut order: Vec<usize> = (0..found.len()).collect();
    order.sort_by_key(|at| ranks[*at]);
    Some(slotted(&lines, &tops, &ends, &order))
}

/// `text` with the keys of `table` in their order, `opened` the bytes
/// every header of `text` starts at; none where they cannot be moved as
/// whole lines or as an inline table's entries.
fn reordered(text: &str, table: &Table, opened: &[usize]) -> Result<String, ()> {
    let order = table.order();
    if table
        .keys
        .windows(2)
        .any(|pair| pair[0].end > pair[1].start)
    {
        return Err(());
    }
    match table.written {
        Written::Inline => {
            let mut written = text.to_owned();
            for (slot, piece) in order.iter().enumerate().rev() {
                let from = &table.keys[*piece];
                let into = &table.keys[slot];
                written.replace_range(into.start..into.end, &text[from.start..from.end]);
            }
            Ok(written)
        }
        Written::Header(start) => Ok(body(text, table, start, opened, &order)),
        Written::Dotted => Err(()),
    }
}

/// `text` with the keys of `table`, whose header starts at the byte
/// `start`, in the order `order` gives, `opened` the bytes every header
/// starts at: each key's lines, from the comment lines right above it to
/// its value's last, moved whole.
fn body(text: &str, table: &Table, start: usize, opened: &[usize], order: &[usize]) -> String {
    let lines = Lines::of(text);
    let header = lines.line_of(start);
    let limit = opened
        .iter()
        .find(|next| **next > start)
        .map_or(lines.lines.len(), |next| {
            attached(&lines.lines, lines.line_of(*next), header + 1)
        });
    let mut tops = Vec::new();
    let mut lasts = Vec::new();
    let mut floor = header + 1;
    for key in &table.keys {
        // TOML ends a key's value with its line: a key starts a line of
        // its own, after the last of the value before it.
        tops.push(attached(&lines.lines, lines.line_of(key.start), floor));
        let last = lines.line_of(key.end.saturating_sub(1));
        lasts.push(last);
        floor = last + 1;
    }
    let ends: Vec<usize> = tops
        .iter()
        .enumerate()
        .map(|(at, top)| {
            let next = tops.get(at + 1).copied().unwrap_or(limit);
            trimmed(&lines.lines, *top, next).max(lasts[at] + 1)
        })
        .collect();
    slotted(&lines.lines, &tops, &ends, order)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::fixed;
    use crate::{Tree, check, form, manifests};

    /// A member manifest's path.
    const PATH: &str = "crates/atomos-a/Cargo.toml";

    /// `text` mended: its new text, or `None` where nothing moved, and the
    /// messages of what was left.
    fn mend(text: &str) -> (Option<String>, Vec<String>) {
        let mended = fixed(PATH, text);
        (
            mended.text,
            mended
                .unmended
                .into_iter()
                .map(|finding| finding.message)
                .collect(),
        )
    }

    /// The findings of the two rules of order over `text`: C-FORM-1's, and
    /// C-MANIFEST-1's of the sections' and the dependencies' order.
    fn disorders(text: &str) -> Vec<String> {
        let mut tree = Tree::new();
        tree.insert(PATH, text);
        let mut found: Vec<String> = check(&[form::MANIFESTS], &tree, crate::Scope::Whole)
            .into_iter()
            .map(|finding| finding.message)
            .collect();
        found.extend(
            check(&[manifests::MANIFEST_SHAPE], &tree, crate::Scope::Whole)
                .into_iter()
                .map(|finding| finding.message)
                .filter(|message| {
                    message.contains("comes after") || message.contains("out of order")
                }),
        );
        found
    }

    #[test]
    fn sections_move_with_their_bodies_and_the_comments_above_them() {
        // Oracle: §5d rule 2's order, written by hand.
        let text = "[package]\nname = \"atomos-a\"\n\n[lints]\nworkspace = true\n\n\
                    # Why these.\n[dependencies]\nalpha = { workspace = true }\n\n\
                    [[bin]]\nname = \"a\"\n";
        assert_eq!(
            mend(text),
            (
                Some(
                    "[package]\nname = \"atomos-a\"\n\n[[bin]]\nname = \"a\"\n\n\
                     # Why these.\n[dependencies]\nalpha = { workspace = true }\n\n\
                     [lints]\nworkspace = true\n"
                        .to_owned()
                ),
                Vec::new()
            )
        );
    }

    #[test]
    fn a_section_the_rule_does_not_name_beside_a_disorder_is_said() {
        let text = "[lints]\nworkspace = true\n\n[badges]\na = 1\n\n[package]\nname = \"a\"\n";
        let (written, left) = mend(text);
        assert_eq!(written, None);
        assert_eq!(
            left,
            [
                "the sections stand out of §5d rule 2's order beside [badges], which it does not \
              name: move them by hand"
            ]
        );
        // In order, it is the shape's finding alone, and nothing to move.
        assert_eq!(
            mend("[package]\nname = \"a\"\n\n[badges]\na = 1\n"),
            (None, Vec::new())
        );
    }

    #[test]
    fn keys_move_with_their_values_and_comments_and_the_blank_lines_stay() {
        // Oracle: the Rust Style Guide's order, and the names' order for
        // the dependencies, written by hand.
        let text = "[package]\ndescription = \"A.\"\n# The name.\nname = \"atomos-a\"\n\
                    edition.workspace = true\nversion.workspace = true\n\n\
                    [dependencies]\n# Why zeta.\nzeta = { workspace = true, features = [\n    \"x\",\n] }\n\n\
                    alpha = { workspace = true }\n";
        // A breaker: both rules red where the fixer has a move to make.
        assert_eq!(disorders(text).len(), 3, "{:?}", disorders(text));
        assert_eq!(
            mend(text).0.as_deref(),
            Some(
                "[package]\n# The name.\nname = \"atomos-a\"\nversion.workspace = true\n\
                 edition.workspace = true\ndescription = \"A.\"\n\n\
                 [dependencies]\nalpha = { workspace = true }\n\n\
                 # Why zeta.\nzeta = { features = [\n    \"x\",\n], workspace = true }\n"
            )
        );
    }

    #[test]
    fn a_header_with_a_comment_ends_the_body_before_it() {
        // Boundary: the header the comment follows is read as a header, by
        // the shape rule and the fixer alike -- a bracket in the comment
        // too.
        let text = "[lints] # inherited from [workspace.lints]\nworkspace = true\n\n[package]\nversion.workspace = true\n\
                    name = \"atomos-a\"\n\n[features] # none yet\n";
        assert_eq!(
            mend(text),
            (
                Some(
                    "[package]\nname = \"atomos-a\"\nversion.workspace = true\n\n\
                     [features] # none yet\n\n[lints] # inherited from [workspace.lints]\n\
                     workspace = true\n"
                        .to_owned()
                ),
                Vec::new()
            )
        );
    }

    #[test]
    fn a_test_target_s_keys_and_an_inline_table_s_are_put_in_order() {
        let text = "[[test]]\nname = \"a\"\nharness = false\n\n[[test]]\npath = \"b.rs\"\nname = \"b\"\n\n\
                    [dev-dependencies]\nsyn = { workspace = true, features = [\"full\"] }\n";
        assert_eq!(
            mend(text).0.as_deref(),
            Some(
                "[[test]]\nharness = false\nname = \"a\"\n\n[[test]]\nname = \"b\"\npath = \"b.rs\"\n\n\
                 [dev-dependencies]\nsyn = { features = [\"full\"], workspace = true }\n"
            )
        );
    }

    #[test]
    fn dotted_keys_out_of_order_or_apart_are_said() {
        // Partition: a dotted key's lines around another key's, in a
        // table's body and in an inline table.
        for (text, table, order) in [
            (
                "[package]\nname = \"a\"\nmetadata.b = 1\nversion = \"1\"\nmetadata.z = 2\n",
                "package",
                "name, version, metadata",
            ),
            (
                "[dependencies]\na = { x.y = 1, b = 2, x.z = 3 }\n",
                "dependencies.a",
                "b, x",
            ),
        ] {
            let (written, left) = mend(text);
            assert_eq!(written, None, "{text}");
            assert_eq!(
                left,
                [format!(
                    "the keys of {table} are written by dotted keys in another table's body, or \
                     share their lines with one another: write them in the order {order} by hand"
                )],
                "{text}"
            );
        }
        let (written, left) = mend("[package]\nname = \"a\"\nmetadata.z = 1\nmetadata.b = 2\n");
        assert_eq!(written, None);
        assert_eq!(
            left,
            [
                "the keys of package.metadata are written by dotted keys in another table's body, \
              or share their lines with one another: write them in the order b, z by hand"
            ]
        );
    }

    #[test]
    fn a_line_of_a_string_that_reads_as_a_comment_stays_in_its_string() {
        // Boundary: the string's last line, right above the next key, is
        // no comment of that key's, so the string keeps it.
        let text =
            "[features]\nz = []\n\n[package.metadata.atomos]\nnote = \"\"\"\n# x\"\"\"\nb = 1\n";
        let (written, left) = mend(text);
        assert_eq!(left, Vec::<String>::new());
        let written = written.expect("put in order");
        assert_eq!(
            written,
            "[package.metadata.atomos]\nb = 1\nnote = \"\"\"\n# x\"\"\"\n\n[features]\nz = []\n"
        );
        let read = |text: &str| text.parse::<toml::Table>().expect("TOML");
        assert_eq!(read(&written), read(text));
    }

    #[test]
    fn a_mending_under_which_the_manifest_would_read_otherwise_is_not_written() {
        // A line of a string that reads as a header: moved as a section,
        // the string would be cut in two.
        let text = "[package.metadata.atomos]\nnote = \"\"\"\n[package]\n\"\"\"\n";
        assert_eq!(
            mend(text),
            (
                None,
                vec![
                    "the manifest put in order would read otherwise than it does: a section or \
                     a key it moves is not whole on its lines -- a line of a string that reads \
                     as a header or a comment, a header written apart from its line's start; \
                     move its sections and keys by hand"
                        .to_owned()
                ]
            )
        );
    }

    #[test]
    fn a_manifest_in_order_or_unread_is_left_as_it_is() {
        assert_eq!(
            mend("[package]\nname = \"a\"\nversion = \"1\"\n\n[dependencies]\na = 1\nb = 2\n"),
            (None, Vec::new())
        );
        let (written, left) = mend("[package\n");
        assert_eq!(written, None);
        assert_eq!(left.len(), 1);
        assert!(left[0].starts_with("is no manifest the rule can read"));
    }

    /// The sections a generated manifest is made of, each a header and a
    /// body of keys out of order.
    const SECTIONS: &[&str] = &[
        "[package]\ndescription = \"A.\"\nname = \"atomos-a\"\nedition.workspace = true\n",
        "[package.metadata.atomos]\nhost = \"tool\"\ndomain = \"tools\"\n",
        "[[bin]]\npath = \"src/main.rs\"\nname = \"a\"\n",
        "[[test]]\npath = \"tests/b.rs\"\nharness = false\nname = \"b\"\n",
        "# Why these.\n[dependencies]\nzeta = { workspace = true }\n# Why alpha.\nalpha = { workspace = true, features = [\"x\"] }\n",
        "[dev-dependencies]\nproptest = { workspace = true }\nbeta = { workspace = true }\n",
        "[features]\nv16 = []\nv8 = []\n",
        "[lints]\nworkspace = true\n",
    ];

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property, oracle the two rules and the manifest's own reading:
        /// whatever order the sections are written in, mended, neither
        /// rule finds an order to mend, the document reads as before, and
        /// mending it again moves nothing.
        #[test]
        fn a_mended_manifest_passes_reads_the_same_and_mended_again_is_unchanged(
            chosen in proptest::sample::subsequence(SECTIONS, 1..SECTIONS.len()).prop_shuffle(),
        ) {
            let text = chosen.join("\n");
            let (written, left) = mend(&text);
            prop_assert_eq!(&left, &Vec::<String>::new());
            let written = written.unwrap_or_else(|| text.clone());
            prop_assert_eq!(disorders(&written), Vec::<String>::new(), "{}", written);
            prop_assert_eq!(
                written.parse::<toml::Table>().ok(),
                text.parse::<toml::Table>().ok()
            );
            prop_assert_eq!(mend(&written), (None, Vec::new()), "{}", written);
        }
    }
}
