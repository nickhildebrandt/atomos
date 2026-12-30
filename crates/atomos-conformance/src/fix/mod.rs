// SPDX-License-Identifier: Apache-2.0

//! The mechanical form, written rather than reported (decision 0279 rule
//! 4, construction before scanning): what `cargo xtask format` writes into a
//! file, and what each rule of [`RULES`] holds a file to -- the fixer has
//! nothing left to do there.
//!
//! - a Rust file: its derive lists in §5d rule 24's order (C-FORM-3) and
//!   its imports in rule 25's groups (C-FORM-4), [`crate::order`]; and, a
//!   crate root, its `//!`, §3's `unsafe_code` attribute and the rest in
//!   rule 6's order (C-FORM-2), `root`;
//! - a member manifest: its sections in §5d rule 2's order and each table
//!   of dependencies in the order of its names (C-MANIFEST-1), and every
//!   other table's keys in the Rust Style Guide's order (C-FORM-1),
//!   `manifest`.
//!
//! Each part computes the order with the function its rule computes it
//! with, from the same parser's reading -- the compiler's lexer and syn
//! for Rust, `toml`'s spans for a manifest -- so that the fixer and the
//! rule cannot disagree; and each moves text, a whole item with the
//! comments and attributes above it into the place the order gives it,
//! and writes nothing else. What cannot be moved so -- an import that
//! shares its line with other code, a lint level a crate root sets, a
//! section §5d rule 2 does not name -- is said, to be mended by hand.
//!
//! `rustfmt` sorts the imports within each group after: `cargo xtask format`
//! runs it over what this module wrote, and the rules' jobs show the patch
//! both together write.

mod manifest;
mod root;

use crate::{Finding, domains, syntax};

/// The rules whose findings the fixer writes away, by their ids: a red of
/// one of them is shown with the patch `cargo xtask format` writes.
pub const RULES: [&str; 5] = [
    "C-FORM-1",
    "C-FORM-2",
    "C-FORM-3",
    "C-FORM-4",
    "C-MANIFEST-1",
];

/// The command that writes the fix, as a red is told it.
pub const COMMAND: &str = "cargo xtask format";

/// A file's text with the form written, and what could not be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixed {
    /// The text with every order of [`RULES`] written, for rustfmt to sort
    /// the imports within each group; `None` where nothing had to move.
    pub text: Option<String>,
    /// What the fixer could not mend: what is to be moved by hand, and a
    /// file that is no Rust or no manifest the rules read, once for each
    /// rule that reads it.
    pub unmended: Vec<Finding>,
}

impl Fixed {
    /// Nothing to move and nothing left.
    const NOTHING: Self = Self {
        text: None,
        unmended: Vec::new(),
    };

    /// `self`, then `next` mended over its text: the text of the last that
    /// wrote one, and what either left.
    fn then(mut self, next: impl FnOnce(&str) -> Option<Self>, text: &str) -> Self {
        let after = self.text.as_deref().unwrap_or(text);
        if let Some(further) = next(after) {
            if further.text.is_some() {
                self.text = further.text;
            }
            self.unmended.extend(further.unmended);
        }
        self
    }
}

/// A text's lines, as `\n` splits them -- the last what follows the last
/// `\n`, empty where the text ends with one -- and the byte each starts at:
/// what the fixer moves, a line at a time.
struct Lines<'a> {
    /// The lines.
    lines: Vec<&'a str>,
    /// The byte each starts at.
    starts: Vec<usize>,
}

impl<'a> Lines<'a> {
    /// The lines of `text`.
    fn of(text: &'a str) -> Self {
        let lines: Vec<&str> = text.split('\n').collect();
        let starts = lines
            .iter()
            .scan(0, |at, line| {
                let this = *at;
                *at += line.len() + 1;
                Some(this)
            })
            .collect();
        Self { lines, starts }
    }

    /// The line, from nought, the byte `byte` is on.
    fn line_of(&self, byte: usize) -> usize {
        self.starts
            .partition_point(|start| *start <= byte)
            .saturating_sub(1)
    }

    /// The byte the line `line`, from nought, starts at.
    fn start(&self, line: usize) -> usize {
        self.starts[line]
    }
}

/// Whether the fixer writes files at `path`: every Rust file, wherever it
/// stands, as the order rules read one (`syntax::is_rust`), and every
/// member manifest.
#[must_use]
pub fn writes(path: &str) -> bool {
    syntax::is_rust(path) || domains::is_crate_manifest(path)
}

/// The file at `path`, whose text is `text`, with the form of [`RULES`]
/// written, and what could not be. Its text is one every rule of
/// [`RULES`] passes but for what it could not mend, and one it leaves as
/// it is when asked again; a file it does not write ([`writes`]) has
/// nothing to move.
#[must_use]
pub fn fixed(path: &str, text: &str) -> Fixed {
    if domains::is_crate_manifest(path) {
        return manifest::fixed(path, text);
    }
    if !syntax::is_rust(path) {
        return Fixed::NOTHING;
    }
    crate::order::fixed(path, text).then(|after| root::fixed(path, after), text)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Fixed, RULES, fixed, writes};
    use crate::{RULES as ALL, Set};

    #[test]
    fn the_fixer_writes_rust_and_member_manifests_alone() {
        // Partition of paths: a crate's Rust, a fuzz target, a member
        // manifest, the workspace's, a manifest of a crate's data, a text.
        for path in [
            "crates/atomos-a/src/lib.rs",
            "fuzz/targets/a.rs",
            "crates/atomos-a/Cargo.toml",
        ] {
            assert!(writes(path), "{path}");
        }
        assert_eq!(
            fixed("crates/atomos-a/Cargo.toml", "[features]\nb = []\na = []\n")
                .text
                .as_deref(),
            Some("[features]\na = []\nb = []\n")
        );
        for path in ["Cargo.toml", "crates/atomos-a/data/Cargo.toml", "README.md"] {
            assert!(!writes(path), "{path}");
            assert_eq!(
                fixed(path, "[package]\nversion = 1\nname = 2\n"),
                Fixed::NOTHING
            );
        }
    }

    #[test]
    fn every_rule_the_fixer_writes_is_a_rule_of_the_stages() {
        // Oracle: the registry; each id once, and each of the lint or the
        // deps stage, where its job shows the patch.
        for id in RULES {
            let rule = ALL.iter().find(|rule| rule.id == id).expect("a rule");
            assert!(matches!(rule.set, Set::Lint | Set::Deps), "{id}");
        }
    }

    #[test]
    fn a_crate_root_is_mended_in_its_imports_and_its_attributes_alike() {
        // State transition: both mended over one another, then nothing.
        let text = "#![forbid(unsafe_code)]\n//! A.\n\nuse crate::a;\nuse std::fmt;\n";
        let mended = fixed("crates/atomos-a/src/lib.rs", text);
        assert_eq!(
            mended,
            Fixed {
                text: Some(
                    "//! A.\n\n#![forbid(unsafe_code)]\n\nuse std::fmt;\n\nuse crate::a;\n"
                        .to_owned()
                ),
                unmended: Vec::new()
            }
        );
        let again = mended.text.unwrap_or_default();
        assert_eq!(fixed("crates/atomos-a/src/lib.rs", &again), Fixed::NOTHING);
        // A module that is no root keeps its attributes where they are.
        assert_eq!(
            fixed("crates/atomos-a/src/a.rs", "#![allow(dead_code)]\n//! A.\n"),
            Fixed::NOTHING
        );
        // A root that sets a lint level: its imports put in order, the
        // level said.
        let mended = fixed(
            "crates/atomos-a/src/lib.rs",
            "//! A.\n\n#![warn(missing_docs)]\n\nuse crate::a;\nuse std::fmt;\n",
        );
        assert_eq!(
            mended.text.as_deref(),
            Some("//! A.\n\n#![warn(missing_docs)]\n\nuse std::fmt;\n\nuse crate::a;\n")
        );
        assert_eq!(
            mended
                .unmended
                .iter()
                .map(|finding| finding.rule)
                .collect::<Vec<_>>(),
            ["C-FORM-2"]
        );
    }

    /// What a file says, order and spacing aside: each item's text as
    /// syn finds it, a derive list's names sorted, and each inner
    /// attribute's, both as multisets.
    fn meaning(text: &str) -> (Vec<String>, Vec<String>) {
        use syn::spanned::Spanned as _;
        let file = syn::parse_file(text).expect("Rust");
        let slice = |range: std::ops::Range<usize>| text[range].to_owned();
        let mut items: Vec<String> = file
            .items
            .iter()
            .map(|item| unordered_derives(&slice(item.span().byte_range())))
            .collect();
        items.sort();
        let mut attributes: Vec<String> = file
            .attrs
            .iter()
            .map(|attribute| slice(crate::form::bytes(attribute)))
            .collect();
        attributes.sort();
        (items, attributes)
    }

    /// `item` with the names of its derive list sorted by their text.
    fn unordered_derives(item: &str) -> String {
        let Some((before, rest)) = item.split_once("derive(") else {
            return item.to_owned();
        };
        let (list, after) = rest.split_once(')').expect("a derive list closes");
        let mut names: Vec<&str> = list.split(',').map(str::trim).collect();
        names.sort_unstable();
        format!("{before}derive({}){after}", names.join(", "))
    }

    /// The pieces a generated crate root is made of: its head's inner
    /// attributes, and its body's imports, derived items, functions,
    /// comments and blank lines.
    const HEAD: &[&str] = &["//! A.", "#![forbid(unsafe_code)]", "#![cfg(unix)]", ""];
    const BODY: &[&str] = &[
        "use std::fmt;",
        "use serde::Serialize;",
        "use crate::a;",
        "pub use b::c;",
        "#[derive(Clone, Debug, Default)]\nstruct A;",
        "#[derive(Serialize, Hash, Eq, PartialEq)]\nstruct B;",
        "fn f() {\n    use core::mem;\n\n    use super::d;\n}",
        "// A comment.",
        "",
    ];

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property, oracle syn's reading of the file: whatever a crate
        /// root's head and body, the fixer moves its items, derives and
        /// attributes and changes nothing else they say; what it writes,
        /// it leaves as it is when asked again; and nothing is left to
        /// mend in what it reads.
        #[test]
        fn the_fixer_changes_order_and_spacing_alone_and_once(
            head in proptest::collection::vec(proptest::sample::select(HEAD), 0..6),
            body in proptest::collection::vec(proptest::sample::select(BODY), 0..12),
        ) {
            let text: String = head
                .iter()
                .chain(&body)
                .flat_map(|line| [*line, "\n"])
                .collect();
            let path = "crates/atomos-a/src/lib.rs";
            let mended = fixed(path, &text);
            prop_assert_eq!(&mended.unmended, &Vec::new());
            let written = mended.text.unwrap_or_else(|| text.clone());
            prop_assert_eq!(meaning(&written), meaning(&text), "{}", written);
            prop_assert_eq!(fixed(path, &written), Fixed::NOTHING, "{}", written);
        }
    }
}
