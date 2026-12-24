// SPDX-License-Identifier: Apache-2.0

//! §5d rules 24 and 25: the order of what rustfmt leaves alone -- a
//! derive's list of traits ([`DERIVES`]) and a scope's imports in their
//! four groups ([`IMPORTS`]).
//!
//! rustfmt sorts the imports of one run and leaves a derive list as it is
//! written: it has no option that orders a derive, and the one that would
//! group imports, `group_imports = "StdExternalCrate"`, is unstable, which
//! §2 rules out. So the two rules hold both, and [`fixed`] mends what they
//! find, for `cargo xtask ci lint --fix`, which then has rustfmt sort the
//! imports within each group.
//!
//! Every Rust file of the index is read, the crates' and the fuzz
//! targets', as the compiler's lexer reads it: its tokens, with comments
//! gone and a literal one token, so that a derive or a `use` written in a
//! string or a comment is none. The tokens inside a macro's body are read
//! too -- a `macro_rules!` body, a `quote!` -- since what a macro writes
//! is code of the crate as much as what is written out, and the order of
//! its derives and imports is the macro author's to keep.
//!
//! The lexer is all the two rules ask: an attribute, a `use` item, its
//! visibility, its path's first name, a declaration's keyword and a scope's
//! braces are each a token or a group of tokens. A file is not parsed
//! further, by syn, as other rules parse theirs: what the order of its
//! tokens is does not depend on it, syn's parser would recurse where the
//! lexer does not -- so files the other rules' bounds refuse, a long
//! generated match, are read here whole -- and a file that is no Rust
//! syntax is the compiler's to refuse in every stage that builds. A file
//! the lexer refuses -- no UTF-8, a delimiter or a literal left open -- is
//! a finding of its own: a rule does not pass what it could not read.

mod derives;
mod imports;

use proc_macro2::TokenStream;

use crate::{Finding, Rule, Tree, syntax};

/// §5d rule 24: a derive lists std's traits in std's order, then serde's,
/// then any other crate's by name, then the error derive.
pub const DERIVES: Rule = derives::RULE;

/// §5d rule 25: a scope's imports are one run of four groups -- std;
/// external and workspace crates; crate, super and what the file declares;
/// re-exports -- a blank line between two groups and none within one.
pub const IMPORTS: Rule = imports::RULE;

/// The places both rules read: every file of the index, of which they take
/// the Rust ones.
const PLACES: &[&str] = &[""];

/// A Rust file read: its text, its lines, where each starts, and the tokens
/// the compiler's lexer reads in it.
pub(crate) struct Source<'a> {
    /// The text.
    text: &'a str,
    /// Its lines, as `\n` splits them: the last is what follows the last
    /// `\n`, empty where the text ends with one.
    lines: Vec<&'a str>,
    /// The byte where each line starts.
    starts: Vec<usize>,
    /// Its tokens.
    tokens: TokenStream,
}

impl<'a> Source<'a> {
    /// The file at `path`, read for `rule`; or the finding that it is no
    /// Rust the rule can read.
    fn read(path: &str, bytes: &'a [u8], rule: &'static str) -> Result<Self, Finding> {
        let (text, tokens) = syntax::lexed(path, bytes, rule)?;
        let lines: Vec<&str> = text.split('\n').collect();
        let starts = lines
            .iter()
            .scan(0, |start, line| {
                let this = *start;
                *start += line.len() + 1;
                Some(this)
            })
            .collect();
        Ok(Self {
            text,
            lines,
            starts,
            tokens,
        })
    }

    /// The line, from nought, that the byte at `offset` is on.
    fn line(&self, offset: usize) -> usize {
        self.starts
            .partition_point(|start| *start <= offset)
            .saturating_sub(1)
    }

    /// The line and the column, both from one, of the byte at `offset`, the
    /// column counted in characters as the compiler counts it.
    fn place(&self, offset: usize) -> (usize, usize) {
        let line = self.line(offset);
        let start = self.starts[line];
        let before = self.text[start..]
            .char_indices()
            .take_while(|(at, character)| start + at + character.len_utf8() <= offset)
            .count();
        (line + 1, before + 1)
    }

    /// The text of the line `line`, from nought.
    fn line_text(&self, line: usize) -> &'a str {
        self.lines.get(line).copied().unwrap_or_default()
    }
}

/// Every Rust file of `tree` read for `rule`, and what `findings` finds in
/// each; a file that is no Rust the rule reads is a finding, and so is a
/// tree with no Rust file at all, which is no tree the rule passes.
fn every_file(
    tree: &Tree,
    rule: &'static str,
    findings: impl Fn(&str, &Source<'_>) -> Vec<Finding>,
) -> Vec<Finding> {
    let mut found = Vec::new();
    for (path, bytes) in tree.under(PLACES).filter(|(path, _)| syntax::is_rust(path)) {
        match Source::read(path, bytes, rule) {
            Ok(source) => found.extend(findings(path, &source)),
            Err(finding) => found.push(finding),
        }
    }
    if !tree.holds_any(PLACES, syntax::is_rust) {
        found.push(Finding {
            path: "*.rs".to_owned(),
            line: 0,
            column: 0,
            rule,
            message: "the tree holds no Rust file: the rule reads every *.rs file of the index, \
                      and has none to read"
                .to_owned(),
        });
    }
    found
}

/// A file's text with both rules mended, and what could not be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixed {
    /// The text with every derive list in its order and every scope's
    /// imports in their groups, for rustfmt to sort within each group;
    /// `None` where nothing had to move.
    pub text: Option<String>,
    /// What the mending could not mend: a scope whose import shares its
    /// line with other code, to be moved by hand, and a file that is no
    /// Rust the rules read, once for each rule.
    pub unmended: Vec<Finding>,
}

/// The file at `path` with both rules mended, derives first and then
/// imports, as `cargo xtask ci lint --fix` writes it before it runs
/// `cargo fmt`; and what the mending could not mend. Its text is one that
/// both rules pass but for what it could not mend, and that it leaves as it
/// is when asked again.
#[must_use]
pub fn fixed(path: &str, text: &str) -> Fixed {
    let derived = Source::read(path, text.as_bytes(), derives::PARAGRAPH)
        .map(|source| derives::fixed(&source));
    let after_derives = match &derived {
        Ok(Some(text)) => text.as_bytes(),
        _ => text.as_bytes(),
    };
    let imported = Source::read(path, after_derives, imports::PARAGRAPH)
        .map(|source| imports::fixed(path, &source));
    let mut unmended: Vec<Finding> = derived.as_ref().err().cloned().into_iter().collect();
    let (text, left) = match imported {
        Ok((Some(text), left)) => (Some(text), left),
        Ok((None, left)) => (derived.ok().flatten(), left),
        Err(finding) => (None, vec![finding]),
    };
    unmended.extend(left);
    Fixed { text, unmended }
}

#[cfg(test)]
mod tests {
    use super::{DERIVES, IMPORTS, Source, fixed};
    use crate::{Tree, syntax};

    #[test]
    fn a_place_is_its_line_and_its_column_in_characters() {
        // Partition by where a byte stands: the first line, a later one,
        // past a character of two bytes, and past the text's end.
        let source = Source::read(
            "a.rs",
            "fn f() {}\nconst \u{e9}: u8 = 0;\n".as_bytes(),
            "\u{a7}0",
        )
        .expect("Rust");
        assert_eq!(source.place(0), (1, 1));
        assert_eq!(source.place(3), (1, 4));
        assert_eq!(source.place(10), (2, 1));
        assert_eq!(
            source.place(18),
            (2, 8),
            "after the two bytes of one character"
        );
        assert_eq!(source.place(17), (2, 7), "inside a character: its column");
        assert_eq!(source.line_text(1), "const \u{e9}: u8 = 0;");
        assert_eq!(source.line_text(2), "", "the line after the last newline");
        assert_eq!(source.line_text(3), "", "past the last line");
        assert_eq!(source.line(1000), 2);
    }

    #[test]
    fn a_byte_order_mark_is_a_character_of_the_first_line() {
        // Oracle: the compiler's lexer, which skips the mark and counts
        // its column after it.
        let source =
            Source::read("a.rs", "\u{feff}use std::fmt;\n".as_bytes(), "\u{a7}0").expect("Rust");
        let first = source
            .tokens
            .clone()
            .into_iter()
            .next()
            .map(|token| token.span().byte_range());
        assert_eq!(first, Some(3..6));
        assert_eq!(source.place(3), (1, 2));
    }

    #[test]
    fn a_file_that_is_no_rust_is_unmended_once_for_each_rule() {
        let left = fixed("a.rs", "fn f( {");
        assert_eq!(left.text, None);
        let rules: Vec<&str> = left.unmended.iter().map(|finding| finding.rule).collect();
        assert_eq!(rules, ["\u{a7}5d rule 24", "\u{a7}5d rule 25"]);
        assert_eq!(
            Some(&left.unmended[0]),
            syntax::read("a.rs", b"fn f( {", "\u{a7}5d rule 24")
                .err()
                .as_ref()
        );
    }

    #[test]
    fn a_file_that_is_no_utf_8_is_a_finding_of_each_rule() {
        let mut tree = Tree::new();
        tree.insert("fuzz/targets/a.rs", &b"\xff\xfe"[..]);
        let found = crate::check(&[DERIVES, IMPORTS], &tree, crate::Scope::Whole);
        let said: Vec<(&str, usize, bool)> = found
            .iter()
            .map(|finding| {
                (
                    finding.rule,
                    finding.line,
                    finding.message.contains("invalid utf-8"),
                )
            })
            .collect();
        assert_eq!(
            said,
            [("\u{a7}5d rule 24", 0, true), ("\u{a7}5d rule 25", 0, true)]
        );
    }

    #[test]
    fn mending_takes_derives_first_then_imports() {
        // State transition: a file both rules find, then one only the
        // imports find, then one only the derives find, then one neither
        // finds.
        let both = "use crate::a;\nuse std::fmt;\n\n#[derive(Clone, Debug)]\nstruct A;\n";
        assert_eq!(
            fixed("a.rs", both).text.as_deref(),
            Some("use std::fmt;\n\nuse crate::a;\n\n#[derive(Debug, Clone)]\nstruct A;\n")
        );
        let imports = "use crate::a;\nuse std::fmt;\n";
        assert_eq!(
            fixed("a.rs", imports).text.as_deref(),
            Some("use std::fmt;\n\nuse crate::a;\n")
        );
        let derives = "#[derive(Clone, Debug)]\nstruct A;\n";
        assert_eq!(
            fixed("a.rs", derives).text.as_deref(),
            Some("#[derive(Debug, Clone)]\nstruct A;\n")
        );
        let neither = fixed("a.rs", "#[derive(Debug, Clone)]\nstruct A;\n");
        assert_eq!((neither.text, neither.unmended), (None, Vec::new()));
    }
}
