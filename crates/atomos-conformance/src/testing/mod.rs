// SPDX-License-Identifier: Apache-2.0

//! §5d's rules of how a test is written: its name a sentence (rule 21,
//! [`NAMES`]); a file's tests in its one `#[cfg(test)] mod tests`, the
//! file's last item, which imports by name, the name `tests` that module's
//! alone (rules 20 and 29, [`MODULES`]); a helper two files of a crate's
//! `tests/` need written once, in its `tests/common/`, and a test's body
//! written once in the workspace (rule 30, [`HELPERS`] and [`BODIES`]);
//! and a test ignored for one of two reasons, an oracle named
//! by a group of the mechanism stage, and a feature that gates a whole file
//! or none of it (rule 33, [`GATES`]); and every absolute budget judged
//! through the one judgement and run by the `budgets` stage (rule 45,
//! [`BUDGETS`]).
//!
//! Each reads the crates' Rust as the compiler's lexer reads it: its
//! tokens, read flat ([`crate::flat`]), its comments gone and a literal one
//! token, so that a test, a
//! module or an `#[ignore]` written in a comment or a string is none; the
//! tokens inside a macro's body -- a `proptest!` block's tests -- are read
//! as any code. All but [`BODIES`], which is new, port the contract
//! stage's checks `check_test_names`, `check_test_modules`,
//! `check_test_helpers` and `check_test_gates`, whose Python read the text
//! by regular expressions, its comments and (but for the last) its literals
//! blanked: each finds what its check found, and where it departs, its own
//! documentation says where and why. A file the
//! lexer refuses is a finding, as is a symbolic link to a Rust file a rule
//! would read, and a tree with no Rust of the crates: a rule does not pass
//! what it could not read.
//!
//! The cases write an `async` function's keywords apart by a tab, `async\t
//! fn`: the contract stage's `check_no_async` searches the text, string
//! literals and all, and would take a case for the crate's own `async`.

mod bodies;
mod budgets;
mod gates;
mod helpers;
mod modules;
mod names;

use std::sync::Arc;

use crate::flat::{Delimiter, Ident, Token, Tokens};
use crate::syntax::{is_rust, lexed};
use crate::test_code::CRATES;
use crate::unsafety::{attribute, links, unread};
use crate::{Finding, Rule, Tree};

pub(crate) use self::gates::is_oracle_reason;
pub use self::gates::measured;

/// §5d rule 21: a test is named as the sentence it proves, in three words
/// at the least.
pub(crate) const NAMES: Rule = names::RULE;

/// §5d rules 20 and 29: a file under `src/` keeps its tests in one
/// `#[cfg(test)] mod tests`, its last item, importing by name; the name
/// `tests` is that module's alone.
pub(crate) const MODULES: Rule = modules::RULE;

/// §5d rule 30: a name two files of one crate's `tests/` define is one
/// helper of its `tests/common/`, or two names.
pub(crate) const HELPERS: Rule = helpers::RULE;

/// §5d rule 30: a test's body is written once in the workspace; a body two
/// tests share is one helper.
pub(crate) const BODIES: Rule = bodies::RULE;

/// §5d rule 33: a test is ignored as an oracle the mechanism stage runs or
/// as a measurement, and a feature gates a whole file of `tests/`.
pub(crate) const GATES: Rule = gates::RULE;

/// §5d rule 45: every absolute budget is judged through
/// `atomos_testkit::budget::Absolute` and is a row of `ci/budgets.tsv`
/// that the judgement measures, which the `budgets` stage runs.
pub(crate) const BUDGETS: Rule = budgets::RULE;

/// Every Rust file of the crates that `wanted` takes, as its tokens, read
/// flat; and the findings of `rule` for what it cannot read: a file the
/// lexer refuses, a symbolic link to a Rust file it would take, and a tree
/// with no Rust of the crates at all.
fn sources<'a>(
    tree: &'a Tree,
    rule: &'static str,
    wanted: impl Fn(&str) -> bool,
) -> (Vec<(&'a str, Arc<Tokens>)>, Vec<Finding>) {
    let mut findings: Vec<Finding> = links(tree, &[CRATES], rule)
        .into_iter()
        .filter(|finding| wanted(&finding.path))
        .collect();
    findings.extend(unread(tree, rule));
    let mut read = Vec::new();
    for (path, bytes) in tree.under(&[CRATES]) {
        if !is_rust(path) || !wanted(path) {
            continue;
        }
        match lexed(path, bytes, rule) {
            Ok((_, tokens)) => read.push((path, tokens)),
            Err(unreadable) => findings.push(unreadable),
        }
    }
    (read, findings)
}

/// The crate of a path of the crates, by its directory and its folder's
/// name ([`crate::domains::in_crate`]); empty for a path in no crate.
fn crate_of(path: &str) -> (&str, &str) {
    crate::domains::in_crate(path).map_or(("", ""), |krate| (krate.directory, krate.folder))
}

/// The name of the function whose item starts at `at` of `stream` -- after
/// any outer attributes, a visibility and `async` -- where one does.
pub(crate) fn function_at<'a>(stream: &[Token<'a>], at: usize) -> Option<Ident<'a>> {
    named_at(stream, at).map(|(_, name)| name)
}

/// The name of the function whose item starts at `at` of `stream`, as
/// [`function_at`] reads the item, and where in `stream` it stands.
fn named_at<'a>(stream: &[Token<'a>], mut at: usize) -> Option<(usize, Ident<'a>)> {
    while let Some((false, _)) = attribute(stream, at) {
        at += 2;
    }
    if matches!(stream.get(at), Some(Token::Ident(word)) if word == "pub") {
        at += 1;
        if matches!(stream.get(at), Some(Token::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
        {
            at += 1;
        }
    }
    if matches!(stream.get(at), Some(Token::Ident(word)) if word == "async") {
        at += 1;
    }
    match (stream.get(at), stream.get(at + 1)) {
        (Some(Token::Ident(word)), Some(Token::Ident(name))) if word == "fn" => {
            Some((at + 1, *name))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::function_at;
    use crate::flat::Token;
    use crate::syntax::{is_test_function_attribute, lexed, unraw};
    use crate::unsafety::attribute;
    use crate::{Finding, Tree};

    /// That `check` reads `text`, the one file `path` of a tree, without a
    /// panic, and finds nothing but in that file: the property each rule
    /// here that reads a file by itself holds, written once (rule 30).
    pub(super) fn found_only_in(
        check: fn(&Tree) -> Vec<Finding>,
        path: &str,
        text: &str,
    ) -> Result<(), TestCaseError> {
        let mut tree = Tree::new();
        tree.insert(path, text.as_bytes());
        for finding in check(&tree) {
            prop_assert_eq!(finding.path, path);
        }
        Ok(())
    }

    /// What `read` makes of the tokens of `source`, read flat.
    fn on_tokens<T>(source: &str, read: impl FnOnce(&[Token<'_>]) -> T) -> T {
        let (_, tokens) = lexed("a.rs", source.as_bytes(), "\u{a7}0").expect("Rust");
        let file: Vec<Token<'_>> = tokens.stream().into_iter().collect();
        read(&file)
    }

    /// Verifies: REQ-CI-42. Technique: partition (a test's path alone, with
    /// arguments, with a crate's path, from the root; other paths, a path's
    /// prefix, other arguments). Oracle: specification -- the Rust
    /// reference's attributes: a path whose last segment is `test`, which
    /// the legacy checks' expression `#[(\w+::)*test]` read without the
    /// root's `::`.
    #[test]
    fn an_attribute_whose_path_ends_in_test_is_a_test_s() {
        for (source, test) in [
            ("#[test]", true),
            ("#[tokio::test]", true),
            ("#[a::b::test(flavor = \"x\")]", true),
            ("#[test_case]", false),
            ("#[test::other]", false),
            ("#[test = \"x\"]", false),
            ("#[test[x]]", false),
            ("#[test(x) y]", false),
            ("#[::test]", true),
            ("#[::core::prelude::v1::test]", true),
            ("#[cfg(test)]", false),
            ("#[]", false),
        ] {
            let tested = on_tokens(source, |file| {
                let (_, body) = attribute(file, 0).expect("an attribute");
                is_test_function_attribute(&body)
            });
            assert_eq!(tested, test, "{source}");
        }
    }

    /// Verifies: REQ-CI-42. Technique: partition (attributes, a visibility
    /// with and without its scope, `async`; a `const fn`, no `fn`, no
    /// name). Oracle: specification -- the legacy checks' expression of
    /// the function after a test's or an ignore's attribute.
    #[test]
    fn the_function_after_attributes_and_a_visibility_is_named() {
        for (source, name) in [
            ("fn a_b_c() {}", Some("a_b_c")),
            (
                "#[ignore]\n#[test]\npub(crate) async\tfn r#one() {}",
                Some("r#one"),
            ),
            ("pub fn two() {}", Some("two")),
            ("const fn three() {}", None),
            ("struct S;", None),
            ("fn", None),
        ] {
            let found = on_tokens(source, |file| {
                function_at(file, 0).map(|ident| ident.to_string())
            });
            assert_eq!(found.as_deref(), name, "{source}");
        }
        let spelt = |source: &str| {
            on_tokens(source, |file| {
                unraw(&function_at(file, 0).expect("a function"))
            })
        };
        assert_eq!(spelt("fn r#loop() {}"), "loop");
        assert_eq!(spelt("fn plain() {}"), "plain");
    }
}
