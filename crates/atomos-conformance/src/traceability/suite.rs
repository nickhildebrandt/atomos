// SPDX-License-Identifier: Apache-2.0

//! The suite: every test the tree holds, each with what its documentation
//! says it verifies, read by the one reader of the trace ([`crate::trace`]).
//!
//! CONTRIBUTING §7a rule 4 puts the trace on three kinds of test, and the
//! suite holds each, by its file and its name:
//!
//! - **A libtest test**: a function under a test's attribute -- a path
//!   whose last segment is `test`, `#[test]` or `#[tokio::test]` -- in a
//!   Rust file of the crates, a property test's inside `proptest!` too, as
//!   C-TESTCODE-1 reads them: tokens, so that a comment or a string holds
//!   none. Its name is its path within its file, `tests::the_plan_is_kept`;
//!   its trace its own documentation. A test a `macro_rules!` body writes,
//!   whose name is a fragment, is the macro's call's and no test here.
//! - **A test of a `harness = false` target**: each test a file of the
//!   target registers, named by its string, its trace the documentation of
//!   the function it runs ([`super::harness`]).
//! - **A fuzz target**: each Rust file directly under `fuzz/targets/`, named
//!   by its stem, its trace the inner documentation at its top (`//!`).

use crate::flat::{Delimiter, Stream, Token};
use crate::syntax::{
    is_punct, is_rust, is_test_function_attribute, lexed, place, string_value, unraw,
};
use crate::testing::function_at;
use crate::trace::Verification;
use crate::unsafety::attribute;
use crate::{Finding, Tree};

/// Where the crates are.
pub(super) const CRATES: &str = "crates/";

/// Where the fuzz targets are, each a file directly beneath.
pub(super) const FUZZ_TARGETS: &str = "fuzz/targets/";

/// A test of the suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Test {
    /// The file it stands in, from the root: a harness's test's the file
    /// of the target that registers it.
    pub(super) path: String,
    /// Its name within that file.
    pub(super) name: String,
    /// The line and column of its name.
    pub(super) place: (usize, usize),
    /// What its documentation says; none where nothing documented carries
    /// it -- a closure registered, or a function the target's files do not
    /// define once by its path.
    pub(super) said: Option<Said>,
}

/// What a test's documentation says it verifies, as the trace's reader
/// reads it ([`crate::trace::read_texts`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Said {
    /// The ids it names.
    pub(super) ids: Vec<String>,
    /// Each `Verifies:` line's ids, with the techniques named for them.
    pub(super) verifications: Vec<Verification>,
    /// Whether a `Verifies:` line of it is joined to the paragraph before.
    pub(super) joined: bool,
    /// Whether every list of it ends on its line, every line a literal.
    pub(super) whole: bool,
}

impl Said {
    /// What the attributes whose tokens are `tokens` say, read as outer
    /// ones -- `///` -- or as inner ones -- `//!` -- where `inner`: each
    /// `doc = ..` among them a line of the documentation, its text where it
    /// is a string and none where a macro writes it; every other attribute,
    /// and the attributes of the other kind, say nothing.
    pub(super) fn of_tokens(tokens: &[Token<'_>], inner: bool) -> Self {
        let mut texts: Vec<Option<String>> = Vec::new();
        let mut at = 0;
        while let Some((kind, body)) = attribute(tokens, at) {
            at += if kind { 3 } else { 2 };
            if kind != inner {
                continue;
            }
            if let [Token::Ident(key), equals, value @ ..] = body.as_slice()
                && key == "doc"
                && is_punct(Some(equals), '=')
            {
                texts.push(match value {
                    [literal] => string_value(literal),
                    _ => None,
                });
            }
        }
        let trace = crate::trace::read_texts(texts.iter().map(Option::as_deref));
        Said {
            ids: trace.ids,
            verifications: trace.verifications,
            joined: !trace.joined.is_empty(),
            whole: trace.whole,
        }
    }
}

/// The suite of a tree, and the findings of a rule over what keeps a test
/// of it unknown.
pub(super) struct Suite {
    /// Every test, in the order of their files and places.
    pub(super) tests: Vec<Test>,
    /// A finding for each file the suite cannot read: the suite is not
    /// known where a file could hold tests unseen.
    pub(super) unread: Vec<Finding>,
    /// A finding for each test a target declares or registers that the
    /// suite cannot name: a target's root the tree does not hold, a name
    /// that is no string literal.
    pub(super) unnamed: Vec<Finding>,
}

/// The suite of `tree`, its findings `rule`'s.
pub(super) fn of(tree: &Tree, rule: &'static str) -> Suite {
    let mut tests = Vec::new();
    let mut findings = Vec::new();
    let mut unnamed = Vec::new();
    for (path, bytes) in tree.under(&[CRATES]) {
        if !is_rust(path) {
            continue;
        }
        match lexed(path, bytes, rule) {
            Ok((_, tokens)) => libtests(path, tokens.stream(), &mut tests),
            Err(unread) => findings.push(unread),
        }
    }
    super::harness::tests(tree, rule, &mut tests, &mut unnamed);
    for (path, bytes) in tree.under(&[FUZZ_TARGETS]) {
        let Some(name) = path
            .strip_prefix(FUZZ_TARGETS)
            .and_then(|name| name.strip_suffix(".rs"))
            .filter(|name| !name.contains('/'))
        else {
            continue;
        };
        match lexed(path, bytes, rule) {
            Ok((_, tokens)) => {
                let stream: Vec<Token<'_>> = tokens.stream().into_iter().collect();
                let mut end = 0;
                while let Some((true, _)) = attribute(&stream, end) {
                    end += 3;
                }
                tests.push(Test {
                    path: path.to_owned(),
                    name: name.to_owned(),
                    place: (1, 1),
                    said: Some(Said::of_tokens(&stream[..end], true)),
                });
            }
            Err(unread) => findings.push(unread),
        }
    }
    tests.sort_by(|left, right| (&left.path, left.place).cmp(&(&right.path, right.place)));
    Suite {
        tests,
        unread: findings,
        unnamed,
    }
}

/// Each stream of `tokens`, with the modules it is in, from the file's: a
/// `mod <name> { .. }`'s brace its stream, every other group its own.
pub(super) fn streams(tokens: Stream<'_>) -> Vec<(Vec<Token<'_>>, Vec<String>)> {
    let mut open = vec![(tokens, Vec::new())];
    let mut streams = Vec::new();
    while let Some((stream, modules)) = open.pop() {
        let tokens: Vec<Token<'_>> = stream.into_iter().collect();
        for (at, token) in tokens.iter().enumerate() {
            let Token::Group(group) = token else {
                continue;
            };
            let mut within = modules.clone();
            if group.delimiter() == Delimiter::Brace
                && let (Some(Token::Ident(keyword)), Some(Token::Ident(name))) = (
                    at.checked_sub(2).and_then(|before| tokens.get(before)),
                    at.checked_sub(1).and_then(|before| tokens.get(before)),
                )
                && keyword == "mod"
            {
                within.push(unraw(name));
            }
            open.push((group.stream(), within));
        }
        streams.push((tokens, modules));
    }
    streams
}

/// Where the run of outer attributes that starts at `at` of `stream` ends,
/// if one starts there, and whether one of them is a test's attribute.
pub(super) fn attributed(stream: &[Token<'_>], at: usize) -> Option<(usize, bool)> {
    let mut end = at;
    let mut test = false;
    while let Some((false, body)) = attribute(stream, end) {
        test |= is_test_function_attribute(&body);
        end += 2;
    }
    (end > at).then_some((end, test))
}

/// The libtest tests of the file at `path`, whose tokens are `tokens`.
fn libtests(path: &str, tokens: Stream<'_>, tests: &mut Vec<Test>) {
    for (stream, modules) in streams(tokens) {
        let mut at = 0;
        while at < stream.len() {
            let Some((end, test)) = attributed(&stream, at) else {
                at += 1;
                continue;
            };
            if test && let Some(name) = function_at(&stream, at) {
                let mut named = modules.clone();
                named.push(unraw(&name));
                tests.push(Test {
                    path: path.to_owned(),
                    name: named.join("::"),
                    place: place(name.span()),
                    said: Some(Said::of_tokens(&stream[at..end], false)),
                });
            }
            at = end;
        }
    }
}
