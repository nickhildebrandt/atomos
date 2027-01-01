// SPDX-License-Identifier: Apache-2.0

//! §5d rule 30, of test bodies: a test's body is written once in the
//! workspace. Two tests whose bodies are one -- each read as the
//! compiler's lexer reads it, its comments and its documentation gone and
//! its whitespace with them, and longer than [`LONGEST_UNREAD`]
//! characters so read -- are one helper written twice, in two crates or in one: where
//! the code under test is one function, its one test goes with it; else
//! what the two share is one helper, of the crate's `tests/common/` or the
//! test kits, and each test keeps what is its own.
//!
//! A test is every function under a test's attribute in a Rust file of
//! the crates -- `#[test]`, `#[tokio::test]`, one within a `proptest!`
//! block -- and its body is what follows its name: its parameters, which
//! a property test draws its cases by, its result and the block. A block
//! of [`LONGEST_UNREAD`] characters or fewer is not read: the one call a kit's check is
//! made by, `assert_eq!(catalogues().uncanonical(), Vec::<String>::new())`,
//! is each crate's own and says only which check it runs. A literal is
//! read as it is written, so that two tests of one shape and other inputs
//! are two.
//!
//! The first of two tests is the one whose file comes first by its path,
//! and then by its place; each later one is a finding at its name, naming
//! the first. An exception is a row of `ci/test-bodies.tsv` -- the first
//! test's file and name, the second's, the debt's last day and the
//! roadmap row whose work ends the pair, and why -- and a row whose two
//! tests no longer share their body is found too, so that the list only
//! shrinks.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use super::{named_at, sources};
use crate::flat::{Delimiter, Token};
use crate::listed::Listed;
use crate::syntax::{is_test_function_attribute, place, unraw};
use crate::test_code::CRATES;
use crate::unsafety::{attribute, streams};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-TESTCODE-19";

/// The list of the exceptions, from the root.
const LIST: &str = "ci/test-bodies.tsv";

/// A row of the list, as its header writes it.
const FORM: &str = "the first test's file, a tab, its name, a tab, the second test's file, a \
                    tab, its name, a tab, the debt's until: and row:, then why the two bodies \
                    are one still";

/// The most characters a test's block has, read without its comments and
/// its whitespace, and is not read: a block so short is the one call of a
/// shared check (the study obsoletesweep's measure, strand T).
const LONGEST_UNREAD: usize = 120;

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a test's body is written once in the workspace: a body two tests share is one helper",
    verifies: &["REQ-CI-42"],
    // Positive (decision 0279): each test's body is one of its own,
    // matched against the list of the exceptions both ways.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[CRATES, LIST],
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a test copied into another crate, its whitespace changed",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    concat!(
                        "#[cfg(test)]\nmod tests {\n    #[test]\n    fn the_sum_is_six() ",
                        "{\n    let total: u64 = [1u64, 2, 3].iter().sum();\n    ",
                        "assert_eq!(total, 6, \"the sum of the three small numbers.\");\n    ",
                        "assert!(total > 5 && total < 7);\n}\n}\n"
                    ),
                ),
                (
                    "crates/atomos-b/tests/sums.rs",
                    concat!(
                        "#[tokio::test]\nasync\tfn three_add_up_to_six() { let total: u64 = ",
                        "[1u64, 2, 3].iter().sum(); assert_eq!(total, 6, ",
                        "\"the sum of the three small numbers.\"); assert!(total > 5 && total < 7); }\n"
                    ),
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-b/tests/sums.rs",
                line: 2,
                says: "three_add_up_to_six's body is the_sum_is_six's, at crates/atomos-a/src/lib.rs:4, written twice: where the code under test is one function, its one test goes",
            }]),
        },
        Breaker {
            name: "a copy with only a comment changed, three times, in a proptest block",
            files: &[(
                "crates/atomos-a/tests/laws.rs",
                concat!(
                    "proptest! {\n    #[test]\n    fn three_add_to_six_by_law(x in 0u8..) ",
                    "{\n    let total: u64 = [1u64, 2, 3].iter().sum();\n    ",
                    "assert_eq!(total, 6, \"the sum of the three small numbers.\");\n    ",
                    "assert!(total > 5 && total < 7);\n}\n\n    #[test]\n    ",
                    "fn the_law_copied_with_a_comment(x in 0u8..) ",
                    "{\n    let total: u64 = [1u64, 2, 3].iter().sum(); // the three\n    ",
                    "/// Said.\n    assert_eq!(total, 6, \"the sum of the three small numbers.\");\n    ",
                    "assert!(total > 5 && total < 7);\n}\n\n    #[test]\n    ",
                    "#[ignore = \"measurement\"]\n    fn the_law_copied_and_ignored(x in 0u8..) ",
                    "{\n    let total: u64 = [1u64, 2, 3].iter().sum(); /* the three */\n    ",
                    "assert_eq!(total, 6, \"the sum of the three small numbers.\");\n    ",
                    "assert!(total > 5 && total < 7);\n}\n}\n"
                ),
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/tests/laws.rs",
                    line: 10,
                    says: "the_law_copied_with_a_comment's body is three_add_to_six_by_law's, at crates/atomos-a/tests/laws.rs:3, written twice: where the code under test is one",
                },
                Expected {
                    path: "crates/atomos-a/tests/laws.rs",
                    line: 19,
                    says: "the_law_copied_and_ignored's body is three_add_to_six_by_law's, at crates/atomos-a/tests/laws.rs:3, written twice: where the code under test is one function,",
                },
            ]),
        },
        Breaker {
            name: "a row whose two tests no longer share their body, and a row without its reason",
            files: &[
                (
                    LIST,
                    "crates/atomos-a/src/lib.rs\tone_test_here\tcrates/atomos-b/src/lib.rs\t\
                     one_test_there\twhy\ncrates/atomos-a/src/lib.rs\tone_test_here\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "#[test]\nfn one_test_here() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/test-bodies.tsv",
                    line: 2,
                    says: "lists crates/atomos-a/src/lib.rs without all of its columns: write the first test's file, a tab, its name, a tab, the second test's file, a tab, its name, a",
                },
                Expected {
                    path: "ci/test-bodies.tsv",
                    line: 2,
                    says: "lists crates/atomos-a/src/lib.rs one_test_here, which names no two tests: take the row out, the list only shrinks",
                },
                Expected {
                    path: "ci/test-bodies.tsv",
                    line: 1,
                    says: "lists one_test_here of crates/atomos-a/src/lib.rs and one_test_there of crates/atomos-b/src/lib.rs, whose bodies are no longer one: take the row out, the list",
                },
            ]),
        },
        Breaker {
            name: "a file the lexer refuses",
            files: &[("crates/atomos-a/tests/a.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/a.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 10: cannot parse string into token stream; the compiler refuses it too)",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a near copy that differs in a literal, a short body twice, a listed pair, a helper \
               twice, a test in a string and attributes of tests on no test's block",
        files: &[
            (
                LIST,
                "# The exceptions.\ncrates/atomos-a/src/lib.rs\tthe_sum_is_six\t\
                 crates/atomos-c/tests/c.rs\tthe_sum_is_six_too\twhy\n",
            ),
            (
                "crates/atomos-a/src/lib.rs",
                concat!(
                    "#[test]\nfn the_sum_is_six() ",
                    "{\n    let total: u64 = [1u64, 2, 3].iter().sum();\n    ",
                    "assert_eq!(total, 6, \"the sum of the three small numbers.\");\n    ",
                    "assert!(total > 5 && total < 7);\n}\n",
                    "#[test]\nfn a_short_check_holds() { assert_eq!(check(), []); }\n",
                    "fn helper() ",
                    "{\n    let total: u64 = [1u64, 2, 3].iter().sum();\n    ",
                    "assert_eq!(total, 6, \"the sum of the three small numbers.\");\n    ",
                    "assert!(total > 5 && total < 7);\n}\n",
                    "const S: &str = \"#[test] fn the_sum_is_six() {}\";\n"
                ),
            ),
            (
                "crates/atomos-b/tests/b.rs",
                concat!(
                    "#![allow(dead_code)]\n#[test]\nfn the_sum_is_six_in_another_tongue() ",
                    "{\n    let total: u64 = [1u64, 2, 3].iter().sum();\n    ",
                    "assert_eq!(total, 6, \"die Summe der drei\");\n    ",
                    "assert!(total > 5 && total < 7);\n}\n",
                    "#[test]\nfn a_short_check_holds_here_too() { assert_eq!(check(), []); }\n",
                    "#[test]\nfn declared_without_a_block();\n#[test]\nconst NO_TEST: u8 = 0;\n",
                    "fn helper() ",
                    "{\n    let total: u64 = [1u64, 2, 3].iter().sum();\n    ",
                    "assert_eq!(total, 6, \"the sum of the three small numbers.\");\n    ",
                    "assert!(total > 5 && total < 7);\n}\n"
                ),
            ),
            (
                "crates/atomos-c/tests/c.rs",
                concat!(
                    "#[test]\nfn the_sum_is_six_too() ",
                    "{\n    let total: u64 = [1u64, 2, 3].iter().sum();\n    ",
                    "assert_eq!(total, 6, \"the sum of the three small numbers.\");\n    ",
                    "assert!(total > 5 && total < 7);\n}\n"
                ),
            ),
        ],
        links: &[],
    }]),
};

/// A test: its file, its name and where the name stands.
#[derive(Debug)]
struct Test<'a> {
    /// The file.
    path: &'a str,
    /// The name.
    name: String,
    /// The name's line and column, from one.
    at: (usize, usize),
}

/// The words of `stream` as the rule compares them -- each token as it is
/// written, a group by its delimiters around its own, and an attribute of
/// documentation left out -- and how many characters they are.
fn words(stream: &[Token<'_>], into: &mut Vec<String>) -> usize {
    let mut length = 0;
    let mut at = 0;
    while at < stream.len() {
        if let Some(skipped) = documentation(stream, at) {
            at += skipped;
            continue;
        }
        let word = match &stream[at] {
            Token::Group(group) => {
                let (open, close) = match group.delimiter() {
                    Delimiter::Parenthesis => ("(", ")"),
                    Delimiter::Brace => ("{", "}"),
                    Delimiter::Bracket => ("[", "]"),
                    Delimiter::None => ("", ""),
                };
                into.push(open.to_owned());
                let inner: Vec<Token<'_>> = group.stream().into_iter().collect();
                length += open.chars().count() + words(&inner, into);
                close.to_owned()
            }
            other => other.to_string(),
        };
        length += word.chars().count();
        into.push(word);
        at += 1;
    }
    length
}

/// How many tokens the attribute of documentation at `at` of `stream`
/// takes, where one starts there: `#[doc ...]` or `#![doc ...]`, which
/// the lexer makes of a documentation comment.
fn documentation(stream: &[Token<'_>], at: usize) -> Option<usize> {
    let (inner, body) = attribute(stream, at)?;
    // `#`, then `!` where the attribute is an inner one, then its brackets.
    let tokens = if inner { 3 } else { 2 };
    matches!(body.first(), Some(Token::Ident(word)) if word == "doc").then_some(tokens)
}

/// Every test of `stream` whose block is longer than [`LONGEST_UNREAD`]
/// characters, each with its body's words: what follows its name to the
/// end of its block.
fn tests_of<'a>(path: &'a str, stream: &[Token<'_>]) -> Vec<(Test<'a>, Vec<String>)> {
    let mut found = Vec::new();
    for at in 0..stream.len() {
        let Some((false, attribute)) = attribute(stream, at) else {
            continue;
        };
        if !is_test_function_attribute(&attribute) {
            continue;
        }
        let Some((named, name)) = named_at(stream, at + 2) else {
            continue;
        };
        let is_block = |token: &Token<'_>| matches!(token, Token::Group(group) if group.delimiter() == Delimiter::Brace);
        // The block, or a declaration's end, which has none.
        let Some(end) = stream[named..]
            .iter()
            .position(|token| {
                is_block(token) || matches!(token, Token::Punct(punct) if punct.as_char() == ';')
            })
            .map(|end| named + end)
            .filter(|end| is_block(&stream[*end]))
        else {
            continue;
        };
        let mut body = Vec::new();
        words(&stream[named + 1..end], &mut body);
        // The block's length is its words' but its braces.
        if words(&stream[end..=end], &mut body) - 2 <= LONGEST_UNREAD {
            continue;
        }
        found.push((
            Test {
                path,
                name: unraw(&name),
                at: place(name.span()),
            },
            body,
        ));
    }
    found
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let (listed, mut findings) = Listed::read(tree, LIST, 4, ID, FORM);
    let (files, unreadable) = sources(tree, ID, |_| true);
    findings.extend(unreadable);
    // Each body, the first test whose body it is and the later ones, in
    // the order of their files and their places.
    let mut bodies: BTreeMap<Vec<String>, (Test<'_>, Vec<Test<'_>>)> = BTreeMap::new();
    for (path, tokens) in files {
        let mut tests: Vec<(Test<'_>, Vec<String>)> = streams(tokens.stream())
            .iter()
            .flat_map(|stream| tests_of(path, stream))
            .collect();
        tests.sort_by_key(|(test, _)| test.at);
        for (test, body) in tests {
            match bodies.entry(body) {
                Entry::Vacant(vacant) => {
                    vacant.insert((test, Vec::new()));
                }
                Entry::Occupied(mut occupied) => occupied.get_mut().1.push(test),
            }
        }
    }
    let mut excepted: Vec<Vec<String>> = Vec::new();
    for (first, later) in bodies.values() {
        for test in later {
            let key = vec![
                first.path.to_owned(),
                first.name.clone(),
                test.path.to_owned(),
                test.name.clone(),
            ];
            if listed.admits(&key.iter().map(String::as_str).collect::<Vec<_>>()) {
                excepted.push(key);
                continue;
            }
            findings.push(Finding {
                path: test.path.to_owned(),
                line: test.at.0,
                column: test.at.1,
                rule: ID,
                message: format!(
                    "{}'s body is {}'s, at {}:{}, written twice: where the code under test is \
                     one function, its one test goes with it; else what the two share is one \
                     helper, and each test keeps what is its own",
                    test.name, first.name, first.path, first.at.0
                ),
            });
        }
    }
    findings.extend(listed.unused(tree, &excepted, ID, |key| match key {
        [first, first_name, second, second_name] => format!(
            "lists {first_name} of {first} and {second_name} of {second}, whose bodies are no \
             longer one"
        ),
        // A row short of its columns, found already, names what it has.
        _ => format!("lists {}, which names no two tests", key.join(" ")),
    }));
    findings
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{LONGEST_UNREAD, RULE, check, words};
    use crate::Tree;
    use crate::syntax::lexed;

    /// A test's block of a hundred and twenty-one characters, read so.
    const BODY: &str = "{\n    let total: u64 = [1u64, 2, 3].iter().sum();\n    \
                        assert_eq!(total, 6, \"the sum of the three small numbers.\");\n    \
                        assert!(total > 5 && total < 7);\n}\n";

    /// Each finding of `tree`, as it is said, in order.
    fn found(tree: &Tree) -> Vec<String> {
        let mut said: Vec<String> = check(tree).iter().map(ToString::to_string).collect();
        said.sort();
        said
    }

    /// The finding of `second`, at `at`, whose body is `first`'s at
    /// `place`.
    fn twice(at: &str, second: &str, first: &str, place: &str) -> String {
        format!(
            "{at}: {second}'s body is {first}'s, at {place}, written twice: where the code under \
             test is one function, its one test goes with it; else what the two share is one \
             helper, and each test keeps what is its own (C-TESTCODE-19)"
        )
    }

    /// The test `name` whose block is `block`.
    fn a_test(name: &str, block: &str) -> String {
        format!("#[test]\nfn {name}() {block}")
    }

    /// The words of `source` and how many characters they are.
    fn read(source: &str) -> (Vec<String>, usize) {
        let (_, tokens) = lexed("a.rs", source.as_bytes(), "\u{a7}0").expect("Rust");
        let file: Vec<_> = tokens.stream().into_iter().collect();
        let mut said = Vec::new();
        let length = words(&file, &mut said);
        (said, length)
    }

    /// Verifies: REQ-CI-42. Technique: partition (a copy in another crate
    /// under another attribute; three copies in one file, one with a line
    /// comment, a block comment, a documentation comment, an `ignore`; a
    /// stale row and a row without its reason; an unreadable file).
    /// Oracle: specification -- §5d rule 30, a body two tests share is one
    /// helper written twice.
    #[test]
    fn each_breaker_is_found_at_the_later_test_naming_the_first() {
        let found: Vec<Vec<String>> = RULE
            .breakers
            .all()
            .iter()
            .map(|case| found(&case.tree()))
            .collect();
        assert_eq!(
            found,
            [
                vec![twice(
                    "crates/atomos-b/tests/sums.rs:2:10",
                    "three_add_up_to_six",
                    "the_sum_is_six",
                    "crates/atomos-a/src/lib.rs:4"
                )],
                vec![
                    twice(
                        "crates/atomos-a/tests/laws.rs:10:8",
                        "the_law_copied_with_a_comment",
                        "three_add_to_six_by_law",
                        "crates/atomos-a/tests/laws.rs:3"
                    ),
                    twice(
                        "crates/atomos-a/tests/laws.rs:19:8",
                        "the_law_copied_and_ignored",
                        "three_add_to_six_by_law",
                        "crates/atomos-a/tests/laws.rs:3"
                    ),
                ],
                vec![
                    "ci/test-bodies.tsv:1:0: lists one_test_here of crates/atomos-a/src/lib.rs \
                     and one_test_there of crates/atomos-b/src/lib.rs, whose bodies are no \
                     longer one: take the row out, the list only shrinks (C-TESTCODE-19)"
                        .to_owned(),
                    "ci/test-bodies.tsv:2:0: lists crates/atomos-a/src/lib.rs one_test_here, \
                     which names no two tests: take the row out, the list only shrinks \
                     (C-TESTCODE-19)"
                        .to_owned(),
                    "ci/test-bodies.tsv:2:0: lists crates/atomos-a/src/lib.rs without all of \
                     its columns: write the first test's file, a tab, its name, a tab, the \
                     second test's file, a tab, its name, a tab, the debt's until: and row:, \
                     then why the two bodies are one still (C-TESTCODE-19)"
                        .to_owned(),
                ],
                vec![
                    "crates/atomos-a/tests/a.rs:0:0: is no Rust the rule can read (line 1, \
                     column 10: cannot parse string into token stream; the compiler refuses it \
                     too) (C-TESTCODE-19)"
                        .to_owned()
                ],
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: boundary value (a block of one
    /// character more than [`LONGEST_UNREAD`] and one of as many). Oracle:
    /// specification -- the rule's measure, characters without comments
    /// and whitespace.
    #[test]
    fn a_block_is_read_once_it_is_longer_than_the_longest_unread() {
        let (_, length) = read(BODY);
        assert_eq!(length - 2, LONGEST_UNREAD + 1);
        let mut tree = Tree::new();
        tree.insert("crates/atomos-a/tests/a.rs", a_test("one_body_here", BODY));
        tree.insert("crates/atomos-a/tests/b.rs", a_test("one_body_there", BODY));
        assert_eq!(found(&tree).len(), 1, "{:?}", found(&tree));
        let shorter = BODY.replacen("three", "thre", 1);
        tree.insert(
            "crates/atomos-a/tests/a.rs",
            a_test("one_body_here", &shorter),
        );
        tree.insert(
            "crates/atomos-a/tests/b.rs",
            a_test("one_body_there", &shorter),
        );
        assert_eq!(found(&tree), Vec::<String>::new());
    }

    /// Verifies: REQ-CI-42. Technique: partition (each delimiter, a
    /// documentation attribute outer and inner, a literal as written, a
    /// group the lexer makes of none). Oracle: specification -- the
    /// lexer's tokens, without comments or whitespace.
    #[test]
    fn the_words_are_the_tokens_as_written_without_documentation() {
        let (said, length) = read("{ f(a[0], r\"x\") } /// Said.\n #![doc = \"inner\"] x");
        assert_eq!(
            said,
            [
                "{", "f", "(", "a", "[", "0", "]", ",", "r\"x\"", ")", "}", "x"
            ]
        );
        assert_eq!(
            length,
            said.iter().map(|word| word.chars().count()).sum::<usize>()
        );
        let (_, wide) = read("\"\u{d6}\"");
        assert_eq!(wide, 3, "a character, not its bytes");
        let group: proc_macro2::TokenStream = [proc_macro2::TokenTree::Group(
            proc_macro2::Group::new(proc_macro2::Delimiter::None, "a b".parse().expect("Rust")),
        )]
        .into_iter()
        .collect();
        let read = crate::flat::Tokens::of("a b", group).expect("counts");
        let tokens: Vec<_> = read.stream().into_iter().collect();
        let mut said = Vec::new();
        assert_eq!(words(&tokens, &mut said), 2);
        assert_eq!(said, ["", "a", "b", ""]);
    }

    /// Verifies: REQ-CI-42. Technique: state transition (a listed pair
    /// written twice; then one of them changed). Oracle: specification --
    /// the list only shrinks.
    #[test]
    fn a_listed_pair_passes_while_its_bodies_are_one_and_is_found_after() {
        let mut tree = RULE.breakers.all()[0].tree();
        tree.insert(
            "ci/test-bodies.tsv",
            "crates/atomos-a/src/lib.rs\tthe_sum_is_six\tcrates/atomos-b/tests/sums.rs\t\
             three_add_up_to_six\twhy\n",
        );
        assert_eq!(found(&tree), Vec::<String>::new());
        tree.insert(
            "crates/atomos-b/tests/sums.rs",
            format!(
                "#[test]\nfn three_add_up_to_six() {}",
                BODY.replacen("total, 6", "total, 7", 1)
            ),
        );
        assert_eq!(
            found(&tree),
            [
                "ci/test-bodies.tsv:1:0: lists the_sum_is_six of crates/atomos-a/src/lib.rs and \
                 three_add_up_to_six of crates/atomos-b/tests/sums.rs, whose bodies are no longer \
                 one: take the row out, the list only shrinks (C-TESTCODE-19)"
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: property. Oracle: invariant --
        /// any text in a file of the crates is read without a panic, and
        /// every finding is of the crates.
        #[test]
        fn any_text_is_read_without_a_panic(text in ".{0,300}") {
            let mut tree = Tree::new();
            tree.insert("crates/atomos-a/tests/a.rs", text.as_bytes());
            tree.insert("crates/atomos-b/src/lib.rs", text.as_bytes());
            for finding in check(&tree) {
                prop_assert!(finding.path.starts_with("crates/atomos-"), "{}", finding);
            }
        }

        /// Verifies: REQ-CI-42. Technique: metamorphic. Oracle: invariant
        /// -- a test's body, copied with its whitespace and its comments
        /// changed, is found as the first's; with one literal changed, it
        /// is not.
        #[test]
        fn a_copy_is_found_whatever_its_spacing_and_a_changed_literal_is_not(
            spaces in proptest::collection::vec(prop_oneof![
                Just(" "), Just("\n"), Just("\t"), Just(" /* x */ "), Just(" // x\n")
            ], 1..8),
            digit in 0u8..9,
        ) {
            let mut spaced = BODY.to_owned();
            for space in &spaces {
                spaced = spaced.replacen("\n    ", space, 1);
            }
            let mut tree = Tree::new();
            tree.insert("crates/atomos-a/tests/a.rs", a_test("one_body_here", BODY));
            tree.insert("crates/atomos-b/tests/b.rs", a_test("one_body_there", &spaced));
            prop_assert_eq!(found(&tree).len(), 1);
            let changed = BODY.replacen("1u64", &format!("1{digit}u64"), 1);
            tree.insert("crates/atomos-b/tests/b.rs", a_test("one_body_there", &changed));
            prop_assert_eq!(found(&tree), Vec::<String>::new());
        }
    }
}
