// SPDX-License-Identifier: Apache-2.0

//! Q-230, the module contract's golden cases: every module of
//! atomos-modules has a directory of them, or is on the golden test's list
//! of the modules that write nothing of their own.
//!
//! A module's golden cases are the files `<id>/*.txt` under
//! `crates/atomos-modules/tests/golden/` -- each a name, not hidden, that
//! ends in `.txt`, directly in the module's directory -- which the golden
//! test writes with `ATOMOS_BLESS=1` and compares every build's plan with.
//! A module that writes nothing of its own is named instead in the test's
//! `WRITE_NOTHING`, an array whose each element is the module's id as a
//! string literal, or a tuple whose first is -- `("kernel", "why")` -- and
//! the test holds that true of every case it builds. Without the golden
//! test there are no golden cases at all: that is one finding.
//!
//! It ports the shell's `check_module_golden_cases`, which read the list
//! line by line from `const WRITE_NOTHING` at a line's start to `];`, and
//! took a line that began with the id in quotes and a comma for an
//! element. The tokens are read instead: an element is one, however it is
//! laid out; a reason that is another module's id in quotes is no element
//! of it, as a comment is not; and the list is found wherever the test
//! declares it. Which module the tree holds the levels' rule says
//! ([`super::levels`]), which finds a tree with none.

use std::collections::BTreeSet;

use super::{MODULES, modules};
use crate::flat::{Delimiter, Stream, Token};
use crate::syntax::{self, is_punct};
use crate::unsafety::streams;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-MODULES-2";

/// The golden test.
const GOLDEN_TEST: &str = "crates/atomos-modules/tests/golden.rs";

/// The golden cases' directory.
const CASES: &str = "crates/atomos-modules/tests/golden/";

/// The golden test's list of the modules that write nothing of their own.
const WRITE_NOTHING: &str = "WRITE_NOTHING";

/// What the rule reads: the modules, the golden test and its cases.
const PLACES: &[&str] = &[MODULES, GOLDEN_TEST, CASES];

/// A golden test that lists one module as writing nothing.
const LISTED: (&str, &str) = (
    GOLDEN_TEST,
    "const WRITE_NOTHING: &[(&str, &str)] = &[\n    (\n        \"kernel\",\n        \"it \
     installs packages\",\n    ),\n];\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every module of atomos-modules has golden cases, or is listed as writing nothing of its own",
    verifies: &["REQ-CI-42", "C-TEST-63"],
    // A property over the inventory of the tests (decision 0279): each
    // module has the golden test's cases, or the test's own word that it
    // needs none.
    class: Class::TestRegistry,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a module without golden cases, and not listed",
            files: &[
                LISTED,
                (
                    "crates/atomos-modules/src/time.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"time\");\n",
                ),
                ("crates/atomos-modules/tests/golden/timezone/a.txt", "x\n"),
                ("crates/atomos-modules/tests/golden/time/a.yaml", "x\n"),
                ("crates/atomos-modules/tests/golden/time/deep/a.txt", "x\n"),
                ("crates/atomos-modules/tests/golden/time/.a.txt", "x\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/src/time.rs",
                line: 1,
                says: "has no golden cases",
            }]),
        },
        Breaker {
            name: "the golden test gone",
            files: &[
                (
                    "crates/atomos-modules/src/time.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"time\");\n",
                ),
                ("crates/atomos-modules/tests/golden/time/a.txt", "x\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/tests/golden.rs",
                line: 0,
                says: "is gone, and with it every module's golden cases",
            }]),
        },
        Breaker {
            name: "a module named only in a reason or a comment of the list",
            files: &[
                (
                    GOLDEN_TEST,
                    "const WRITE_NOTHING: &[(&str, &str)] = &[\n    // (\"time\", \"why\"),\n    \
                     (\"kernel\", \"time\"),\n];\n",
                ),
                (
                    "crates/atomos-modules/src/time.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"time\");\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/src/time.rs",
                line: 1,
                says: "has no golden cases",
            }]),
        },
        Breaker {
            name: "a golden test that does not lex",
            files: &[
                (
                    GOLDEN_TEST,
                    "const WRITE_NOTHING: &[&str] = &[\"time\"; \"open\n",
                ),
                (
                    "crates/atomos-modules/src/time.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"time\");\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/tests/golden.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a module that does not lex",
            files: &[
                LISTED,
                (
                    "crates/atomos-modules/src/time.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"time\");\n",
                ),
                (
                    "crates/atomos-modules/src/broken.rs",
                    "pub const ID: &str = \"broken;\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/src/broken.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a module with cases, one listed by a tuple and one by its id",
        files: &[
            (
                GOLDEN_TEST,
                "#[test]\nfn f() {\n    const WRITE_NOTHING: &[&str] = &[\"kernel\", \"bus\"];\n}\n",
            ),
            (
                "crates/atomos-modules/src/time.rs",
                "pub const ID: ModuleId = ModuleId::new(\"time\");\n",
            ),
            (
                "crates/atomos-modules/src/kernel/mod.rs",
                "pub const ID: ModuleId = ModuleId::new(\"kernel\");\n",
            ),
            (
                "crates/atomos-modules/src/bus.rs",
                "pub const ID: ModuleId = ModuleId::new(\"bus\");\n",
            ),
            ("crates/atomos-modules/src/helper.rs", "pub fn f() {}\n"),
            ("crates/atomos-modules/tests/golden/time/a.txt", "x\n"),
        ],
        links: &[],
    }]),
};

/// Every module without golden cases that the golden test does not list,
/// and every file the rule cannot read.
fn check(tree: &Tree) -> Vec<Finding> {
    let Some(bytes) = tree.file(GOLDEN_TEST) else {
        return vec![Finding {
            path: GOLDEN_TEST.to_owned(),
            line: 0,
            column: 0,
            rule: ID,
            message:
                "is gone, and with it every module's golden cases (Q-230): restore the golden \
                      test"
                    .to_owned(),
        }];
    };
    // A golden test the rule cannot read lists what it cannot tell: that
    // is the one finding, not every module it may list.
    let listed = match syntax::lexed(GOLDEN_TEST, bytes, ID) {
        Ok((_, tokens)) => write_nothing(tokens.stream()),
        Err(unread) => return vec![unread],
    };
    let (modules, unread) = modules(tree, ID);
    if !unread.is_empty() {
        return unread;
    }
    let mut findings = Vec::new();
    let cased: BTreeSet<&str> = tree
        .under(&[CASES])
        .filter_map(|(path, _)| path.strip_prefix(CASES)?.split_once('/'))
        .filter(|(_, name)| {
            !name.contains('/') && !name.starts_with('.') && syntax::has_extension(name, "txt")
        })
        .map(|(id, _)| id)
        .collect();
    for module in modules {
        if cased.contains(module.id.as_str()) || listed.contains(&module.id) {
            continue;
        }
        let (line, column) = module.place;
        findings.push(Finding {
            path: module.path,
            line,
            column,
            rule: ID,
            message: format!(
                "module \"{id}\" has no golden cases in {CASES}{id}/ and is not on {GOLDEN_TEST}'s \
                 {WRITE_NOTHING}: write a case in the golden test with ATOMOS_BLESS=1, read before \
                 it is committed, or list the module there with why it writes nothing of its own",
                id = module.id
            ),
        });
    }
    findings
}

/// The ids the golden test's `WRITE_NOTHING` lists: the first declaration
/// found, the file's own items before those of any block; none where it
/// declares none.
fn write_nothing(tokens: Stream<'_>) -> BTreeSet<String> {
    streams(tokens)
        .iter()
        .find_map(|stream| {
            let at = stream.windows(2).position(|pair| {
                matches!(&pair[0], Token::Ident(word) if word == "const")
                    && matches!(&pair[1], Token::Ident(word) if word == WRITE_NOTHING)
            })?;
            // The value: the first `[..]` group after the `=`, before the
            // `;`.
            let value = stream[at..]
                .iter()
                .skip_while(|token| !is_punct(Some(token), '='))
                .take_while(|token| !is_punct(Some(token), ';'))
                .find_map(|token| match token {
                    Token::Group(group) if group.delimiter() == Delimiter::Bracket => {
                        Some(group.stream())
                    }
                    _ => None,
                })?;
            Some(elements(value))
        })
        .unwrap_or_default()
}

/// The ids the elements of an array's `value` are: each a string literal,
/// or a tuple whose first is one.
fn elements(value: Stream<'_>) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let mut first = true;
    for token in value {
        if is_punct(Some(&token), ',') {
            first = true;
            continue;
        }
        if first {
            let id = match &token {
                Token::Group(tuple) if tuple.delimiter() == Delimiter::Parenthesis => tuple
                    .stream()
                    .into_iter()
                    .next()
                    .as_ref()
                    .and_then(syntax::string_value),
                literal => syntax::string_value(literal),
            };
            ids.extend(id);
        }
        first = false;
    }
    ids
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{RULE, check, elements, write_nothing};
    use crate::Tree;

    /// The tokens of `source`, read flat.
    fn tokens(source: &str) -> crate::flat::Tokens {
        crate::flat::Tokens::lexed(source)
    }

    /// The ids `source`, a golden test, lists.
    fn listed(source: &str) -> Vec<String> {
        write_nothing(tokens(source).stream()).into_iter().collect()
    }

    /// Verifies: REQ-CI-42. Technique: partition (a tuple's first, a bare
    /// string, a reason, a comment, a byte string, a list that is no array,
    /// a test without the list). Oracle: specification -- the golden
    /// test's `WRITE_NOTHING`, whose each element's first string is a
    /// module's id.
    #[test]
    fn the_list_s_elements_are_its_tuples_firsts_and_its_strings() {
        assert_eq!(
            listed(
                "const WRITE_NOTHING: &[(&str, &str)] = &[\n    (\"kernel\", \"bus\"),\n    \
                 // (\"time\", \"why\"),\n    (\n        \"apt\",\n        \"why\",\n    ),\n];"
            ),
            ["apt", "kernel"]
        );
        assert_eq!(
            listed(
                "pub(crate) const WRITE_NOTHING: [&str; 2] = [\"bus\", b\"x\", concat!(\"x\"), r\"nss\"];"
            ),
            ["bus", "nss"]
        );
        assert_eq!(listed("const WRITE_NOTHING: Ids = ids();"), [] as [&str; 0]);
        assert_eq!(listed("const WRITE_NOTHING: Ids;"), [] as [&str; 0]);
        assert_eq!(
            listed("const OTHER: &[&str] = &[\"bus\"];"),
            [] as [&str; 0]
        );
        assert_eq!(
            listed(
                "const WRITE_NOTHING: &[&str] = &[\"bus\"];\nconst WRITE_NOTHING: &[&str] = &[\"nss\"];"
            ),
            ["bus"]
        );
        let read = tokens("(), , \"x\"");
        assert_eq!(
            elements(read.stream()).into_iter().collect::<Vec<_>>(),
            ["x"]
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (each of the rule's
    /// findings). Oracle: specification -- Q-230 and the shell's messages.
    #[test]
    fn each_breaker_is_found_at_the_module_s_id_or_the_golden_test() {
        let said: Vec<Vec<String>> = RULE
            .breakers
            .all()
            .iter()
            .map(|breaker| {
                check(&breaker.tree())
                    .iter()
                    .map(ToString::to_string)
                    .collect()
            })
            .collect();
        let uncased = "crates/atomos-modules/src/time.rs:1:11: module \"time\" has no golden cases \
                       in crates/atomos-modules/tests/golden/time/ and is not on \
                       crates/atomos-modules/tests/golden.rs's WRITE_NOTHING: write a case in the \
                       golden test with ATOMOS_BLESS=1, read before it is committed, or list the \
                       module there with why it writes nothing of its own (C-MODULES-2)";
        assert_eq!(said[0], [uncased]);
        assert_eq!(
            said[1],
            [
                "crates/atomos-modules/tests/golden.rs:0:0: is gone, and with it every module's \
              golden cases (Q-230): restore the golden test (C-MODULES-2)"
            ]
        );
        assert_eq!(said[2], [uncased]);
        // A golden test it cannot read is the one finding: what it lists
        // is not known.
        assert_eq!(said[3].len(), 1, "{:?}", said[3]);
        assert!(
            said[3][0].starts_with(
                "crates/atomos-modules/tests/golden.rs:0:0: is no Rust the rule can read"
            ),
            "{:?}",
            said[3]
        );
        // A module it cannot read is the one finding, as above.
        assert_eq!(said[4].len(), 1, "{:?}", said[4]);
        assert!(
            said[4][0].starts_with(
                "crates/atomos-modules/src/broken.rs:0:0: is no Rust the rule can read"
            ),
            "{:?}",
            said[4]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: metamorphic. Oracle: invariant
        /// -- a module's finding goes when either its case or its row comes,
        /// and the others' findings stay.
        #[test]
        fn a_case_or_a_row_takes_one_module_s_finding_alone(
            ids in proptest::collection::btree_set("[a-z]{1,8}", 1..6),
            pick in 0usize..6,
            by_row in any::<bool>(),
        ) {
            let mut tree = Tree::new();
            for id in &ids {
                tree.insert(
                    format!("crates/atomos-modules/src/{id}.rs"),
                    format!("pub const ID: ModuleId = ModuleId::new(\"{id}\");\n"),
                );
            }
            tree.insert(super::GOLDEN_TEST, "const WRITE_NOTHING: &[&str] = &[];\n");
            let before = check(&tree);
            prop_assert_eq!(before.len(), ids.len());
            let chosen = ids.iter().nth(pick % ids.len()).expect("one of them");
            if by_row {
                tree.insert(
                    super::GOLDEN_TEST,
                    format!("const WRITE_NOTHING: &[&str] = &[\"{chosen}\"];\n"),
                );
            } else {
                tree.insert(format!("crates/atomos-modules/tests/golden/{chosen}/a.txt"), "x");
            }
            let expected: Vec<_> = before
                .into_iter()
                .filter(|finding| finding.path != format!("crates/atomos-modules/src/{chosen}.rs"))
                .collect();
            prop_assert_eq!(check(&tree), expected);
        }
    }
}
