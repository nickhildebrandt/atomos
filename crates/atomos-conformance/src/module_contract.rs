// SPDX-License-Identifier: Apache-2.0

//! Q-230, the module contract: every module has a row naming the tests
//! that are its oracle, its virtual-machine scenario and its fault
//! injections -- or why it has none, or that it has none yet. The rows are
//! a test of `atomos-modules`, `tests/contract.rs`, which holds them
//! against the registry and the tests that are there; this rule holds that
//! the test is there wherever the modules are, so that the contract cannot
//! leave with a move of the file. A row's tests of another crate are held
//! by that crate's own half, `tests/module_contract.rs`, since no crate
//! reads another's tests (CONTRIBUTING.md 5d rule 7): the crates that hold
//! one are those `atomos_testkit::module_contract::ELSEWHERE` lists, read
//! from the index, and the rule holds each one's half there too, so that
//! neither the list nor a half leaves unnoticed.

use std::collections::BTreeSet;

use syn::{Expr, Item, Lit};

use crate::domains::in_crate;
use crate::{Case, Class, Finding, Reach, Rule, Set, Tree, syntax};

/// The rule's id (decision 0279).
const ID: &str = "C-MODULES-1";

/// The contract's test.
const CONTRACT: &str = "crates/atomos-modules/tests/contract.rs";

/// The file that lists the crates whose tests a row names, each with its
/// names: `ELSEWHERE`.
const LISTED: &str = "crates/atomos-testkit/src/module_contract.rs";

/// The list's name in [`LISTED`].
const LIST: &str = "ELSEWHERE";

/// The half of the contract, from its crate's directory.
const HALF: &str = "tests/module_contract.rs";

/// The crates of `tree` that hold their half of the contract, by their
/// folder -- their package's name -- wherever the crate lies
/// ([`in_crate`]).
fn halves(tree: &Tree) -> BTreeSet<&str> {
    tree.under(&["crates/"])
        .filter_map(|(path, _)| in_crate(path))
        .filter(|krate| krate.within == HALF)
        .map(|krate| krate.folder)
        .collect()
}

/// A finding of the rule at `path`, saying `message`.
fn found(path: &str, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    }
}

/// The crates `ELSEWHERE` lists, in its order: the first of each pair --
/// or why the list cannot be read so.
fn listed(tree: &Tree) -> Result<Vec<String>, Finding> {
    let Some(bytes) = tree.file(LISTED) else {
        return Err(found(
            LISTED,
            format!(
                "is not in the index, and with it `{LIST}`, the crates that hold a half of the \
               module contract"
            ),
        ));
    };
    let source = syntax::read(LISTED, bytes, ID)?;
    let unread = || {
        found(
            LISTED,
            format!(
                "holds no `{LIST}` the rule reads: a constant of a reference to an array of \
               pairs, each a crate's name as a string first"
            ),
        )
    };
    let Some(Expr::Reference(reference)) = source.items.iter().find_map(|item| match item {
        Item::Const(constant) if constant.ident == LIST => Some(constant.expr.as_ref()),
        _ => None,
    }) else {
        return Err(unread());
    };
    let Expr::Array(pairs) = reference.expr.as_ref() else {
        return Err(unread());
    };
    pairs
        .elems
        .iter()
        .map(|pair| match pair {
            Expr::Tuple(pair) => match pair.elems.first() {
                Some(Expr::Lit(literal)) => match &literal.lit {
                    Lit::Str(name) => Ok(name.value()),
                    _ => Err(unread()),
                },
                _ => Err(unread()),
            },
            _ => Err(unread()),
        })
        .collect()
}

/// The contract's test, and the half of each crate the list names, where
/// the modules' crate is.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    if tree.file(CONTRACT).is_none() {
        findings.push(found(
            CONTRACT,
            "is not in the index, and with it every module's row of the contract: each \
           module's oracle, scenario and fault injections are named there"
                .to_owned(),
        ));
    }
    match listed(tree) {
        Ok(names) => {
            let halves = halves(tree);
            findings.extend(
                names
                    .iter()
                    .filter(|name| !halves.contains(name.as_str()))
                    .map(|name| {
                        found(
                            LISTED,
                            format!(
                                "`{LIST}` lists {name}, whose half of the module contract, \
                               `{HALF}` in its crate, is not in the index: the tests a row \
                               names there, which no other crate reads"
                            ),
                        )
                    }),
            );
        }
        Err(unread) => findings.push(unread),
    }
    findings
}

/// A list of two crates, as [`LISTED`] holds it.
const TWO: &str = "pub const ELSEWHERE: &[(&str, &[&str])] = &[\n    (\"atomos-cli\", \
                 &[\"a_test\"]),\n    (\"atomos-settings\", &[\"another\"]),\n];\n";

/// The list of [`TWO`] and a third crate.
const THREE: &str = "pub const ELSEWHERE: &[(&str, &[&str])] = &[\n    (\"atomos-cli\", \
                   &[\"a_test\"]),\n    (\"atomos-settings\", &[\"another\"]),\n    \
                   (\"atomos-shell\", &[\"a_third\"]),\n];\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "Q-230 contract",
    holds: "the module contract's test, every module's row, and its halves in the crates whose \
          tests the rows name, as the testkit's list names them, are where the modules are",
    // Positive (decision 0279): the registry's test of the contract is
    // there; its rows are its own assertions.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    // Every crate's directory: a half is wherever the list says.
    places: &["crates/"],
    check,
    breakers: &[
        Case {
            name: "the modules without their contract",
            files: &[
                ("crates/atomos-modules/src/lib.rs", "//! The modules.\n"),
                (LISTED, TWO),
                (
                    "crates/atomos-cli/tests/module_contract.rs",
                    "//! A half.\n",
                ),
                (
                    "crates/atomos-settings/tests/module_contract.rs",
                    "//! A half.\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the contract without a half of another crate's",
            files: &[
                ("crates/atomos-modules/src/lib.rs", "//! The modules.\n"),
                (CONTRACT, "//! The contract.\n"),
                (LISTED, TWO),
                (
                    "crates/atomos-cli/tests/module_contract.rs",
                    "//! A half.\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a crate the list names without its half",
            files: &[
                ("crates/atomos-modules/src/lib.rs", "//! The modules.\n"),
                (CONTRACT, "//! The contract.\n"),
                (LISTED, THREE),
                (
                    "crates/atomos-cli/tests/module_contract.rs",
                    "//! A half.\n",
                ),
                (
                    "crates/atomos-settings/tests/module_contract.rs",
                    "//! A half.\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the halves without the list that names them",
            files: &[
                ("crates/atomos-modules/src/lib.rs", "//! The modules.\n"),
                (CONTRACT, "//! The contract.\n"),
                (
                    "crates/atomos-cli/tests/module_contract.rs",
                    "//! A half.\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a list whose crate is no name",
            files: &[
                ("crates/atomos-modules/src/lib.rs", "//! The modules.\n"),
                (CONTRACT, "//! The contract.\n"),
                (
                    LISTED,
                    "pub const ELSEWHERE: &[(&str, &[&str])] = &[(CLI, &[\"a_test\"])];\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a list whose crate is a number",
            files: &[
                ("crates/atomos-modules/src/lib.rs", "//! The modules.\n"),
                (CONTRACT, "//! The contract.\n"),
                (
                    LISTED,
                    "pub const ELSEWHERE: &[(u8, &[&str])] = &[(1, &[\"a_test\"])];\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a list of names without their tests",
            files: &[
                ("crates/atomos-modules/src/lib.rs", "//! The modules.\n"),
                (CONTRACT, "//! The contract.\n"),
                (
                    LISTED,
                    "pub const ELSEWHERE: &[&str] = &[\"atomos-cli\"];\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a list that is another constant's",
            files: &[
                ("crates/atomos-modules/src/lib.rs", "//! The modules.\n"),
                (CONTRACT, "//! The contract.\n"),
                (
                    LISTED,
                    "pub const ELSEWHERE: &[(&str, &[&str])] = &CRATES;\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the list's file without the list",
            files: &[
                ("crates/atomos-modules/src/lib.rs", "//! The modules.\n"),
                (CONTRACT, "//! The contract.\n"),
                (LISTED, "//! A list no more.\n"),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "the modules with their contract and the half of each crate the list names",
        files: &[
            ("crates/atomos-modules/src/lib.rs", "//! The modules.\n"),
            (CONTRACT, "//! The contract.\n"),
            (LISTED, THREE),
            (
                "crates/atomos-cli/tests/module_contract.rs",
                "//! A half.\n",
            ),
            (
                "crates/atomos-settings/tests/module_contract.rs",
                "//! A half.\n",
            ),
            (
                "crates/atomos-shell/tests/module_contract.rs",
                "//! A half.\n",
            ),
        ],
        links: &[],
    }],
};
