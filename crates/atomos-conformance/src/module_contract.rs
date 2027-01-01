// SPDX-License-Identifier: Apache-2.0

//! Q-230, the module contract: every module has a row naming the tests
//! that are its oracle, its virtual-machine scenario and its fault
//! injections -- or why it has none, or that it has none yet. The rows are
//! a test of `atomos-modules`, `tests/contract.rs`, which holds them
//! against the registry and the tests that are there; this rule holds that
//! the test is there wherever the modules are, so that the contract cannot
//! leave with a move of the file.

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-MODULES-1";

/// The modules' crate.
const MODULES: &str = "crates/atomos-modules/";

/// The contract's test.
const CONTRACT: &str = "crates/atomos-modules/tests/contract.rs";

/// The contract's test, where the modules' crate is.
fn check(tree: &Tree) -> Vec<Finding> {
    if tree.file(CONTRACT).is_some() {
        return Vec::new();
    }
    vec![Finding {
        path: CONTRACT.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message: "is not in the index, and with it every module's row of the contract: each \
                  module's oracle, scenario and fault injections are named there"
            .to_owned(),
    }]
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "the module contract's test, every module's row, is where the modules are",
    verifies: &[],
    // Positive (decision 0279): the registry's test of the contract is
    // there; its rows are its own assertions.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[MODULES],
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[Breaker {
        name: "the modules without their contract",
        files: &[("crates/atomos-modules/src/lib.rs", "//! The modules.\n")],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-modules/tests/contract.rs",
            line: 0,
            says: "is not in the index, and with it every module's row of the contract",
        }]),
    }]),
    passers: Cases::of(&[Case {
        name: "the modules with their contract",
        files: &[
            ("crates/atomos-modules/src/lib.rs", "//! The modules.\n"),
            (CONTRACT, "//! The contract.\n"),
        ],
        links: &[],
    }]),
};
