// SPDX-License-Identifier: Apache-2.0

//! The repository's dependency rules (`atomos-conformance`, decision 0200)
//! over a tree that holds one file of the input: the first byte picks a
//! rule, the second which file of that rule's first passing case the rest
//! of the input replaces -- a manifest, a lock, the contribution guide's
//! table, `deny.toml` or a decision record. Whoever changes the checkout
//! writes them. Whatever they are, the rules answer with findings, each in
//! a file of the tree or at one of the rule's places, and never stop.
//!
//! Checksums: none.

use atomos_conformance::{Scope, Set, Tree, check, of};

/// One run: the rule's passing tree, one file of it the input.
fn exercise(data: &[u8]) {
    let [rule, file, text @ ..] = data else {
        return;
    };
    let rules = of(Set::Deps);
    let rule = &rules[usize::from(*rule) % rules.len()];
    let Some(case) = rule.passers.first() else {
        return;
    };
    let replaced = case.files[usize::from(*file) % case.files.len()].0;
    let mut tree = Tree::new();
    for (path, original) in case.files {
        if *path == replaced {
            tree.insert(*path, text);
        } else {
            tree.insert(*path, original.as_bytes());
        }
    }
    for finding in check(std::slice::from_ref(rule), &tree, Scope::Whole) {
        assert!(
            case.files.iter().any(|(path, _)| *path == finding.path)
                || rule.places.contains(&finding.path.as_str()),
            "{finding}"
        );
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("check_dependency_rules: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
