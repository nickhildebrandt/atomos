// SPDX-License-Identifier: Apache-2.0

//! The features a test target's own file gates it on (§5d rule 33): a test
//! that needs something outside the machine is behind the feature named for
//! it, once per file, by `#![cfg(feature = "...")]` before the file's first
//! item -- or by `required-features`, which Cargo says itself. A file so
//! gated compiles to a program of no tests without its feature, which a
//! stage that runs it without the feature counts as run; so the stages take
//! a target's features from both places ([`of_file`]), and a stage that
//! turns them on is the one that runs it.
//!
//! A gate names its features as one feature or a conjunction of them,
//! `all(feature = "qemu", feature = "network")`. A predicate that names a
//! feature in any other way -- `any`, `not` -- says no set of features that
//! runs the file, and is a finding: the file is read closed, never taken
//! for ungated.
//!
//! Within a target, a test function of a crate's `src/` may be compiled
//! only with some of the crate's features too: a module under
//! `#[cfg(feature = "...")]`, `atomos-wayland`'s `harness`. Which they are
//! is read from the crates' module graph ([`within_targets`]), so that a
//! stage that turns them on runs them (CONTRIBUTING §10, "A feature that
//! gates tests runs them in a named stage").

use std::collections::{BTreeMap, BTreeSet};

use crate::syntax;
use crate::test_code::TestCode;
use crate::{Finding, Tree};

/// The id of the rule a finding here breaks: the gates of a test, rule 33
/// of CONTRIBUTING's 5d (`testing::gates`).
const RULE: &str = "C-TESTCODE-4";

/// Where the test functions compiled under one set of a crate's features
/// lie: the first file of the crate (from the repository's root) that
/// holds one, and the crate roots -- `src/lib.rs`, `src/main.rs`, a
/// program of `src/bin/` -- whose module graphs hold any of them, each the
/// root of the target whose test build compiles them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Gated {
    /// The first file that holds such a test.
    pub file: String,
    /// The roots whose module graphs hold such tests.
    pub roots: BTreeSet<String>,
}

/// The sets of features under which test functions of the crates' `src/`
/// in `tree` are compiled, each with where they lie ([`Gated`]), by the
/// crate's directory: `crates/atomos-wayland` -> {`harness`} ->
/// `crates/atomos-wayland/src/harness/lock.rs`, in `src/lib.rs`'s graph. A
/// test no feature gates is in none.
#[must_use]
pub fn within_targets(tree: &Tree) -> BTreeMap<String, BTreeMap<BTreeSet<String>, Gated>> {
    let code = TestCode::of(tree);
    let mut within: BTreeMap<String, BTreeMap<BTreeSet<String>, Gated>> = BTreeMap::new();
    for (path, sets) in code.gated_tests() {
        // The module graph reads the files of a crate's `src/` alone.
        let directory = path
            .split_once("/src/")
            .map_or(path.as_str(), |(directory, _)| directory);
        let by_set = within.entry(directory.to_owned()).or_default();
        for set in sets {
            let gated = by_set.entry(set.clone()).or_insert_with(|| Gated {
                file: path.clone(),
                roots: BTreeSet::new(),
            });
            gated.roots.extend(code.roots(path));
        }
    }
    within
}

/// The features the file at `path`, holding `bytes`, is gated on by the
/// `cfg` attributes before its first item: none for a file no feature
/// gates.
///
/// # Errors
///
/// The file is no Rust the compiler reads, or a gate names a feature
/// otherwise than as one feature or a conjunction of them.
pub fn of_file(path: &str, bytes: &[u8]) -> Result<BTreeSet<String>, Finding> {
    let file = syntax::read(path, bytes, RULE)?;
    let mut features = BTreeSet::new();
    for attribute in &file.attrs {
        if !attribute.path().is_ident("cfg") {
            continue;
        }
        let refused = || Finding {
            path: path.to_owned(),
            line: 0,
            column: 0,
            rule: RULE,
            message: "gates the file by a predicate that names a feature otherwise than as one \
                      feature or all of several: write #![cfg(feature = \"...\")] or \
                      #![cfg(all(feature = \"...\", feature = \"...\"))]"
                .to_owned(),
        };
        let predicate = attribute.parse_args::<syn::Meta>().map_err(|_| refused())?;
        conjunct(&predicate, &mut features).ok_or_else(refused)?;
    }
    Ok(features)
}

/// The features of `predicate` added to `features` where it is a feature,
/// a conjunction of predicates each such, or a predicate that names no
/// feature; none where it names one otherwise.
fn conjunct(predicate: &syn::Meta, features: &mut BTreeSet<String>) -> Option<()> {
    match predicate {
        syn::Meta::NameValue(pair) if pair.path.is_ident("feature") => {
            let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(name),
                ..
            }) = &pair.value
            else {
                return None;
            };
            features.insert(name.value());
            Some(())
        }
        syn::Meta::List(list) if list.path.is_ident("all") => {
            let nested = list
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                )
                .ok()?;
            nested
                .iter()
                .try_for_each(|predicate| conjunct(predicate, features))
        }
        other => (!names_a_feature(other)).then_some(()),
    }
}

/// Whether `predicate` names a feature anywhere within it.
fn names_a_feature(predicate: &syn::Meta) -> bool {
    match predicate {
        syn::Meta::Path(path) => path.is_ident("feature"),
        syn::Meta::NameValue(pair) => pair.path.is_ident("feature"),
        // A list that cannot be read is taken for one that names a feature:
        // closed, never open.
        syn::Meta::List(list) => list
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .map_or(true, |nested| nested.iter().any(names_a_feature)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::of_file;

    fn gated(text: &str) -> Result<BTreeSet<String>, String> {
        of_file("crates/a/tests/t.rs", text.as_bytes()).map_err(|finding| finding.message)
    }

    fn set(features: &[&str]) -> BTreeSet<String> {
        features
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect()
    }

    /// Verifies: REQ-CI-587. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_s_gate_is_the_features_its_head_names_alone_or_all_together() {
        // Partition of the head: no attribute, an attribute of no cfg, a
        // cfg of no feature, one feature, a conjunction, a conjunction
        // beside a predicate of no feature, two attributes.
        assert_eq!(gated("//! A file.\nfn main() {}\n"), Ok(set(&[])));
        assert_eq!(gated("#![doc = \"A file.\"]\nfn f() {}\n"), Ok(set(&[])));
        assert_eq!(gated("#![cfg(unix)]\nfn f() {}\n"), Ok(set(&[])));
        assert_eq!(
            gated("//! Doc.\n\n#![cfg(feature = \"network\")]\nuse std::fs;\n"),
            Ok(set(&["network"]))
        );
        assert_eq!(
            gated("#![cfg(all(feature = \"qemu\", feature = \"network\"))]\n"),
            Ok(set(&["network", "qemu"]))
        );
        assert_eq!(
            gated("#![cfg(all(unix, feature = \"qemu\"))]\n"),
            Ok(set(&["qemu"]))
        );
        assert_eq!(
            gated("#![cfg(feature = \"qemu\")]\n#![cfg(feature = \"network\")]\n"),
            Ok(set(&["network", "qemu"]))
        );
        // A feature named below the head is an item's, not the file's.
        assert_eq!(
            gated("fn f() {}\n#[cfg(feature = \"network\")]\nfn g() {}\n"),
            Ok(set(&[]))
        );
    }

    /// Verifies: REQ-CI-587. Technique: partition. Oracle: specification.
    #[test]
    fn a_gate_that_names_no_set_of_features_is_read_closed() {
        // The invalid classes: a disjunction, a negation, a feature without
        // its name, a name that is no string, and a file that is no Rust.
        for text in [
            "#![cfg(any(feature = \"a\", feature = \"b\"))]\n",
            "#![cfg(not(feature = \"a\"))]\n",
            "#![cfg(all(unix, not(feature = \"a\")))]\n",
            "#![cfg(feature)]\n",
            "#![cfg(feature = 1)]\n",
        ] {
            let why = gated(text).expect_err(text);
            assert!(
                why.contains("one feature or all of several"),
                "{text}: {why}"
            );
        }
        let why = gated("fn (").expect_err("no Rust");
        assert!(why.contains("is no Rust the rule can read"), "{why}");
    }
}
