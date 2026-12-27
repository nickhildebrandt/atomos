// SPDX-License-Identifier: Apache-2.0

//! [`FUZZING`], C-CRYPTO-3: a feature that opens a keyed layer for the fuzz
//! targets is turned on by no build of the main workspace (CONTRIBUTING
//! §4, "The one cryptography crate", and §7, "A reader behind an outer
//! layer is fuzzed past it").
//!
//! A fuzz target passes a layer under a key -- a MAC, a binder, a
//! signature -- by applying it itself; where only the product's crate
//! holds the key's derivation, the crate hands the target the keyed
//! computation behind a feature of its own, `atomos-cryptography`'s
//! `harness` the first. Such a feature hands out what the crate exists to
//! keep, so the crate names it, in its own manifest, as one only the fuzz
//! targets' workspace may turn on:
//!
//! ```toml
//! [package.metadata.atomos]
//! fuzzing-only = ["harness"]
//! ```
//!
//! The rule reads every member's manifest for that list, and holds each
//! build root of the main workspace -- the workspace, the workspace with
//! its tests' dependencies, and each program whose build works out a cache
//! epoch -- to leave every feature it names off, as the file of what cargo
//! resolves says (`crates/atomos-epoch/data/resolved-features.tsv`, which
//! the `deps` stage's job of the derived files holds byte for byte to
//! cargo's own resolution, decision 0159). So a crate that turns the
//! feature on, by its dependency's features, the workspace's entry, a
//! feature of its own or a test's dependency, is found however it does:
//! what is judged is what cargo unifies, never a manifest's text. The fuzz
//! targets' workspace, `fuzz/`, is no root of the file and turns it on.
//!
//! A name the list holds that is no feature of the crate's is a finding (a
//! fence of nothing), and so is a list of another form. Where a crate
//! names such features and the file is not there or not in its form, the
//! rule fails closed. A workspace whose crates name none has nothing to
//! fence. An absence that is the security property itself (class S,
//! decision 0279), as C-CRYPTO-2's.

use std::collections::BTreeMap;

use atomos_cargo::resolved::{self, NONE};

use crate::manifests;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id.
const ID: &str = "C-CRYPTO-3";

/// The key of `[package.metadata.atomos]` that names a crate's features
/// only the fuzz targets may turn on.
pub(crate) const KEY: &str = "fuzzing-only";

/// A finding of the rule at line `line` of `path`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// Each crate's features only the fuzz targets may turn on, by its
/// package's name, beside its manifest's path; what cannot be read, or
/// names no feature of the crate's, pushed to `found`.
fn fenced<'tree>(
    tree: &'tree Tree,
    found: &mut Vec<Finding>,
) -> BTreeMap<String, (&'tree str, Vec<String>)> {
    let mut fenced = BTreeMap::new();
    for path in manifests::crate_manifests(tree) {
        let table = match manifests::toml_of(tree, path, ID) {
            Ok(table) => table,
            Err(unread) => {
                found.push(unread);
                continue;
            }
        };
        let Some(listed) = table
            .get("package")
            .and_then(|package| package.get("metadata"))
            .and_then(|metadata| metadata.get("atomos"))
            .and_then(|facts| facts.get(KEY))
        else {
            continue;
        };
        let name = manifests::package_name(&table).unwrap_or(path).to_owned();
        let Some(features) = listed.as_array().and_then(|listed| {
            listed
                .iter()
                .map(|feature| feature.as_str().map(str::to_owned))
                .collect::<Option<Vec<String>>>()
        }) else {
            found.push(finding(
                path,
                0,
                format!("{name}'s `{KEY}` is no list of the names of its features"),
            ));
            continue;
        };
        let own = table.get("features").and_then(toml::Value::as_table);
        for feature in &features {
            if !own.is_some_and(|own| own.contains_key(feature)) {
                found.push(finding(
                    path,
                    0,
                    format!(
                        "{name}'s `{KEY}` names `{feature}`, no feature of its [features]: a \
                         fence of nothing"
                    ),
                ));
            }
        }
        fenced.insert(name, (path, features));
    }
    fenced
}

/// C-CRYPTO-3: every build root of the main workspace leaves off each
/// feature a crate names [`KEY`].
fn held(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let fenced = fenced(tree, &mut found);
    if fenced.is_empty() {
        // A workspace whose crates name none has nothing to fence.
        return found;
    }
    let Some(bytes) = tree.file(resolved::PATH) else {
        found.push(finding(
            resolved::PATH,
            0,
            format!(
                "{} is not there, so what the build roots turn on in the crates that name \
                 `{KEY}` cannot be read; `{}` writes it",
                resolved::PATH,
                resolved::REGENERATE
            ),
        ));
        return found;
    };
    let Some(text) = std::str::from_utf8(bytes).ok() else {
        found.push(finding(
            resolved::PATH,
            0,
            format!("{} is no UTF-8", resolved::PATH),
        ));
        return found;
    };
    let read = match resolved::read(text) {
        Ok(read) => read,
        Err(refused) => {
            found.push(finding(
                resolved::PATH,
                refused.line,
                format!(
                    "{} is not in its form: line {} is {}",
                    resolved::PATH,
                    refused.line,
                    refused.form
                ),
            ));
            return found;
        }
    };
    for (root, rows) in &read.roots {
        for (package, features) in rows {
            let name = package
                .split_once(' ')
                .map_or(package.as_str(), |(name, _)| name);
            let Some((path, only)) = fenced.get(name) else {
                continue;
            };
            if features == NONE {
                continue;
            }
            let row = format!("{root}\t{package}\t{features}");
            let line = text
                .lines()
                .position(|line| line == row)
                .map_or(0, |at| at + 1);
            for on in features
                .split(',')
                .filter(|on| only.iter().any(|only| only == on))
            {
                found.push(finding(
                    resolved::PATH,
                    line,
                    format!(
                        "the build root {root} turns on {name}'s feature `{on}`, which {path} \
                         names `{KEY}`: it opens a keyed layer for the fuzz targets, whose \
                         manifest alone may enable it"
                    ),
                ));
            }
        }
    }
    found
}

/// The policy, naming its feature `harness` only the fuzz targets may turn
/// on.
const THE_POLICY: (&str, &str) = (
    "crates/atomos-cryptography/Cargo.toml",
    "[package]\nname = \"atomos-cryptography\"\n\n[package.metadata.atomos]\nfuzzing-only = [\"harness\"]\n\n[features]\naudit = []\nharness = []\n",
);

/// The rule.
pub(crate) const FUZZING: Rule = Rule {
    id: ID,
    statement: "every build root of the main workspace leaves off each feature a crate's manifest names fuzzing-only in [package.metadata.atomos] -- atomos-cryptography's harness, which opens the link's binder for the fuzz targets -- as the resolved features cargo unifies say",
    verifies: &[],
    // The absence is the security property itself: a build of a product
    // that holds what the crate exists to keep (decision 0279, class S).
    class: Class::Security,
    set: Set::Deps,
    // What every root turns on, read from the resolution and every
    // member's manifest.
    reach: Reach::Tree,
    places: &["crates/"],
    check: held,
    breakers: Cases::of(&[
        Breaker {
            name: "a build root that turns the feature on",
            files: &[
                THE_POLICY,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\taudit,harness\nworkspace\tatomos-vault 0.1.0\t-\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-epoch/data/resolved-features.tsv",
                line: 2,
                says: "the build root workspace turns on atomos-cryptography's feature `harness`, which crates/atomos-cryptography/Cargo.toml names `fuzzing-only`",
            }]),
        },
        Breaker {
            name: "a test's build that turns it on alone",
            files: &[
                THE_POLICY,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\taudit\nworkspace-tests\tatomos-cryptography 0.1.0\tharness\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-epoch/data/resolved-features.tsv",
                line: 3,
                says: "the build root workspace-tests turns on atomos-cryptography's feature `harness`, which crates/atomos-cryptography/Cargo.toml names `fuzzing-only`",
            }]),
        },
        Breaker {
            name: "a fence named but the resolution not there",
            files: &[THE_POLICY],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-epoch/data/resolved-features.tsv",
                line: 0,
                says: "crates/atomos-epoch/data/resolved-features.tsv is not there, so what the build roots turn on in the crates that name `fuzzing-only` cannot be read; `cargo xtask features regenerate` writes it",
            }]),
        },
        Breaker {
            name: "a fence of no feature of the crate's",
            files: &[
                (
                    "crates/atomos-cryptography/Cargo.toml",
                    "[package]\nname = \"atomos-cryptography\"\n\n[package.metadata.atomos]\nfuzzing-only = [\"harnes\"]\n\n[features]\nharness = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\t-\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-cryptography/Cargo.toml",
                line: 0,
                says: "atomos-cryptography's `fuzzing-only` names `harnes`, no feature of its [features]",
            }]),
        },
        Breaker {
            name: "a fence that is no list",
            files: &[
                (
                    "crates/atomos-cryptography/Cargo.toml",
                    "[package]\nname = \"atomos-cryptography\"\n\n[package.metadata.atomos]\nfuzzing-only = \"harness\"\n\n[features]\nharness = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\t-\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-cryptography/Cargo.toml",
                line: 0,
                says: "atomos-cryptography's `fuzzing-only` is no list of the names of its features",
            }]),
        },
        Breaker {
            name: "a resolution not in its form",
            files: &[
                THE_POLICY,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "workspace\tatomos-cryptography 0.1.0\taudit\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-epoch/data/resolved-features.tsv",
                line: 2,
                says: "crates/atomos-epoch/data/resolved-features.tsv is not in its form",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "every root leaves the fenced feature off, another feature of the crate on",
            files: &[
                THE_POLICY,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\taudit\nworkspace\tatomos-harnessed 0.1.0\tharness\nworkspace-tests\tatomos-cryptography 0.1.0\taudit\natomos-cli\tatomos-cryptography 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a workspace whose crates fence nothing, without the resolution",
            files: &[(
                "crates/atomos-vault/Cargo.toml",
                "[package]\nname = \"atomos-vault\"\n\n[features]\nharness = []\n",
            )],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use atomos_cargo::resolved;
    use atomos_testkit::workspace::crate_directories;

    use crate::Tree;

    /// Verifies: C-CRYPTO-3.
    ///
    /// C-CRYPTO-3 never passes emptily on atomos's own workspace.
    /// Technique: a test of the repository itself. Oracle: the brief of
    /// fuzzbehindlayers' fix, 2026-12-27 -- `atomos-cryptography` fences
    /// `harness`, and no build root of the workspace turns it on.
    #[test]
    fn atomos_s_own_workspace_fences_the_binder_s_harness_and_leaves_it_off() {
        // The resolution, named beneath the repository as it is read.
        let mut tree = Tree::new();
        tree.insert(
            resolved::PATH.to_owned(),
            std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-epoch/data/resolved-features.tsv"
            ))
            .expect("the resolution"),
        );
        let crates = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates"));
        for directory in crate_directories(crates).expect("the crates listed") {
            let within = directory.strip_prefix(crates).expect("under the crates");
            tree.insert(
                format!("crates/{}/Cargo.toml", within.to_string_lossy()),
                std::fs::read(directory.join("Cargo.toml")).expect("a manifest"),
            );
        }
        let mut found = Vec::new();
        let fenced = super::fenced(&tree, &mut found);
        assert!(found.is_empty(), "{found:?}");
        assert_eq!(
            fenced
                .get("atomos-cryptography")
                .map(|(_, features)| features.as_slice()),
            Some(["harness".to_owned()].as_slice())
        );
        let judged = super::held(&tree);
        assert!(judged.is_empty(), "{judged:?}");
    }

    /// Verifies: C-CRYPTO-3.
    ///
    /// C-CRYPTO-3 fails closed on what it cannot read. Technique:
    /// fault injection, one file a case: a manifest that is no TOML, and a
    /// resolution that is no UTF-8 beside a crate that fences a feature.
    /// Oracle: the rule's definition (fail closed).
    #[test]
    fn a_manifest_or_a_resolution_the_rule_cannot_read_is_a_finding() {
        let mut tree = Tree::new();
        tree.insert("crates/atomos-vault/Cargo.toml", "[package\nname =");
        let found = super::held(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].path, "crates/atomos-vault/Cargo.toml");
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-cryptography/Cargo.toml",
            "[package]\nname = \"atomos-cryptography\"\n\n[package.metadata.atomos]\nfuzzing-only = [\"harness\"]\n\n[features]\nharness = []\n",
        );
        tree.insert(resolved::PATH, b"inputs\t\xff\n".to_vec());
        let found = super::held(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].message.ends_with("is no UTF-8"), "{found:?}");
    }
}
