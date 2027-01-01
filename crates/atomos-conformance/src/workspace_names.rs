// SPDX-License-Identifier: Apache-2.0

//! C-WORKSPACE-1: every member of the workspace, and the fuzz targets'
//! package, named `atomos-` and its words (STD-NAME-05), read from the
//! manifests as the rules of `manifests` read them.

use crate::domains::crate_name;
use crate::manifests::{FUZZ, ROOT, finding, members, package_name, toml_of};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// C-WORKSPACE-1's id.
const NAMED: &str = "C-WORKSPACE-1";

/// C-WORKSPACE-1: every member of the workspace, and the fuzz targets'
/// package, named `atomos-` and its words (STD-NAME-05). A root manifest
/// or a member's that is no TOML is §5's finding, and passed over here.
fn named(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let Ok(root) = toml_of(tree, ROOT, NAMED) else {
        return found;
    };
    let mut unread = Vec::new();
    let mut crates: Vec<(String, String)> = members(tree, &root, &mut unread)
        .into_iter()
        .map(|(name, member)| (name, format!("{}/Cargo.toml", member.directory)))
        .collect();
    if let Ok(fuzz) = toml_of(tree, FUZZ, NAMED)
        && let Some(name) = package_name(&fuzz)
    {
        crates.push((name.to_owned(), FUZZ.to_owned()));
    }
    for (name, manifest) in crates {
        if !crate_name(&name) {
            found.push(finding(
                &manifest,
                0,
                NAMED,
                format!(
                    "{name} is no name of atomos's: a crate atomos builds is named atomos- and \
                     words of lower-case letters and digits, a hyphen between two (STD-NAME-05)"
                ),
            ));
        }
    }
    found
}

/// C-WORKSPACE-1's rule.
pub(crate) const WORKSPACE_NAMES: Rule = Rule {
    id: NAMED,
    statement: "every crate of the workspace and the fuzz targets' package is named atomos- and \
            lower-case words",
    verifies: &[],
    // Each name matched to the one form the owner set (decision 0279's
    // class P).
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[ROOT, "crates/", FUZZ],
    reads: Reads::Text,
    check: named,
    breakers: Cases::of(&[
        Breaker {
            name: "a member named for another",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-a\", \"crates/helper\"]\n",
                ),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n",
                ),
                ("crates/helper/Cargo.toml", "[package]\nname = \"helper\"\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/helper/Cargo.toml",
                line: 0,
                says: "helper is no name of atomos's",
            }]),
        },
        Breaker {
            name: "a member's name with an empty word",
            files: &[
                (ROOT, "[workspace]\nmembers = [\"crates/atomos-a\"]\n"),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos--a\"\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos--a is no name of atomos's",
            }]),
        },
        Breaker {
            name: "the fuzz targets named for another",
            files: &[
                (ROOT, "[workspace]\nmembers = [\"crates/atomos-a\"]\n"),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n",
                ),
                (FUZZ, "[package]\nname = \"fuzz\"\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/Cargo.toml",
                line: 0,
                says: "fuzz is no name of atomos's",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a member and the fuzz targets, each named for atomos",
        files: &[
            (ROOT, "[workspace]\nmembers = [\"crates/*\"]\n"),
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\n",
            ),
            (
                "crates/atomos-b2-c/Cargo.toml",
                "[package]\nname = \"atomos-b2-c\"\n",
            ),
            (FUZZ, "[package]\nname = \"atomos-fuzz\"\n"),
        ],
        links: &[],
    }]),
};
