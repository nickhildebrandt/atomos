// SPDX-License-Identifier: Apache-2.0

//! A crate's lints are the workspace's (CONTRIBUTING §5d rule 6): every
//! member's `[lints]` is `workspace = true` and nothing else, so that a lint
//! has one level, set once in the root's `[workspace.lints]`.

use super::{CRATES, crates};
use crate::manifests::{ROOT, finding};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id.
const LINTS: &str = "C-LINTS-2";

/// C-LINTS-2: every member's `[lints]` is `workspace = true` alone.
fn inherited(tree: &Tree) -> Vec<Finding> {
    crates(tree)
        .iter()
        .filter(|member| {
            let lints = member.manifest.get("lints").and_then(toml::Value::as_table);
            let inherits = lints.is_some_and(|lints| {
                lints.len() == 1
                    && lints.get("workspace").and_then(toml::Value::as_bool) == Some(true)
            });
            !inherits
        })
        .map(|member| {
            finding(
                &member.path("Cargo.toml"),
                0,
                LINTS,
                format!(
                    "{}'s [lints] is not workspace = true alone: a lint's level is set once, in \
                     the root's [workspace.lints], and every member inherits it",
                    member.declared.package
                ),
            )
        })
        .collect()
}

/// The cases' workspace.
const WORKSPACE: (&str, &str) = (ROOT, "[workspace]\nmembers = [\"crates/atomos-alpha\"]\n");

/// C-LINTS-2.
pub(crate) const INHERITED: Rule = Rule {
    id: LINTS,
    paragraph: "§5d, a crate's folder",
    holds: "every crate's [lints] is workspace = true alone",
    // Each member's lints matched to the one form.
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[ROOT, CRATES],
    reads: Reads::Text,
    check: inherited,
    breakers: &[
        Case {
            name: "a crate with no [lints]",
            files: &[
                WORKSPACE,
                (
                    "crates/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a crate that sets a lint of its own",
            files: &[
                WORKSPACE,
                (
                    "crates/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n\n\
                     [lints]\nworkspace = true\nrust.unsafe_code = \"allow\"\n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "a crate that inherits the workspace's lints",
        files: &[
            WORKSPACE,
            (
                "crates/atomos-alpha/Cargo.toml",
                "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n\n\
                 [lints]\nworkspace = true\n",
            ),
        ],
        links: &[],
    }],
};
