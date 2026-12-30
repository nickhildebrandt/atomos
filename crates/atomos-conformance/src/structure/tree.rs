// SPDX-License-Identifier: Apache-2.0

//! The tree (CONTRIBUTING §5d, "The tree"): every crate in its domain's
//! folder, `crates/<place>/<package>/`, its folder named as its package,
//! and the workspace finding its members by the globs of the places alone.
//!
//! The name rule holds the flat tree: a folder is named as its package.
//! In the moved tree the folder says the place, and the declaration's rule
//! (C-CRATES-3) refuses a folder not named as its package and a place said
//! twice; a crate that is still flat is the place rule's. The place and the
//! globs only the moved tree meets, so they wait for the move's commit
//! (roadmap M3.82), which switches them on.

use super::{CRATES, Crate, crates};
use crate::manifests::{ROOT, finding, toml_of};
use crate::{Case, Class, Finding, Pending, Reach, Reads, Rule, Set, Tree};

/// The name rule's id (CONTRIBUTING §5d, "The tree").
const NAME: &str = "C-TREE-1";

/// The place rule's id.
const PLACE: &str = "C-TREE-2";

/// The globs rule's id.
const GLOBS: &str = "C-TREE-3";

/// The workspace's members after the move: a crate of a flat domain, of a
/// group of crates and of a component -- the three depths of a place
/// ([`crate::domains::Place`]) -- each folder named as its crate.
pub(crate) const MEMBER_GLOBS: [&str; 3] = [
    "crates/*/atomos-*",
    "crates/*/*/atomos-*",
    "crates/*/*/*/atomos-*",
];

/// The finding of `rule` at `member`'s manifest.
fn at_manifest(member: &Crate<'_>, rule: &'static str, message: String) -> Finding {
    finding(&member.path("Cargo.toml"), 0, rule, message)
}

/// C-TREE-1: every member's folder is named as its package, in full.
fn named(tree: &Tree) -> Vec<Finding> {
    crates(tree)
        .iter()
        .filter(|member| {
            member.directory().rsplit('/').next() != Some(member.declared.package.as_str())
        })
        .map(|member| {
            at_manifest(
                member,
                NAME,
                format!(
                    "{} is in {}: a crate's folder is named as its package, in full",
                    member.declared.package,
                    member.directory()
                ),
            )
        })
        .collect()
}

/// C-TREE-2: every member's folder is `crates/<place>/<name>`, its place
/// and its name after the move: a crate still flat, its place declared in
/// its manifest, is not.
fn placed(tree: &Tree) -> Vec<Finding> {
    crates(tree)
        .iter()
        .filter(|member| member.directory() != member.declared.target())
        .map(|member| {
            at_manifest(
                member,
                PLACE,
                format!(
                    "{} is in {}, not in its domain's folder {}",
                    member.declared.package,
                    member.directory(),
                    member.declared.target()
                ),
            )
        })
        .collect()
}

/// C-TREE-3: the workspace finds its members by the globs of the places,
/// and lists none by hand.
fn globbed(tree: &Tree) -> Vec<Finding> {
    let root = match toml_of(tree, ROOT, GLOBS) {
        Ok(root) => root,
        Err(unread) => return vec![unread],
    };
    let members: Vec<&str> = root
        .get("workspace")
        .and_then(|workspace| workspace.get("members"))
        .and_then(toml::Value::as_array)
        .map_or_else(Vec::new, |members| {
            members.iter().filter_map(toml::Value::as_str).collect()
        });
    let mut listed = members.clone();
    listed.sort_unstable();
    let mut globs = MEMBER_GLOBS.to_vec();
    globs.sort_unstable();
    if listed == globs {
        return Vec::new();
    }
    vec![finding(
        ROOT,
        0,
        GLOBS,
        format!(
            "[workspace] members lists {} entries by hand: it is to be the three globs {}, so \
             that a crate is a member by its place alone",
            members.len(),
            MEMBER_GLOBS.join(", ")
        ),
    )]
}

/// The cases' workspace, two members in the flat tree.
const FLAT_WORKSPACE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-beta\"]\n",
);

/// A library of the foundation, in the flat tree.
const FLAT_ALPHA: (&str, &str) = (
    "crates/atomos-alpha/Cargo.toml",
    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
);

/// A part of the calculator renamed by the move, in the flat tree.
const FLAT_BETA: (&str, &str) = (
    "crates/atomos-beta/Cargo.toml",
    "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\ndomain = \"desktop/apps/calculator\"\nrenamed = \"atomos-calculator-beta\"\n",
);

/// The cases' workspace in the moved tree, by its globs.
const MOVED_WORKSPACE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/*/atomos-*\", \"crates/*/*/atomos-*\", \"crates/*/*/*/atomos-*\"]\n",
);

/// A library of the foundation, in the moved tree.
const MOVED_ALPHA: (&str, &str) = (
    "crates/foundation/atomos-alpha/Cargo.toml",
    "[package]\nname = \"atomos-alpha\"\n",
);

/// A library of the desktop, in the moved tree.
const MOVED_KIT: (&str, &str) = (
    "crates/desktop/libraries/atomos-desktop-kit/Cargo.toml",
    "[package]\nname = \"atomos-desktop-kit\"\n",
);

/// The calculator's program, in the moved tree.
const MOVED_CALCULATOR: (&str, &str) = (
    "crates/desktop/apps/calculator/atomos-calculator/Cargo.toml",
    "[package]\nname = \"atomos-calculator\"\n",
);

/// C-TREE-1, which holds the flat tree; the moved one's folders are
/// C-CRATES-3's.
pub(crate) const NAMED: Rule = Rule {
    id: NAME,
    paragraph: "§5d, the tree",
    holds: "every crate's folder is named as its package, in full",
    // Each member's folder matched to its manifest's name.
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[ROOT, CRATES],
    reads: Reads::Text,
    check: named,
    breakers: &[Case {
        name: "a folder named for another package",
        files: &[
            FLAT_WORKSPACE,
            FLAT_ALPHA,
            (
                "crates/atomos-beta/Cargo.toml",
                "[package]\nname = \"atomos-gamma\"\n\n[package.metadata.atomos]\ndomain = \"build\"\n",
            ),
        ],
        links: &[],
    }],
    passers: &[
        Case {
            name: "the flat tree, a renamed part among it",
            files: &[FLAT_WORKSPACE, FLAT_ALPHA, FLAT_BETA],
            links: &[],
        },
        Case {
            name: "the moved tree",
            files: &[MOVED_WORKSPACE, MOVED_ALPHA, MOVED_KIT, MOVED_CALCULATOR],
            links: &[],
        },
    ],
};

/// C-TREE-2, switched on by the move.
pub(crate) const PLACED: Pending = Pending {
    rule: Rule {
        id: PLACE,
        paragraph: "§5d, the tree",
        holds: "every crate is in its domain's folder, crates/<place>/<package>",
        // Each member's folder matched to the place it declares.
        class: Class::Positive,
        set: Set::Deps,
        reach: Reach::Tree,
        places: &[ROOT, CRATES],
        reads: Reads::Text,
        check: placed,
        breakers: &[Case {
            name: "a crate in the flat tree",
            files: &[FLAT_WORKSPACE, FLAT_ALPHA],
            links: &[],
        }],
        passers: &[Case {
            name: "the moved tree",
            files: &[MOVED_WORKSPACE, MOVED_ALPHA, MOVED_KIT, MOVED_CALCULATOR],
            links: &[],
        }],
    },
    row: "M3.82",
    until: "2027-01-31",
    granted: None,
    why: "every crate is flat under crates/ until the move puts it in its domain's folder",
};

/// C-TREE-3, switched on by the move.
pub(crate) const GLOBBED: Pending = Pending {
    rule: Rule {
        id: GLOBS,
        paragraph: "§5d, the tree",
        holds: "the workspace finds its members by the globs of the places, and lists none by hand",
        // The members matched to the places' three depths.
        class: Class::Positive,
        set: Set::Deps,
        reach: Reach::Tree,
        places: &[ROOT],
        reads: Reads::Text,
        check: globbed,
        breakers: &[
            Case {
                name: "the members listed by hand",
                files: &[FLAT_WORKSPACE],
                links: &[],
            },
            Case {
                name: "no root manifest",
                files: &[],
                links: &[],
            },
        ],
        passers: &[Case {
            name: "the moved tree",
            files: &[MOVED_WORKSPACE, MOVED_ALPHA, MOVED_KIT, MOVED_CALCULATOR],
            links: &[],
        }],
    },
    row: "M3.82",
    until: "2027-01-31",
    granted: None,
    why: "the root manifest lists every member until the move writes the globs",
};
