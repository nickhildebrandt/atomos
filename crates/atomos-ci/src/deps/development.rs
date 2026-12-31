// SPDX-License-Identifier: Apache-2.0

//! What only a test may build in (REQ-DEP-11): `tempfile`, a test's
//! directory (decision 0052), is a development dependency, or a dependency
//! of the test kits, the CI's driver and the manual's build, which no image
//! ships. A program's own temporary directory and every file it replaces
//! are `atomos_syscall_process`'s (CONTRIBUTING §5d rule 52).
//!
//! Held over what Cargo resolved, every feature on: a member that builds
//! `tempfile` in -- through a dependency of its own, a member in between, a
//! build script -- is found however it is reached, and a development
//! dependency, which only the member's tests build, is not.

use std::collections::{BTreeMap, BTreeSet};

use super::metadata::{Metadata, Node};

/// The package only a test may build in.
pub const DEVELOPMENT_ONLY: &str = "tempfile";

/// The members that may build it in: the test kits, which every crate has
/// as a development dependency alone, the CI's driver and the program that
/// runs it, and the manual's build, whose mdBook driver builds it in --
/// none of them in an image (CONTRIBUTING §5's table: "never shipped").
pub const UNSHIPPED: [&str; 12] = [
    "atomos-ci",
    "atomos-desktop-testkit",
    "atomos-manual-build",
    "atomos-testkit",
    "atomos-testkit-bus",
    "atomos-testkit-machines",
    "atomos-testkit-network",
    "atomos-testkit-oracles",
    "atomos-testkit-programs",
    "atomos-testkit-servers",
    "atomos-testkit-simulation",
    "atomos-xtask",
];

/// What the members of a graph build in of one package.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Carried {
    /// Each member but [`UNSHIPPED`] that builds it in, by name, in order.
    pub carriers: Vec<String>,
    /// Each member Cargo resolved no package or node for, by its ID, in
    /// order: what it builds in could not be judged.
    pub unresolved: Vec<String>,
}

impl Carried {
    /// What is said of each member that builds `package` in, and of each
    /// that could not be judged: a finding each, in order.
    #[must_use]
    pub fn findings(&self, package: &str) -> Vec<String> {
        let carriers = self.carriers.iter().map(|carrier| {
            format!(
                "{carrier} builds {package} in, which only a test may (decision 0052, REQ-DEP-11): a test's directory is a development dependency; a program's temporary directory and the files it replaces are atomos_syscall_process's (CONTRIBUTING §5d rule 52)"
            )
        });
        let unresolved = self.unresolved.iter().map(|member| {
            format!(
                "{member} is a member Cargo resolved no package or node for: whether it builds {package} in could not be judged (REQ-DEP-8, REQ-DEP-11)"
            )
        });
        carriers.chain(unresolved).collect()
    }
}

/// What the members of `metadata` but [`UNSHIPPED`] build in of the
/// package named `package`.
#[must_use]
pub fn carried(metadata: &Metadata, package: &str) -> Carried {
    let nodes: BTreeMap<&str, &Node> = metadata
        .resolve
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let names: BTreeMap<&str, &str> = metadata
        .packages
        .iter()
        .map(|found| (found.id.as_str(), found.name.as_str()))
        .collect();
    let mut carriers = BTreeSet::new();
    let mut unresolved = BTreeSet::new();
    for member in &metadata.workspace_members {
        let (Some(name), true) = (
            names.get(member.as_str()),
            nodes.contains_key(member.as_str()),
        ) else {
            unresolved.insert(member.clone());
            continue;
        };
        if UNSHIPPED.contains(name) {
            continue;
        }
        if built_in(&nodes, &names, member).contains(package) {
            carriers.insert((*name).to_owned());
        }
    }
    Carried {
        carriers: carriers.into_iter().collect(),
        unresolved: unresolved.into_iter().collect(),
    }
}

/// The names of the packages `root` builds in, itself not among them
/// unless an edge leads back to it.
pub(super) fn built_in<'a>(
    nodes: &BTreeMap<&str, &'a Node>,
    names: &BTreeMap<&str, &'a str>,
    root: &'a str,
) -> BTreeSet<&'a str> {
    let mut reached = BTreeSet::new();
    let mut built = BTreeSet::new();
    let mut pending = vec![root];
    while let Some(id) = pending.pop() {
        let Some(node) = nodes.get(id) else {
            continue;
        };
        for edge in node.deps.iter().filter(|edge| edge.is_built_in()) {
            if reached.insert(edge.pkg.as_str()) {
                built.extend(names.get(edge.pkg.as_str()).copied());
                pending.push(edge.pkg.as_str());
            }
        }
    }
    built
}

#[cfg(test)]
pub(super) mod tests {
    use super::{Carried, DEVELOPMENT_ONLY, carried};
    use crate::deps::metadata::read;

    /// A graph of `members` and `tempfile`, its edges `edges`: from, to,
    /// and the kinds that declare it (`null` for `[dependencies]`).
    pub(in crate::deps) fn graph(
        members: &[&str],
        edges: &[(&str, &str, &str)],
    ) -> crate::deps::metadata::Metadata {
        let mut names: Vec<&str> = members.to_vec();
        names.push(DEVELOPMENT_ONLY);
        let packages: Vec<String> = names
            .iter()
            .map(|name| {
                format!(
                    r#"{{"id": "{name} 1", "name": "{name}", "version": "1.0.0", "source": null, "manifest_path": "/{name}/Cargo.toml"}}"#
                )
            })
            .collect();
        let nodes: Vec<String> = names
            .iter()
            .map(|name| {
                let deps: Vec<String> = edges
                    .iter()
                    .filter(|(from, _, _)| from == name)
                    .map(|(_, to, kinds)| {
                        format!(r#"{{"pkg": "{to} 1", "name": "{to}", "dep_kinds": [{kinds}]}}"#)
                    })
                    .collect();
                format!(r#"{{"id": "{name} 1", "deps": [{}]}}"#, deps.join(", "))
            })
            .collect();
        let members: Vec<String> = members
            .iter()
            .map(|name| format!(r#""{name} 1""#))
            .collect();
        let said = format!(
            r#"{{"packages": [{}], "workspace_members": [{}], "resolve": {{"nodes": [{}]}}}}"#,
            packages.join(", "),
            members.join(", "),
            nodes.join(", ")
        );
        read(said.as_bytes()).expect("its form")
    }

    pub(in crate::deps) const NORMAL: &str = r#"{"kind": null}"#;
    pub(in crate::deps) const DEV: &str = r#"{"kind": "dev"}"#;
    pub(in crate::deps) const BUILD: &str = r#"{"kind": "build"}"#;
    /// An edge Cargo said no section of.
    const UNSAID: &str = "";

    /// Verifies: REQ-DEP-11. Technique: equivalence partitioning over how
    /// a member reaches the package -- a dependency of its own, of a build
    /// script, through a member between, as a development dependency
    /// alone, declared both ways, declared in no section Cargo said, and
    /// from a member that may. Oracle: specification -- a member builds the
    /// package in exactly where a path of edges not development ones alone
    /// leads to it.
    #[test]
    fn a_member_carries_the_package_exactly_where_it_builds_it_in() {
        let metadata = graph(
            &[
                "atomos-alpha",
                "atomos-beta",
                "atomos-gamma",
                "atomos-delta",
                "atomos-epsilon",
                "atomos-testkit",
                "atomos-zeta",
                "atomos-eta",
            ],
            &[
                ("atomos-alpha", DEVELOPMENT_ONLY, NORMAL),
                ("atomos-beta", DEVELOPMENT_ONLY, BUILD),
                ("atomos-gamma", "atomos-alpha", NORMAL),
                ("atomos-delta", DEVELOPMENT_ONLY, DEV),
                (
                    "atomos-epsilon",
                    DEVELOPMENT_ONLY,
                    &format!("{DEV}, {NORMAL}"),
                ),
                ("atomos-testkit", DEVELOPMENT_ONLY, NORMAL),
                ("atomos-zeta", "atomos-testkit", DEV),
                ("atomos-eta", DEVELOPMENT_ONLY, UNSAID),
            ],
        );
        assert_eq!(
            carried(&metadata, DEVELOPMENT_ONLY),
            Carried {
                carriers: [
                    "atomos-alpha",
                    "atomos-beta",
                    "atomos-epsilon",
                    "atomos-eta",
                    "atomos-gamma",
                ]
                .map(str::to_owned)
                .to_vec(),
                unresolved: Vec::new(),
            }
        );
    }

    /// Verifies: REQ-DEP-11, REQ-DEP-8. Technique: boundary value -- a
    /// cycle of members, a member Cargo resolved no node for and one it
    /// said no package of. Oracle: specification -- each walked once, the
    /// one that reaches it found, and each member that cannot be judged
    /// named, never passed.
    #[test]
    fn a_cycle_is_walked_once_and_a_member_that_cannot_be_judged_is_named() {
        let mut metadata = graph(
            &["atomos-alpha", "atomos-beta"],
            &[
                ("atomos-alpha", "atomos-beta", NORMAL),
                ("atomos-beta", "atomos-alpha", NORMAL),
                ("atomos-beta", DEVELOPMENT_ONLY, NORMAL),
            ],
        );
        assert_eq!(
            carried(&metadata, DEVELOPMENT_ONLY).carriers,
            ["atomos-alpha", "atomos-beta"]
        );
        metadata
            .resolve
            .nodes
            .retain(|node| node.id != "atomos-alpha 1");
        metadata
            .workspace_members
            .push("atomos-unknown 1".to_owned());
        let judged = carried(&metadata, DEVELOPMENT_ONLY);
        assert_eq!(
            judged,
            Carried {
                carriers: vec!["atomos-beta".to_owned()],
                unresolved: vec!["atomos-alpha 1".to_owned(), "atomos-unknown 1".to_owned()],
            }
        );
        let findings = judged.findings(DEVELOPMENT_ONLY);
        assert_eq!(findings.len(), 3, "{findings:?}");
        assert!(
            findings[0].starts_with("atomos-beta builds tempfile in, which only a test may"),
            "{findings:?}"
        );
        for (finding, member) in findings[1..]
            .iter()
            .zip(["atomos-alpha 1", "atomos-unknown 1"])
        {
            assert_eq!(
                finding,
                &format!(
                    "{member} is a member Cargo resolved no package or node for: whether it builds tempfile in could not be judged (REQ-DEP-8, REQ-DEP-11)"
                )
            );
        }
        assert_eq!(
            Carried::default().findings(DEVELOPMENT_ONLY),
            Vec::<String>::new()
        );
    }
}
