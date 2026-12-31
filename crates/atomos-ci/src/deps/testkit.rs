// SPDX-License-Identifier: Apache-2.0

//! The test kit's core builds in no member but those it is written on
//! (CONTRIBUTING §5d rule 3, REQ-DEP-287): every test of the workspace
//! takes `atomos-testkit`, so every member the core builds in, every test
//! builds before it runs. The jobs a test may take besides -- its machines,
//! buses, networks, servers, oracles -- are crates of their own,
//! `atomos-testkit-<job>`, which only the tests that take them name.
//!
//! Held over what Cargo resolved, every feature on, as `tempfile` is held
//! ([`development`](super::development)): a member reached through a
//! dependency of the core's own, a member between or a build script is
//! found however it is reached, and a development dependency, which only
//! the core's own tests build, is not.

use std::collections::{BTreeMap, BTreeSet};

use super::closure;
use super::metadata::Metadata;

/// The test kit's core, which every test takes.
pub const CORE: &str = "atomos-testkit";

/// The members the core is written on and may build in, in order of name:
/// the one difference of two texts, the one way an error is said, the
/// build side's events, which a golden file written says (decision 0023 as
/// amended 2026-12-28), with the two the journal is written on -- atomos's
/// namespace and its programs' table, with the one model of settings each
/// program declares its own by (decision 0410) and the three that model is
/// written on: the CBOR codec, the catalogue's message type and the one
/// hexadecimal codec --, the one watch of the file system a
/// state a test waits for is looked at again by (`watched`, roadmap
/// M22.622), with the two it is written on -- the one monotonic clock and
/// the mount table's reader --, and the two layers over the kernel's system
/// calls; and the one reader of command lines, a leaf, by which the
/// programs' table declares the words of the one build of the programs
/// (`built_by`, decision 0318); and the workspace's one FNV-1a, a leaf on
/// nothing, by which the second layer names a file while it is moved
/// across file systems (roadmap M0.296).
pub const BENEATH: [&str; 16] = [
    "atomos-arguments",
    "atomos-cbor",
    "atomos-checksum",
    "atomos-diff",
    "atomos-error",
    "atomos-event-loop",
    "atomos-gettext",
    "atomos-hexadecimal",
    "atomos-journal",
    "atomos-monotonic",
    "atomos-mounts",
    "atomos-namespace",
    "atomos-preferences-model",
    "atomos-programs",
    "atomos-syscall",
    "atomos-syscall-process",
];

/// What is said of the core in `metadata`: a finding for each member it
/// builds in but [`BENEATH`], by name, in order, and one where Cargo said
/// the core a member and resolved no package or node of it. A graph whose
/// members hold no core has nothing to judge, and nothing is said.
#[must_use]
pub fn findings(metadata: &Metadata) -> Vec<String> {
    let names: BTreeMap<&str, &str> = metadata
        .packages
        .iter()
        .map(|found| (found.id.as_str(), found.name.as_str()))
        .collect();
    let resolved: BTreeSet<&str> = metadata
        .resolve
        .nodes
        .iter()
        .map(|node| node.id.as_str())
        .collect();
    // A crate of ours has a name a crate of the workspace may have: a
    // member of another name is a stand-in for a crate of crates.io, as a
    // test's tree lays one.
    let members: BTreeSet<&str> = metadata
        .workspace_members
        .iter()
        .filter_map(|member| names.get(member.as_str()).copied())
        .filter(|name| atomos_conformance::domains::crate_name(name))
        .collect();
    let Some(core) = metadata
        .packages
        .iter()
        .find(|found| found.name == CORE && metadata.workspace_members.contains(&found.id))
    else {
        return Vec::new();
    };
    if !resolved.contains(core.id.as_str()) {
        return vec![format!(
            "{CORE} is a member Cargo resolved no node for: what it builds in could not be judged (REQ-DEP-8, REQ-DEP-287)"
        )];
    }
    // What it builds in, as cargo's graph says it, by name.
    let built: BTreeSet<&str> = closure::built(&closure::graph(metadata), &core.id)
        .iter()
        .filter_map(|id| names.get(id.as_str()).copied())
        .collect();
    built
        .into_iter()
        .filter(|name| members.contains(name) && *name != CORE && !BENEATH.contains(name))
        .map(|name| {
            format!(
                "{CORE} builds {name} in, and every test with it: the core is written on {} alone, and what needs {name} is a harness crate of its own, atomos-testkit-<job>, which the tests that take it name (CONTRIBUTING §5d rule 3, REQ-DEP-287)",
                BENEATH.join(", ")
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BENEATH, CORE, findings};
    use crate::deps::development::tests::{BUILD, DEV, NORMAL, graph};

    /// The product's members a generated graph holds beside the core and
    /// the members beneath it.
    const PRODUCT: [&str; 6] = [
        "atomos-alpha",
        "atomos-beta",
        "atomos-gamma",
        "atomos-delta",
        "atomos-epsilon",
        "atomos-zeta",
    ];

    /// The finding of the core building `name` in.
    fn built(name: &str) -> String {
        format!(
            "{CORE} builds {name} in, and every test with it: the core is written on \
             atomos-arguments, atomos-cbor, atomos-checksum, atomos-diff, atomos-error, \
             atomos-event-loop, atomos-gettext, atomos-hexadecimal, atomos-journal, \
             atomos-monotonic, atomos-mounts, atomos-namespace, atomos-preferences-model, \
             atomos-programs, atomos-syscall, \
             atomos-syscall-process alone, and what needs {name} is a harness \
             crate of its own, atomos-testkit-<job>, which the tests that take it name \
             (CONTRIBUTING §5d rule 3, REQ-DEP-287)"
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DEP-287. Technique: property -- a graph made so
        /// that the core reaches a drawn set of the product's members, each
        /// by a chain of normal and build edges from the core, and the rest
        /// by development edges alone or by edges that lead into the
        /// reached ones, never out of them. Oracle: specification -- the
        /// graph is made from the set, so the members the core builds in
        /// beyond those beneath it are the set, each said once, in
        /// order of name.
        #[test]
        fn the_members_the_core_builds_in_beyond_those_beneath_it_are_each_said(
            reached in proptest::sample::subsequence(PRODUCT.to_vec(), 0..=PRODUCT.len()),
            build_first in any::<bool>(),
        ) {
            let mut members: Vec<&str> = vec![CORE];
            members.extend(BENEATH);
            members.extend(PRODUCT);
            let mut edges: Vec<(&str, &str, &str)> = BENEATH
                .iter()
                .map(|beneath| (CORE, *beneath, NORMAL))
                .collect();
            // A chain from the core through every member drawn: the first
            // edge a build script's where drawn so.
            let mut from = CORE;
            for (place, to) in reached.iter().enumerate() {
                let kind = if place == 0 && build_first { BUILD } else { NORMAL };
                edges.push((from, *to, kind));
                from = *to;
            }
            // Each member not drawn: a development dependency of the core,
            // and a normal one onto a member drawn, which reaches nothing
            // of it.
            for unreached in PRODUCT.iter().filter(|name| !reached.contains(*name)) {
                edges.push((CORE, *unreached, DEV));
                if let Some(first) = reached.first() {
                    edges.push((*unreached, *first, NORMAL));
                }
            }
            let mut expected = reached;
            expected.sort_unstable();
            prop_assert_eq!(
                findings(&graph(&members, &edges)),
                expected.into_iter().map(built).collect::<Vec<_>>()
            );
        }
    }

    /// Verifies: REQ-DEP-287, REQ-DEP-8. Technique: boundary value -- a
    /// core that builds in those beneath it alone, a graph whose
    /// members hold no core, a core Cargo resolved no node for, and a
    /// member the core reaches through itself. Oracle: specification --
    /// the first passes, the second has nothing to judge, the third cannot
    /// be judged and is said so, and the core is never said to build
    /// itself in.
    #[test]
    fn a_core_without_a_node_is_said_and_a_graph_without_one_has_nothing_to_judge() {
        let mut members: Vec<&str> = vec![CORE];
        members.extend(BENEATH);
        let mut edges: Vec<(&str, &str, &str)> = BENEATH
            .iter()
            .map(|beneath| (CORE, *beneath, NORMAL))
            .collect();
        edges.push(("atomos-error", CORE, NORMAL));
        let mut metadata = graph(&members, &edges);
        assert_eq!(findings(&metadata), Vec::<String>::new());
        assert_eq!(
            findings(&graph(&["atomos-alpha"], &[])),
            Vec::<String>::new()
        );
        metadata
            .resolve
            .nodes
            .retain(|node| node.id != "atomos-testkit 1");
        assert_eq!(
            findings(&metadata),
            [
                "atomos-testkit is a member Cargo resolved no node for: what it builds in could \
              not be judged (REQ-DEP-8, REQ-DEP-287)"
            ]
        );
    }
}
