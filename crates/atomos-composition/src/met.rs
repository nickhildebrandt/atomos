// SPDX-License-Identifier: Apache-2.0

//! Which interfaces a composition's components meet: the record's first
//! query, which every check that holds an artefact to what the graph
//! derives asks (decision 0264; the accounts and groups of an image are its
//! first user, roadmap M15.108).
//!
//! A component of the record -- a Debian package, a package atomos built, a
//! module's resource, a build product, a crate -- is there, and meets every
//! interface it is a member of. An interface is a group (`HasMember`, one
//! of n): it is met where as many of its members are met as it needs, which
//! for every interface of decision 0264's grammar is one. Members are
//! components or interfaces themselves -- an account by the package
//! interface of the package that makes it, the package interface by the
//! package installed -- so meeting is a least fixed point over the
//! `has-member` edges, reached from the components upwards, round by round,
//! whatever the graph's order: an interface no component reaches is never
//! met, however its members name one another.

use std::collections::BTreeSet;

use atomos_graph::Relation;

use crate::node::{Interface, Node};
use crate::record::Composition;

impl Composition {
    /// Every interface the composition's components meet, in order.
    ///
    /// An interface with no member is not met; neither is one whose members
    /// are met by fewer components than it needs (decision 0264: "an
    /// interface with members is a group one of them meets; one without is
    /// a node the checks report").
    #[must_use]
    pub fn met(&self) -> BTreeSet<&Interface> {
        let graph = self.graph();
        let mut met: BTreeSet<&Node> = graph
            .nodes()
            .map(|at| &graph[at])
            .filter(|node| matches!(node, Node::Component(_)))
            .collect();
        let groups: Vec<(atomos_graph::Node, usize)> = graph
            .nodes()
            .filter_map(|at| graph.needed(at).map(|needed| (at, needed)))
            .collect();
        // Each round meets every group whose members the rounds before met:
        // as many rounds as the longest chain of groups, and one more that
        // meets none.
        loop {
            let newly: Vec<&Node> = groups
                .iter()
                .filter(|(at, _)| !met.contains(&graph[*at]))
                .filter(|(at, needed)| {
                    graph
                        .dependencies(*at)
                        .filter(|step| {
                            step.relation == Relation::HasMember && met.contains(step.to)
                        })
                        .count()
                        >= *needed
                })
                .map(|(at, _)| &graph[*at])
                .collect();
            if newly.is_empty() {
                break;
            }
            met.extend(newly);
        }
        met.into_iter()
            .filter_map(|node| match node {
                Node::Interface(interface) => Some(interface),
                _ => None,
            })
            .collect()
    }
}
