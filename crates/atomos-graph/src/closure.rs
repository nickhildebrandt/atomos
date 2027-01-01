// SPDX-License-Identifier: Apache-2.0

//! What a node reaches, and why.
//!
//! A closure is every node reachable from some start over some relations:
//! what a module pulls in, what a change to a crate affects. The chain is
//! the answer to "why is this here": a shortest way from one node to
//! another, each edge with its reason -- "pulled in because", as the
//! `PubGrub` resolver explains a conflict as a derivation rather than as a
//! verdict.

use std::collections::VecDeque;

use crate::graph::{Graph, Node, Step};
use crate::relation::Relation;

/// Which way a walk follows the edges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    /// From what depends to what it depends on: what a node pulls in.
    Dependencies,
    /// From what is depended on to what depends on it: what a change to a
    /// node affects.
    Dependents,
}

impl<N, E> Graph<N, E> {
    /// Every node reachable from `start` over the `selected` relations in
    /// `direction`, the start among them, in order.
    #[must_use]
    pub fn closure(
        &self,
        start: &[Node],
        direction: Direction,
        selected: impl Fn(Relation) -> bool,
    ) -> Vec<Node> {
        let mut seen = vec![false; self.len()];
        let mut reached: Vec<usize> = Vec::with_capacity(start.len());
        for node in start {
            if !seen[node.0] {
                seen[node.0] = true;
                reached.push(node.0);
            }
        }
        // `reached` is the stack too: what is below `next` is still to be
        // walked from.
        let mut next = 0;
        while next < reached.len() {
            let node = reached[next];
            next += 1;
            for (_, further) in self.neighbours(node, direction, &selected) {
                if !seen[further] {
                    seen[further] = true;
                    reached.push(further);
                }
            }
        }
        // In order by a sort of what was reached, not a pass over every
        // node: a closure is small beside the graph.
        reached.sort_unstable();
        reached.into_iter().map(Node).collect()
    }

    /// A shortest chain of `selected` edges from `from` to `to` in
    /// `direction`, edge by edge -- the first in the edges' order among the
    /// shortest; empty when `from` is `to`, and `None` when `to` is out of
    /// reach.
    #[must_use]
    pub fn chain(
        &self,
        from: Node,
        to: Node,
        direction: Direction,
        selected: impl Fn(Relation) -> bool,
    ) -> Option<Vec<Step<'_, N, E>>> {
        self.chain_within(from, to, direction, selected, |_| true)
    }

    /// A shortest chain as [`Graph::chain`] finds one, through the nodes
    /// `within` admits alone: every node after `from` is one of them, `to`
    /// among them -- the way a failure took, over what it took down, where
    /// a shorter way runs through what still works.
    #[must_use]
    pub fn chain_within(
        &self,
        from: Node,
        to: Node,
        direction: Direction,
        selected: impl Fn(Relation) -> bool,
        within: impl Fn(Node) -> bool,
    ) -> Option<Vec<Step<'_, N, E>>> {
        // The edge each node was first reached by, and the node before.
        let mut by: Vec<Option<(usize, usize)>> = vec![None; self.len()];
        let mut seen = vec![false; self.len()];
        seen[from.0] = true;
        let mut queue = VecDeque::from([from.0]);
        while let Some(node) = queue.pop_front() {
            if node == to.0 {
                break;
            }
            for (at, next) in self.neighbours(node, direction, &selected) {
                if !seen[next] && within(Node(next)) {
                    seen[next] = true;
                    by[next] = Some((at, node));
                    queue.push_back(next);
                }
            }
        }
        if !seen[to.0] {
            return None;
        }
        let mut chain = Vec::new();
        let mut node = to.0;
        while let Some((at, before)) = by[node] {
            chain.push(self.step(at));
            node = before;
        }
        chain.reverse();
        Some(chain)
    }

    /// A node's neighbours over the `selected` relations in `direction`,
    /// each with the edge's place, in the edges' order.
    pub(crate) fn neighbours<'a>(
        &'a self,
        node: usize,
        direction: Direction,
        selected: &'a impl Fn(Relation) -> bool,
    ) -> impl Iterator<Item = (usize, usize)> + 'a {
        let dependencies = self
            .outgoing(node)
            .filter(move |_| direction == Direction::Dependencies)
            .map(|(at, edge)| (at, edge.relation, edge.to));
        let dependents = self
            .incoming(node)
            .filter(move |_| direction == Direction::Dependents)
            .map(|(at, edge)| (at, edge.relation, edge.from));
        dependencies
            .chain(dependents)
            .filter(|&(_, relation, _)| selected(relation))
            .map(|(at, _, next)| (at, next))
    }
}

#[cfg(test)]
mod tests {
    use super::Direction;
    use crate::graph::{Builder, Graph, Node};
    use crate::relation::{Relation, Strength};

    /// kiosk requires desktop and browser; browser requires apt; desktop
    /// requires apt and observes files.
    fn modules() -> Graph<&'static str> {
        let mut builder = Builder::new();
        for (from, relation, to, reason) in [
            (
                "kiosk",
                Relation::Requires(Strength::Hard),
                "desktop",
                "kiosk.enable",
            ),
            (
                "kiosk",
                Relation::Requires(Strength::Hard),
                "browser",
                "kiosk.url",
            ),
            (
                "browser",
                Relation::Requires(Strength::Hard),
                "apt",
                "installs firefox",
            ),
            (
                "desktop",
                Relation::Requires(Strength::Hard),
                "apt",
                "installs gnome",
            ),
            ("desktop", Relation::Observes, "files", ""),
        ] {
            builder.node(from).node(to).edge(from, relation, to, reason);
        }
        builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn at(graph: &Graph<&'static str>, name: &'static str) -> Node {
        graph
            .node(&name)
            .unwrap_or_else(|| panic!("{name} is a node"))
    }

    fn names(graph: &Graph<&'static str>, nodes: &[Node]) -> Vec<&'static str> {
        nodes.iter().map(|&node| graph[node]).collect()
    }

    #[test]
    fn a_closure_is_what_the_start_reaches_and_the_start_itself() {
        let graph = modules();
        let kiosk = at(&graph, "kiosk");
        let pulled = graph.closure(&[kiosk, kiosk], Direction::Dependencies, Relation::orders);
        assert_eq!(
            names(&graph, &pulled),
            ["apt", "browser", "desktop", "kiosk"]
        );
        let everything = graph.closure(&[kiosk], Direction::Dependencies, |_| true);
        assert_eq!(
            names(&graph, &everything),
            ["apt", "browser", "desktop", "files", "kiosk"]
        );
    }

    #[test]
    fn what_a_change_affects_is_the_closure_over_dependents() {
        let graph = modules();
        let affected = graph.closure(
            &[at(&graph, "apt")],
            Direction::Dependents,
            Relation::orders,
        );
        assert_eq!(
            names(&graph, &affected),
            ["apt", "browser", "desktop", "kiosk"]
        );
        assert_eq!(
            graph.closure(&[], Direction::Dependents, Relation::orders),
            Vec::<Node>::new()
        );
    }

    #[test]
    fn a_chain_is_the_first_shortest_why_with_each_reason() {
        let graph = modules();
        let (kiosk, apt) = (at(&graph, "kiosk"), at(&graph, "apt"));
        let chain = graph
            .chain(kiosk, apt, Direction::Dependencies, Relation::orders)
            .unwrap_or_else(|| panic!("kiosk pulls apt in"));
        let said: Vec<String> = chain.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "kiosk requires browser (kiosk.url)",
                "browser requires apt (installs firefox)"
            ],
            "browser comes before desktop among the edges"
        );
        let back = graph
            .chain(apt, kiosk, Direction::Dependents, Relation::orders)
            .unwrap_or_else(|| panic!("apt affects kiosk"));
        assert_eq!(back.len(), 2);
        assert_eq!(
            graph.chain(kiosk, kiosk, Direction::Dependencies, Relation::orders),
            Some(Vec::new())
        );
        assert_eq!(
            graph.chain(apt, kiosk, Direction::Dependencies, Relation::orders),
            None
        );
        assert_eq!(
            graph.chain(
                at(&graph, "desktop"),
                at(&graph, "files"),
                Direction::Dependencies,
                Relation::orders
            ),
            None,
            "an observation is no requirement"
        );
    }

    /// Verifies: REQ-CONFIG-735. Technique: partition. Oracle: specification.
    ///
    /// The way an interruption is explained runs through what went down
    /// alone: a chain confined to some nodes takes the shortest way among
    /// them, and none where they do not join.
    #[test]
    fn a_chain_within_some_nodes_takes_the_shortest_way_through_them_alone() {
        let graph = modules();
        let (kiosk, apt) = (at(&graph, "kiosk"), at(&graph, "apt"));
        let browser = at(&graph, "browser");
        let through_desktop = graph
            .chain_within(
                kiosk,
                apt,
                Direction::Dependencies,
                Relation::orders,
                |node| node != browser,
            )
            .unwrap_or_else(|| panic!("kiosk pulls apt in through desktop"));
        let said: Vec<String> = through_desktop.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "kiosk requires desktop (kiosk.enable)",
                "desktop requires apt (installs gnome)"
            ],
            "the shorter way by browser is not admitted"
        );
        assert_eq!(
            graph.chain_within(
                kiosk,
                apt,
                Direction::Dependencies,
                Relation::orders,
                |node| node == kiosk || node == apt
            ),
            None,
            "nothing admitted lies between"
        );
        assert_eq!(
            graph.chain_within(
                kiosk,
                kiosk,
                Direction::Dependencies,
                Relation::orders,
                |_| false
            ),
            Some(Vec::new()),
            "the start needs no admission"
        );
    }
}
