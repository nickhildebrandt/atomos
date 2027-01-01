// SPDX-License-Identifier: Apache-2.0

//! The order a graph's nodes come in, and every cycle that leaves none.
//!
//! **Levels.** A node is in level 0 when it depends on nothing, and
//! otherwise one level after the last of what it depends on: the longest
//! path from a node without dependencies, Kahn's algorithm taken a round at
//! a time. Each level is in the nodes' own order, so the order is total and
//! the same on every machine, and the nodes of one level depend on none of
//! each other -- what may run side by side is read off it.
//!
//! **Cycles.** Where no order exists, the answer is not "sorting failed"
//! and not the set of everything left over. It is each strongly connected
//! component of what is left (Tarjan's, without recursion), the shortest
//! cycle through its first node as the edges that make it, each with its
//! relation and its reason, and apart from them what only waits for a
//! cycle -- a node that is not on one is not where to look.

use std::collections::VecDeque;
use std::fmt;

use crate::graph::{Graph, Node, Step};
use crate::relation::Relation;

/// The nodes in levels, what everything depends on first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    levels: Vec<Vec<Node>>,
}

impl Order {
    /// The levels: each node after everything it depends on, the nodes of
    /// one level in their own order.
    #[must_use]
    pub fn levels(&self) -> &[Vec<Node>] {
        &self.levels
    }

    /// Every node, level after level.
    pub fn iter(&self) -> impl Iterator<Item = Node> {
        self.levels.iter().flatten().copied()
    }
}

/// One cycle: the nodes caught in it, and a shortest way round it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cycle<'g, N, E> {
    /// Every node of the strongly connected component, in order: each
    /// depends on each of the others, through some way round.
    pub members: Vec<&'g N>,
    /// A shortest cycle through the first of them, edge by edge, from it
    /// back to it.
    pub path: Vec<Step<'g, N, E>>,
}

atomos_error::error! {
    /// Why a graph has no order: its cycles, and what waits for them.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Cyclic<'g, N, E>
    where
        N: fmt::Display,
        E: fmt::Display,
    {
        /// Each cycle, in the order of its first node.
        pub cycles: Vec<Cycle<'g, N, E>>,
        /// The nodes on no cycle that depend on one, in order.
        pub waiting: Vec<&'g N>,
    }
}

impl<'g, N, E> fmt::Display for Cyclic<'g, N, E> where
    N: fmt::Display,
    E: fmt::Display, {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { cycles, waiting } = self;
        write!(formatter, "{}", sentence(cycles, waiting))
    }
}

/// A cycle and what waits, as one sentence.
fn sentence<N: fmt::Display, E: fmt::Display>(
    cycles: &[Cycle<'_, N, E>],
    waiting: &[&N],
) -> String {
    let paths: Vec<String> = cycles
        .iter()
        .map(|cycle| {
            cycle
                .path
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .collect();
    let names: Vec<String> = waiting.iter().map(ToString::to_string).collect();
    let waiting = if names.is_empty() {
        String::new()
    } else {
        format!(
            ". Waiting for them, on no cycle themselves: {}",
            names.join(", ")
        )
    };
    format!(
        "no order satisfies every edge, because of {} cycle(s): {}{waiting}",
        cycles.len(),
        paths.join("; ")
    )
}

impl<N, E> Graph<N, E> {
    /// The order the `selected` relations make: every node after what it
    /// depends on through them, in [`Order::levels`].
    ///
    /// # Errors
    ///
    /// [`Cyclic`], naming each cycle and why each of its edges is there.
    pub fn order(&self, selected: impl Fn(Relation) -> bool) -> Result<Order, Cyclic<'_, N, E>>
    where
        N: fmt::Display,
        E: fmt::Display,
    {
        let mut waiting_on: Vec<usize> = (0..self.len())
            .map(|node| {
                self.outgoing(node)
                    .filter(|(_, edge)| selected(edge.relation))
                    .count()
            })
            .collect();
        let mut level: Vec<usize> = (0..self.len())
            .filter(|&node| waiting_on[node] == 0)
            .collect();
        let mut levels = Vec::new();
        let mut placed = 0;
        while !level.is_empty() {
            let mut next = Vec::new();
            for &node in &level {
                for (_, edge) in self.incoming(node) {
                    if selected(edge.relation) {
                        waiting_on[edge.from] -= 1;
                        if waiting_on[edge.from] == 0 {
                            next.push(edge.from);
                        }
                    }
                }
            }
            next.sort_unstable();
            placed += level.len();
            levels.push(level.into_iter().map(Node).collect());
            level = next;
        }
        if placed == self.len() {
            return Ok(Order { levels });
        }
        let left: Vec<bool> = waiting_on.iter().map(|&count| count > 0).collect();
        Err(self.cyclic(&left, &selected))
    }

    /// The cycles among the nodes `left` holds, and what of them only
    /// waits.
    fn cyclic(&self, left: &[bool], selected: &impl Fn(Relation) -> bool) -> Cyclic<'_, N, E>
    where
        N: fmt::Display,
        E: fmt::Display,
    {
        let components = self.components(left, selected);
        let mut on_a_cycle = vec![false; self.len()];
        let cycles = components
            .into_iter()
            .map(|members| {
                for &member in &members {
                    on_a_cycle[member] = true;
                }
                let path = self.shortest_round(&members, selected);
                Cycle {
                    members: members.iter().map(|&member| &self[Node(member)]).collect(),
                    path: path.into_iter().map(|at| self.step(at)).collect(),
                }
            })
            .collect();
        let waiting = (0..self.len())
            .filter(|&node| left[node] && !on_a_cycle[node])
            .map(|node| &self[Node(node)])
            .collect();
        Cyclic { cycles, waiting }
    }

    /// The strongly connected components among `left` that hold a cycle --
    /// two nodes or more, or one with an edge to itself -- each in order,
    /// and in the order of their first nodes. Tarjan's algorithm, with a
    /// stack of its own rather than recursion, which a long chain would
    /// take past the thread's.
    fn components(&self, left: &[bool], selected: &impl Fn(Relation) -> bool) -> Vec<Vec<usize>> {
        const UNSEEN: usize = usize::MAX;
        let mut index = vec![UNSEEN; self.len()];
        let mut lowest = vec![0; self.len()];
        let mut stacked = vec![false; self.len()];
        let mut stack: Vec<usize> = Vec::new();
        let mut found = Vec::new();
        let mut next = 0;
        // Each frame: a node and how far through its edges the walk is.
        let mut frames: Vec<(usize, usize)> = Vec::new();
        for root in (0..self.len()).filter(|&node| left[node]) {
            if index[root] != UNSEEN {
                continue;
            }
            index[root] = next;
            lowest[root] = next;
            next += 1;
            stack.push(root);
            stacked[root] = true;
            frames.push((root, self.out_range(root).start));
            while let Some(&mut (node, ref mut at)) = frames.last_mut() {
                if *at < self.out_range(node).end {
                    let edge = self.edges()[*at];
                    *at += 1;
                    if !selected(edge.relation) || !left[edge.to] {
                        continue;
                    }
                    if index[edge.to] == UNSEEN {
                        index[edge.to] = next;
                        lowest[edge.to] = next;
                        next += 1;
                        stack.push(edge.to);
                        stacked[edge.to] = true;
                        frames.push((edge.to, self.out_range(edge.to).start));
                    } else if stacked[edge.to] {
                        lowest[node] = lowest[node].min(index[edge.to]);
                    }
                    continue;
                }
                frames.pop();
                if let Some(&(parent, _)) = frames.last() {
                    lowest[parent] = lowest[parent].min(lowest[node]);
                }
                if lowest[node] == index[node] {
                    let mut component = Vec::new();
                    while let Some(member) = stack.pop() {
                        stacked[member] = false;
                        component.push(member);
                        if member == node {
                            break;
                        }
                    }
                    let looped = self
                        .outgoing(node)
                        .any(|(_, edge)| edge.to == node && selected(edge.relation));
                    if component.len() > 1 || looped {
                        component.sort_unstable();
                        found.push(component);
                    }
                }
            }
        }
        found.sort_unstable();
        found
    }

    /// A shortest cycle through the first of `members`, a strongly
    /// connected component: breadth first from it, over the edges in their
    /// order, to the first edge back to it.
    fn shortest_round(
        &self,
        members: &[usize],
        selected: &impl Fn(Relation) -> bool,
    ) -> Vec<usize> {
        let start = members[0];
        let inside = |node: usize| members.binary_search(&node).is_ok();
        // The edge each node was first reached by.
        let mut by: Vec<Option<usize>> = vec![None; self.len()];
        let mut queue = VecDeque::from([start]);
        let mut closing = None;
        'search: while let Some(node) = queue.pop_front() {
            for (at, edge) in self.outgoing(node) {
                if !selected(edge.relation) || !inside(edge.to) {
                    continue;
                }
                if edge.to == start {
                    closing = Some(at);
                    break 'search;
                }
                if by[edge.to].is_none() {
                    by[edge.to] = Some(at);
                    queue.push_back(edge.to);
                }
            }
        }
        // A strongly connected component holding a cycle has a way back to
        // its first node, so the search closed it.
        let mut path: Vec<usize> = closing.into_iter().collect();
        let mut node = path.first().map_or(start, |&at| self.edges()[at].from);
        while let Some(at) = (node != start).then(|| by[node]).flatten() {
            path.push(at);
            node = self.edges()[at].from;
        }
        path.reverse();
        path
    }
}

#[cfg(test)]
mod tests {
    use crate::graph::{Builder, Graph};
    use crate::relation::{Relation, Strength};

    /// A graph from edges of one relation, every name in them a node.
    fn graph(edges: &[(&'static str, Relation, &'static str)]) -> Graph<&'static str> {
        let mut builder = Builder::new();
        for &(from, relation, to) in edges {
            builder.node(from).node(to).edge(from, relation, to, "");
        }
        builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The order's levels, by name.
    fn levels(graph: &Graph<&'static str>) -> Vec<Vec<&'static str>> {
        let order = graph
            .order(Relation::orders)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let flat: Vec<&str> = order.iter().map(|node| graph[node]).collect();
        let levels: Vec<Vec<&'static str>> = order
            .levels()
            .iter()
            .map(|level| level.iter().map(|&node| graph[node]).collect())
            .collect();
        assert_eq!(
            flat,
            levels.concat(),
            "the order is its levels, one after another"
        );
        levels
    }

    #[test]
    fn each_node_is_one_level_after_the_last_of_what_it_depends_on() {
        let graph = graph(&[
            ("systemd", Relation::OrderedAfter, "apt"),
            ("ssh", Relation::Requires(Strength::Hard), "systemd"),
            ("ssh", Relation::OrderedAfter, "apt"),
            ("files", Relation::Requires(Strength::Soft), "apt"),
            ("zebra", Relation::Observes, "ssh"),
        ]);
        assert_eq!(
            levels(&graph),
            [vec!["apt", "zebra"], vec!["files", "systemd"], vec!["ssh"]],
            "an observation orders nothing, and a level is in the names' order"
        );
    }

    #[test]
    fn a_cycle_is_named_by_its_shortest_way_round_and_apart_from_what_waits() {
        // c -> a closes the shortest way round; a -> d -> e -> b is longer.
        let graph = graph(&[
            ("a", Relation::OrderedAfter, "b"),
            ("a", Relation::OrderedAfter, "d"),
            ("b", Relation::OrderedAfter, "c"),
            ("c", Relation::OrderedAfter, "a"),
            ("d", Relation::OrderedAfter, "e"),
            ("e", Relation::OrderedAfter, "b"),
            ("w", Relation::OrderedAfter, "a"),
            ("x", Relation::OrderedAfter, "w"),
            ("free", Relation::OrderedAfter, "root"),
        ]);
        let error = graph.order(Relation::orders).expect_err("a cycle");
        assert_eq!(error.cycles.len(), 1);
        let cycle = &error.cycles[0];
        assert_eq!(cycle.members, [&"a", &"b", &"c", &"d", &"e"]);
        let path: Vec<String> = cycle.path.iter().map(ToString::to_string).collect();
        assert_eq!(
            path,
            ["a comes after b", "b comes after c", "c comes after a"]
        );
        assert_eq!(error.waiting, [&"w", &"x"]);
        assert_eq!(
            error.to_string(),
            "no order satisfies every edge, because of 1 cycle(s): a comes after b, b comes after c, \
             c comes after a. Waiting for them, on no cycle themselves: w, x"
        );
    }

    #[test]
    fn a_node_reached_twice_on_the_way_round_keeps_the_first_edge_it_was_reached_by() {
        // d is reached from b and from c; the way round goes by b, the
        // first in the edges' order.
        let graph = graph(&[
            ("a", Relation::OrderedAfter, "b"),
            ("a", Relation::OrderedAfter, "c"),
            ("b", Relation::OrderedAfter, "d"),
            ("c", Relation::OrderedAfter, "d"),
            ("d", Relation::OrderedAfter, "a"),
        ]);
        let error = graph.order(Relation::orders).expect_err("a cycle");
        let path: Vec<String> = error.cycles[0]
            .path
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            path,
            ["a comes after b", "b comes after d", "d comes after a"]
        );
    }

    #[test]
    fn a_node_that_depends_on_itself_is_a_cycle_of_one_and_each_cycle_is_named() {
        let graph = graph(&[
            ("self", Relation::Requires(Strength::Hard), "self"),
            ("p", Relation::OrderedAfter, "q"),
            ("q", Relation::OrderedAfter, "p"),
            ("q", Relation::Contains, "free"),
        ]);
        let error = graph.order(Relation::orders).expect_err("two cycles");
        let members: Vec<Vec<&str>> = error
            .cycles
            .iter()
            .map(|cycle| cycle.members.iter().map(|&&name| name).collect())
            .collect();
        assert_eq!(members, [vec!["p", "q"], vec!["self"]]);
        assert_eq!(error.waiting, Vec::<&&str>::new());
        assert_eq!(
            error.to_string(),
            "no order satisfies every edge, because of 2 cycle(s): p comes after q, q comes after p; \
             self requires self"
        );
    }

    #[test]
    fn a_cycle_in_relations_not_selected_orders_nothing() {
        let graph = graph(&[
            ("p", Relation::Uses, "q"),
            ("q", Relation::Uses, "p"),
            ("q", Relation::OrderedAfter, "r"),
        ]);
        assert_eq!(levels(&graph), [vec!["p", "r"], vec!["q"]]);
    }

    #[test]
    fn a_chain_longer_than_any_stack_is_ordered_and_its_cycle_found() {
        // Recursion would take the thread's stack past its end here.
        const LENGTH: u32 = 200_000;
        let mut builder = Builder::new();
        for node in 0..LENGTH {
            builder.node(node);
            if node > 0 {
                builder.edge(node, Relation::OrderedAfter, node - 1, "");
            }
        }
        let acyclic = builder
            .clone()
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let order = acyclic
            .order(Relation::orders)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(order.levels().len(), 200_000);
        builder.edge(0, Relation::OrderedAfter, LENGTH - 1, "");
        let cyclic = builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let error = cyclic.order(Relation::orders).expect_err("one long cycle");
        assert_eq!(error.cycles[0].members.len(), 200_000);
        assert_eq!(error.cycles[0].path.len(), 200_000);
    }
}
