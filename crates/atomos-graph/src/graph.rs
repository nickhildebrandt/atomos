// SPDX-License-Identifier: Apache-2.0

//! A graph, made once and read by every analysis: its nodes in their own
//! order, each edge with its relation and the reason it was drawn, and both
//! directions of adjacency.
//!
//! Nothing here depends on the order the nodes and edges were handed in. A
//! node's handle is its rank among the nodes, an edge's place is its rank
//! among the edges, and every walk visits neighbours in that order -- so
//! two machines that hand over one graph in two orders get one answer, to
//! the byte, which a plan signed by its digest needs (Q-358).

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Index;

use crate::relation::Relation;

/// A node of a [`Graph`]: its rank among the graph's nodes, so that handles
/// order as their nodes do. A handle means something only for the graph that
/// gave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Node(pub(crate) usize);

impl Node {
    /// The node's rank among its graph's nodes, from 0.
    #[must_use]
    pub fn index(self) -> usize {
        self.0
    }
}

/// One edge as an analysis explains itself by: "`from` *relation* `to`",
/// because `reason`. It holds only references, so it copies whatever `N`
/// and `E` are.
#[derive(Debug, PartialEq, Eq)]
pub struct Step<'g, N, E> {
    /// What depends.
    pub from: &'g N,
    /// How.
    pub relation: Relation,
    /// On what.
    pub to: &'g N,
    /// Why the edge was drawn: whoever declared it, and where.
    pub reason: &'g E,
}

impl<N, E> Clone for Step<'_, N, E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<N, E> Copy for Step<'_, N, E> {}

impl<N: fmt::Display, E: fmt::Display> fmt::Display for Step<'_, N, E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {} {}", self.from, self.relation, self.to)?;
        let reason = self.reason.to_string();
        if reason.is_empty() {
            Ok(())
        } else {
            write!(formatter, " ({reason})")
        }
    }
}

atomos_error::error! {
    /// Why a graph cannot be made.
    #[derive(Debug)]
    pub enum Error<N> {
        /// An edge names a node the graph was not given.
        Unknown {
            /// Where the edge starts.
            from: N,
            /// Its relation.
            relation: Relation,
            /// Where it ends.
            to: N,
            /// Which of the two the graph does not hold.
            missing: N,
        },

        /// A node that is no group is said to have a member.
        NoGroup {
            /// The member.
            member: N,
            /// What it names as its group.
            group: N,
        },

        /// A group that can never work, or that nothing could ever fail.
        Threshold {
            /// The group.
            group: N,
            /// How many of its members it needs.
            needed: usize,
            /// How many it has.
            members: usize,
        },

        /// One group declared twice, with two counts.
        Thresholds {
            /// The group.
            group: N,
            /// The smaller of the two counts.
            smaller: usize,
            /// The larger.
            larger: usize,
        },
    }
}

impl<N: fmt::Display> fmt::Display for Error<N> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown {
                from,
                relation,
                to,
                missing,
            } => write!(
                formatter,
                "the edge \"{from} {relation} {to}\" names {missing}, which is no node of the graph"
            ),
            Self::NoGroup { member, group } => write!(
                formatter,
                "{group} has the member {member}, but {group} is declared no group: a group needs a count"
            ),
            Self::Threshold {
                group,
                needed,
                members,
            } => write!(
                formatter,
                "the group {group} needs {needed} of its {members} member(s): a group needs at least one, \
         and no more than it has"
            ),
            Self::Thresholds {
                group,
                smaller,
                larger,
            } => write!(
                formatter,
                "the group {group} is declared to need {smaller} of its members, and {larger}"
            ),
        }
    }
}

/// An edge as the graph keeps it: by its nodes' ranks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Edge {
    pub(crate) from: usize,
    pub(crate) to: usize,
    pub(crate) relation: Relation,
}

/// What a graph is made from: its nodes, its groups and its edges, in any
/// order.
#[derive(Debug, Clone)]
pub struct Builder<N, E = &'static str> {
    nodes: Vec<N>,
    groups: Vec<(N, usize)>,
    edges: Vec<(N, Relation, N, E)>,
}

impl<N, E> Default for Builder<N, E> {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            groups: Vec::new(),
            edges: Vec::new(),
        }
    }
}

impl<N: Ord + Clone + fmt::Debug + fmt::Display, E: Ord> Builder<N, E> {
    /// Nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A node. Given twice, it is one node.
    pub fn node(&mut self, node: N) -> &mut Self {
        self.nodes.push(node);
        self
    }

    /// A group: a node that works while at least `needed` of its members --
    /// the nodes it [`Relation::HasMember`] -- do, and whose own
    /// failure-carrying edges hold besides.
    pub fn group(&mut self, group: N, needed: usize) -> &mut Self {
        self.nodes.push(group.clone());
        self.groups.push((group, needed));
        self
    }

    /// An edge: `from` *relation* `to`, drawn for `reason`. Both are nodes
    /// given by [`Builder::node`] or [`Builder::group`]; the same edge
    /// given twice is one edge, its reason the first in their order.
    pub fn edge(&mut self, from: N, relation: Relation, to: N, reason: E) -> &mut Self {
        self.edges.push((from, relation, to, reason));
        self
    }

    /// The graph.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] for an edge that names a node not given -- the
    /// first such edge by start, relation, end and reason --,
    /// [`Error::Thresholds`] for a group given two counts,
    /// [`Error::NoGroup`] for a member of a node that is no group and
    /// [`Error::Threshold`] for a group that needs none of its members or
    /// more than it has -- each for the first in the nodes' order. The
    /// refusal, like the graph, is the same for the same input in any
    /// order.
    pub fn build(self) -> Result<Graph<N, E>, Error<N>> {
        let Self {
            mut nodes,
            mut groups,
            mut edges,
        } = self;
        nodes.sort();
        nodes.dedup();
        edges.sort();
        let rank = |node: &N| nodes.binary_search(node).ok();

        let mut kept: Vec<(Edge, E)> = Vec::with_capacity(edges.len());
        for (from, relation, to, reason) in edges {
            match (rank(&from), rank(&to)) {
                (Some(start), Some(end)) => kept.push((
                    Edge {
                        from: start,
                        to: end,
                        relation,
                    },
                    reason,
                )),
                (start, _) => {
                    let missing = if start.is_none() {
                        from.clone()
                    } else {
                        to.clone()
                    };
                    return Err(Error::Unknown {
                        from,
                        relation,
                        to,
                        missing,
                    });
                }
            }
        }
        // One edge for one start, relation and end: the same edge drawn for
        // two reasons keeps the first in their order, so that a membership
        // is counted once.
        kept.sort();
        kept.dedup_by(|later, earlier| later.0 == earlier.0);

        groups.sort();
        groups.dedup();
        let mut needed: Vec<usize> = vec![0; nodes.len()];
        let mut declared: BTreeMap<usize, usize> = BTreeMap::new();
        for (group, count) in groups {
            // Every group was given as a node too, so it has its rank.
            let at = nodes.partition_point(|node| node < &group);
            // Sorted, so the count declared before is the smaller.
            if let Some(smaller) = declared.insert(at, count) {
                return Err(Error::Thresholds {
                    group,
                    smaller,
                    larger: count,
                });
            }
            needed[at] = count;
        }

        let mut members: Vec<usize> = vec![0; nodes.len()];
        for (edge, _) in &kept {
            if edge.relation == Relation::HasMember {
                if !declared.contains_key(&edge.from) {
                    return Err(Error::NoGroup {
                        group: nodes[edge.from].clone(),
                        member: nodes[edge.to].clone(),
                    });
                }
                members[edge.from] += 1;
            }
        }
        for (&group, &count) in &declared {
            if count == 0 || count > members[group] {
                return Err(Error::Threshold {
                    group: nodes[group].clone(),
                    needed: count,
                    members: members[group],
                });
            }
        }

        Ok(Graph::assembled(nodes, needed, kept))
    }
}

impl<N: Ord, E: Ord> Graph<N, E> {
    /// A graph of the `nodes` and every node an edge names, and the
    /// `edges`, in any order: no edge to a node not given, and no group
    /// declared, so nothing in it to refuse -- a node with members
    /// ([`Relation::HasMember`]) is a group that needs all of them, the
    /// count no edge could get wrong. The same edge given twice is one
    /// edge, its reason the first in their order, as [`Builder::build`]
    /// keeps it.
    #[must_use]
    pub fn of_edges(
        nodes: impl IntoIterator<Item = N>,
        edges: impl IntoIterator<Item = (N, Relation, N, E)>,
    ) -> Self {
        let mut edges: Vec<(N, Relation, N, E)> = edges.into_iter().collect();
        edges.sort();
        let mut named: Vec<N> = nodes.into_iter().collect();
        let mut kept: Vec<(usize, Relation, usize, E)> = Vec::with_capacity(edges.len());
        // Each edge's ends among the nodes, by their place in `named`
        // first: their ranks are known once every node is.
        for (from, relation, to, reason) in edges {
            named.push(from);
            named.push(to);
            kept.push((named.len() - 2, relation, named.len() - 1, reason));
        }
        let mut sorted: Vec<(usize, &N)> = named.iter().enumerate().collect();
        sorted.sort_by(|left, right| left.1.cmp(right.1));
        // Each place's rank: how many distinct nodes sort below its node.
        let mut rank = vec![0; named.len()];
        let mut distinct = 0;
        for (at, &(place, node)) in sorted.iter().enumerate() {
            if at > 0 && sorted[at - 1].1 != node {
                distinct += 1;
            }
            rank[place] = distinct;
        }
        let mut kept: Vec<(Edge, E)> = kept
            .into_iter()
            .map(|(from, relation, to, reason)| {
                (
                    Edge {
                        from: rank[from],
                        to: rank[to],
                        relation,
                    },
                    reason,
                )
            })
            .collect();
        kept.sort();
        kept.dedup_by(|later, earlier| later.0 == earlier.0);
        named.sort();
        named.dedup();
        let mut needed = vec![0; named.len()];
        for (edge, _) in &kept {
            if edge.relation == Relation::HasMember {
                needed[edge.from] += 1;
            }
        }
        Self::assembled(named, needed, kept)
    }
}

impl<N, E> Graph<N, E> {
    /// The graph of `nodes` in their own order, what each `needed` of its
    /// members, and the `kept` edges, sorted and one for each start, end
    /// and relation: both directions of adjacency worked out.
    fn assembled(nodes: Vec<N>, needed: Vec<usize>, kept: Vec<(Edge, E)>) -> Self {
        let (edges, reasons): (Vec<Edge>, Vec<E>) = kept.into_iter().unzip();
        let outgoing = offsets(nodes.len(), edges.iter().map(|edge| edge.from));
        let mut incoming: Vec<usize> = (0..edges.len()).collect();
        incoming.sort_by_key(|&at| (edges[at].to, edges[at].from, edges[at].relation, at));
        let incoming_offsets = offsets(nodes.len(), incoming.iter().map(|&at| edges[at].to));
        Graph {
            nodes,
            needed,
            edges,
            reasons,
            outgoing,
            incoming,
            incoming_offsets,
        }
    }
}

/// Where each node's run of a sorted list of edges starts: `offsets[v]` to
/// `offsets[v + 1]`.
fn offsets(nodes: usize, sorted: impl Iterator<Item = usize>) -> Vec<usize> {
    let mut offsets = vec![0; nodes + 1];
    for node in sorted {
        offsets[node + 1] += 1;
    }
    for at in 0..nodes {
        offsets[at + 1] += offsets[at];
    }
    offsets
}

/// The graph: its nodes, groups and edges, held for reading.
#[derive(Debug, Clone)]
pub struct Graph<N, E = &'static str> {
    /// The nodes in their own order.
    nodes: Vec<N>,
    /// What each node needs of its members: 0 for a node that is no group.
    needed: Vec<usize>,
    /// Sorted by start, end and relation, one edge for each.
    edges: Vec<Edge>,
    /// Each edge's reason, at the edge's place.
    reasons: Vec<E>,
    /// Each node's edges are `edges[outgoing[v]..outgoing[v + 1]]`.
    outgoing: Vec<usize>,
    /// The edges' places sorted by end, start and relation; each node's are
    /// `incoming[incoming_offsets[v]..incoming_offsets[v + 1]]`.
    incoming: Vec<usize>,
    /// Where each node's run of `incoming` starts.
    incoming_offsets: Vec<usize>,
}

impl<N: Ord, E> Graph<N, E> {
    /// The handle of a node, if the graph holds it.
    #[must_use]
    pub fn node(&self, node: &N) -> Option<Node> {
        self.nodes.binary_search(node).ok().map(Node)
    }
}

impl<N, E> Graph<N, E> {
    /// How many nodes it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Every node, in order.
    pub fn nodes(&self) -> impl ExactSizeIterator<Item = Node> {
        (0..self.nodes.len()).map(Node)
    }

    /// How many edges it holds.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// How many of its members a group needs; `None` for a node that is no
    /// group.
    #[must_use]
    pub fn needed(&self, node: Node) -> Option<usize> {
        Some(self.needed[node.0]).filter(|&count| count > 0)
    }

    /// A node's edges out, in order: what it depends on, each edge as an
    /// explanation reads it.
    pub fn dependencies(&self, node: Node) -> impl Iterator<Item = Step<'_, N, E>> {
        self.outgoing(node.0).map(|(at, _)| self.step(at))
    }

    /// A node's edges in, in order: what depends on it.
    pub fn dependents(&self, node: Node) -> impl Iterator<Item = Step<'_, N, E>> {
        self.incoming(node.0).map(|(at, _)| self.step(at))
    }

    /// Where a node's edges out are among [`Graph::edges`].
    pub(crate) fn out_range(&self, node: usize) -> std::ops::Range<usize> {
        self.outgoing[node]..self.outgoing[node + 1]
    }

    /// A node's edges out, in order: what it depends on.
    pub(crate) fn outgoing(&self, node: usize) -> impl Iterator<Item = (usize, &Edge)> {
        (self.outgoing[node]..self.outgoing[node + 1]).map(|at| (at, &self.edges[at]))
    }

    /// A node's edges in, in order: what depends on it.
    pub(crate) fn incoming(&self, node: usize) -> impl Iterator<Item = (usize, &Edge)> {
        self.incoming[self.incoming_offsets[node]..self.incoming_offsets[node + 1]]
            .iter()
            .map(|&at| (at, &self.edges[at]))
    }

    /// An edge, as an explanation reads it.
    pub(crate) fn step(&self, at: usize) -> Step<'_, N, E> {
        let edge = &self.edges[at];
        Step {
            from: &self.nodes[edge.from],
            relation: edge.relation,
            to: &self.nodes[edge.to],
            reason: &self.reasons[at],
        }
    }

    /// Every node's value, in order.
    pub(crate) fn values(&self) -> &[N] {
        &self.nodes
    }

    /// Every edge's reason, at the edge's place.
    pub(crate) fn reasons(&self) -> &[E] {
        &self.reasons
    }

    /// Every edge's place, in order.
    pub(crate) fn edges(&self) -> &[Edge] {
        &self.edges
    }

    /// What each node needs of its members: 0 for a node that is no group.
    pub(crate) fn thresholds(&self) -> &[usize] {
        &self.needed
    }
}

impl<N, E> Index<Node> for Graph<N, E> {
    type Output = N;

    fn index(&self, node: Node) -> &N {
        &self.nodes[node.0]
    }
}

#[cfg(test)]
mod tests {
    use super::{Builder, Error, Graph, Node, Step};
    use crate::relation::{Relation, Strength};

    /// A graph of three nodes and an edge drawn twice.
    fn small() -> Graph<&'static str> {
        let mut builder = Builder::new();
        builder
            .node("c")
            .node("a")
            .node("b")
            .node("a")
            .edge("c", Relation::OrderedAfter, "a", "second")
            .edge("c", Relation::OrderedAfter, "a", "first")
            .edge("b", Relation::Requires(Strength::Hard), "a", "");
        builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn nodes_are_ranked_in_their_own_order_and_given_twice_are_one() {
        let graph = small();
        assert_eq!((graph.len(), graph.is_empty()), (3, false));
        let names: Vec<&str> = graph.nodes().map(|node| graph[node]).collect();
        assert_eq!(names, ["a", "b", "c"]);
        assert_eq!(graph.node(&"b").map(Node::index), Some(1));
        assert_eq!(graph.node(&"d"), None);
        assert_eq!(graph.needed(Node(0)), None);
    }

    #[test]
    fn an_edge_drawn_twice_is_one_edge_with_the_first_reason() {
        let graph = small();
        assert_eq!(graph.edge_count(), 2);
        let steps: Vec<String> = (0..graph.edge_count())
            .map(|at| graph.step(at).to_string())
            .collect();
        assert_eq!(steps, ["b requires a", "c comes after a (first)"]);
        let incoming: Vec<usize> = graph.incoming(0).map(|(at, _)| at).collect();
        assert_eq!(incoming, [0, 1], "a is depended on by b, then by c");
    }

    #[test]
    fn a_node_s_edges_are_read_either_way_with_their_reasons() {
        let graph = small();
        let at = |name: &str| graph.node(&name).expect("a node of the graph");
        let out: Vec<String> = graph
            .dependencies(at("c"))
            .map(|step| step.to_string())
            .collect();
        assert_eq!(out, ["c comes after a (first)"]);
        let into: Vec<String> = graph
            .dependents(at("a"))
            .map(|step| step.to_string())
            .collect();
        assert_eq!(into, ["b requires a", "c comes after a (first)"]);
        assert_eq!(graph.dependents(at("c")).count(), 0);
    }

    #[test]
    fn an_empty_graph_is_one() {
        let graph: Graph<u8> = Builder::new()
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(graph.is_empty());
        assert_eq!(graph.nodes().len(), 0);
    }

    #[test]
    fn an_edge_to_a_node_not_given_names_the_missing_one() {
        for (from, to, missing) in [("a", "z", "z"), ("y", "a", "y")] {
            let mut builder = Builder::new();
            builder.node("a").edge(from, Relation::OrderedAfter, to, "");
            let error = builder.build().expect_err("an edge to nowhere");
            assert!(
                matches!(&error, Error::Unknown { missing: named, .. } if *named == missing),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!(
                error.to_string(),
                format!(
                    "the edge \"{from} comes after {to}\" names {missing}, which is no node of the graph"
                )
            );
        }
    }

    #[test]
    fn a_member_of_a_node_that_is_no_group_is_refused() {
        let mut builder = Builder::new();
        builder
            .node("m")
            .node("g")
            .edge("g", Relation::HasMember, "m", "");
        let error = builder.build().expect_err("g is no group");
        assert!(
            matches!(
                error,
                Error::NoGroup {
                    member: "m",
                    group: "g"
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "g has the member m, but g is declared no group: a group needs a count"
        );
    }

    #[test]
    fn a_group_that_needs_none_or_more_than_it_has_is_refused() {
        for needed in [0, 2] {
            let mut builder = Builder::new();
            builder
                .group("g", needed)
                .node("m")
                .edge("g", Relation::HasMember, "m", "");
            let error = builder.build().expect_err("no such group works");
            assert!(
                matches!(
                    error,
                    Error::Threshold {
                        group: "g",
                        members: 1,
                        ..
                    }
                ),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!(
                error.to_string(),
                format!(
                    "the group g needs {needed} of its 1 member(s): a group needs at least one, and no \
                     more than it has"
                )
            );
        }
    }

    #[test]
    fn a_group_given_two_counts_is_refused_and_one_count_twice_is_one() {
        let mut builder = Builder::new();
        builder
            .group("g", 2)
            .group("g", 1)
            .node("m")
            .edge("g", Relation::HasMember, "m", "");
        let error = builder.build().expect_err("two counts");
        assert!(
            matches!(
                error,
                Error::Thresholds {
                    group: "g",
                    smaller: 1,
                    larger: 2
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "the group g is declared to need 1 of its members, and 2"
        );

        let mut builder = Builder::new();
        builder
            .group("g", 1)
            .group("g", 1)
            .node("m")
            .edge("g", Relation::HasMember, "m", "");
        let graph = builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(graph.needed(Node(0)), Some(1));
    }

    #[test]
    fn a_graph_of_plain_edges_ranks_their_ends_and_needs_all_members_of_a_group() {
        let graph = Graph::of_edges(
            ["c"],
            [
                ("g", Relation::HasMember, "b", ""),
                ("c", Relation::OrderedAfter, "a", "second"),
                ("g", Relation::HasMember, "a", "first"),
                ("c", Relation::OrderedAfter, "a", "first"),
            ],
        );
        let names: Vec<&str> = graph.nodes().map(|node| graph[node]).collect();
        assert_eq!(names, ["a", "b", "c", "g"]);
        assert_eq!(graph.needed(Node(3)), Some(2), "g needs both its members");
        assert_eq!(graph.needed(Node(2)), None, "c has no member");
        let steps: Vec<String> = (0..graph.edge_count())
            .map(|at| graph.step(at).to_string())
            .collect();
        assert_eq!(
            steps,
            [
                "c comes after a (first)",
                "g has the member a (first)",
                "g has the member b"
            ]
        );
    }

    #[test]
    fn a_step_reads_as_a_sentence_and_its_reason_beside_it() {
        let step = Step {
            from: &"ssh",
            relation: Relation::Requires(Strength::Soft),
            to: &"keyring",
            reason: &"",
        };
        assert_eq!(step.to_string(), "ssh wants keyring");
        let step = Step {
            reason: &"its after() names it",
            ..step
        };
        assert_eq!(step.to_string(), "ssh wants keyring (its after() names it)");
    }

    #[test]
    fn a_step_copies_whatever_its_nodes_and_reasons_are() {
        /// A reason that cannot be cloned: a step holds only a reference.
        #[derive(Debug, PartialEq, Eq)]
        struct Reason;

        fn twice<T: Clone>(value: &T) -> (T, T) {
            (value.clone(), value.clone())
        }

        let step = Step {
            from: &"ssh",
            relation: Relation::Uses,
            to: &"keyring",
            reason: &Reason,
        };
        let (one, two) = twice(&step);
        assert_eq!(one, step);
        assert_eq!(two, step);
    }
}
