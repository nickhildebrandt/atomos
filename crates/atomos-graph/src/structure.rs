// SPDX-License-Identifier: Apache-2.0

//! The structure function of a coherent system (Barlow and Proschan): which
//! nodes are down when some fail, and the smallest sets of failures that
//! take a node down.
//!
//! A node is down when it fails itself, when something it depends on
//! through a failure-carrying relation ([`Relation::carries_failure`]) is
//! down -- in series -- or, for a group, when more of its members are down
//! than it can spare: a group that needs `k` of its `n` members spares
//! `n - k`. Nesting is free: a group's member may be a group, a service in
//! one, a machine in another. The function is monotone, so one failure
//! propagated as a counter per group, and undone by a log of what it
//! changed, answers every query from a single state.
//!
//! The minimal cut sets of order one and two are what the risk findings
//! group by remedy (decision 0159): `{x}` takes a target down; `{x, y}`
//! takes it down where neither does alone. A pair can do that only through
//! a group both degrade and together push past what it spares -- below the
//! lowest such group nothing fails that one of them did not fail alone --
//! so the pairs tried are those, and every other pair is proven to add
//! nothing without being tried.
//!
//! The pruning bounds the work by the groups, not by the candidates: a
//! group whose members each degrade it alone gives every pair of them, so
//! a group of `n` members spared one failure costs `n (n - 1) / 2` pairs,
//! each a propagation. A project's groups are counted in tens of members
//! (measurement 0146: 23,862 pairs for 115,537 nodes, a tenth of a
//! second); a group of thousands would make the pairs the cost.

use crate::graph::{Graph, Node};
use crate::relation::Relation;

/// A minimal set of failures that takes a target down.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CutSet {
    /// The node they take down.
    pub target: Node,
    /// The failures, in order: one, or two of which neither suffices alone.
    pub causes: Vec<Node>,
}

/// A graph read as a structure function.
#[derive(Debug, Clone)]
pub struct Structure<'g, N, E> {
    graph: &'g Graph<N, E>,
    /// What fails with each node: `failing[failing_offsets[v]..]`.
    failing: Vec<usize>,
    failing_offsets: Vec<usize>,
    /// The groups each node is a member of.
    memberships: Vec<usize>,
    membership_offsets: Vec<usize>,
    /// How many of its members each group can spare.
    spare: Vec<usize>,
}

/// The state of one query: what is down, and how many members each group
/// has lost.
struct State {
    down: Vec<bool>,
    lost: Vec<usize>,
}

impl State {
    /// Undo what `log` holds, and empty it.
    fn undo(&mut self, log: &mut Log) {
        for node in log.down.drain(..) {
            self.down[node] = false;
        }
        for group in log.lost.drain(..) {
            self.lost[group] -= 1;
        }
    }
}

/// What one failure changed, to be undone.
#[derive(Default)]
struct Log {
    /// The nodes it took down, in the order it did.
    down: Vec<usize>,
    /// Each group it took a member from, once per member.
    lost: Vec<usize>,
}

impl<N, E> Graph<N, E> {
    /// The graph as a structure function.
    #[must_use]
    pub fn structure(&self) -> Structure<'_, N, E> {
        let mut failing: Vec<(usize, usize)> = Vec::new();
        let mut memberships: Vec<(usize, usize)> = Vec::new();
        let mut members: Vec<usize> = vec![0; self.len()];
        for edge in self.edges() {
            if edge.relation.carries_failure() {
                failing.push((edge.to, edge.from));
            } else if edge.relation == Relation::HasMember {
                memberships.push((edge.to, edge.from));
                members[edge.from] += 1;
            }
        }
        failing.sort_unstable();
        failing.dedup();
        memberships.sort_unstable();
        let (failing_offsets, failing) = adjacency(self.len(), &failing);
        let (membership_offsets, memberships) = adjacency(self.len(), &memberships);
        // A group needs at least one member and no more than it has, which
        // the graph was held to when it was made.
        let spare = members
            .iter()
            .zip(self.thresholds())
            .map(|(&members, &needed)| members.saturating_sub(needed))
            .collect();
        Structure {
            graph: self,
            failing,
            failing_offsets,
            memberships,
            membership_offsets,
            spare,
        }
    }
}

/// Offsets and targets of sorted pairs, as a compressed adjacency.
fn adjacency(nodes: usize, pairs: &[(usize, usize)]) -> (Vec<usize>, Vec<usize>) {
    let mut offsets = vec![0; nodes + 1];
    for &(node, _) in pairs {
        offsets[node + 1] += 1;
    }
    for at in 0..nodes {
        offsets[at + 1] += offsets[at];
    }
    (offsets, pairs.iter().map(|&(_, next)| next).collect())
}

impl<N, E> Structure<'_, N, E> {
    /// Every node down when `failed` fail, in order: the structure function
    /// for every node at once.
    #[must_use]
    pub fn down(&self, failed: &[Node]) -> Vec<Node> {
        let mut state = self.state();
        let mut log = Log::default();
        for node in failed {
            self.fail(&mut state, node.0, &mut log);
        }
        (0..self.graph.len())
            .filter(|&node| state.down[node])
            .map(Node)
            .collect()
    }

    /// The minimal cut sets of order one and two among `candidates` -- the
    /// failures considered: machines, feeds, switches, sites -- of each of
    /// `targets`, in the order of target, size and causes.
    #[must_use]
    pub fn cut_sets(&self, candidates: &[Node], targets: &[Node]) -> Vec<CutSet> {
        let mut candidates: Vec<usize> = candidates.iter().map(|node| node.0).collect();
        candidates.sort_unstable();
        candidates.dedup();
        let mut target = vec![false; self.graph.len()];
        for node in targets {
            target[node.0] = true;
        }
        let mut state = self.state();
        let mut found = Vec::new();

        // Each candidate alone: the targets it takes down, how much it takes
        // down, and each group it degrades and leaves working, with by how
        // many members.
        let mut alone: Vec<Vec<usize>> = Vec::with_capacity(candidates.len());
        let mut reach: Vec<usize> = Vec::with_capacity(candidates.len());
        let mut degrades: Vec<Vec<(usize, usize)>> = vec![Vec::new(); self.graph.len()];
        let mut log = Log::default();
        for (position, &candidate) in candidates.iter().enumerate() {
            self.fail(&mut state, candidate, &mut log);
            let mut taken: Vec<usize> = log
                .down
                .iter()
                .copied()
                .filter(|&node| target[node])
                .collect();
            taken.sort_unstable();
            for &node in &taken {
                found.push(CutSet {
                    target: Node(node),
                    causes: vec![Node(candidate)],
                });
            }
            let mut touched = log.lost.clone();
            touched.sort_unstable();
            touched.dedup();
            for group in touched {
                if !state.down[group] {
                    degrades[group].push((position, state.lost[group]));
                }
            }
            alone.push(taken);
            reach.push(log.down.len());
            state.undo(&mut log);
        }

        // The pairs that push some group past what it spares, each oriented
        // so that the one that takes more down is failed once for all of
        // its partners.
        let mut pairs: Vec<(usize, usize)> = Vec::new();
        for (group, degraders) in degrades.iter().enumerate() {
            for (first, &(one, lost_one)) in degraders.iter().enumerate() {
                for &(other, lost_other) in &degraders[first + 1..] {
                    if lost_one + lost_other > self.spare[group] {
                        let key = |position: usize| (std::cmp::Reverse(reach[position]), position);
                        pairs.push(if key(one) < key(other) {
                            (one, other)
                        } else {
                            (other, one)
                        });
                    }
                }
            }
        }
        pairs.sort_unstable();
        pairs.dedup();

        let mut outer = Log::default();
        let mut inner = Log::default();
        let mut at = 0;
        while at < pairs.len() {
            let first = pairs[at].0;
            self.fail(&mut state, candidates[first], &mut outer);
            while at < pairs.len() && pairs[at].0 == first {
                let second = pairs[at].1;
                at += 1;
                // Down already, the second adds nothing the first did not.
                if state.down[candidates[second]] {
                    continue;
                }
                self.fail(&mut state, candidates[second], &mut inner);
                for &node in &inner.down {
                    if target[node] && alone[second].binary_search(&node).is_err() {
                        let mut causes = vec![Node(candidates[first]), Node(candidates[second])];
                        causes.sort_unstable();
                        found.push(CutSet {
                            target: Node(node),
                            causes,
                        });
                    }
                }
                state.undo(&mut inner);
            }
            state.undo(&mut outer);
        }
        found.sort_unstable_by(|one, other| {
            (one.target, one.causes.len(), &one.causes).cmp(&(
                other.target,
                other.causes.len(),
                &other.causes,
            ))
        });
        found
    }

    /// Nothing down.
    fn state(&self) -> State {
        State {
            down: vec![false; self.graph.len()],
            lost: vec![0; self.graph.len()],
        }
    }

    /// Fail `node`, and everything that goes down with it, into `log`.
    fn fail(&self, state: &mut State, node: usize, log: &mut Log) {
        if state.down[node] {
            return;
        }
        state.down[node] = true;
        log.down.push(node);
        let mut left = vec![node];
        while let Some(down) = left.pop() {
            for &next in &self.failing[self.failing_offsets[down]..self.failing_offsets[down + 1]] {
                if !state.down[next] {
                    state.down[next] = true;
                    log.down.push(next);
                    left.push(next);
                }
            }
            for &group in
                &self.memberships[self.membership_offsets[down]..self.membership_offsets[down + 1]]
            {
                if state.down[group] {
                    continue;
                }
                state.lost[group] += 1;
                log.lost.push(group);
                if state.lost[group] > self.spare[group] {
                    state.down[group] = true;
                    log.down.push(group);
                    left.push(group);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CutSet;
    use crate::graph::{Builder, Graph, Node};
    use crate::relation::{Relation, Strength};

    /// A service of two instances, one needed, on two machines that share a
    /// site; machine a has two power feeds, one needed, b has one; the
    /// service wants a cache, and its group's instance b also uses a
    /// database that runs on b's feed.
    fn site() -> Graph<&'static str> {
        let mut builder = Builder::new();
        for node in [
            "site",
            "a",
            "b",
            "feed1",
            "feed2",
            "feed3",
            "instance-a",
            "instance-b",
            "cache",
            "service",
            "database",
        ] {
            builder.node(node);
        }
        builder.group("power-a", 1).group("instances", 1);
        for (from, relation, to) in [
            ("a", Relation::LocatedAt, "site"),
            ("b", Relation::LocatedAt, "site"),
            ("power-a", Relation::HasMember, "feed1"),
            ("power-a", Relation::HasMember, "feed2"),
            ("a", Relation::PoweredBy, "power-a"),
            ("b", Relation::PoweredBy, "feed3"),
            ("instance-a", Relation::RunsOn, "a"),
            ("instance-b", Relation::RunsOn, "b"),
            ("instances", Relation::HasMember, "instance-a"),
            ("instances", Relation::HasMember, "instance-b"),
            ("service", Relation::Requires(Strength::Hard), "instances"),
            ("service", Relation::Requires(Strength::Soft), "cache"),
            ("database", Relation::RunsOn, "feed3"),
            ("instance-b", Relation::Uses, "database"),
        ] {
            builder.edge(from, relation, to, "");
        }
        builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
    }

    fn at(graph: &Graph<&'static str>, name: &'static str) -> Node {
        graph
            .node(&name)
            .unwrap_or_else(|| panic!("{name} is a node"))
    }

    fn down(graph: &Graph<&'static str>, failed: &[&'static str]) -> Vec<&'static str> {
        let failed: Vec<Node> = failed.iter().map(|&name| at(graph, name)).collect();
        graph
            .structure()
            .down(&failed)
            .into_iter()
            .map(|node| graph[node])
            .collect()
    }

    #[test]
    fn a_group_works_while_it_has_what_it_needs_and_a_series_need_fails_at_once() {
        let graph = site();
        assert_eq!(down(&graph, &[]), Vec::<&str>::new());
        assert_eq!(down(&graph, &["feed1"]), ["feed1"], "a has its second feed");
        assert_eq!(
            down(&graph, &["feed1", "feed2"]),
            ["a", "feed1", "feed2", "instance-a", "power-a"]
        );
        assert_eq!(
            down(&graph, &["cache"]),
            ["cache"],
            "a soft need fails nothing"
        );
        assert_eq!(
            down(&graph, &["site"]),
            [
                "a",
                "b",
                "instance-a",
                "instance-b",
                "instances",
                "service",
                "site"
            ]
        );
        assert_eq!(
            down(&graph, &["feed3", "feed3"]),
            ["b", "database", "feed3", "instance-b"],
            "instance-b goes down by its machine and its database, and is counted once"
        );
    }

    #[test]
    fn a_group_already_down_counts_no_further_member_lost() {
        // Three members of a group that needs two, each requiring one feed:
        // the feed takes all three down, the group goes with the second,
        // and the third finds it down already.
        let mut builder = Builder::new();
        builder.node("feed").group("group", 2);
        for member in ["one", "two", "three"] {
            builder
                .node(member)
                .edge(member, Relation::Requires(Strength::Hard), "feed", "")
                .edge("group", Relation::HasMember, member, "");
        }
        let graph = builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        assert_eq!(
            down(&graph, &["feed"]),
            ["feed", "group", "one", "three", "two"]
        );
    }

    #[test]
    fn a_pair_is_tried_from_the_one_that_takes_more_down() {
        // Three members of a group that needs two; the second also carries a
        // node of its own, so it takes more down alone than the first, which
        // comes before it in the nodes' order -- the pair is tried from it.
        // The same three are members of a group that needs one, which no
        // pair of them takes down: no pair is tried for it.
        let mut builder = Builder::new();
        builder.group("group", 2).group("loose", 1).node("rider");
        for member in ["m1", "m2", "m3"] {
            builder
                .node(member)
                .edge("group", Relation::HasMember, member, "")
                .edge("loose", Relation::HasMember, member, "");
        }
        builder.edge("rider", Relation::Requires(Strength::Hard), "m2", "");
        let graph = builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let candidates: Vec<Node> = ["m1", "m2", "m3"]
            .iter()
            .map(|&name| at(&graph, name))
            .collect();
        let said: Vec<Vec<&str>> = graph
            .structure()
            .cut_sets(&candidates, &[at(&graph, "group")])
            .iter()
            .map(|set| set.causes.iter().map(|&node| graph[node]).collect())
            .collect();
        assert_eq!(said, [["m1", "m2"], ["m1", "m3"], ["m2", "m3"]]);
    }

    #[test]
    fn the_cut_sets_are_minimal_and_of_order_one_and_two() {
        let graph = site();
        let candidates: Vec<Node> = ["feed3", "site", "feed1", "b", "a", "feed2", "a"]
            .iter()
            .map(|&name| at(&graph, name))
            .collect();
        let cut = graph
            .structure()
            .cut_sets(&candidates, &[at(&graph, "service"), at(&graph, "b")]);
        let said: Vec<(&str, Vec<&str>)> = cut
            .iter()
            .map(|CutSet { target, causes }| {
                (
                    graph[*target],
                    causes.iter().map(|&node| graph[node]).collect(),
                )
            })
            .collect();
        // Taking a's two feeds and b is a set of three: beyond order two.
        assert_eq!(
            said,
            [
                ("b", vec!["b"]),
                ("b", vec!["feed3"]),
                ("b", vec!["site"]),
                ("service", vec!["site"]),
                ("service", vec!["a", "b"]),
                ("service", vec!["a", "feed3"]),
            ]
        );
    }
}
