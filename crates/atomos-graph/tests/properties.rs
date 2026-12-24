// SPDX-License-Identifier: Apache-2.0

//! Every analysis held, over any graph, to a plain fixed point that a
//! reader checks by eye -- slow, and obviously right -- and to one answer
//! in whatever order the graph was handed over (§7, §5d rule 41).

use atomos_graph::{Builder, CutSet, Direction, Graph, Node, Relation, Strength};
use proptest::prelude::{Just, Strategy, any, prop, prop_assert, prop_assert_eq, proptest};

/// Every relation, so that a drawn index names one.
const RELATIONS: [Relation; 13] = [
    Relation::Requires(Strength::Hard),
    Relation::Requires(Strength::Soft),
    Relation::OrderedAfter,
    Relation::Uses,
    Relation::RunsOn,
    Relation::LocatedAt,
    Relation::PoweredBy,
    Relation::UplinkedVia,
    Relation::HasMember,
    Relation::Contains,
    Relation::BuiltFrom,
    Relation::Reads,
    Relation::Observes,
];

/// A graph as plain lists: its nodes, its groups with their counts, and
/// its edges, each a valid input to the builder.
#[derive(Debug, Clone)]
struct Plain {
    nodes: Vec<u8>,
    groups: Vec<(u8, usize)>,
    edges: Vec<(u8, Relation, u8)>,
}

/// Up to nine nodes, up to twenty-four edges of any relation, a member only
/// of a group, and a group needing from one to all of its members.
fn plain() -> impl Strategy<Value = Plain> {
    (1u8..=9)
        .prop_flat_map(|count| {
            (
                Just(count),
                prop::collection::vec(any::<bool>(), usize::from(count)),
                prop::collection::vec((0..count, 0..RELATIONS.len(), 0..count), 0..=24),
                prop::collection::vec(any::<usize>(), usize::from(count)),
            )
        })
        .prop_map(|(count, grouped, drawn, choices)| {
            let mut edges: Vec<(u8, Relation, u8)> = drawn
                .into_iter()
                .map(|(from, relation, to)| {
                    let relation = RELATIONS[relation];
                    if relation == Relation::HasMember && !grouped[usize::from(from)] {
                        (from, Relation::Uses, to)
                    } else {
                        (from, relation, to)
                    }
                })
                .collect();
            edges.sort();
            edges.dedup();
            let groups = (0..count)
                .filter_map(|group| {
                    let members = edges
                        .iter()
                        .filter(|&&(from, relation, _)| {
                            relation == Relation::HasMember && from == group
                        })
                        .count();
                    (grouped[usize::from(group)] && members > 0)
                        .then(|| (group, 1 + choices[usize::from(group)] % members))
                })
                .collect();
            Plain {
                nodes: (0..count).collect(),
                groups,
                edges,
            }
        })
}

impl Plain {
    /// The graph, from the lists in the order given.
    fn graph(&self) -> Graph<u8> {
        let mut builder = Builder::new();
        for &node in &self.nodes {
            builder.node(node);
        }
        for &(group, needed) in &self.groups {
            builder.group(group, needed);
        }
        for &(from, relation, to) in &self.edges {
            builder.edge(from, relation, to, "");
        }
        builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn count(&self) -> usize {
        self.nodes.len()
    }

    /// Whether `to` is reachable from `from` over one edge or more.
    fn reaches(&self, selected: impl Fn(Relation) -> bool) -> Vec<Vec<bool>> {
        let count = self.count();
        let mut reach = vec![vec![false; count]; count];
        for &(from, relation, to) in &self.edges {
            if selected(relation) {
                reach[usize::from(from)][usize::from(to)] = true;
            }
        }
        for via in 0..count {
            for from in 0..count {
                for to in 0..count {
                    if reach[from][via] && reach[via][to] {
                        reach[from][to] = true;
                    }
                }
            }
        }
        reach
    }

    /// Each node's level, by repeating "one after the last of what it
    /// depends on" until nothing changes; `None` for a node never settled.
    fn levels(&self) -> Vec<Option<usize>> {
        let mut level: Vec<Option<usize>> = vec![None; self.count()];
        for _ in 0..=self.count() {
            for node in 0..self.count() {
                let needs: Vec<Option<usize>> = self
                    .edges
                    .iter()
                    .filter(|&&(from, relation, _)| usize::from(from) == node && relation.orders())
                    .map(|&(_, _, to)| level[usize::from(to)])
                    .collect();
                if needs.iter().all(Option::is_some) {
                    level[node] = Some(
                        needs
                            .into_iter()
                            .flatten()
                            .map(|level| level + 1)
                            .max()
                            .unwrap_or(0),
                    );
                }
            }
        }
        level
    }

    /// What is down when `failed` fail, by repeating the structure
    /// function's rule until nothing changes.
    fn down(&self, failed: &[usize]) -> Vec<bool> {
        let mut down = vec![false; self.count()];
        for &node in failed {
            down[node] = true;
        }
        loop {
            let mut changed = false;
            for node in 0..self.count() {
                if down[node] {
                    continue;
                }
                let series = self.edges.iter().any(|&(from, relation, to)| {
                    usize::from(from) == node && relation.carries_failure() && down[usize::from(to)]
                });
                let group = self.groups.iter().any(|&(group, needed)| {
                    let members: Vec<usize> = self
                        .edges
                        .iter()
                        .filter(|&&(from, relation, _)| {
                            relation == Relation::HasMember && from == group
                        })
                        .map(|&(_, _, to)| usize::from(to))
                        .collect();
                    usize::from(group) == node
                        && members.iter().filter(|&&member| down[member]).count()
                            > members.len() - needed
                });
                if series || group {
                    down[node] = true;
                    changed = true;
                }
            }
            if !changed {
                return down;
            }
        }
    }
}

/// The same lists in another order.
fn shuffled() -> impl Strategy<Value = (Plain, Plain)> {
    plain().prop_flat_map(|plain| {
        let nodes = Just(plain.nodes.clone()).prop_shuffle();
        let groups = Just(plain.groups.clone()).prop_shuffle();
        let edges = Just(plain.edges.clone()).prop_shuffle();
        (Just(plain), nodes, groups, edges).prop_map(|(plain, nodes, groups, edges)| {
            (
                plain,
                Plain {
                    nodes,
                    groups,
                    edges,
                },
            )
        })
    })
}

/// What a builder may be handed, right or wrong: nodes, groups with any
/// count, given twice or not, and edges to nodes not given, each with one
/// of two reasons -- twice, in two orders.
type Given = (
    Vec<u8>,
    Vec<(u8, usize)>,
    Vec<(u8, Relation, u8, &'static str)>,
);

/// Lists a builder may be handed, and the same lists in another order.
fn given_twice() -> impl Strategy<Value = (Given, Given)> {
    (
        prop::collection::vec(0u8..8, 0..=8),
        prop::collection::vec((0u8..8, 0usize..4), 0..=3),
        prop::collection::vec(
            (
                0u8..10,
                0..RELATIONS.len(),
                0u8..10,
                prop::sample::select(vec!["one", "two"]),
            ),
            0..=16,
        ),
    )
        .prop_flat_map(|(nodes, groups, edges)| {
            let edges: Vec<(u8, Relation, u8, &'static str)> = edges
                .into_iter()
                .map(|(from, relation, to, reason)| (from, RELATIONS[relation], to, reason))
                .collect();
            let given = (nodes.clone(), groups.clone(), edges.clone());
            (
                Just(given),
                (
                    Just(nodes).prop_shuffle(),
                    Just(groups).prop_shuffle(),
                    Just(edges).prop_shuffle(),
                ),
            )
        })
}

/// The graph made from the lists, or its refusal, in words.
fn made((nodes, groups, edges): &Given) -> String {
    let mut builder = Builder::new();
    for &node in nodes {
        builder.node(node);
    }
    for &(group, needed) in groups {
        builder.group(group, needed);
    }
    for &(from, relation, to, reason) in edges {
        builder.edge(from, relation, to, reason);
    }
    match builder.build() {
        Ok(graph) => format!("{graph:?}"),
        Err(error) => atomos_error::said(&error),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_graph_and_its_refusal_are_the_same_in_whatever_order_the_lists_were_given(
        (given, other) in given_twice()
    ) {
        prop_assert_eq!(made(&given), made(&other));
    }

    #[test]
    fn a_graph_of_plain_edges_is_the_one_the_builder_makes_of_its_nodes_and_their_ends(
        (given, other) in given_twice()
    ) {
        // Every end a node, and a node with members a group that needs
        // every one of them.
        let (nodes, _, edges) = &given;
        let every: Vec<u8> = nodes
            .iter()
            .copied()
            .chain(edges.iter().flat_map(|&(from, _, to, _)| [from, to]))
            .collect();
        let mut members: Vec<(u8, u8)> = edges
            .iter()
            .filter(|&&(_, relation, _, _)| relation == Relation::HasMember)
            .map(|&(group, _, member, _)| (group, member))
            .collect();
        members.sort_unstable();
        members.dedup();
        let mut groups: Vec<(u8, usize)> = Vec::new();
        for (group, _) in members {
            match groups.last_mut() {
                Some((last, count)) if *last == group => *count += 1,
                _ => groups.push((group, 1)),
            }
        }
        let built = made(&(every, groups, edges.clone()));
        prop_assert_eq!(format!("{:?}", Graph::of_edges(nodes.clone(), edges.clone())), built.clone());
        let (nodes, _, edges) = other;
        prop_assert_eq!(format!("{:?}", Graph::of_edges(nodes, edges)), built);
    }

    #[test]
    fn an_order_has_each_node_one_level_after_its_last_dependency(plain in plain()) {
        let graph = plain.graph();
        let levels = plain.levels();
        match graph.order(Relation::orders) {
            Ok(order) => {
                for (level, nodes) in order.levels().iter().enumerate() {
                    prop_assert!(nodes.windows(2).all(|pair| pair[0] < pair[1]), "a level is in order");
                    for &node in nodes {
                        prop_assert_eq!(levels[usize::from(graph[node])], Some(level));
                    }
                }
                prop_assert_eq!(order.iter().count(), plain.count());
            }
            Err(error) => {
                prop_assert!(levels.iter().any(Option::is_none), "a cycle leaves some node unsettled");
                let reach = plain.reaches(Relation::orders);
                let mut on_a_cycle = vec![false; plain.count()];
                for cycle in &error.cycles {
                    let members: Vec<usize> = cycle.members.iter().map(|&&node| usize::from(node)).collect();
                    let first = members[0];
                    // Exactly the nodes that reach the first and are reached by it.
                    let expected: Vec<usize> = (0..plain.count())
                        .filter(|&node| reach[first][node] && reach[node][first])
                        .collect();
                    prop_assert_eq!(&members, &expected);
                    for &member in &members {
                        on_a_cycle[member] = true;
                    }
                    // The path goes round from the first node back to it,
                    // edge by edge, inside the component, as short as any.
                    prop_assert_eq!(usize::from(*cycle.path[0].from), first);
                    prop_assert_eq!(usize::from(*cycle.path[cycle.path.len() - 1].to), first);
                    for pair in cycle.path.windows(2) {
                        prop_assert_eq!(pair[0].to, pair[1].from);
                    }
                    for step in &cycle.path {
                        prop_assert!(step.relation.orders());
                        prop_assert!(plain.edges.contains(&(*step.from, step.relation, *step.to)));
                        prop_assert!(members.contains(&usize::from(*step.to)));
                    }
                    prop_assert_eq!(cycle.path.len(), shortest_round(&plain, first));
                }
                let waiting: Vec<usize> = error.waiting.iter().map(|&&node| usize::from(node)).collect();
                let expected: Vec<usize> = (0..plain.count())
                    .filter(|&node| levels[node].is_none() && !on_a_cycle[node])
                    .collect();
                prop_assert_eq!(waiting, expected);
                // Every node on a cycle is on one of those named.
                for node in 0..plain.count() {
                    prop_assert_eq!(reach[node][node], on_a_cycle[node]);
                }
            }
        }
    }

    #[test]
    fn a_closure_and_its_chains_are_what_the_edges_reach(plain in plain(), start in 0u8..9) {
        let graph = plain.graph();
        let start = usize::from(start) % plain.count();
        let from = graph.nodes().nth(start).unwrap_or_else(|| panic!("node {start}"));
        let reach = plain.reaches(|_| true);
        for direction in [Direction::Dependencies, Direction::Dependents] {
            let closure = graph.closure(&[from], direction, |_| true);
            let expected: Vec<usize> = (0..plain.count())
                .filter(|&node| node == start || match direction {
                    Direction::Dependencies => reach[start][node],
                    Direction::Dependents => reach[node][start],
                })
                .collect();
            prop_assert_eq!(closure.iter().map(|node| node.index()).collect::<Vec<_>>(), expected.clone());
            for to in graph.nodes() {
                let chain = graph.chain(from, to, direction, |_| true);
                prop_assert_eq!(chain.is_some(), expected.contains(&to.index()));
                if let Some(chain) = chain {
                    prop_assert_eq!(chain.len(), distance(&plain, start, to.index(), direction));
                    let mut at = start;
                    for step in &chain {
                        let (near, far) = match direction {
                            Direction::Dependencies => (step.from, step.to),
                            Direction::Dependents => (step.to, step.from),
                        };
                        prop_assert_eq!(usize::from(*near), at);
                        at = usize::from(*far);
                    }
                    prop_assert_eq!(at, to.index());
                }
            }
        }
    }

    #[test]
    fn the_structure_function_and_its_cut_sets_are_the_fixed_point_of_its_failures(plain in plain()) {
        let graph = plain.graph();
        let structure = graph.structure();
        let everything: Vec<Node> = graph.nodes().collect();
        for first in 0..plain.count() {
            for second in first..plain.count() {
                let down: Vec<usize> = structure
                    .down(&[everything[first], everything[second]])
                    .into_iter()
                    .map(Node::index)
                    .collect();
                let expected = plain.down(&[first, second]);
                prop_assert_eq!(down, (0..plain.count()).filter(|&node| expected[node]).collect::<Vec<_>>());
            }
        }
        // Every node a candidate and a target: the minimal sets of one and
        // two, found by trying them all.
        let cut = structure.cut_sets(&everything, &everything);
        let mut expected = Vec::new();
        for target in 0..plain.count() {
            for first in 0..plain.count() {
                if plain.down(&[first])[target] {
                    expected.push((target, vec![first]));
                }
            }
            for first in 0..plain.count() {
                for second in first + 1..plain.count() {
                    if plain.down(&[first, second])[target]
                        && !plain.down(&[first])[target]
                        && !plain.down(&[second])[target]
                    {
                        expected.push((target, vec![first, second]));
                    }
                }
            }
        }
        let found: Vec<(usize, Vec<usize>)> = cut
            .iter()
            .map(|CutSet { target, causes }| (target.index(), causes.iter().map(|node| node.index()).collect()))
            .collect();
        prop_assert_eq!(found, expected);
    }

    #[test]
    fn every_answer_is_the_same_in_whatever_order_the_graph_was_given((plain, other) in shuffled()) {
        let (one, two) = (plain.graph(), other.graph());
        let ordered = |graph: &Graph<u8>| match graph.order(Relation::orders) {
            Ok(order) => format!("{order:?}"),
            Err(error) => atomos_error::said(&error),
        };
        prop_assert_eq!(ordered(&one), ordered(&two));
        let all: Vec<Node> = one.nodes().collect();
        prop_assert_eq!(one.structure().cut_sets(&all, &all), two.structure().cut_sets(&all, &all));
        for node in one.nodes() {
            prop_assert_eq!(
                one.closure(&[node], Direction::Dependents, Relation::carries_failure),
                two.closure(&[node], Direction::Dependents, Relation::carries_failure)
            );
            let last = all[all.len() - 1];
            let said = |graph: &Graph<u8>| {
                graph
                    .chain(node, last, Direction::Dependencies, |_| true)
                    .map(|chain| chain.iter().map(ToString::to_string).collect::<Vec<_>>())
            };
            prop_assert_eq!(said(&one), said(&two));
        }
    }
}

/// The fewest ordering edges from `start` round to it.
fn shortest_round(plain: &Plain, start: usize) -> usize {
    plain
        .edges
        .iter()
        .filter(|&&(_, relation, to)| relation.orders() && usize::from(to) == start)
        .map(|&(from, _, _)| {
            distance_by(
                plain,
                start,
                usize::from(from),
                Direction::Dependencies,
                Relation::orders,
            ) + 1
        })
        .min()
        .unwrap_or(usize::MAX)
}

/// The fewest edges from `from` to `to` in `direction`.
fn distance(plain: &Plain, from: usize, to: usize, direction: Direction) -> usize {
    distance_by(plain, from, to, direction, |_| true)
}

/// The fewest `selected` edges from `from` to `to` in `direction`, by
/// widening a frontier one edge at a time; `usize::MAX / 2` out of reach.
fn distance_by(
    plain: &Plain,
    from: usize,
    to: usize,
    direction: Direction,
    selected: impl Fn(Relation) -> bool,
) -> usize {
    let mut reached = vec![from];
    for steps in 0..=plain.count() {
        if reached.contains(&to) {
            return steps;
        }
        let mut next = reached.clone();
        for &(start, relation, end) in &plain.edges {
            let (near, far) = match direction {
                Direction::Dependencies => (usize::from(start), usize::from(end)),
                Direction::Dependents => (usize::from(end), usize::from(start)),
            };
            if selected(relation) && reached.contains(&near) && !next.contains(&far) {
                next.push(far);
            }
        }
        reached = next;
    }
    usize::MAX / 2
}
