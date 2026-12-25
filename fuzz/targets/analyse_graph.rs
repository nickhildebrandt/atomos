// SPDX-License-Identifier: Apache-2.0

//! Any graph, as `atomos-graph` reads it (decision 0159): the bytes made a
//! graph of up to twelve nodes -- the first byte their count, every three
//! after it an edge of any relation, a member only of a node the count
//! byte's bits make a group, and each group needing one to all of its
//! members -- and every analysis run on it. None panics, and each answer
//! holds what it claims: an order puts every node after what it depends on,
//! each cycle goes round from its first node back to it, a closure holds its
//! start and nothing its edges do not reach, and every cut set takes its
//! target down where no smaller part of it does. A seed is a graph of every
//! relation, one with a cycle and one of groups within groups.
//!
//! Checksums: none.

use atomos_graph::{Builder, Direction, Graph, Node, Relation, Strength};

/// Every relation, so that a byte names one.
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

/// The graph the bytes make; `None` for too few.
fn graph(data: &[u8]) -> Option<Graph<u8>> {
    let (&head, rest) = data.split_first()?;
    let count = 1 + head % 12;
    let grouped = |node: u8| head & (1 << (node % 8)) != 0;
    let mut edges: Vec<(u8, Relation, u8)> = rest
        .as_chunks::<3>()
        .0
        .iter()
        .map(|edge| {
            let (from, to) = (edge[0] % count, edge[2] % count);
            let relation = RELATIONS[usize::from(edge[1]) % RELATIONS.len()];
            if relation == Relation::HasMember && !grouped(from) {
                (from, Relation::Uses, to)
            } else {
                (from, relation, to)
            }
        })
        .collect();
    edges.sort_unstable();
    edges.dedup();
    let mut builder = Builder::new();
    for node in 0..count {
        let members = edges
            .iter()
            .filter(|&&(from, relation, _)| from == node && relation == Relation::HasMember)
            .count();
        if members > 0 {
            builder.group(node, 1 + usize::from(head) % members);
        } else {
            builder.node(node);
        }
    }
    for (from, relation, to) in edges {
        builder.edge(from, relation, to, "");
    }
    match builder.build() {
        Ok(graph) => Some(graph),
        Err(error) => panic!(
            "a graph the builder refuses: {}",
            atomos_error::said(&error)
        ),
    }
}

fn exercise(data: &[u8]) {
    let Some(graph) = graph(data) else {
        return;
    };
    let every: Vec<Node> = graph.nodes().collect();
    match graph.order(Relation::orders) {
        Ok(order) => {
            let mut level = vec![usize::MAX; graph.len()];
            for (at, nodes) in order.levels().iter().enumerate() {
                for node in nodes {
                    level[node.index()] = at;
                }
            }
            assert!(
                level.iter().all(|&at| at != usize::MAX),
                "an order leaves a node out"
            );
            for &node in &every {
                for dependency in graph.closure(&[node], Direction::Dependencies, Relation::orders)
                {
                    assert!(
                        dependency == node || level[dependency.index()] < level[node.index()],
                        "a node before what it depends on"
                    );
                }
            }
        }
        Err(error) => {
            assert!(!error.cycles.is_empty(), "no order and no cycle");
            for cycle in &error.cycles {
                assert_eq!(cycle.path[0].from, cycle.members[0]);
                assert_eq!(cycle.path[cycle.path.len() - 1].to, cycle.members[0]);
                for pair in cycle.path.windows(2) {
                    assert_eq!(pair[0].to, pair[1].from);
                }
            }
        }
    }
    for &node in &every {
        for direction in [Direction::Dependencies, Direction::Dependents] {
            let reached = graph.closure(&[node], direction, |_| true);
            assert!(reached.contains(&node));
            for &other in &reached {
                assert!(graph.chain(node, other, direction, |_| true).is_some());
            }
        }
    }
    let structure = graph.structure();
    for cut in structure.cut_sets(&every, &every) {
        assert!(structure.down(&cut.causes).contains(&cut.target));
        if cut.causes.len() == 2 {
            for cause in &cut.causes {
                assert!(
                    !structure.down(&[*cause]).contains(&cut.target),
                    "a pair that is not minimal"
                );
            }
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("analyse_graph: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
