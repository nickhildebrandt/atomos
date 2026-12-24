// SPDX-License-Identifier: Apache-2.0

//! List scheduling held to what its specification says of any graph, and
//! to the base build's model.
//!
//! - **Properties** (§7), over any acyclic graph, any work,
//!   any priority and any machine: every edge kept, either way round; no
//!   resource held past its capacity at any moment; no plan shorter than
//!   its lower bounds; Graham's bound for one-token work (a list schedule
//!   on `m` tokens ends by `W / m + (1 - 1/m) L`, Graham 1969); the
//!   priority given up only where an edge makes a node wait; one plan
//!   however the graph was handed over.
//! - **A second calculation**, independent of the crate's code, over graphs
//!   of up to eight nodes: the list run by hand, tick by tick, gives every
//!   node the span the plan gives it, either way round; and the optimum,
//!   found by trying every order (a job is started on the token free
//!   first, at the earliest its dependencies let it: some order of that
//!   kind is optimal, the order of an optimal schedule's starts), is never
//!   below the plan's bounds nor above the plan, and the plan is within
//!   Graham's `2 - 1/m` of it.
//! - **The model** (oracle: the study basebuildplan's `scenarios2.py`,
//!   frozen in `tests/fixtures/base-build/` by its `make-fixtures.py`): the
//!   base's cold build -- 167 recipes, 477 edges -- planned longest path
//!   first on one job server of 16, 32 and 64 tokens. The model takes a
//!   running recipe's own token away for one more urgent, which no make,
//!   ninja or cargo lets a scheduler do; with that one change -- every
//!   running recipe keeps its own token, its memory and admission the
//!   model's -- the model gives 2.90, 1.50 and 0.84 hours, and the plan is
//!   within 0.1 % of it. Beside the model as it stands (2.90, 1.46 and 0.79
//!   hours) the plan is the longer by 0.0, 2.7 and 6.0 %: the price of the
//!   token a client keeps. Never below the plan's own bounds.

use std::cmp::Reverse;

use atomos_graph::{
    Builder, Capacity, Direction, Graph, Machine, Node, Relation, Resources, Schedule, Strength,
    Work,
};
use proptest::prelude::{Strategy, any, prop, prop_assert, prop_assert_eq, proptest};

/// The relation every edge of these graphs is.
const NEEDS: Relation = Relation::Requires(Strength::Hard);

/// A graph of `count` nodes and the edges "`from` requires `to`".
fn built(count: u8, edges: &[(u8, u8)], reversed: bool) -> Graph<u8> {
    let mut builder = Builder::new();
    let mut nodes: Vec<u8> = (0..count).collect();
    let mut edges = edges.to_vec();
    if reversed {
        nodes.reverse();
        edges.reverse();
    }
    for node in nodes {
        builder.node(node);
    }
    for (from, to) in edges {
        builder.edge(from, NEEDS, to, "");
    }
    builder
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// One node's drawing: its serial and parallel work, its width, the tokens
/// it holds, what it holds of the one other resource, and its priority.
type Drawn = (u64, u64, u32, u32, u64, u8);

/// Up to ten nodes, each edge from a later node to an earlier one -- so
/// that none goes round --, each node's work, a machine of one to four
/// tokens and up to three slots of one other resource.
fn instance() -> impl Strategy<Value = (u8, Vec<(u8, u8)>, Vec<Drawn>, u32, u64)> {
    instance_of(10)
}

/// As [`instance`], of up to `nodes` nodes.
fn instance_of(nodes: u8) -> impl Strategy<Value = (u8, Vec<(u8, u8)>, Vec<Drawn>, u32, u64)> {
    (1u8..=nodes, 1u32..=4, 1u64..=3).prop_flat_map(|(count, tokens, slots)| {
        (
            proptest::strategy::Just(count),
            prop::collection::vec((0..count, 0..count), 0..=20).prop_map(|edges| {
                edges
                    .into_iter()
                    .filter(|(from, to)| from > to)
                    .collect::<Vec<_>>()
            }),
            prop::collection::vec(
                (
                    0u64..=6,
                    0u64..=12,
                    0u32..=5,
                    0u32..=tokens,
                    0u64..=slots,
                    any::<u8>(),
                ),
                usize::from(count),
            ),
            proptest::strategy::Just(tokens),
            proptest::strategy::Just(slots),
        )
    })
}

/// A node's work as drawn.
fn work(drawn: &Drawn) -> Work<1> {
    Work {
        serial: drawn.0,
        parallel: drawn.1,
        width: drawn.2,
        held: drawn.3,
        demand: [drawn.4],
    }
}

/// The plan of a drawn instance in `direction`, by the drawn priority.
fn planned(
    graph: &Graph<u8>,
    drawn: &[Drawn],
    tokens: u32,
    slots: u64,
    direction: Direction,
) -> Schedule {
    graph
        .schedule(
            Relation::orders,
            direction,
            |node| (drawn[usize::from(graph[node])].5, graph[node]),
            &Machine {
                tokens,
                capacity: [Capacity {
                    resource: "the link pool's slots",
                    amount: slots,
                }],
            },
            |node| work(&drawn[usize::from(graph[node])]),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The list of one-token-and-more jobs of fixed length (each node's serial
/// work alone), run by hand: at each moment, every node whose dependencies
/// have finished starts in the order of its priority if what it holds is
/// free; a node that does not fit is passed over for a later one; then time
/// goes on to the first end, and whatever ends then finishes. A node waits
/// for what it requires, or, `backwards`, for what requires it -- and then
/// each span is turned round within the whole. Each node's start and end,
/// by its name.
fn by_hand(
    count: usize,
    edges: &[(u8, u8)],
    drawn: &[Drawn],
    (tokens, slots): (u32, u64),
    backwards: bool,
) -> Vec<(u64, u64)> {
    let waits_for: Vec<Vec<usize>> = (0..count)
        .map(|node| {
            edges
                .iter()
                .filter_map(|&(from, to)| {
                    let (waiting, on) = if backwards { (to, from) } else { (from, to) };
                    (usize::from(waiting) == node).then_some(usize::from(on))
                })
                .collect()
        })
        .collect();
    let mut by_priority: Vec<usize> = (0..count).collect();
    by_priority.sort_by_key(|&node| (drawn[node].5, node));
    let mut started: Vec<Option<u64>> = vec![None; count];
    let mut finished = vec![false; count];
    let mut now = 0;
    while finished.iter().any(|done| !done) {
        for &node in &by_priority {
            let running = (0..count).filter(|&other| started[other].is_some() && !finished[other]);
            let held: u64 = running
                .clone()
                .map(|other| u64::from(drawn[other].3.max(1)))
                .sum();
            let taken: u64 = running.map(|other| drawn[other].4).sum();
            if started[node].is_none()
                && waits_for[node].iter().all(|&on| finished[on])
                && held + u64::from(drawn[node].3.max(1)) <= u64::from(tokens)
                && taken + drawn[node].4 <= slots
            {
                started[node] = Some(now);
            }
        }
        let end = |node: usize| started[node].map(|start| start + drawn[node].0);
        now = (0..count)
            .filter(|&node| !finished[node])
            .filter_map(end)
            .min()
            .unwrap_or_else(|| panic!("something runs at {now}"));
        for (node, done) in finished.iter_mut().enumerate() {
            if !*done && end(node) == Some(now) {
                *done = true;
            }
        }
    }
    let spans = (0..count).map(|node| {
        let start = started[node].unwrap_or_else(|| panic!("{node} started"));
        (start, start + drawn[node].0)
    });
    if backwards {
        spans.map(|(start, end)| (now - end, now - start)).collect()
    } else {
        spans.collect()
    }
}

/// The shortest any schedule of one-token jobs of `length` takes on
/// `tokens`, each after what it `waits_for`: every order the dependencies
/// allow tried, each job started on the token free first, at the earliest
/// its dependencies let it -- an order of an optimal schedule's starts gives
/// a schedule no longer, so the shortest of them is the optimum.
fn optimum(waits_for: &[Vec<usize>], length: &[u64], tokens: u32) -> u64 {
    fn place(
        ends: &mut [Option<u64>],
        free: &mut [u64],
        waits_for: &[Vec<usize>],
        length: &[u64],
        best: &mut u64,
    ) {
        let so_far = ends.iter().flatten().copied().max().unwrap_or(0);
        if so_far >= *best {
            return;
        }
        if ends.iter().all(Option::is_some) {
            *best = so_far;
            return;
        }
        for job in 0..ends.len() {
            if ends[job].is_some() {
                continue;
            }
            let Some(ready) = waits_for[job]
                .iter()
                .try_fold(0, |ready, &on| ends[on].map(|end: u64| end.max(ready)))
            else {
                continue;
            };
            let (token, was) = free
                .iter()
                .copied()
                .enumerate()
                .min_by_key(|&(_, at)| at)
                .unwrap_or_else(|| panic!("a token"));
            let end = ready.max(was) + length[job];
            ends[job] = Some(end);
            free[token] = end;
            place(ends, free, waits_for, length, best);
            free[token] = was;
            ends[job] = None;
        }
    }
    let mut best = u64::MAX;
    place(
        &mut vec![None; length.len()],
        &mut vec![0; usize::try_from(tokens).unwrap_or(usize::MAX)],
        waits_for,
        length,
        &mut best,
    );
    best
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_list_run_by_hand_gives_every_node_the_plan_s_span(
        (count, edges, drawn, tokens, slots) in instance_of(8),
        backwards in any::<bool>(),
    ) {
        // Jobs of fixed length: each node's serial work alone, on the
        // tokens it holds, beside its slots.
        let rigid: Vec<Drawn> = drawn
            .iter()
            .map(|&(serial, _, _, held, slots, key)| (serial, 0, 1, held, slots, key))
            .collect();
        let direction = if backwards { Direction::Dependents } else { Direction::Dependencies };
        let graph = built(count, &edges, false);
        let schedule = planned(&graph, &rigid, tokens, slots, direction);
        let spans: Vec<(u64, u64)> = (0..count)
            .map(|name| {
                let span = schedule.span(graph.node(&name).unwrap_or_else(|| panic!("{name}")));
                (span.start, span.end)
            })
            .collect();
        prop_assert_eq!(spans, by_hand(usize::from(count), &edges, &rigid, (tokens, slots), backwards));
    }

    #[test]
    fn no_plan_beats_the_optimum_tried_out_and_none_is_beyond_graham_s_share_of_it(
        (count, edges, drawn, tokens, _) in instance_of(8),
    ) {
        let rigid: Vec<Drawn> = drawn.iter().map(|&(serial, _, _, _, _, key)| (serial, 0, 1, 1, 0, key)).collect();
        let graph = built(count, &edges, false);
        let schedule = planned(&graph, &rigid, tokens, 0, Direction::Dependencies);
        let waits_for: Vec<Vec<usize>> = (0..count)
            .map(|node| edges.iter().filter(|&&(from, _)| from == node).map(|&(_, to)| usize::from(to)).collect())
            .collect();
        let length: Vec<u64> = rigid.iter().map(|drawn| drawn.0).collect();
        let best = optimum(&waits_for, &length, tokens);
        prop_assert!(schedule.bound() <= best, "bound {} above the optimum {}", schedule.bound(), best);
        prop_assert!(best <= schedule.makespan(), "the plan {} below the optimum {}", schedule.makespan(), best);
        let m = u64::from(tokens);
        prop_assert!(
            m * schedule.makespan() <= (2 * m - 1) * best,
            "{} on {} tokens, the optimum {}", schedule.makespan(), m, best
        );
    }

    #[test]
    fn every_edge_is_kept_no_capacity_is_passed_and_no_plan_beats_its_bounds(
        (count, edges, drawn, tokens, slots) in instance(),
        backwards in any::<bool>(),
    ) {
        let direction = if backwards { Direction::Dependents } else { Direction::Dependencies };
        let graph = built(count, &edges, false);
        let schedule = planned(&graph, &drawn, tokens, slots, direction);
        let span = |name: u8| schedule.span(graph.node(&name).unwrap_or_else(|| panic!("{name}")));
        for &(from, to) in &edges {
            prop_assert!(span(to).end <= span(from).start, "{} requires {}: {:?} {:?}", from, to, span(from), span(to));
        }
        for node in graph.nodes() {
            let at = schedule.span(node);
            let shortest = work(&drawn[usize::from(graph[node])]);
            prop_assert!(at.end - at.start >= shortest.serial, "{at:?}");
            // At each moment a node starts, what runs holds no more than
            // there is.
            let running = graph.nodes().filter(|&other| {
                let span = schedule.span(other);
                span.start <= at.start && at.start < span.end
            });
            let (held, taken) = running.fold((0, 0), |(held, taken), other| {
                let work = work(&drawn[usize::from(graph[other])]);
                (held + u64::from(work.held.max(1)), taken + work.demand[0])
            });
            prop_assert!(held <= u64::from(tokens) && taken <= slots, "{held} {taken} at {}", at.start);
        }
        prop_assert!(schedule.makespan() >= schedule.bound(), "{} < {}", schedule.makespan(), schedule.bound());
        let reversed = built(count, &edges, true);
        prop_assert_eq!(planned(&reversed, &drawn, tokens, slots, direction), schedule);
    }

    #[test]
    fn work_of_one_token_ends_within_graham_s_bound(
        (count, edges, drawn, tokens, _) in instance(),
    ) {
        // Graham (1969): a list schedule on m processors ends by
        // W / m + (1 - 1/m) L, whatever its priority.
        let graph = built(count, &edges, false);
        let rigid: Vec<Drawn> = drawn.iter().map(|&(serial, _, _, _, _, key)| (serial, 0, 1, 1, 0, key)).collect();
        let schedule = planned(&graph, &rigid, tokens, 1, Direction::Dependencies);
        let total: u64 = rigid.iter().map(|drawn| drawn.0).sum();
        let m = u64::from(tokens);
        prop_assert!(
            m * schedule.makespan() <= total + (m - 1) * schedule.critical_path(),
            "{} on {} tokens: W {} L {}", schedule.makespan(), m, total, schedule.critical_path()
        );
    }

    #[test]
    fn the_priority_is_given_up_only_where_an_edge_makes_a_node_wait(
        (count, edges, drawn, _, _) in instance(),
    ) {
        // One at a time: whenever a later node has the higher priority, it
        // waited for something not yet finished when the earlier started.
        let graph = built(count, &edges, false);
        let key = |node: Node| (drawn[usize::from(graph[node])].5, graph[node]);
        let mut list = graph.scheduler(Relation::orders, Direction::Dependencies, key, Resources::unlimited());
        let mut sequence = Vec::new();
        while let Some(running) = list.start() {
            sequence.push(running.node());
            list.finish(running);
        }
        prop_assert!(list.is_finished());
        prop_assert_eq!(sequence.len(), usize::from(count));
        let position = |name: u8| sequence.iter().position(|&node| graph[node] == name);
        for (at, &earlier) in sequence.iter().enumerate() {
            for &later in &sequence[at + 1..] {
                if key(later) < key(earlier) {
                    let waited = edges.iter().any(|&(from, to)| from == graph[later] && position(to) >= Some(at));
                    prop_assert!(waited, "{} went before {} with nothing to wait for", graph[earlier], graph[later]);
                }
            }
        }
    }
}

/// The base build as the fixture freezes it.
struct BaseBuild {
    /// The recipes and what each depends on.
    graph: Graph<String>,
    /// Each recipe's processor seconds, serial seconds and jobs at most, by
    /// its rank.
    costs: Vec<(u64, u64, u32)>,
    /// The model's makespan in seconds on each number of tokens.
    makespans: Vec<(u32, u64)>,
    /// The same, every running recipe keeping its own token.
    kept: Vec<(u32, u64)>,
}

fn base_build() -> BaseBuild {
    let text = include_str!("fixtures/base-build/cold-base.tsv");
    let mut builder = Builder::new();
    let mut costs = std::collections::BTreeMap::new();
    let mut makespans = Vec::new();
    let mut kept = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let number = |at: usize| -> u64 {
            fields[at]
                .parse()
                .unwrap_or_else(|error| panic!("{line}: {}", atomos_error::said(&error)))
        };
        let tokens = |at: usize| -> u32 {
            fields[at]
                .parse()
                .unwrap_or_else(|error| panic!("{line}: {}", atomos_error::said(&error)))
        };
        match fields[..] {
            ["# makespan", ..] => makespans.push((tokens(1), number(3))),
            ["# kept", ..] => kept.push((tokens(1), number(3))),
            [comment, ..] if comment.starts_with('#') => {}
            [recipe, _, _, _, _, depends] => {
                builder.node(recipe.to_owned());
                for dependency in depends.split(',').filter(|name| !name.is_empty()) {
                    builder.edge(recipe.to_owned(), NEEDS, dependency.to_owned(), "");
                }
                costs.insert(recipe.to_owned(), (number(1), number(2), tokens(3)));
            }
            _ => panic!("not a line of the fixture: {line}"),
        }
    }
    let graph = builder
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let costs = graph.nodes().map(|node| costs[&graph[node]]).collect();
    BaseBuild {
        graph,
        costs,
        makespans,
        kept,
    }
}

#[test]
fn the_base_build_is_planned_as_the_model_runs_it_with_the_token_a_client_keeps() {
    let BaseBuild {
        graph,
        costs,
        makespans,
        kept,
    } = base_build();
    assert_eq!((graph.len(), graph.edge_count()), (167, 477));
    assert_eq!(makespans, [(16, 10_454), (32, 5_264), (64, 2_853)]);
    assert_eq!(kept, [(16, 10_450), (32, 5_408), (64, 3_023)]);
    let mut planned = Vec::new();
    for (&(tokens, model), &(_, keeping)) in makespans.iter().zip(&kept) {
        // In milliseconds: a recipe's serial part on its own token, the
        // rest shared over its jobs, its own token held throughout.
        let work = |node: Node| {
            let (cpu, serial, width) = costs[node.index()];
            Work {
                serial: serial * 1000,
                parallel: cpu.saturating_sub(serial) * 1000,
                width,
                held: 1,
                demand: [],
            }
        };
        let machine = Machine {
            tokens,
            capacity: [],
        };
        let levels = graph
            .bottom_levels(Relation::orders, Direction::Dependencies, |node| {
                let work = work(node);
                work.serial + work.parallel.div_ceil(u64::from(work.width.min(tokens)))
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let schedule = graph
            .schedule(
                Relation::orders,
                Direction::Dependencies,
                |node| Reverse(levels[node.index()]),
                &machine,
                work,
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(schedule.makespan() >= schedule.bound());
        planned.push((tokens, schedule.makespan(), keeping * 1000, model * 1000));
    }
    for &(tokens, planned_ms, keeping_ms, model_ms) in &planned {
        assert!(
            planned_ms.abs_diff(keeping_ms) * 1000 <= keeping_ms,
            "{tokens} tokens: planned {planned_ms} ms, the model keeping the token {keeping_ms} ms; \
             all: {planned:?}"
        );
        // The price of the token kept: no shorter than the model's but
        // for its rounding, and at most 7 % longer.
        assert!(
            planned_ms * 1000 >= model_ms * 999 && planned_ms * 100 <= model_ms * 107,
            "{tokens} tokens: planned {planned_ms} ms, the model {model_ms} ms; all: {planned:?}"
        );
    }
}
