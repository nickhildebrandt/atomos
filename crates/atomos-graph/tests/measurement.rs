// SPDX-License-Identifier: Apache-2.0

//! The engine measured on a project of the size the dependency model's
//! research measured (measurement 0146): four sites of 2,000 machines,
//! their racks, feeds, switches and links, 60 crates, 150 module kinds,
//! every machine's modules and agents, and 2,300 services of k of n
//! instances -- 115,537 nodes and 276,556 edges, made from a fixed
//! seed. Run by hand, in release:
//!
//! `cargo test --release -p atomos-graph --test measurement -- --ignored --nocapture`

use std::fmt;
use std::time::Instant;

use atomos_graph::{Builder, Direction, Graph, Node, Relation, Strength};

/// A node of the project, by kind and number: the typed nodes a caller
/// hands the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Item {
    Site(u32),
    Feed(u32),
    Switch(u32),
    Machine(u32),
    Crate(u32),
    Kind(u32),
    Module(u32, u32),
    Service(u32),
    Group(u32),
    Instance(u32),
}

impl fmt::Display for Item {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

/// `SplitMix64`: a fixed sequence from a seed.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, bound: u32) -> u32 {
        u32::try_from(self.next() % u64::from(bound))
            .unwrap_or_else(|_| unreachable!("below a u32 bound"))
    }

    fn chance(&mut self, percent: u32) -> bool {
        self.below(100) < percent
    }
}

/// One thing handed to a builder.
#[derive(Debug, Clone, Copy)]
enum Given {
    Node(Item),
    Group(Item, usize),
    Edge(Item, Relation, Item),
}

/// What a project hands a builder, in order, kept so that it can be handed
/// over in another.
#[derive(Debug, Default)]
struct Recorder(Vec<Given>);

impl Recorder {
    fn node(&mut self, node: Item) -> &mut Self {
        self.0.push(Given::Node(node));
        self
    }

    fn group(&mut self, group: Item, needed: usize) -> &mut Self {
        self.0.push(Given::Group(group, needed));
        self
    }

    fn edge(&mut self, from: Item, relation: Relation, to: Item, _: &str) -> &mut Self {
        self.0.push(Given::Edge(from, relation, to));
        self
    }

    /// The graph, from what was given in the order given or the opposite.
    fn graph(&self, reversed: bool) -> Graph<Item> {
        let mut builder = Builder::new();
        let mut give = |given: &Given| match *given {
            Given::Node(node) => {
                builder.node(node);
            }
            Given::Group(group, needed) => {
                builder.group(group, needed);
            }
            Given::Edge(from, relation, to) => {
                builder.edge(from, relation, to, "");
            }
        };
        if reversed {
            self.0.iter().rev().for_each(&mut give);
        } else {
            self.0.iter().for_each(&mut give);
        }
        builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
    }
}

/// What the project is made of, kept for choosing candidates and targets.
struct Project {
    given: Recorder,
    candidates: Vec<Item>,
    targets: Vec<Item>,
}

/// The large project, with a cycle of three module kinds or without.
#[expect(
    clippy::too_many_lines,
    reason = "one generator, read top to bottom as the project it makes"
)]
fn project(cycle: bool) -> Project {
    const MACHINES: [u32; 4] = [700, 500, 500, 300];
    const RACK: u32 = 20;
    const MODULES: u32 = 30;
    let mut draw = Draw(42);
    let mut builder = Recorder::default();
    let mut candidates = Vec::new();
    let mut targets = Vec::new();
    let (mut feeds, mut switches, mut groups, mut machines, mut instances) = (0, 0, 0, 0, 0);
    let edge = |builder: &mut Recorder, from, relation, to| {
        builder.edge(from, relation, to, "");
    };
    let mut group = |builder: &mut Recorder, needed: usize| {
        groups += 1;
        builder.group(Item::Group(groups), needed);
        Item::Group(groups)
    };

    // The build side: crates in six layers, module kinds on crates and on
    // the kinds before them.
    for number in 0..60 {
        builder.node(Item::Crate(number));
        for _ in 0..(number / 10).min(1) * (1 + draw.below(4)) {
            let below = (number / 10 - 1) * 10;
            edge(
                &mut builder,
                Item::Crate(number),
                Relation::Requires(Strength::Hard),
                Item::Crate(below + draw.below(10)),
            );
        }
    }
    let mut needs: Vec<Vec<u32>> = Vec::new();
    for kind in 0..150 {
        builder.node(Item::Kind(kind));
        edge(
            &mut builder,
            Item::Kind(kind),
            Relation::BuiltFrom,
            Item::Crate(30 + draw.below(30)),
        );
        let mut own = Vec::new();
        for _ in 0..kind.min(1) * draw.below(4) {
            let need = draw.below(kind);
            if !own.contains(&need) {
                own.push(need);
                edge(
                    &mut builder,
                    Item::Kind(kind),
                    Relation::Requires(Strength::Hard),
                    Item::Kind(need),
                );
            }
        }
        needs.push(own);
    }
    if cycle {
        edge(
            &mut builder,
            Item::Kind(140),
            Relation::Requires(Strength::Hard),
            Item::Kind(141),
        );
        edge(
            &mut builder,
            Item::Kind(141),
            Relation::Requires(Strength::Hard),
            Item::Kind(142),
        );
        edge(
            &mut builder,
            Item::Kind(142),
            Relation::Requires(Strength::Hard),
            Item::Kind(140),
        );
    }

    // Sites, racks, feeds, switches and machines, each machine with its
    // modules, each on the kinds it needs on the same machine.
    let mut by_site: Vec<Vec<u32>> = Vec::new();
    for (site, &count) in (0u32..).zip(&MACHINES) {
        builder.node(Item::Site(site));
        candidates.push(Item::Site(site));
        let spines = if site == 0 { 2 } else { 1 };
        let spine = if spines == 2 {
            group(&mut builder, 1)
        } else {
            Item::Switch(switches + 1)
        };
        for _ in 0..spines {
            switches += 1;
            builder.node(Item::Switch(switches));
            candidates.push(Item::Switch(switches));
            edge(
                &mut builder,
                Item::Switch(switches),
                Relation::LocatedAt,
                Item::Site(site),
            );
            if spines == 2 {
                edge(
                    &mut builder,
                    spine,
                    Relation::HasMember,
                    Item::Switch(switches),
                );
            }
        }
        let mut here = Vec::new();
        for _ in 0..count / RACK {
            let power = [feeds + 1, feeds + 2];
            feeds += 2;
            for feed in power {
                builder.node(Item::Feed(feed));
                candidates.push(Item::Feed(feed));
                edge(
                    &mut builder,
                    Item::Feed(feed),
                    Relation::LocatedAt,
                    Item::Site(site),
                );
            }
            let rack_switches = if draw.chance(30) { 2 } else { 1 };
            let uplink = if rack_switches == 2 {
                group(&mut builder, 1)
            } else {
                Item::Switch(switches + 1)
            };
            for _ in 0..rack_switches {
                switches += 1;
                builder.node(Item::Switch(switches));
                candidates.push(Item::Switch(switches));
                edge(
                    &mut builder,
                    Item::Switch(switches),
                    Relation::UplinkedVia,
                    spine,
                );
                edge(
                    &mut builder,
                    Item::Switch(switches),
                    Relation::PoweredBy,
                    Item::Feed(power[0]),
                );
                if rack_switches == 2 {
                    edge(
                        &mut builder,
                        uplink,
                        Relation::HasMember,
                        Item::Switch(switches),
                    );
                }
            }
            for _ in 0..RACK {
                machines += 1;
                let machine = Item::Machine(machines);
                builder.node(machine);
                candidates.push(machine);
                here.push(machines);
                edge(&mut builder, machine, Relation::LocatedAt, Item::Site(site));
                edge(&mut builder, machine, Relation::UplinkedVia, uplink);
                if draw.chance(85) {
                    let both = group(&mut builder, 1);
                    edge(
                        &mut builder,
                        both,
                        Relation::HasMember,
                        Item::Feed(power[0]),
                    );
                    edge(
                        &mut builder,
                        both,
                        Relation::HasMember,
                        Item::Feed(power[1]),
                    );
                    edge(&mut builder, machine, Relation::PoweredBy, both);
                } else {
                    edge(
                        &mut builder,
                        machine,
                        Relation::PoweredBy,
                        Item::Feed(power[0]),
                    );
                }
                for slot in 0..MODULES {
                    let kind = if slot < 10 {
                        slot
                    } else {
                        10 + draw.below(130)
                    };
                    let module = Item::Module(machines, kind);
                    builder.node(module);
                    edge(&mut builder, module, Relation::RunsOn, machine);
                    edge(
                        &mut builder,
                        module,
                        Relation::Requires(Strength::Hard),
                        Item::Kind(kind),
                    );
                    for &need in &needs[kind as usize] {
                        builder.node(Item::Module(machines, need));
                        edge(
                            &mut builder,
                            module,
                            Relation::Requires(Strength::Hard),
                            Item::Module(machines, need),
                        );
                        edge(
                            &mut builder,
                            Item::Module(machines, need),
                            Relation::RunsOn,
                            machine,
                        );
                    }
                }
            }
        }
        by_site.push(here);
    }

    // Services: k of n instances on machines of one site or two, some
    // using another service; six agents on every machine.
    for service in 1..=2_300 {
        let item = Item::Service(service);
        builder.node(item);
        targets.push(item);
        let members = 1 + draw.below(6);
        let needed = 1 + draw.below(members);
        let set = group(&mut builder, needed as usize);
        edge(&mut builder, item, Relation::Requires(Strength::Hard), set);
        let home = draw.below(4) as usize;
        for member in 0..members {
            let site = if member % 2 == 1 && draw.chance(40) {
                draw.below(4) as usize
            } else {
                home
            };
            let machine =
                by_site[site][draw.below(u32::try_from(by_site[site].len()).unwrap_or(1)) as usize];
            instances += 1;
            builder.node(Item::Instance(instances));
            edge(
                &mut builder,
                Item::Instance(instances),
                Relation::RunsOn,
                Item::Machine(machine),
            );
            edge(
                &mut builder,
                set,
                Relation::HasMember,
                Item::Instance(instances),
            );
            edge(
                &mut builder,
                Item::Instance(instances),
                Relation::Requires(Strength::Hard),
                Item::Module(machine, 0),
            );
        }
        if service > 100 && draw.chance(30) {
            edge(
                &mut builder,
                item,
                Relation::Uses,
                Item::Service(1 + draw.below(100)),
            );
        }
    }
    for _ in 0..6 {
        let agents = group(&mut builder, 1);
        for machine in 1..=machines {
            instances += 1;
            builder.node(Item::Instance(instances));
            edge(
                &mut builder,
                Item::Instance(instances),
                Relation::RunsOn,
                Item::Machine(machine),
            );
            edge(
                &mut builder,
                agents,
                Relation::HasMember,
                Item::Instance(instances),
            );
        }
    }
    Project {
        given: builder,
        candidates,
        targets,
    }
}

/// The median of five runs of `work`, in milliseconds, and its answer.
fn measured<T>(work: impl Fn() -> T) -> (f64, T) {
    let mut times = Vec::new();
    let mut answer = None;
    for _ in 0..5 {
        let started = Instant::now();
        answer = Some(work());
        times.push(started.elapsed().as_secs_f64() * 1_000.0);
    }
    times.sort_by(f64::total_cmp);
    (
        times[2],
        answer.unwrap_or_else(|| unreachable!("five runs ran")),
    )
}

/// FNV-1a over a list of numbers: one answer, one number.
fn fnv(numbers: impl Iterator<Item = usize>) -> u64 {
    numbers.fold(0xcbf2_9ce4_8422_2325, |carried, number| {
        number.to_le_bytes().iter().fold(carried, |carried, &byte| {
            (carried ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
        })
    })
}

fn handles(graph: &Graph<Item>, items: &[Item]) -> Vec<Node> {
    items
        .iter()
        .map(|item| {
            graph
                .node(item)
                .unwrap_or_else(|| panic!("{item} is a node"))
        })
        .collect()
}

#[test]
#[ignore = "a measurement: run it with --ignored when the engine's algorithms change"]
fn the_engine_on_a_project_of_a_hundred_thousand_nodes() {
    let started = Instant::now();
    let large = project(false);
    let generated = started.elapsed().as_secs_f64() * 1_000.0;
    let (built, graph) = measured(|| large.given.graph(false));
    println!(
        "nodes {} edges {} candidates {} targets {}; generated in {generated:.1} ms, built in {built:.1} ms",
        graph.len(),
        graph.edge_count(),
        large.candidates.len(),
        large.targets.len()
    );

    let (ordered, order) = measured(|| {
        graph
            .order(Relation::orders)
            .map_err(|error| atomos_journal::said(&error))
    });
    let order = order.unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(order.iter().count(), graph.len());
    println!(
        "order: {ordered:.2} ms, {} levels, hash {:016x}",
        order.levels().len(),
        fnv(order.iter().map(Node::index))
    );

    let mut draw = Draw(9);
    let changes: Vec<Node> = (0..1_000)
        .map(|_| {
            let at = draw.below(u32::try_from(graph.len()).unwrap_or(u32::MAX)) as usize;
            graph
                .nodes()
                .nth(at)
                .unwrap_or_else(|| unreachable!("below the count"))
        })
        .collect();
    let (affected, sets) = measured(|| {
        changes
            .iter()
            .map(|&change| graph.closure(&[change], Direction::Dependents, |_| true))
            .collect::<Vec<_>>()
    });
    println!(
        "1,000 affected sets: {affected:.2} ms, {} nodes, the largest {}, hash {:016x}",
        sets.iter().map(Vec::len).sum::<usize>(),
        sets.iter().map(Vec::len).max().unwrap_or(0),
        fnv(sets.iter().flatten().map(|node| node.index()))
    );

    let candidates = handles(&graph, &large.candidates);
    let targets = handles(&graph, &large.targets);
    let (cut, sets) = measured(|| graph.structure().cut_sets(&candidates, &targets));
    let pairs = sets.iter().filter(|set| set.causes.len() == 2).count();
    println!(
        "cut sets: {cut:.1} ms, {} rows ({} of one, {pairs} of two), hash {:016x}",
        sets.len(),
        sets.len() - pairs,
        fnv(sets.iter().flat_map(|set| [
            set.target.index(),
            set.causes[0].index(),
            set.causes.get(1).map_or(usize::MAX, |node| node.index())
        ]))
    );
    assert!(pairs > 0 && sets.len() > pairs);

    // The same project handed over in the opposite order gives the same
    // answers.
    let again = large.given.graph(true);
    assert_eq!(
        again
            .order(Relation::orders)
            .map_err(|error| atomos_journal::said(&error)),
        Ok(order)
    );
    assert_eq!(again.structure().cut_sets(&candidates, &targets), sets);

    let cyclic = project(true).given.graph(false);
    let (refused, error) = measured(|| {
        cyclic
            .order(Relation::orders)
            .map(|order| order.levels().len())
            .map_err(|error| atomos_journal::said(&error))
    });
    let error = error.expect_err("three kinds that need each other");
    println!(
        "order with a cycle: {refused:.2} ms: {}",
        &error[..error.len().min(200)]
    );
}
