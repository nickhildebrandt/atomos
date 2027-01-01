// SPDX-License-Identifier: Apache-2.0

//! The order a build's steps run in: worked out, not written down (Q-106).
//!
//! **What must come before what** is read off the steps themselves, each of
//! which declares what it reads and writes in the image:
//!
//! - a module's own steps keep the order the module gave them;
//! - every step of a module another names in its `after` list comes first --
//!   the fallback, for what no read or write says;
//! - a step that takes over a file another writes comes after it;
//! - a step that writes what another reads comes before it, unless each reads
//!   what the other writes, which leaves the two to the choice below;
//! - a step that writes a directory comes before one that writes inside it,
//!   so that what the inner step makes on its way -- the directories above
//!   its file, as root's -- is never what the directory's own step finds;
//! - a step that runs a program -- which can write anywhere -- comes before a
//!   step that writes files, so that the configuration's word is the last:
//!   no package can replace a file after the step that wrote it.
//!
//! Those are the edges of a graph -- the one dependency model's
//! ([`atomos_graph`], decision 0159), each "comes after" with its reason --
//! and nothing overrides one. A graph with a cycle in it is two declarations
//! that cannot both hold, and the plan stops with every cycle, each by its
//! shortest way round: every step on it and why each waits for the next.
//!
//! **Where that leaves a choice**, the order is chosen for what an edit costs:
//! every step after a changed one runs again, so a step that runs a program
//! goes before one that only writes a file -- seconds before milliseconds. A
//! step is as urgent as the most expensive step that waits for it, so a cheap
//! step a program needs is not left behind. Among steps equally urgent, work
//! every image gets goes before work a configuration's line asked for, which
//! is what an operator edits; then the module's name, then the step's place
//! in it. Static properties only, so that the order is a function of the
//! configuration and of nothing else (§13). The urgency is a value carried
//! back from what waits ([`atomos_graph::Graph::carried`]) and the order
//! the engine's list scheduling by that key ([`atomos_graph::Scheduler`],
//! roadmap M3.109): one step at a time, the first that may start.

use std::collections::BTreeSet;

use atomos_graph::{Cyclic, Direction, Graph, Relation, Resources};
use atomos_modulekit::effects::Places;
use atomos_modulekit::module::ModuleId;

/// What the order needs to know about one step.
#[derive(Debug, Clone)]
pub(crate) struct Node<'a> {
    /// The module, which ties are broken by.
    pub(crate) module: ModuleId,
    /// Its place among the module's own steps.
    pub(crate) index: usize,
    /// What a person calls it, for a message about a contradiction.
    pub(crate) summary: &'a str,
    /// What it reads in the image.
    pub(crate) reads: &'a Places,
    /// What it writes there.
    pub(crate) writes: &'a Places,
    /// The paths it takes over from whoever wrote them (Q-099).
    pub(crate) takes_over: &'a [String],
    /// Whether a line of the configuration asked for it.
    pub(crate) declared: bool,
}

/// Why one step comes before another.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Because {
    /// The module gave its steps in this order.
    Sequence,
    /// The later step's module names the earlier one's in its `after`.
    After,
    /// The later step takes over a file the earlier one writes.
    TakesOver(String),
    /// The earlier step writes what the later one reads, there.
    Reads(String),
    /// The earlier step writes a directory, there, that the later one writes
    /// inside of.
    Encloses(String),
    /// The earlier step runs a program, and the later one writes files.
    ProgramFirst,
}

impl std::fmt::Display for Because {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sequence => write!(f, "its module gives its steps in this order"),
            Self::After => write!(f, "its module's `after` names the other's"),
            Self::TakesOver(path) => write!(f, "it takes over {path}, which the other writes"),
            Self::Reads(place) => write!(f, "it reads {place}, which the other writes"),
            Self::Encloses(place) => write!(f, "it writes inside {place}, which the other writes"),
            Self::ProgramFirst => write!(
                f,
                "the other runs a program, which could write any file this one writes"
            ),
        }
    }
}

/// Steps that each wait for another, which no order can satisfy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Contradiction {
    /// Each cycle by its shortest way round: each step on it, the step it
    /// waits for, and why.
    pub(crate) circles: Vec<Vec<(String, String, Because)>>,
}

/// Whether a step runs a program.
fn runs_a_program(node: &Node<'_>) -> bool {
    node.writes == &Places::Everything
}

/// Why `earlier` must come before `later`, if it must.
///
/// `after` is the later step's module's `after` list, closed over modules that
/// have no steps of their own.
fn must_precede(
    earlier: &Node<'_>,
    later: &Node<'_>,
    after: &BTreeSet<ModuleId>,
) -> Option<Because> {
    if earlier.module == later.module {
        return (earlier.index + 1 == later.index).then_some(Because::Sequence);
    }
    if after.contains(&earlier.module) {
        return Some(Because::After);
    }
    if let Some(path) = later
        .takes_over
        .iter()
        .find(|path| earlier.writes.holds(path.trim_start_matches('/')))
    {
        return Some(Because::TakesOver(path.clone()));
    }
    let reads = |writer: &Node<'_>, reader: &Node<'_>| writer.writes.meets(reader.reads);
    if reads(earlier, later) && !reads(later, earlier) {
        return Some(Because::Reads(earlier.writes.where_it_meets(later.reads)));
    }
    let data_the_other_way = reads(later, earlier) && !reads(earlier, later);
    if let Some(directory) = earlier.writes.enclosing(later.writes)
        && later.writes.enclosing(earlier.writes).is_none()
        && !data_the_other_way
    {
        return Some(Because::Encloses(directory.to_string()));
    }
    (runs_a_program(earlier)
        && !runs_a_program(later)
        && earlier.writes.meets(later.writes)
        && !data_the_other_way)
        .then_some(Because::ProgramFirst)
}

/// For every step, the steps that must come before it, and why.
fn edges(
    nodes: &[Node<'_>],
    after: &dyn Fn(ModuleId) -> BTreeSet<ModuleId>,
) -> Vec<Vec<(usize, Because)>> {
    nodes
        .iter()
        .enumerate()
        .map(|(later, node)| {
            let after = after(node.module);
            nodes
                .iter()
                .enumerate()
                .filter(|(earlier, _)| *earlier != later)
                .filter_map(|(earlier, other)| {
                    must_precede(other, node, &after).map(|because| (earlier, because))
                })
                .collect()
        })
        .collect()
}

/// The order, as positions into `nodes`.
///
/// `after` answers, for a module, every module its `after` list names --
/// directly, or through modules that have no steps of their own.
///
/// # Errors
///
/// [`Contradiction`] when the steps wait for each other in a circle.
pub(crate) fn order(
    nodes: &[Node<'_>],
    after: &dyn Fn(ModuleId) -> BTreeSet<ModuleId>,
) -> Result<Vec<usize>, Contradiction> {
    // A step is a node by its position, and each edge "comes after" the
    // step it waits for, for its reason.
    let graph = Graph::of_edges(
        0..nodes.len(),
        edges(nodes, after)
            .into_iter()
            .enumerate()
            .flat_map(|(later, before)| {
                before.into_iter().map(move |(earlier, because)| {
                    (later, Relation::OrderedAfter, earlier, because)
                })
            }),
    );
    // How urgent each is: as urgent as the most expensive step that waits
    // for it.
    let urgency = graph
        .carried(
            Relation::orders,
            Direction::Dependents,
            |step, waiting: &[&u8]| {
                let own = u8::from(!runs_a_program(&nodes[graph[step]]));
                waiting.iter().fold(own, |most, &&other| most.min(other))
            },
        )
        .map_err(|cyclic| contradiction(nodes, &cyclic))?;
    let key = |step: atomos_graph::Node| {
        let node = &nodes[graph[step]];
        (
            urgency[step.index()],
            node.declared,
            node.module,
            node.index,
        )
    };
    let mut list = graph.scheduler(
        Relation::orders,
        Direction::Dependencies,
        key,
        Resources::unlimited(),
    );
    let mut out = Vec::with_capacity(nodes.len());
    while let Some(step) = list.start() {
        out.push(graph[step.node()]);
        list.finish(step);
    }
    Ok(out)
}

/// Every cycle, each by its shortest way round: the steps on it, each with
/// the step it waits for and why -- and not the steps that only wait for a
/// cycle, which would send somebody looking in the wrong place.
fn contradiction(nodes: &[Node<'_>], cyclic: &Cyclic<'_, usize, Because>) -> Contradiction {
    let name = |step: usize| format!("{:?} ({})", nodes[step].summary, nodes[step].module);
    Contradiction {
        circles: cyclic
            .cycles
            .iter()
            .map(|cycle| {
                cycle
                    .path
                    .iter()
                    .map(|wait| (name(*wait.from), name(*wait.to), wait.reason.clone()))
                    .collect()
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_modulekit::effects::{Place, Places};
    use atomos_modulekit::module::ModuleId;

    use super::{Because, Node, order};

    fn these(places: &[Place]) -> Places {
        places.iter().cloned().fold(Places::nothing(), Places::and)
    }

    fn node<'a>(
        module: &'static str,
        index: usize,
        reads: &'a Places,
        writes: &'a Places,
    ) -> Node<'a> {
        Node {
            module: ModuleId::new(module),
            index,
            summary: module,
            reads,
            writes,
            takes_over: &[],
            declared: false,
        }
    }

    fn none(_: ModuleId) -> BTreeSet<ModuleId> {
        BTreeSet::new()
    }

    fn modules(nodes: &[Node<'_>], order: &[usize]) -> Vec<&'static str> {
        order
            .iter()
            .map(|&step| nodes[step].module.word())
            .collect()
    }

    #[test]
    fn a_program_comes_before_every_step_that_writes_files_whatever_the_names() {
        let (nothing, motd) = (Places::nothing(), these(&[Place::path("etc/motd")]));
        let nodes = [
            node("aaa-copy", 0, &nothing, &motd),
            node("zzz-install", 0, &nothing, &Places::Everything),
        ];
        let placed = order(&nodes, &none).expect("an order");
        assert_eq!(modules(&nodes, &placed), ["zzz-install", "aaa-copy"]);
    }

    /// Verifies: C-ORDER-1.
    #[test]
    fn a_step_comes_after_what_it_reads_and_a_cheap_step_a_program_needs_comes_first() {
        // The program reads what the cheap step writes, and so waits for it --
        // which makes the cheap step as urgent as a program: ahead of the
        // other cheap step, though still after the program that could write
        // what it writes.
        let (wanted, other) = (
            these(&[Place::path("etc/wanted")]),
            these(&[Place::path("etc/other")]),
        );
        let nothing = Places::nothing();
        let nodes = [
            node("b-program", 0, &nothing, &Places::Everything),
            node("c-program", 0, &wanted, &Places::Everything),
            node("a-cheap", 0, &nothing, &wanted),
            node("d-cheap", 0, &nothing, &other),
        ];
        let placed = order(&nodes, &none).expect("an order");
        assert_eq!(
            modules(&nodes, &placed),
            ["b-program", "a-cheap", "c-program", "d-cheap"]
        );
    }

    #[test]
    fn work_every_image_gets_goes_before_work_a_line_asked_for() {
        let (nothing, one, two) = (
            Places::nothing(),
            these(&[Place::path("etc/one")]),
            these(&[Place::path("etc/two")]),
        );
        let mut asked = node("a-asked", 0, &nothing, &one);
        asked.declared = true;
        let nodes = [asked, node("b-always", 0, &nothing, &two)];
        let placed = order(&nodes, &none).expect("an order");
        assert_eq!(modules(&nodes, &placed), ["b-always", "a-asked"]);
    }

    #[test]
    fn a_takeover_comes_after_the_file_it_takes_and_after_follows_modules_without_steps() {
        let (nothing, hosts) = (Places::nothing(), these(&[Place::path("etc/hosts")]));
        let taken = ["/etc/hosts".to_owned()];
        let mut copy = node("a-copy", 0, &nothing, &hosts);
        copy.takes_over = &taken;
        let nodes = [copy, node("b-name", 0, &nothing, &hosts)];
        let placed = order(&nodes, &none).expect("an order");
        assert_eq!(modules(&nodes, &placed), ["b-name", "a-copy"]);

        // `after` names a module with no steps, which names another: the
        // chain holds, and the step waits for the one at the end of it.
        let (one, two) = (
            these(&[Place::path("etc/one")]),
            these(&[Place::path("etc/two")]),
        );
        let nodes = [
            node("a-late", 0, &nothing, &one),
            node("z-early", 0, &nothing, &two),
        ];
        let after = |module: ModuleId| -> BTreeSet<ModuleId> {
            if module.word() == "a-late" {
                [ModuleId::new("helper"), ModuleId::new("z-early")]
                    .into_iter()
                    .collect()
            } else {
                BTreeSet::new()
            }
        };
        let placed = order(&nodes, &after).expect("an order");
        assert_eq!(modules(&nodes, &placed), ["z-early", "a-late"]);
    }

    #[test]
    fn a_directory_comes_before_what_is_written_inside_it() {
        // Whatever the names: the copy would make ~/.ssh on its way, as
        // root's, and the directory's own step would find it there.
        let (nothing, ssh, config) = (
            Places::nothing(),
            these(&[Place::under("home/ada/.ssh")]),
            these(&[Place::path("home/ada/.ssh/config")]),
        );
        let nodes = [
            node("a-copy", 0, &nothing, &config),
            node("z-keys", 0, &nothing, &ssh),
        ];
        let placed = order(&nodes, &none).expect("an order");
        assert_eq!(modules(&nodes, &placed), ["z-keys", "a-copy"]);

        // Two that each write inside the other's are left to the choice, and
        // so is one whose inner step writes what the outer one reads.
        let (etc, motd) = (
            these(&[Place::under("etc"), Place::path("home/ada/x")]),
            these(&[Place::path("etc/motd"), Place::under("home/ada")]),
        );
        let nodes = [
            node("z-outer", 0, &nothing, &etc),
            node("a-inner", 0, &nothing, &motd),
        ];
        let placed = order(&nodes, &none).expect("an order");
        assert_eq!(modules(&nodes, &placed), ["a-inner", "z-outer"]);
        let all_of_etc = these(&[Place::under("etc")]);
        let nodes = [
            node("a-outer", 0, &motd, &all_of_etc),
            node("z-inner", 0, &nothing, &motd),
        ];
        let placed = order(&nodes, &none).expect("an order");
        assert_eq!(modules(&nodes, &placed), ["z-inner", "a-outer"]);
    }

    #[test]
    fn a_module_keeps_its_own_order() {
        let (nothing, one) = (Places::nothing(), these(&[Place::path("etc/one")]));
        // The second step runs a program and would otherwise go first.
        let nodes = [
            node("m", 0, &nothing, &one),
            node("m", 1, &nothing, &Places::Everything),
        ];
        let placed = order(&nodes, &none).expect("an order");
        assert_eq!(placed, [0, 1]);
    }

    #[test]
    fn a_circle_is_a_contradiction_naming_its_steps_and_why_and_nothing_else() {
        // b reads what a writes, and a's module says it comes after b's; c
        // only waits for the circle, and is not on it; d waits for nothing,
        // and is placed before the circle is looked for.
        let (x, y, z) = (
            these(&[Place::path("etc/x")]),
            these(&[Place::path("etc/y")]),
            these(&[Place::path("etc/z")]),
        );
        let (nothing, w) = (Places::nothing(), these(&[Place::path("etc/w")]));
        let nodes = [
            node("a", 0, &nothing, &y),
            node("b", 0, &y, &x),
            node("c", 0, &y, &z),
            node("d", 0, &nothing, &w),
        ];
        let after = |module: ModuleId| -> BTreeSet<ModuleId> {
            match module.word() {
                "a" => [ModuleId::new("b")].into_iter().collect(),
                _ => BTreeSet::new(),
            }
        };
        let contradiction = order(&nodes, &after).expect_err("a circle");
        let [circle] = &contradiction.circles[..] else {
            panic!("one circle: {contradiction:?}");
        };
        let on_it: BTreeSet<&str> = circle.iter().map(|(step, ..)| step.as_str()).collect();
        assert_eq!(on_it, ["\"a\" (a)", "\"b\" (b)"].into_iter().collect());
        assert_eq!(
            circle,
            &[
                (
                    "\"a\" (a)".to_owned(),
                    "\"b\" (b)".to_owned(),
                    Because::After
                ),
                (
                    "\"b\" (b)".to_owned(),
                    "\"a\" (a)".to_owned(),
                    Because::Reads("/etc/y".to_owned())
                ),
            ],
            "the shortest way round, from the first step on it"
        );
    }

    #[test]
    fn every_circle_is_named_however_many_there_are() {
        // b reads what a writes, and a's module comes after b's; c's and d's
        // modules each come after the other's: two circles, each named,
        // neither passed over.
        let (x, y, c, d) = (
            these(&[Place::path("etc/x")]),
            these(&[Place::path("etc/y")]),
            these(&[Place::path("etc/c")]),
            these(&[Place::path("etc/d")]),
        );
        let nothing = Places::nothing();
        let nodes = [
            node("a", 0, &nothing, &x),
            node("b", 0, &x, &y),
            node("c", 0, &nothing, &c),
            node("d", 0, &nothing, &d),
        ];
        let after = |module: ModuleId| -> BTreeSet<ModuleId> {
            match module.word() {
                "a" => [ModuleId::new("b")].into_iter().collect(),
                "c" => [ModuleId::new("d")].into_iter().collect(),
                "d" => [ModuleId::new("c")].into_iter().collect(),
                _ => BTreeSet::new(),
            }
        };
        let contradiction = order(&nodes, &after).expect_err("two circles");
        let named: Vec<Vec<&str>> = contradiction
            .circles
            .iter()
            .map(|circle| circle.iter().map(|(step, ..)| step.as_str()).collect())
            .collect();
        assert_eq!(
            named,
            [
                vec!["\"a\" (a)", "\"b\" (b)"],
                vec!["\"c\" (c)", "\"d\" (d)"]
            ]
        );
    }

    #[test]
    fn every_reason_says_itself() {
        for (because, says) in [
            (Because::Sequence, "gives its steps in this order"),
            (Because::After, "`after`"),
            (
                Because::TakesOver("/etc/hosts".to_owned()),
                "takes over /etc/hosts",
            ),
            (Because::Reads("/etc/y".to_owned()), "reads /etc/y"),
            (
                Because::Encloses("/home/ada/.ssh/…".to_owned()),
                "writes inside /home/ada/.ssh/…",
            ),
            (Because::ProgramFirst, "runs a program"),
        ] {
            assert!(because.to_string().contains(says), "{because}");
        }
    }

    mod properties {
        use std::collections::BTreeSet;

        use atomos_modulekit::effects::{Place, Places};
        use atomos_modulekit::module::ModuleId;
        use proptest::prelude::*;

        use crate::order::{Node, edges, order};

        const MODULES: [&str; 5] = ["a", "b", "c", "d", "e"];

        /// A few paths that overlap one another in every way a declaration can.
        fn place() -> impl Strategy<Value = Place> {
            prop_oneof![
                Just(Place::path("etc/one")),
                Just(Place::path("etc/two")),
                Just(Place::under("etc")),
                Just(Place::path("home/ada")),
                Just(Place::under("home/ada/.ssh")),
                Just(Place::path("usr/lib/os-release")),
            ]
        }

        fn places() -> impl Strategy<Value = Places> {
            prop_oneof![
                1 => Just(Places::Everything),
                4 => proptest::collection::vec(place(), 0..3)
                    .prop_map(|places| places.into_iter().fold(Places::nothing(), Places::and)),
            ]
        }

        /// One step: its module, what it reads, what it writes, what it takes
        /// over, and whether a line asked for it.
        fn step() -> impl Strategy<Value = (usize, Places, Places, bool, bool)> {
            (
                0..MODULES.len(),
                places(),
                places(),
                any::<bool>(),
                any::<bool>(),
            )
        }

        /// A step drawn: its module, what it reads, what it writes, what it
        /// takes over, and whether a line asked for it ([`step`]).
        type Step = (usize, Places, Places, bool, bool);

        /// Up to eleven steps, and their positions in an order proptest
        /// shuffles them into.
        fn steps_and_an_order() -> impl Strategy<Value = (Vec<Step>, Vec<usize>)> {
            (0..12_usize).prop_flat_map(|count| {
                (
                    proptest::collection::vec(step(), count),
                    Just((0..count).collect::<Vec<_>>()).prop_shuffle(),
                )
            })
        }

        /// Steps, numbered within their module in the order they were made.
        fn nodes<'a>(
            steps: &'a [(usize, Places, Places, bool, bool)],
            taken: &'a [String],
        ) -> Vec<Node<'a>> {
            let mut seen = [0usize; MODULES.len()];
            steps
                .iter()
                .map(|(module, reads, writes, takes, declared)| {
                    let index = seen[*module];
                    seen[*module] += 1;
                    Node {
                        module: ModuleId::new(MODULES[*module]),
                        index,
                        summary: MODULES[*module],
                        reads,
                        writes,
                        takes_over: if *takes { taken } else { &[] },
                        declared: *declared,
                    }
                })
                .collect()
        }

        /// Every step that waits for another, directly or not.
        fn ancestors(
            before: &[Vec<(usize, crate::order::Because)>],
            step: usize,
        ) -> BTreeSet<usize> {
            let mut found = BTreeSet::new();
            let mut asking = vec![step];
            while let Some(next) = asking.pop() {
                for (earlier, _) in &before[next] {
                    if found.insert(*earlier) {
                        asking.push(*earlier);
                    }
                }
            }
            found
        }

        proptest! {
            // Cheap enough to ask many times: a wrong urgency shows only in the
            // few graphs where a program and a step that touches nothing are
            // otherwise unrelated.
            #![proptest_config(atomos_testkit::properties::with_cases(4096))]

            #[test]
            fn the_order_keeps_every_edge_puts_programs_first_and_is_the_same_every_time(
                (steps, shuffled) in steps_and_an_order(),
                later_modules_after in proptest::collection::vec(any::<bool>(), MODULES.len()),
            ) {
                let taken = ["/etc/one".to_owned()];
                let nodes = nodes(&steps, &taken);
                // A module may come after the ones before it in the list, which
                // keeps `after` itself free of circles the way the registry does.
                let after = |module: ModuleId| -> BTreeSet<ModuleId> {
                    let at = MODULES.iter().position(|name| *name == module.word()).unwrap_or_default();
                    if later_modules_after[at] { MODULES[..at].iter().map(|&name| ModuleId::new(name)).collect() } else { BTreeSet::new() }
                };
                let before = edges(&nodes, &after);
                match order(&nodes, &after) {
                    Ok(order) => {
                        let mut sorted = order.clone();
                        sorted.sort_unstable();
                        prop_assert_eq!(sorted, (0..nodes.len()).collect::<Vec<_>>());
                        let position = |step: usize| order.iter().position(|&s| s == step);
                        for (later, earlier) in before.iter().enumerate() {
                            for (earlier, because) in earlier {
                                prop_assert!(position(*earlier) < position(later), "{:?}", because);
                            }
                        }
                        // A cheaper step goes first only when a dearer one waits
                        // for it.
                        let class = |step: usize| u8::from(nodes[step].writes != &Places::Everything);
                        let urgency = |step: usize| {
                            let mut waits = vec![step];
                            let mut most = class(step);
                            while let Some(next) = waits.pop() {
                                for (later, earlier) in before.iter().enumerate() {
                                    if earlier.iter().any(|(earliest, _)| *earliest == next) {
                                        most = most.min(class(later));
                                        waits.push(later);
                                    }
                                }
                            }
                            most
                        };
                        for (at, &x) in order.iter().enumerate() {
                            for &y in &order[at + 1..] {
                                prop_assert!(
                                    urgency(x) <= urgency(y) || ancestors(&before, y).contains(&x),
                                    "{} before {} with nothing waiting", x, y
                                );
                            }
                        }
                        // The same steps given in another order: the same order
                        // of steps, by what each is.
                        let given: Vec<Node<'_>> = shuffled.iter().map(|&step| nodes[step].clone()).collect();
                        let again = crate::order::order(&given, &after).map_err(|circle| TestCaseError::fail(format!("{circle:?}")))?;
                        let identity = |nodes: &[Node<'_>], order: &[usize]| -> Vec<(ModuleId, usize)> {
                            order.iter().map(|&step| (nodes[step].module, nodes[step].index)).collect()
                        };
                        prop_assert_eq!(identity(&given, &again), identity(&nodes, &order));
                    }
                    Err(contradiction) => {
                        // Circles that close, made of real edges.
                        prop_assert!(!contradiction.circles.is_empty());
                        for circle in &contradiction.circles {
                            prop_assert!(!circle.is_empty());
                            for (at, (_, earlier, _)) in circle.iter().enumerate() {
                                let next = &circle[(at + 1) % circle.len()].0;
                                prop_assert_eq!(earlier, next);
                            }
                        }
                    }
                }
            }
        }
    }
}
