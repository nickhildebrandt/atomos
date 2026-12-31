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
//!
//! **Which steps are asked of each other**: not every pair, place by place,
//! which grows with the square of the steps and again with their places.
//! What the steps write is entered once a plan, by their paths
//! ([`atomos_modulekit::effects::PlaceTrie`]), and each step's own paths
//! walked once through it: the steps that write what it reads or takes
//! over, and those that write a directory it writes inside. A step is then
//! asked only of those, of the step before it in its module, of the steps
//! of the modules its `after` names and of the steps that run a program --
//! the one wildcard, which writes anywhere --, and whether two steps' places
//! meet is looked up in what was found, where a place is compared with a
//! place only to say where, for an edge. Every reason above has a step of
//! those on its earlier side, so the edges are the ones asking every pair
//! gives, each with the same reason and place ([`every_pair`]); the tests
//! hold the two to each other.

use std::collections::{BTreeMap, BTreeSet};

use atomos_graph::{Cyclic, Direction, Graph, Relation, Resources};
use atomos_modulekit::effects::{PlaceTrie, Places};
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::step::Step;

/// What the order needs to know about one step.
#[derive(Debug, Clone)]
pub struct Node<'a> {
    /// The module, which ties are broken by.
    pub module: ModuleId,
    /// Its place among the module's own steps.
    pub index: usize,
    /// What a person calls it, for a message about a contradiction.
    pub summary: &'a str,
    /// What it reads in the image.
    pub reads: &'a Places,
    /// What it writes there.
    pub writes: &'a Places,
    /// The paths it takes over from whoever wrote them (Q-099).
    pub takes_over: &'a [String],
    /// Whether a line of the configuration asked for it.
    pub declared: bool,
}

impl<'a> Node<'a> {
    /// The step `step`, the `index`th of its module `module`'s own.
    #[must_use]
    pub fn of(module: ModuleId, index: usize, step: &'a Step) -> Self {
        Self {
            module,
            index,
            summary: &step.summary,
            reads: step.read_set(),
            writes: step.write_set(),
            takes_over: &step.takes_over,
            declared: step.declared.is_some(),
        }
    }
}

/// Why one step comes before another.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Because {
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

/// Which ways a relation of two steps' places holds: from the earlier step
/// to the later, back, both ways or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ways {
    /// Neither way.
    Neither,
    /// From the earlier step to the later one alone.
    Forth,
    /// From the later step to the earlier one alone.
    Back,
    /// Both ways.
    Both,
}

impl Ways {
    /// The ways of a relation that holds `forth` from the earlier step to
    /// the later, and `back` the other way.
    fn of(forth: bool, back: bool) -> Self {
        match (forth, back) {
            (false, false) => Self::Neither,
            (true, false) => Self::Forth,
            (false, true) => Self::Back,
            (true, true) => Self::Both,
        }
    }
}

/// What the places of two steps say of each other: what [`must_precede`]
/// asks of them, but for where they meet.
#[derive(Debug, Clone, Copy)]
struct Meeting {
    /// One writes what the other reads.
    data: Ways,
    /// One writes a directory the other writes inside.
    directories: Ways,
}

impl Meeting {
    /// Asked of the two steps' places themselves.
    fn of(earlier: &Node<'_>, later: &Node<'_>) -> Self {
        Self {
            data: Ways::of(
                earlier.writes.meets(later.reads),
                later.writes.meets(earlier.reads),
            ),
            directories: Ways::of(
                earlier.writes.enclosing(later.writes).is_some(),
                later.writes.enclosing(earlier.writes).is_some(),
            ),
        }
    }
}

/// Why `earlier` must come before `later`, if it must, where their places
/// meet as `meeting` says.
///
/// `after` is the later step's module's `after` list, closed over modules that
/// have no steps of their own.
fn must_precede(
    earlier: &Node<'_>,
    later: &Node<'_>,
    after: &BTreeSet<ModuleId>,
    meeting: Meeting,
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
    if meeting.data == Ways::Forth {
        return Some(Because::Reads(earlier.writes.where_it_meets(later.reads)));
    }
    let data_the_other_way = meeting.data == Ways::Back;
    if meeting.directories == Ways::Forth
        && !data_the_other_way
        && let Some(directory) = earlier.writes.enclosing(later.writes)
    {
        return Some(Because::Encloses(directory.to_string()));
    }
    (runs_a_program(earlier)
        && !runs_a_program(later)
        && earlier.writes.meets(later.writes)
        && !data_the_other_way)
        .then_some(Because::ProgramFirst)
}

/// What a plan's steps write, found once for every step by its own paths
/// through a trie of them: the steps whose places meet its own; and every
/// step by its module, for the steps of its module and of the modules its
/// `after` names.
struct Writers {
    /// Every step, by its module.
    modules: BTreeMap<ModuleId, Vec<usize>>,
    /// Every step, by its module and its place among the module's own.
    sequence: BTreeMap<(ModuleId, usize), usize>,
    /// The steps that run a program, which write anywhere.
    programs: Vec<usize>,
    /// For every step, the steps that write what it reads, in order.
    read_from: Vec<Vec<usize>>,
    /// For every step, the steps that write a directory it writes inside,
    /// in order.
    enclosed_by: Vec<Vec<usize>>,
    /// For every step, the steps that write what it takes over, in order.
    taken_from: Vec<Vec<usize>>,
}

/// `found`, in order and each once.
fn sorted(mut found: Vec<usize>) -> Vec<usize> {
    found.sort_unstable();
    found.dedup();
    found
}

impl Writers {
    /// What `nodes` write, each by its position.
    fn of(nodes: &[Node<'_>]) -> Self {
        let (mut modules, mut sequence) = (BTreeMap::<_, Vec<usize>>::new(), BTreeMap::new());
        let (mut programs, mut writing, mut trie) = (Vec::new(), Vec::new(), PlaceTrie::default());
        for (step, node) in nodes.iter().enumerate() {
            modules.entry(node.module).or_default().push(step);
            sequence.insert((node.module, node.index), step);
            match node.writes {
                Places::Everything => {
                    programs.push(step);
                    writing.push(step);
                }
                Places::These(these) => {
                    if !these.is_empty() {
                        writing.push(step);
                    }
                    for place in these {
                        trie.insert(place, step);
                    }
                }
            }
        }
        let read_from = nodes
            .iter()
            .map(|node| match node.reads {
                // A step that says nothing of what it reads reads whatever
                // is written.
                Places::Everything => writing.clone(),
                Places::These(these) if these.is_empty() => Vec::new(),
                Places::These(these) => {
                    let mut found = programs.clone();
                    for place in these {
                        trie.meeting(place, &mut found);
                    }
                    sorted(found)
                }
            })
            .collect();
        let enclosed_by = nodes
            .iter()
            .map(|node| match node.writes {
                Places::Everything => Vec::new(),
                Places::These(these) => {
                    let mut found = Vec::new();
                    for place in these {
                        trie.enclosing(place, &mut found);
                    }
                    sorted(found)
                }
            })
            .collect();
        let taken_from = nodes
            .iter()
            .map(|node| {
                if node.takes_over.is_empty() {
                    return Vec::new();
                }
                let mut found = programs.clone();
                for path in node.takes_over {
                    trie.holding(path.trim_start_matches('/'), &mut found);
                }
                sorted(found)
            })
            .collect();
        Self {
            modules,
            sequence,
            programs,
            read_from,
            enclosed_by,
            taken_from,
        }
    }

    /// Every step that may have to come before the step at `later`, whose
    /// module's `after` is `after`, for each reason [`must_precede`] gives
    /// -- and others, which it then answers no; in order and each once.
    fn asked(&self, later: usize, node: &Node<'_>, after: &BTreeSet<ModuleId>) -> Vec<usize> {
        // The step before it in its own module, and every step of a module
        // its `after` names.
        let mut asked: Vec<usize> = node
            .index
            .checked_sub(1)
            .and_then(|before| self.sequence.get(&(node.module, before)))
            .copied()
            .into_iter()
            .collect();
        for module in after {
            if let Some(steps) = self.modules.get(module) {
                asked.extend(steps);
            }
        }
        // A program writes anywhere, so whatever `later` writes.
        if matches!(node.writes, Places::These(these) if !these.is_empty()) {
            asked.extend(&self.programs);
        }
        asked.extend(&self.taken_from[later]);
        asked.extend(&self.read_from[later]);
        asked.extend(&self.enclosed_by[later]);
        sorted(asked)
    }

    /// What the places of the steps at `earlier` and `later` say of each
    /// other.
    fn meeting(&self, earlier: usize, later: usize) -> Meeting {
        let holds = |steps: &[usize], step: usize| steps.binary_search(&step).is_ok();
        Meeting {
            data: Ways::of(
                holds(&self.read_from[later], earlier),
                holds(&self.read_from[earlier], later),
            ),
            directories: Ways::of(
                holds(&self.enclosed_by[later], earlier),
                holds(&self.enclosed_by[earlier], later),
            ),
        }
    }

    /// For every step, the steps that must come before it and why, each
    /// asked only of the steps [`Writers::asked`] names, as these found
    /// their places to meet.
    fn edges(
        &self,
        nodes: &[Node<'_>],
        after: &dyn Fn(ModuleId) -> BTreeSet<ModuleId>,
    ) -> Vec<Vec<(usize, Because)>> {
        nodes
            .iter()
            .enumerate()
            .map(|(later, node)| {
                let after = after(node.module);
                self.asked(later, node, &after)
                    .into_iter()
                    .filter(|&earlier| earlier != later)
                    .filter_map(|earlier| {
                        let meeting = self.meeting(earlier, later);
                        must_precede(&nodes[earlier], node, &after, meeting)
                            .map(|because| (earlier, because))
                    })
                    .collect()
            })
            .collect()
    }
}

/// For every step, the steps that must come before it, and why, each by
/// its position, in the order of `nodes`: what the steps write found once
/// by their paths, and each step asked only of the steps whose places meet
/// its own, of its module and of the modules its `after` names, and of
/// the steps that run a program.
///
/// `after` answers, for a module, every module its `after` list names --
/// directly, or through modules that have no steps of their own. Each
/// step is one module's and one place among its steps ([`Node::of`]), as
/// a plan's are.
#[must_use]
pub fn edges(
    nodes: &[Node<'_>],
    after: &dyn Fn(ModuleId) -> BTreeSet<ModuleId>,
) -> Vec<Vec<(usize, Because)>> {
    Writers::of(nodes).edges(nodes, after)
}

/// The edges [`edges`] finds, by their definition: every step asked of
/// every other, each pair's places compared place by place. The work grows
/// with the square of the steps and again with their places; it is what
/// [`edges`] is held to -- by this module's tests, over generated plans,
/// and by `atomos-cli`'s `validate::tests::ordered`, over the plans of
/// every example project -- and the order as it was before the trie.
#[must_use]
pub fn every_pair(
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
                    must_precede(other, node, &after, Meeting::of(other, node))
                        .map(|because| (earlier, because))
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

    /// Verifies: REQ-BUILD-115.
    #[test]
    fn a_step_that_says_nothing_of_what_it_reads_comes_after_every_step_that_writes() {
        // What a step does not declare it reads, it is taken to read
        // everywhere: whatever another writes, it waits for.
        let (nothing, motd, own) = (
            Places::nothing(),
            these(&[Place::path("etc/motd")]),
            these(&[Place::path("etc/issue")]),
        );
        let nodes = [
            node("a-reader", 0, &Places::Everything, &own),
            node("z-writer", 0, &nothing, &motd),
        ];
        let placed = order(&nodes, &none).expect("an order");
        assert_eq!(modules(&nodes, &placed), ["z-writer", "a-reader"]);
        assert_eq!(
            super::edges(&nodes, &none),
            [vec![(1, Because::Reads("/etc/motd".to_owned()))], vec![]]
        );
    }

    /// Verifies: REQ-BUILD-115.
    #[test]
    fn two_steps_that_each_read_what_the_other_writes_are_left_to_the_choice() {
        // Neither waits for the other, whichever the names, and every pair
        // asked says the same.
        let (x, y) = (
            these(&[Place::path("etc/x")]),
            these(&[Place::path("etc/y")]),
        );
        let nodes = [node("z-one", 0, &y, &x), node("a-two", 0, &x, &y)];
        let no_edges: Vec<Vec<(usize, Because)>> = vec![vec![], vec![]];
        assert_eq!(super::edges(&nodes, &none), no_edges);
        assert_eq!(super::every_pair(&nodes, &none), no_edges);
        let placed = order(&nodes, &none).expect("an order");
        assert_eq!(modules(&nodes, &placed), ["a-two", "z-one"]);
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
        use proptest::test_runner::{TestCaseError, TestError, TestRng, TestRunner};

        use crate::order::{Because, Node, Writers, edges, every_pair, order};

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
                // A directory as a path, a name that begins another's, a
                // directory and a path three names deep, and the root.
                Just(Place::path("etc")),
                Just(Place::path("etc.d")),
                Just(Place::under("etc/ssh")),
                Just(Place::path("etc/ssh/etc.d")),
                Just(Place::under("")),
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

        /// Each module's `after`, closed as the registry closes it: a module
        /// whose `later_modules_after` is set comes after every module before
        /// it in [`MODULES`], which keeps `after` itself free of circles the
        /// way the registry does.
        fn after_of(later_modules_after: &[bool]) -> impl Fn(ModuleId) -> BTreeSet<ModuleId> {
            move |module: ModuleId| {
                let at = MODULES
                    .iter()
                    .position(|name| *name == module.word())
                    .unwrap_or_default();
                if later_modules_after[at] {
                    MODULES[..at]
                        .iter()
                        .map(|&name| ModuleId::new(name))
                        .collect()
                } else {
                    BTreeSet::new()
                }
            }
        }

        /// Up to fifteen steps, and which modules come after the ones before
        /// them ([`after_of`]).
        fn plan() -> impl Strategy<Value = (Vec<Step>, Vec<bool>)> {
            (
                proptest::collection::vec(step(), 0..16),
                proptest::collection::vec(any::<bool>(), MODULES.len()),
            )
        }

        /// What a step of [`plan`] that takes over takes: a directory and a
        /// path below it, one with a leading slash as a module writes it.
        const TAKEN: [&str; 2] = ["/etc", "etc/ssh/etc.d"];

        /// How a step's writers are found: as the order finds them, or with
        /// a fault planted -- a breaker's, in the places the trie is given
        /// and asked; a fault of the trie's own walk is its own crate's
        /// property's to find.
        #[derive(Debug, Clone, Copy)]
        enum Finding {
            /// As [`edges`] finds them.
            Whole,
            /// Without the directories the steps write: none is entered, so
            /// that a directory written above a path read is not found.
            WithoutDirectories,
            /// Without the places below a directory: a directory a step
            /// reads asked as the one path, so that a path written below it
            /// is not found.
            WithoutPlacesBelow,
        }

        /// The places of `places` that are paths, and every directory taken
        /// as the one path, as `keep_directories` says.
        fn narrowed(places: &Places, keep_directories: bool) -> Places {
            match places {
                Places::Everything => Places::Everything,
                Places::These(these) => these
                    .iter()
                    .filter_map(|place| match place {
                        Place::Path(_) => Some(place.clone()),
                        Place::Under(directory) => keep_directories.then(|| Place::path(directory)),
                    })
                    .fold(Places::nothing(), Places::and),
            }
        }

        /// Whether the steps of a [`plan`] have, by the writers `finding`
        /// finds, the edges asking every pair finds: the same edges with the
        /// same reasons and places -- of which the order and its circles are
        /// made, as they were before the writers were found by their paths.
        fn agrees(
            steps: &[Step],
            later_modules_after: &[bool],
            finding: Finding,
        ) -> Result<(), TestCaseError> {
            let taken: Vec<String> = TAKEN.iter().map(|&path| path.to_owned()).collect();
            let nodes = nodes(steps, &taken);
            let after = after_of(later_modules_after);
            let oracle = every_pair(&nodes, &after);
            // The writers found of the steps as the fault sees them; each
            // step itself asked as it is.
            let (writes, reads): (Vec<Places>, Vec<Places>) = nodes
                .iter()
                .map(|node| match finding {
                    Finding::Whole => (node.writes.clone(), node.reads.clone()),
                    Finding::WithoutDirectories => {
                        (narrowed(node.writes, false), node.reads.clone())
                    }
                    Finding::WithoutPlacesBelow => {
                        (node.writes.clone(), narrowed(node.reads, true))
                    }
                })
                .unzip();
            let faulty: Vec<Node<'_>> = nodes
                .iter()
                .zip(writes.iter().zip(&reads))
                .map(|(node, (writes, reads))| Node {
                    reads,
                    writes,
                    ..node.clone()
                })
                .collect();
            let found = match finding {
                Finding::Whole => edges(&nodes, &after),
                Finding::WithoutDirectories | Finding::WithoutPlacesBelow => {
                    Writers::of(&faulty).edges(&nodes, &after)
                }
            };
            prop_assert_eq!(found, oracle);
            Ok(())
        }

        /// Every step that waits for another, directly or not.
        fn ancestors(before: &[Vec<(usize, Because)>], step: usize) -> BTreeSet<usize> {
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
                let after = after_of(&later_modules_after);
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

        /// The cases the property of the writers runs and its breaker
        /// shows its faults found in: one count, so that what the breaker
        /// shows is the property's own power, whatever the tier's count.
        const CASES: u32 = 4096;

        proptest! {
            // The breaker's count (`CASES`): a fault only a few plans show
            // -- a writer below a directory read, three names deep -- is
            // found in every run, not at the tier's 256 cases alone.
            #![proptest_config(atomos_testkit::properties::with_cases(CASES))]

            /// Verifies: REQ-BUILD-115. Technique: property over generated
            /// plans, paths three names deep, differential. Oracle: every
            /// pair of steps asked, as the order asked them before the
            /// writers were found by their paths: the same edges, each with
            /// its reason and its place.
            #[test]
            fn the_writers_found_by_their_paths_give_the_edges_every_pair_gives(
                (steps, later_modules_after) in plan(),
            ) {
                agrees(&steps, &later_modules_after, Finding::Whole)?;
            }
        }

        /// Verifies: REQ-BUILD-115. Technique: breaker -- the property
        /// above run at its own count of cases ([`CASES`]) with a fault
        /// planted in how the writers are found. Oracle: every pair asked,
        /// which a generated plan shows the fault to, each time.
        #[test]
        fn writers_found_without_the_directories_or_the_places_below_are_found_out() {
            for fault in [Finding::WithoutDirectories, Finding::WithoutPlacesBelow] {
                // The property's own count: what it finds, it finds there.
                let configuration = atomos_testkit::properties::with_cases_unkept(CASES);
                let rng = TestRng::deterministic_rng(configuration.rng_algorithm);
                let ran = TestRunner::new_with_rng(configuration, rng)
                    .run(&plan(), |(steps, later_modules_after)| {
                        agrees(&steps, &later_modules_after, fault)
                    });
                // Found out by a failing case, not by a run given up, and
                // shrunk to the two steps it takes: one writer, one asking.
                let Err(TestError::Fail(_, (steps, _))) = ran else {
                    panic!("{fault:?} is not found out: {ran:?}");
                };
                assert_eq!(steps.len(), 2, "{fault:?} shrunk to {steps:?}");
            }
        }
    }
}
