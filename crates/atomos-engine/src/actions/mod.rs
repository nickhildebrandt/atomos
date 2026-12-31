// SPDX-License-Identifier: Apache-2.0

//! The run's actions: every step the machines of one run take, in one
//! graph, started by one list (decision 0275 point 6; roadmap M15.79 and
//! M15.50).
//!
//! A project's machines are built at once, each on a thread of its own, and
//! each machine's steps are still its own chain on its own tree (decision
//! 0022: program steps keep their barrier semantics on one machine's tree).
//! What is shared is the decision of which step of which machine runs next,
//! and that is this module's:
//!
//! - **Every plan first.** Each machine says, before its first step, the
//!   steps it will take -- each by the key its result is kept under, and
//!   what it is expected to cost ([`Seat::said`]). No step of any machine
//!   starts before every machine has said its own, so that everything a
//!   plan checks is checked, on every machine, before any program runs
//!   anywhere; a machine that fails before it says stops the run.
//! - **One node per key** (single flight, PF-5). A step's key is derived
//!   over every step before it (§13), so two machines whose steps share a
//!   key share the whole chain up to it, and the tree it makes. They share
//!   its node: the first of them to reach it takes it ([`Turn::Take`]), and
//!   every other waits for it and takes its result from the cache
//!   ([`Turn::Landed`]). No key is built twice at once. A step whose result
//!   the cache will not serve -- a build that keeps nothing or reads nothing
//!   back, a step past packages whose archive's state is not known -- is
//!   said without a key and shared with no other machine: each runs its own
//!   in its turn.
//! - **One chain per machine.** A machine's steps are nodes one after
//!   another, each `Requires` the one before it, so no two steps of one
//!   machine ever run at once: by construction, not by a lock.
//! - **The image's actions are nodes too.** After its steps, each machine
//!   says what makes its image of the tree: the tree made ready and judged
//!   (the verdict), packed (the image), and the unified kernel image put
//!   together and signed (the UKI) -- each its own, in its chain.
//! - **Actions beside the chain** ([`Said::beside`]): what a machine makes
//!   of inputs it has before its first step -- the container images of its
//!   services, packed from the programs it was handed and the release's
//!   base layer (roadmap M15.27) -- requires no action of its chain and
//!   holds no tree. Such a node comes first in the list, before every
//!   action of a chain -- its machine waits for it before its image's
//!   actions, which would otherwise hold the cores it waits for -- and runs
//!   alongside the machine's steps; it is shared by key as a step is: two
//!   machines that pack the same images pack them once.
//! - **M3.109's list** (`atomos_graph::Scheduler`): the most urgent action
//!   first, by the longest way from it to the end in expected time (HLFET),
//!   each holding a core of the run's and the memory it is expected to take
//!   from its start to its end.
//! - **A machine's tree is memory of the run** from the start of its first
//!   action to the end of its packing ([`Said::packed`]): the build holds
//!   the tree in memory all that time, and what the run admits counts it.
//!   A machine whose tree the memory left cannot hold does not begin, so
//!   that machines built at once never hold more than one after another
//!   would have, but where nothing else runs: an action, or a tree, larger
//!   than the memory runs alone then, and is never refused.
//! - **The first failure stops every start** (fail fast, as the line's run
//!   does): what runs ends, and every step not yet started is said stopped
//!   ([`Turn::Stopped`]).
//! - **One commit order.** What a step makes is its machine's alone and is
//!   kept under its key: nothing two machines make lands in one place, and
//!   each machine's tree is its chain's in the chain's order. However the
//!   steps were timed, the bytes are the same.
//! - **One archive state a run.** Its machines hear Debian's archive, read
//!   its indexes into one catalogue and ask whether the sandbox can be made
//!   once, the first machine that asks for them all (`Seat::archive`,
//!   `Seat::ready`; measurement 0564): what each makes of them -- the
//!   names its plan asks that no index names, what it installs -- stays its
//!   own.
//!
//! What a step is expected to cost is what it cost the last time it ran
//! ([`Expected`]); a step nothing says anything of is expected to take
//! [`UNKNOWN`].

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError};

use atomos_graph::{Direction, Graph, Node, Relation, Resources, Running, Scheduler, Strength};

/// What an action is expected to cost: what it cost the last time it ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expected {
    /// Its time on the clock, in microseconds.
    pub microseconds: u64,
    /// The most memory its programs held at once, in bytes, besides the
    /// tree.
    pub memory_bytes: u64,
}

/// What each action of a machine is expected to cost, and its tree: what
/// they cost when the machine was last built
/// ([`crate::recorded::Recorded::expected`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Expectations {
    /// Each step, by its module's name and its summary.
    steps: BTreeMap<String, BTreeMap<String, Expected>>,
    /// Each phase of the build after the steps, by its word on the
    /// timeline: its time.
    phases: BTreeMap<String, u64>,
    /// The bytes the tree held when it was packed.
    tree_bytes: Option<u64>,
}

impl Expectations {
    /// What the step `summary` of the module `module` is expected to cost:
    /// [`UNKNOWN`] where nothing says.
    #[must_use]
    pub fn of(&self, module: &str, summary: &str) -> Expected {
        (self.steps.get(module))
            .and_then(|steps| steps.get(summary))
            .copied()
            .unwrap_or(UNKNOWN)
    }

    /// What the phase `phase` of the build after its steps is expected to
    /// take: its time, beside the tree no memory of its own; [`UNKNOWN`]
    /// where nothing says.
    #[must_use]
    pub fn of_phase(&self, phase: &str) -> Expected {
        self.phases
            .get(phase)
            .map_or(UNKNOWN, |&microseconds| Expected {
                microseconds,
                memory_bytes: 0,
            })
    }

    /// The bytes the tree held when it was packed, where a build said it.
    #[must_use]
    pub fn tree_bytes(&self) -> Option<u64> {
        self.tree_bytes
    }

    /// These, and the time each phase after the steps took, by its word.
    #[must_use]
    pub fn with_phases(mut self, phases: impl IntoIterator<Item = (String, u64)>) -> Self {
        for (phase, microseconds) in phases {
            let took = self.phases.entry(phase).or_default();
            *took = took.saturating_add(microseconds);
        }
        self
    }

    /// These, and the bytes the tree held when it was packed.
    #[must_use]
    pub fn with_tree(mut self, bytes: Option<u64>) -> Self {
        self.tree_bytes = bytes;
        self
    }
}

impl FromIterator<((String, String), Expected)> for Expectations {
    /// Each step by its module and its summary; a step said twice, as it
    /// was said last.
    fn from_iter<I: IntoIterator<Item = ((String, String), Expected)>>(steps: I) -> Self {
        let mut expectations = Self::default();
        for ((module, summary), expected) in steps {
            expectations
                .steps
                .entry(module)
                .or_default()
                .insert(summary, expected);
        }
        expectations
    }
}

/// What an action nothing says anything of is expected to cost: a second,
/// and no memory of its own -- the longest chain of such actions comes
/// first, and none of them waits for memory it is not known to take.
pub const UNKNOWN: Expected = Expected {
    microseconds: 1_000_000,
    memory_bytes: 0,
};

/// What a run's actions share: its cores, one held by each action while it
/// runs, and its memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// How many actions may run at once: the processors the run may use.
    pub cores: u64,
    /// The memory the run may use, in bytes.
    pub memory_bytes: u64,
}

/// What a machine says to the run before its first action ([`Seat::said`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Said {
    /// Its actions, in their order: each by the key its result is kept
    /// under -- none for one whose result the cache will not serve, and for
    /// the image's, which no other machine shares -- and what each is
    /// expected to cost.
    pub actions: Vec<(Option<String>, Expected)>,
    /// What its tree is expected to hold in memory.
    pub tree_bytes: u64,
    /// The action whose end lets its tree go, by its place among
    /// `actions`: its packing. None: the tree is held until the machine
    /// ends.
    pub packed: Option<usize>,
    /// Its actions beside its chain, in their order: each by its key --
    /// none for one whose result the cache will not serve -- and what it is
    /// expected to cost. Each requires nothing of the machine's chain and
    /// holds no tree; [`Seat::turn_beside`] takes its turn.
    pub beside: Vec<(Option<String>, Expected)>,
}

/// Why one action waits for another: the reason of each edge.
const BEFORE: &str = "the action before it on its machine's tree";

/// One run of a project's machines: the list every machine's actions start
/// by.
#[derive(Debug)]
pub struct Run {
    state: Mutex<State>,
    /// Told whenever an action may have started, landed or stopped.
    turned: Condvar,
    /// What its machines heard of Debian's archive and read of its
    /// indexes: once for every machine that asks it alike.
    archive: crate::supply::Kept,
    /// Whether the build sandbox can be made here, as the first machine
    /// that asked found: every machine's sandbox is set up alike, under the
    /// run's one root.
    ready: OnceLock<Result<(), String>>,
}

/// Each machine's actions by their keys, in its order, by the machine.
type Saying = BTreeMap<usize, Vec<(String, Expected)>>;

/// Each machine's tree by the machine: its bytes, and the place of the
/// action whose end lets it go.
type Trees = BTreeMap<usize, (u64, Option<usize>)>;

#[derive(Debug)]
struct State {
    /// What the run has.
    budget: Budget,
    /// How many machines the run builds.
    machines: usize,
    /// Each machine's actions by their keys, in its order, by the machine:
    /// a machine not here has not said them yet.
    said: Saying,
    /// Each machine's tree: its bytes, and the place of the action whose
    /// end lets it go.
    trees: Trees,
    /// Each machine's actions beside its chain by their keys, in its
    /// order, by the machine.
    beside: Saying,
    /// Whether every machine has said its actions: until then the graph and
    /// its list are of no action.
    gathered: bool,
    /// The graph and its list.
    taking: Taking,
    /// Whether a failure stopped every start.
    stopped: bool,
}

/// Whether a machine's tree is in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// Not yet: the run let none of its actions start.
    Not,
    /// From the start of its first action.
    Holding,
    /// No more: its packing ended, or the machine did.
    LetGo,
}

/// One machine's tree, as the run counts it.
#[derive(Debug, Clone, Copy)]
struct Tree {
    /// What the machine holds in memory from its first action to its
    /// packing's end, at most: its tree, and the most any of its actions
    /// holds besides -- its actions run one after another.
    footprint: u64,
    /// The node whose end lets it go.
    packed: Option<usize>,
    held: Held,
}

#[derive(Debug)]
struct Taking {
    graph: Graph<String, &'static str>,
    list: Scheduler<(Reverse<u64>, usize)>,
    budget: Budget,
    /// Each machine's tree.
    trees: BTreeMap<usize, Tree>,
    /// The nodes no machine's chain holds: actions beside a chain alone,
    /// which hold no tree.
    treeless: BTreeSet<usize>,
    /// The memory held now: each held tree's footprint.
    reserved: u64,
    /// How many nodes run: started, and not finished.
    running: u64,
    /// Started by the list, and taken by no machine yet.
    started: BTreeMap<usize, Running>,
    /// Taken by a machine, and running.
    taken: BTreeSet<usize>,
    /// Ended, its result kept where the machine that took it keeps: and
    /// whether a step that installs packages had run, rather than come from
    /// the cache, on the tree it ran on ([`Turn::Landed`]).
    landed: BTreeMap<usize, bool>,
    /// For each node, the machines that will still ask for it.
    wanted: Vec<BTreeSet<usize>>,
}

impl Run {
    /// A run of `machines` machines, sharing `budget`.
    #[must_use]
    pub fn new(machines: usize, budget: Budget) -> Self {
        Self {
            state: Mutex::new(State {
                budget,
                machines,
                said: BTreeMap::new(),
                trees: BTreeMap::new(),
                beside: BTreeMap::new(),
                gathered: false,
                taking: Taking::of(
                    (&BTreeMap::new(), &BTreeMap::new(), &BTreeMap::new()),
                    budget,
                ),
                stopped: false,
            }),
            turned: Condvar::new(),
            archive: crate::supply::Kept::default(),
            ready: OnceLock::new(),
        }
    }

    /// The seat of the `machine`th machine of the run, counting from nought:
    /// where it says its actions and asks for their turns.
    #[must_use]
    pub fn seat(&self, machine: usize) -> Seat<'_> {
        Seat {
            run: self,
            machine,
            through: AtomicBool::new(false),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Nothing that holds it panics; a poisoned lock is still the state.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for anything to have turned.
    fn waited<'s>(&self, state: MutexGuard<'s, State>) -> MutexGuard<'s, State> {
        self.turned
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    /// Once every machine has said its actions: the graph of them all and
    /// its list, every action that may start started.
    fn gathered(&mut self) {
        if self.gathered || self.said.len() < self.machines {
            return;
        }
        self.taking = Taking::of((&self.said, &self.trees, &self.beside), self.budget);
        self.gathered = true;
        self.taking.start_ready(self.stopped);
    }

    /// The node of the `position`th action `machine` said: of its chain,
    /// or of its actions `beside` it.
    fn node(&self, machine: usize, (position, beside): (usize, bool)) -> Option<usize> {
        let said = if beside { &self.beside } else { &self.said };
        let (key, _) = said.get(&machine)?.get(position)?;
        self.taking.graph.node(key).map(Node::index)
    }

    /// `machine` asks for none of its actions any more: one only it would
    /// have taken is ended where it was started, and never taken, and its
    /// tree is let go.
    fn withdrawn(&mut self, machine: usize) {
        self.said.entry(machine).or_default();
        self.gathered();
        let stopped = self.stopped;
        let taking = &mut self.taking;
        for wanted in &mut taking.wanted {
            wanted.remove(&machine);
        }
        taking.let_go(machine);
        let (unwanted, wanted): (BTreeMap<_, _>, BTreeMap<_, _>) =
            (std::mem::take(&mut taking.started).into_iter())
                .partition(|(node, _)| taking.wanted[*node].is_empty());
        taking.started = wanted;
        for (_, running) in unwanted {
            taking.finished(running);
        }
        taking.start_ready(stopped);
    }

    /// A step failed: nothing starts any more, and an action the list
    /// started that no machine took yet ends where it is, never taken.
    fn stopped(&mut self) {
        self.stopped = true;
        for (_, running) in std::mem::take(&mut self.taking.started) {
            self.taking.finished(running);
        }
    }
}

impl Taking {
    /// The graph of the actions `said` by each machine, with their `trees`,
    /// and those said `beside` each machine's chain, and its list under
    /// `budget`, nothing started yet.
    fn of((said, trees, beside): (&Saying, &Trees, &Saying), budget: Budget) -> Self {
        let mut expected: BTreeMap<&str, Expected> = BTreeMap::new();
        let mut edges = Vec::new();
        for (key, cost) in beside.values().flatten() {
            let known = expected.entry(key).or_insert(*cost);
            known.microseconds = known.microseconds.max(cost.microseconds);
            known.memory_bytes = known.memory_bytes.max(cost.memory_bytes);
        }
        for actions in said.values() {
            for (at, (key, cost)) in actions.iter().enumerate() {
                let known = expected.entry(key).or_insert(*cost);
                known.microseconds = known.microseconds.max(cost.microseconds);
                known.memory_bytes = known.memory_bytes.max(cost.memory_bytes);
                if let Some((before, _)) = at.checked_sub(1).and_then(|before| actions.get(before))
                {
                    edges.push((
                        key.clone(),
                        Relation::Requires(Strength::Hard),
                        before.clone(),
                        BEFORE,
                    ));
                }
            }
        }
        let graph = Graph::of_edges(expected.keys().map(|&key| key.to_owned()), edges);
        let cost = |node: Node| {
            expected
                .get(graph[node].as_str())
                .copied()
                .unwrap_or(UNKNOWN)
        };
        let mut levels = levels(&graph, said, &cost);
        // A node beside a chain comes before every node of a chain: nothing
        // after it in the graph, yet its machine waits for it before its
        // image's actions, which take a core as soon as they are ready --
        // started first, it never waits for a core such an action holds.
        for node in beside
            .values()
            .flatten()
            .filter_map(|(key, _)| graph.node(key))
        {
            levels[node.index()] = u64::MAX;
        }
        let list = graph.scheduler(
            |_| true,
            Direction::Dependencies,
            |node| (Reverse(levels[node.index()]), node.index()),
            // The cores and the memory are the run's to count: a tree is
            // held across a machine's actions, which no node holds alone.
            Resources::unlimited(),
        );
        let mut wanted = vec![BTreeSet::new(); graph.len()];
        for (&machine, actions) in said.iter().chain(beside) {
            for node in actions.iter().filter_map(|(key, _)| graph.node(key)) {
                wanted[node.index()].insert(machine);
            }
        }
        let chained: BTreeSet<usize> = (said.values().flatten())
            .filter_map(|(key, _)| graph.node(key))
            .map(Node::index)
            .collect();
        let treeless = (beside.values().flatten())
            .filter_map(|(key, _)| graph.node(key))
            .map(Node::index)
            .filter(|node| !chained.contains(node))
            .collect();
        let trees = (trees.iter())
            .map(|(&machine, &(bytes, packed))| {
                let actions = said.get(&machine).map_or(&[][..], Vec::as_slice);
                let most = (actions.iter())
                    .map(|(_, cost)| cost.memory_bytes)
                    .max()
                    .unwrap_or(0);
                let packed = (packed.and_then(|at| actions.get(at)))
                    .and_then(|(key, _)| graph.node(key))
                    .map(Node::index);
                let footprint = bytes.saturating_add(most);
                let held = Held::Not;
                (
                    machine,
                    Tree {
                        footprint,
                        packed,
                        held,
                    },
                )
            })
            .collect();
        Self {
            graph,
            list,
            budget,
            trees,
            treeless,
            reserved: 0,
            running: 0,
            started: BTreeMap::new(),
            taken: BTreeSet::new(),
            landed: BTreeMap::new(),
            wanted,
        }
    }

    /// Every action the list may start now, started -- none once the run is
    /// `stopped`: the first in the list within the run's cores that a
    /// machine whose tree is held wants, or one whose tree the memory left
    /// can hold, which is held from now.
    fn start_ready(&mut self, stopped: bool) {
        while !stopped && let Some(running) = self.next() {
            let node = running.node().index();
            self.started.insert(node, running);
        }
    }

    /// The next action to start, and the tree it opens where no machine
    /// that wants it holds one.
    fn next(&mut self) -> Option<Running> {
        let Self {
            list,
            budget,
            trees,
            treeless,
            reserved,
            running,
            wanted,
            ..
        } = self;
        let admitted = |node: Node| {
            *running < budget.cores.max(1)
                && (treeless.contains(&node.index())
                    || (wanted[node.index()].iter()).any(|machine| {
                        (trees.get(machine)).is_some_and(|tree| may_run(tree, *reserved, *budget))
                    }))
        };
        let started = list.start_where(admitted)?;
        self.running += 1;
        if self.treeless.contains(&started.node().index()) {
            // It holds no tree: none is opened for it.
            return Some(started);
        }
        let wanting: Vec<usize> = (self.wanted[started.node().index()].iter())
            .copied()
            .collect();
        let holding = (wanting.iter())
            .filter_map(|machine| self.trees.get(machine))
            .any(|tree| tree.held != Held::Not);
        if !holding {
            // The list admitted the node, so the first machine that wants
            // it and whose tree the memory left holds is there to open.
            let _opened = (wanting.into_iter()).any(|machine| self.opened(machine));
        }
        Some(started)
    }

    /// `machine`'s tree held, where the memory left holds it -- or nothing
    /// else is held, a tree larger than the memory alone: whether it is.
    /// What comes after its packing holds no tree: a machine whose tree
    /// was let go goes on.
    fn opened(&mut self, machine: usize) -> bool {
        let (reserved, budget) = (self.reserved, self.budget);
        match (self.trees.get(&machine)).map(|tree| (tree.held, opens(tree, reserved, budget))) {
            Some((Held::Holding | Held::LetGo, _)) => true,
            Some((Held::Not, true)) => {
                self.open(machine);
                true
            }
            _ => false,
        }
    }

    /// `machine`'s tree held from now.
    fn open(&mut self, machine: usize) {
        let Self {
            trees, reserved, ..
        } = self;
        trees.entry(machine).and_modify(|tree| {
            tree.held = Held::Holding;
            *reserved = reserved.saturating_add(tree.footprint);
        });
    }

    /// A started action finished: its core free again, and the tree it
    /// packed let go.
    fn finished(&mut self, running: Running) {
        let node = running.node().index();
        self.list.finish(running);
        self.running = self.running.saturating_sub(1);
        let packed: Vec<usize> = (self.trees.iter())
            .filter(|(_, tree)| tree.packed == Some(node))
            .map(|(&machine, _)| machine)
            .collect();
        for machine in packed {
            self.let_go(machine);
        }
    }

    /// `machine`'s tree is no memory of the run's any more.
    fn let_go(&mut self, machine: usize) {
        if let Some(tree) = self.trees.get_mut(&machine) {
            if tree.held == Held::Holding {
                self.reserved = self.reserved.saturating_sub(tree.footprint);
            }
            tree.held = Held::LetGo;
        }
    }

    /// The turn of `node` for `machine` of `run` as it stands: none yet
    /// where the machine's tree cannot be held yet, or the node is neither
    /// started, nor landed, nor the run `stopped`.
    fn turn<'r>(
        &mut self,
        (machine, node): (usize, usize),
        stopped: bool,
        run: &'r Run,
    ) -> Option<Turn<'r>> {
        if stopped && !self.taken.contains(&node) {
            return Some(Turn::Stopped);
        }
        if !self.treeless.contains(&node) && !self.opened(machine) {
            return None;
        }
        if let Some(&afresh) = self.landed.get(&node) {
            return Some(Turn::Landed { afresh });
        }
        let running = self.started.remove(&node)?;
        self.taken.insert(node);
        Some(Turn::Take(Lease {
            run,
            running: Some(running),
        }))
    }
}

/// Whether an action of the machine of `tree` may run, with `reserved` of
/// `budget`'s memory held: where its tree is held, or was and let go, or
/// [`opens`].
fn may_run(tree: &Tree, reserved: u64, budget: Budget) -> bool {
    tree.held != Held::Not || opens(tree, reserved, budget)
}

/// Whether `tree`, not held yet, may be held with `reserved` of `budget`'s
/// memory held: where the rest holds it, or where nothing is held -- a tree
/// larger than the memory alone, never refused.
fn opens(tree: &Tree, reserved: u64, budget: Budget) -> bool {
    tree.held == Held::Not
        && (reserved == 0 || reserved.saturating_add(tree.footprint) <= budget.memory_bytes)
}

/// Each node's bottom level (HLFET): its `cost`'s time and the longest way
/// after it to the end -- worked out along each machine's chain from its
/// last action back, the places of every chain at once, as a node shared
/// by several machines stands at one place in each: its key is derived
/// over every step before it. No way round, and no error.
fn levels(
    graph: &Graph<String, &'static str>,
    said: &Saying,
    cost: &impl Fn(Node) -> Expected,
) -> Vec<u64> {
    let mut levels = vec![0_u64; graph.len()];
    let longest = said.values().map(Vec::len).max().unwrap_or(0);
    for at in (0..longest).rev() {
        let placed: Vec<(Node, Option<Node>)> = (said.values())
            .filter_map(|actions| {
                let node = graph.node(&actions.get(at)?.0)?;
                let after = (actions.get(at + 1)).and_then(|(next, _)| graph.node(next));
                Some((node, after))
            })
            .collect();
        for (node, after) in placed {
            let after = after.map_or(0, |after| levels[after.index()]);
            let level = cost(node).microseconds.saturating_add(after);
            levels[node.index()] = levels[node.index()].max(level);
        }
    }
    levels
}

/// One machine's place in a [`Run`]: where it says its steps and asks for
/// each one's turn. Ended by [`Seat::ended`] where the machine's build went
/// through; dropped without, the machine failed, and every start stops.
#[derive(Debug)]
pub struct Seat<'r> {
    run: &'r Run,
    machine: usize,
    /// Whether [`Seat::ended`] said the machine's build went through.
    through: AtomicBool,
}

/// What a machine is to do with one of its actions.
#[derive(Debug)]
#[must_use = "a step taken holds the run's resources until its lease ends"]
pub enum Turn<'r> {
    /// It is this machine's to run: the lease ends when its result is kept.
    Take(Lease<'r>),
    /// Another machine ran it and kept its result: take it from the cache.
    Landed {
        /// Whether a step that installs packages had run on the tree that
        /// machine ran it on, rather than come from the cache: from here
        /// on this machine's tree is that one, and it takes nothing more
        /// from the cache that the run did not make (Q-082).
        afresh: bool,
    },
    /// A step failed: the run starts nothing more.
    Stopped,
}

impl<'r> Seat<'r> {
    /// The machine's actions and its tree ([`Said`]): said once, before
    /// the first of them. Waits until every machine of the run has said its
    /// own.
    pub fn said(&self, said: Said) {
        let machine = self.machine;
        let mut alone = false;
        let named = (said.actions.into_iter().enumerate())
            .map(|(at, (key, expected))| {
                // A key is derived over every action before it: from the
                // first action no other machine shares on, none is shared --
                // or a node of several machines would wait for an action of
                // each, and a machine whose tree is held for one whose tree
                // cannot be. No key of the cache's is words: a node of this
                // machine's alone.
                alone |= key.is_none();
                let key = (key.filter(|_| !alone))
                    .unwrap_or_else(|| format!("machine {machine}, action {at}"));
                (key, expected)
            })
            .collect();
        // Beside the chain, a key is its own: it is derived over nothing of
        // the chain's.
        let beside = (said.beside.into_iter().enumerate())
            .map(|(at, (key, expected))| {
                let key = key.unwrap_or_else(|| format!("machine {machine}, beside {at}"));
                (key, expected)
            })
            .collect();
        let mut state = self.run.state();
        state.said.insert(machine, named);
        state.beside.insert(machine, beside);
        state.trees.insert(machine, (said.tree_bytes, said.packed));
        state.gathered();
        self.run.turned.notify_all();
        while !state.gathered {
            state = self.run.waited(state);
        }
    }

    /// The turn of the `position`th step it said, counting from nought:
    /// waits until the list starts it, or until another machine that took
    /// it has kept its result, or until the run stops -- once it has, no
    /// step is taken or landed any more. A step it did not say is none of
    /// the list's: [`Turn::Landed`], as for a step whose result another
    /// machine may have kept -- taken from the cache where it is there, and
    /// made where it is not.
    pub fn turn(&self, position: usize) -> Turn<'r> {
        self.turned((position, false))
    }

    /// The turn of the `position`th action it said beside its chain
    /// ([`Said::beside`]), counting from nought, as [`Seat::turn`] takes a
    /// step's: it waits for no action of the chain and opens no tree.
    pub fn turn_beside(&self, position: usize) -> Turn<'r> {
        self.turned((position, true))
    }

    /// The turn of an action of its chain, or of one `beside` it.
    fn turned(&self, (position, beside): (usize, bool)) -> Turn<'r> {
        let mut state = self.run.state();
        let Some(node) = state.node(self.machine, (position, beside)) else {
            return Turn::Landed { afresh: false };
        };
        loop {
            let stopped = state.stopped;
            if let Some(turn) = state.taking.turn((self.machine, node), stopped, self.run) {
                return turn;
            }
            state = self.run.waited(state);
        }
    }

    /// What the run's machines heard of Debian's archive and read of its
    /// indexes, kept for each that asks it alike: one state of the archive
    /// and one catalogue for the run, not one a machine.
    pub(crate) fn archive(&self) -> &'r crate::supply::Kept {
        &self.run.archive
    }

    /// Whether the build sandbox can be made here: `ready` asked by the
    /// run's first machine that asks, and its answer every other's.
    ///
    /// # Errors
    ///
    /// The sandbox's refusal, as the first machine heard it.
    pub(crate) fn ready(
        &self,
        ready: impl FnOnce() -> Result<(), atomos_modulekit::sandbox::Refusal>,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        let answer = self
            .run
            .ready
            .get_or_init(|| ready().map_err(|refusal| refusal.0));
        answer.clone().map_err(atomos_modulekit::sandbox::Refusal)
    }

    /// The machine's build went through: it asks for nothing more, and a
    /// step only it would have taken is never started.
    pub fn ended(self) {
        // Ordering: Relaxed -- the seat's own flag, read by its own drop at
        // the end of this call, on this thread: no other thread reads it.
        self.through.store(true, Ordering::Relaxed);
        let mut state = self.run.state();
        state.withdrawn(self.machine);
        self.run.turned.notify_all();
    }
}

impl Drop for Seat<'_> {
    /// Dropped before [`Seat::ended`]: the machine's build failed, and the
    /// run starts nothing more.
    fn drop(&mut self) {
        // Ordering: Relaxed -- the seat's own flag, written on this thread
        // by `ended` before it drops the seat, if at all.
        if self.through.load(Ordering::Relaxed) {
            return;
        }
        let mut state = self.run.state();
        state.stopped();
        state.withdrawn(self.machine);
        self.run.turned.notify_all();
    }
}

/// A step a machine took: it holds its core and its memory until it ends
/// with its result kept ([`Lease::ended`]); dropped before, the step failed
/// and the run starts nothing more.
#[derive(Debug)]
#[must_use = "a step taken holds the run's resources until its lease ends"]
pub struct Lease<'r> {
    run: &'r Run,
    /// The node the list started, handed back once.
    running: Option<Running>,
}

impl Lease<'_> {
    /// The step ended, and its result is kept where the machine keeps its
    /// results: every machine waiting for it takes it from there -- and
    /// whether a step that installs packages had run on the machine's tree,
    /// rather than come from the cache, by the end of this one: `afresh`,
    /// as each of them is told ([`Turn::Landed`]).
    pub fn ended(mut self, afresh: bool) {
        self.given_back(Some(afresh));
    }

    /// Its node finished: landed, `afresh` or not, or failed where none.
    fn given_back(&mut self, landed: Option<bool>) {
        let Some(running) = self.running.take() else {
            return;
        };
        let mut state = self.run.state();
        let node = running.node().index();
        state.taking.finished(running);
        state.taking.taken.remove(&node);
        match landed {
            Some(afresh) => {
                state.taking.landed.insert(node, afresh);
            }
            None => state.stopped(),
        }
        let stopped = state.stopped;
        state.taking.start_ready(stopped);
        self.run.turned.notify_all();
    }
}

impl Drop for Lease<'_> {
    /// Dropped before [`Lease::ended`]: the step failed.
    fn drop(&mut self) {
        self.given_back(None);
    }
}

#[cfg(test)]
mod tests;
