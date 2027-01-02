// SPDX-License-Identifier: Apache-2.0

//! Which node to start next, and how long the whole takes: list
//! scheduling (roadmap M3.109).
//!
//! **List scheduling** keeps the nodes whose dependencies are done in a
//! list by a priority and, whenever something is free, starts the first of
//! them that fits what is free -- skipping one that does not fit for a
//! later one that does, and never leaving a node waiting that could start
//! (Graham, 1966; Kolisch, 1996, the parallel schedule generation scheme).
//! Its priority is the caller's: a key of its own type, the smallest
//! first. Two keys are worked out here:
//!
//! - the **bottom level** ([`Graph::bottom_levels`]): a node's own length
//!   and the longest way from it to the end, its critical path -- the
//!   longest first is HLFET (Adam, Chandy and Dickson, 1974), within
//!   Graham's `2 - 1/m` of the optimum on `m` processors;
//! - any value **carried back** from what waits ([`Graph::carried`]): a
//!   step as urgent as the most urgent step that waits for it (decision
//!   0022).
//!
//! **Resources.** Whatever a node holds from its start to its end -- a
//! token of a job server, a slot of a pool of links, a site's budget of
//! machines down at once -- is a count against a capacity, as many kinds
//! as the caller names; a node that asks more than a capacity holds is
//! refused before anything starts ([`Unschedulable::Exceeds`]).
//!
//! **Online and offline.** A [`Scheduler`] is the list itself: it says
//! which node to start next and is told when one has finished, so an
//! executor that starts work as it becomes ready (M15.79) asks it. A
//! [`Schedule`] runs the same list against each node's [`Work`] in a time of
//! its own, the way one job server's tokens are shared (GNU make's): a node
//! holds its own tokens from start to end, does the serial part of its work
//! on one of them, then shares the parallel part over as many as are free,
//! up to its width, the nodes first in the list first. Beside the plan
//! stand its lower bounds -- the critical path, and each resource's work
//! over its capacity -- so that the gap to the optimum is known for every
//! plan rather than assumed.
//!
//! **Either way round.** In [`Direction::Dependencies`] a node waits for
//! what it depends on, as a build does; in [`Direction::Dependents`] for
//! what depends on it -- planned from the end backwards, every node as late
//! as the list lets it (ALAP), as an update's rollout is planned back from
//! its deadline.
//!
//! **Deterministic to the byte.** Ties fall to the node's rank, every
//! quantity is an integer of the caller's unit, and nothing is read from a
//! clock: one graph, one priority and one machine give one plan.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::closure::Direction;
use crate::graph::{Graph, Node};
use crate::order::Cyclic;
use crate::relation::Relation;

atomos_error::error! {
    /// A node that asks more of a resource than there is of it: it could never
    /// start.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Exceeds<'g, N: fmt::Display> {
        /// The node.
        pub node: &'g N,
        /// The resource, by its name ([`Capacity::resource`]).
        pub resource: &'static str,
        /// What the node holds of it.
        pub demand: u64,
        /// What there is of it.
        pub capacity: u64,
    }
}

impl<N: fmt::Display> fmt::Display for Exceeds<'_, N> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            node,
            resource,
            demand,
            capacity,
        } = self;
        write!(
            formatter,
            "{node} holds {demand} of {resource} while it runs, and there are only {capacity}"
        )
    }
}

atomos_error::error! {
    /// Why a graph has no [`Schedule`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unschedulable<'g, N, E>
    where
        N: fmt::Display,
        E: fmt::Display,
    {
        /// The relations followed go round.
        #[error(transparent)]
        Cyclic(Cyclic<'g, N, E>),

        /// A node asks more of a resource than there is.
        #[error(transparent)]
        Exceeds(Exceeds<'g, N>),
    }
}

impl<N, E> fmt::Display for Unschedulable<'_, N, E>
where
    N: fmt::Display,
    E: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cyclic(inner) => fmt::Display::fmt(inner, formatter),
            Self::Exceeds(inner) => fmt::Display::fmt(inner, formatter),
        }
    }
}

/// A resource and what there is of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capacity {
    /// Its name, as whoever has to give more of it reads it: "the link
    /// pool's slots".
    pub resource: &'static str,
    /// What there is of it.
    pub amount: u64,
}

/// The job server's tokens, as a [`Schedule`] names them.
pub const TOKENS: &str = "the job server's tokens";

/// What the nodes of a schedule hold from their start to their end, of each
/// resource, and what there is of it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Resources {
    /// Each resource and what there is of it.
    capacity: Vec<Capacity>,
    /// What each node holds of each, by its rank.
    demand: Vec<Vec<u64>>,
}

impl Resources {
    /// None at all: every node starts as soon as it may.
    #[must_use]
    pub fn unlimited() -> Self {
        Self::default()
    }

    /// What a node holds of each resource.
    fn of(&self, node: usize) -> &[u64] {
        self.demand.get(node).map_or(&[][..], Vec::as_slice)
    }
}

/// A node a [`Scheduler`] started, until it is handed back to
/// [`Scheduler::finish`]: one that is not running cannot be finished.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a started node holds its resources until it is finished"]
pub struct Running(Node);

impl Running {
    /// The node.
    #[must_use]
    pub fn node(&self) -> Node {
        self.0
    }
}

/// The list: which node to start next, by the caller's priority, as what
/// it waits for finishes and its resources come free.
#[derive(Debug)]
pub struct Scheduler<K> {
    /// For each node, the nodes that wait for it.
    followers: Vec<Vec<usize>>,
    /// For each node, how many of what it waits for have not finished.
    waiting: Vec<usize>,
    /// Each node's priority, the smallest first.
    priority: Vec<K>,
    /// What may start, first in the list first.
    ready: BTreeSet<(K, usize)>,
    /// What is free of each resource.
    free: Vec<u64>,
    /// What there is, and what each node holds while it runs.
    resources: Resources,
    /// Whether each node runs.
    running: Vec<bool>,
    /// How many have finished.
    finished: usize,
}

impl<N, E> Graph<N, E> {
    /// The value each node carries: worked out from the node itself and
    /// the values of its neighbours in `direction` over the `selected`
    /// relations, each neighbour's worked out before it. Over
    /// [`Direction::Dependents`], what waits for a node decides it -- the
    /// longest way to the end, or a step as urgent as the most urgent one
    /// that waits for it (decision 0022); over
    /// [`Direction::Dependencies`], what it waits for -- the earliest start.
    ///
    /// # Errors
    ///
    /// [`Cyclic`] when the relations go round, and no node has a first.
    pub fn carried<T>(
        &self,
        selected: impl Fn(Relation) -> bool,
        direction: Direction,
        mut value: impl FnMut(Node, &[&T]) -> T,
    ) -> Result<Vec<T>, Cyclic<'_, N, E>>
    where
        N: fmt::Display,
        E: fmt::Display,
    {
        let order: Vec<Node> = self.order(&selected)?.iter().collect();
        let mut values: Vec<Option<T>> = std::iter::repeat_with(|| None).take(self.len()).collect();
        let mut visit = |node: Node| {
            let neighbours: Vec<&T> = self
                .neighbours(node.0, direction, &selected)
                .filter_map(|(_, next)| values[next].as_ref())
                .collect();
            let carried = value(node, &neighbours);
            values[node.0] = Some(carried);
        };
        // What a node depends on comes first in the order, so what depends
        // on it is worked out first going back.
        match direction {
            Direction::Dependencies => order.into_iter().for_each(&mut visit),
            Direction::Dependents => order.into_iter().rev().for_each(&mut visit),
        }
        Ok(values.into_iter().flatten().collect())
    }

    /// Each node's bottom level in a schedule where a node waits for its
    /// neighbours in `direction` over the `selected` relations: its own
    /// `length` and the longest way from it through what waits for it to
    /// the end -- its critical path. The largest first is HLFET's
    /// priority.
    ///
    /// # Errors
    ///
    /// [`Cyclic`] when the relations go round.
    pub fn bottom_levels(
        &self,
        selected: impl Fn(Relation) -> bool,
        direction: Direction,
        length: impl Fn(Node) -> u64,
    ) -> Result<Vec<u64>, Cyclic<'_, N, E>>
    where
        N: fmt::Display,
        E: fmt::Display,
    {
        self.carried(selected, waiting_on(direction), |node, after: &[&u64]| {
            length(node).saturating_add(after.iter().map(|&&level| level).max().unwrap_or(0))
        })
    }

    /// The resources of a schedule: each by its name and what there is of
    /// it -- its `capacity` -- and what each node holds of each while it
    /// runs.
    ///
    /// # Errors
    ///
    /// [`Exceeds`] for the first node, in the nodes' order, that asks more
    /// of a resource than there is.
    pub fn resources<const R: usize>(
        &self,
        capacity: [Capacity; R],
        demand: impl Fn(Node) -> [u64; R],
    ) -> Result<Resources, Exceeds<'_, N>>
    where
        N: fmt::Display,
    {
        self.held(capacity.to_vec(), |node| demand(node).to_vec())
    }

    /// The resources, as lists.
    fn held(
        &self,
        capacity: Vec<Capacity>,
        demand: impl Fn(Node) -> Vec<u64>,
    ) -> Result<Resources, Exceeds<'_, N>>
    where
        N: fmt::Display,
    {
        let demand: Vec<Vec<u64>> = self.nodes().map(demand).collect();
        for (node, asked) in demand.iter().enumerate() {
            for (&asked, capacity) in asked.iter().zip(&capacity) {
                if asked > capacity.amount {
                    return Err(Exceeds {
                        node: &self[Node(node)],
                        resource: capacity.resource,
                        demand: asked,
                        capacity: capacity.amount,
                    });
                }
            }
        }
        Ok(Resources { capacity, demand })
    }

    /// The list for the `selected` relations: a node waits for its
    /// neighbours in `direction`, comes by its `priority`, the smallest
    /// first, and holds what `resources` say from its start to its end.
    ///
    /// A node on a cycle never comes, nor anything after it: where nothing
    /// runs and nothing starts before every node has finished, the rest
    /// wait for a cycle, which [`Graph::order`] names.
    pub fn scheduler<K: Ord + Clone>(
        &self,
        selected: impl Fn(Relation) -> bool,
        direction: Direction,
        priority: impl Fn(Node) -> K,
        resources: Resources,
    ) -> Scheduler<K> {
        // A node waits for its neighbours in the direction, and is waited
        // for by those it is theirs.
        let opposite = waiting_on(direction);
        let followers: Vec<Vec<usize>> = (0..self.len())
            .map(|node| {
                self.neighbours(node, opposite, &selected)
                    .map(|(_, next)| next)
                    .collect()
            })
            .collect();
        let waiting: Vec<usize> = (0..self.len())
            .map(|node| self.neighbours(node, direction, &selected).count())
            .collect();
        let priority: Vec<K> = self.nodes().map(priority).collect();
        let ready = (0..self.len())
            .filter(|&node| waiting[node] == 0)
            .map(|node| (priority[node].clone(), node))
            .collect();
        Scheduler {
            followers,
            waiting,
            priority,
            ready,
            free: resources
                .capacity
                .iter()
                .map(|capacity| capacity.amount)
                .collect(),
            resources,
            running: vec![false; self.len()],
            finished: 0,
        }
    }

    /// The plan of the `selected` relations on `machine`: the list of
    /// [`Graph::scheduler`] by `priority`, each node doing its [`Work`], in
    /// the time of the caller's unit.
    ///
    /// # Errors
    ///
    /// [`Unschedulable::Cyclic`] when the relations go round, and else
    /// [`Unschedulable::Exceeds`] for the first node that holds more tokens
    /// or more of a resource than the machine has -- the tokens named
    /// [`TOKENS`].
    pub fn schedule<K: Ord + Clone, const R: usize>(
        &self,
        selected: impl Fn(Relation) -> bool,
        direction: Direction,
        priority: impl Fn(Node) -> K,
        machine: &Machine<R>,
        work: impl Fn(Node) -> Work<R>,
    ) -> Result<Schedule, Unschedulable<'_, N, E>>
    where
        N: fmt::Display,
        E: fmt::Display,
    {
        let work: Vec<Work<R>> = self.nodes().map(work).collect();
        // The shortest each could take: its serial part, then its parallel
        // part on as many tokens as it can use.
        let shortest: Vec<u64> = work
            .iter()
            .map(|work| work.shortest(machine.tokens))
            .collect();
        let levels = self
            .bottom_levels(&selected, direction, |node| shortest[node.0])
            .map_err(Unschedulable::Cyclic)?;
        let tokens = u64::from(machine.tokens);
        let capacity: Vec<Capacity> = std::iter::once(Capacity {
            resource: TOKENS,
            amount: tokens,
        })
        .chain(machine.capacity)
        .collect();
        let resources = self
            .held(capacity, |node| {
                let work = &work[node.0];
                std::iter::once(work.tokens()).chain(work.demand).collect()
            })
            .map_err(Unschedulable::Exceeds)?;
        let mut list = self.scheduler(&selected, direction, &priority, resources);
        let spans = simulate(
            &mut list,
            &work,
            machine.tokens,
            direction == Direction::Dependencies,
        );
        let makespan = spans.iter().map(|span| span.end).max().unwrap_or(0);
        let spans = match direction {
            Direction::Dependencies => spans,
            // Planned from the end: each span turned round within the
            // makespan, so that it ends as late as the list lets it.
            Direction::Dependents => spans
                .into_iter()
                .map(|span| Span {
                    start: makespan - span.end,
                    end: makespan - span.start,
                })
                .collect(),
        };
        let critical = self.critical(&levels, &shortest, &selected, direction);
        let energy = std::iter::once(energy_bound(
            work.iter().zip(&shortest).map(|(work, &shortest)| {
                (u128::from(work.serial) + u128::from(work.parallel))
                    .max(u128::from(work.tokens()) * u128::from(shortest))
            }),
            tokens,
        ))
        .chain((0..R).map(|resource| {
            energy_bound(
                work.iter().zip(&shortest).map(|(work, &shortest)| {
                    u128::from(work.demand[resource]) * u128::from(shortest)
                }),
                machine.capacity[resource].amount,
            )
        }))
        .collect();
        Ok(Schedule {
            spans,
            makespan,
            critical_path: levels.iter().copied().max().unwrap_or(0),
            critical,
            energy,
        })
    }

    /// A longest way through the graph by `levels`: from the first node of
    /// the highest level, each time to the first neighbour that waits for
    /// it whose level is what is left.
    fn critical(
        &self,
        levels: &[u64],
        shortest: &[u64],
        selected: &impl Fn(Relation) -> bool,
        direction: Direction,
    ) -> Vec<Node> {
        let mut path = Vec::new();
        let top = levels.iter().copied().max().unwrap_or(0);
        let mut next = levels.iter().position(|&level| level == top && top > 0);
        while let Some(node) = next {
            path.push(Node(node));
            let rest = levels[node] - shortest[node];
            next = self
                .neighbours(node, waiting_on(direction), selected)
                .map(|(_, follower)| follower)
                .filter(|&follower| levels[follower] == rest && rest > 0)
                .min();
        }
        path
    }
}

/// Where what waits for a node lies, when a node waits for its neighbours
/// in `direction`: the other way.
fn waiting_on(direction: Direction) -> Direction {
    match direction {
        Direction::Dependencies => Direction::Dependents,
        Direction::Dependents => Direction::Dependencies,
    }
}

impl<K: Ord + Clone> Scheduler<K> {
    /// Starts the first node in the list that fits what is free, taking
    /// what it holds; `None` when nothing that may start fits -- or nothing
    /// may.
    pub fn start(&mut self) -> Option<Running> {
        self.start_where(|_| true)
    }

    /// Starts the first node in the list that fits what is free and that
    /// `admitted` lets start now, taking what it holds; `None` when no node
    /// that may start does both. What only the caller can judge is
    /// `admitted`'s: a time a node may start in -- its window, its release
    /// -- and an admission that is no count against a capacity, the
    /// structure function's, which a rollout's budgets are (decision 0159;
    /// dependency-model §3.2). A node it refuses stays in the list, in its
    /// place, for the next call.
    pub fn start_where(&mut self, mut admitted: impl FnMut(Node) -> bool) -> Option<Running> {
        let (key, node) = self
            .ready
            .iter()
            .find(|(_, node)| {
                self.resources
                    .of(*node)
                    .iter()
                    .zip(&self.free)
                    .all(|(asked, free)| asked <= free)
                    && admitted(Node(*node))
            })
            .cloned()?;
        self.ready.remove(&(key, node));
        for (free, asked) in self.free.iter_mut().zip(self.resources.of(node)) {
            *free -= asked;
        }
        self.running[node] = true;
        Some(Running(Node(node)))
    }

    /// Finishes a started node: what it held is free again, and what waited
    /// only for it may start. A node this list does not run -- one another
    /// list started -- changes nothing.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the started node is handed back whole: one not started cannot be finished, \
                  nor one finished twice"
    )]
    pub fn finish(&mut self, running: Running) {
        let node = running.0.0;
        if !self.running.get(node).copied().unwrap_or(false) {
            return;
        }
        self.running[node] = false;
        for (free, asked) in self.free.iter_mut().zip(self.resources.of(node)) {
            *free += asked;
        }
        self.finished += 1;
        for &follower in &self.followers[node] {
            self.waiting[follower] -= 1;
            if self.waiting[follower] == 0 {
                self.ready
                    .insert((self.priority[follower].clone(), follower));
            }
        }
    }

    /// What may start, first in the list first, whether or not it fits.
    pub fn ready(&self) -> impl Iterator<Item = Node> + '_ {
        self.ready.iter().map(|&(_, node)| Node(node))
    }

    /// Whether every node has finished.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.finished == self.followers.len()
    }
}

/// What a plan runs on: the job server's tokens, and what there is of each
/// other resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Machine<const R: usize> {
    /// The job server's tokens: one for each thread of the hardware.
    pub tokens: u32,
    /// Each other resource and what there is of it: a pool's slots, a
    /// budget.
    pub capacity: [Capacity; R],
}

/// What a node does in a [`Schedule`], in the caller's unit of time, and what
/// it holds while it does it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Work<const R: usize> {
    /// What one token does, first, before anything is shared: a configure
    /// script, a link.
    pub serial: u64,
    /// What tokens share, in tokens times time: a compiler's jobs.
    pub parallel: u64,
    /// The most tokens it uses at once -- at least what it holds.
    pub width: u32,
    /// The tokens it holds from its start to its end: one, the token a job
    /// server's client counts as its own, or as many as a tool that does
    /// not ask the job server runs at once. Nothing runs on no token: none
    /// counts as one.
    pub held: u32,
    /// What it holds of each other resource from its start to its end.
    pub demand: [u64; R],
}

impl<const R: usize> Work<R> {
    /// The tokens it holds from its start to its end.
    fn tokens(&self) -> u64 {
        u64::from(self.held.max(1))
    }

    /// The most tokens it uses at once on `tokens`: at least what it holds.
    fn width(&self, tokens: u32) -> u64 {
        u64::from(self.width.min(tokens)).max(self.tokens())
    }

    /// The shortest it could take on `tokens`: its serial part, then its
    /// parallel part on as many as it can use.
    fn shortest(&self, tokens: u32) -> u64 {
        self.serial
            .saturating_add(self.parallel.div_ceil(self.width(tokens)))
    }
}

/// When a node runs in a [`Schedule`]: from its start until its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Span {
    /// When it starts.
    pub start: u64,
    /// When it ends.
    pub end: u64,
}

/// A schedule of every node, and what no schedule could beat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    /// Each node's span, by its rank.
    spans: Vec<Span>,
    /// When the last ends.
    makespan: u64,
    /// The longest way through the graph, each node at its shortest.
    critical_path: u64,
    /// That way, node by node, in the order they run.
    critical: Vec<Node>,
    /// The tokens' and each resource's work over what there is of it.
    energy: Vec<u64>,
}

impl Schedule {
    /// When a node runs.
    #[must_use]
    pub fn span(&self, node: Node) -> Span {
        self.spans[node.0]
    }

    /// Every node's span, by its rank.
    #[must_use]
    pub fn spans(&self) -> &[Span] {
        &self.spans
    }

    /// When the last node ends: the plan's length.
    #[must_use]
    pub fn makespan(&self) -> u64 {
        self.makespan
    }

    /// The critical path's length: no plan is shorter.
    #[must_use]
    pub fn critical_path(&self) -> u64 {
        self.critical_path
    }

    /// A critical path, node by node, in the order they run -- planned from
    /// the end, the order they are planned in.
    #[must_use]
    pub fn critical(&self) -> &[Node] {
        &self.critical
    }

    /// Each resource's energy bound, the tokens first: what all nodes hold
    /// of it, each for its shortest time, over what there is of it --
    /// rounded up. No plan is shorter than any of them.
    #[must_use]
    pub fn energy(&self) -> &[u64] {
        &self.energy
    }

    /// The largest lower bound: the critical path or a resource's energy.
    #[must_use]
    pub fn bound(&self) -> u64 {
        self.energy
            .iter()
            .copied()
            .fold(self.critical_path, u64::max)
    }
}

/// The work `amounts` sum to, over `capacity`, rounded up; nothing where
/// there is none of the resource, which then nobody holds.
fn energy_bound(amounts: impl Iterator<Item = u128>, capacity: u64) -> u64 {
    let total: u128 = amounts.sum();
    total
        .div_ceil(u128::from(capacity.max(1)))
        .try_into()
        .unwrap_or(u64::MAX)
}

/// What a running node has left.
#[derive(Debug, Clone, Copy)]
struct Left {
    /// Of its serial part.
    serial: u64,
    /// Of its parallel part.
    parallel: u64,
}

impl Left {
    /// Whether the node does its serial part now: first, as work is done --
    /// or, planned from the end, last, so that turned round it is first.
    fn serial_now(&self, serial_first: bool) -> bool {
        if serial_first {
            self.serial > 0
        } else {
            self.parallel == 0
        }
    }
}

/// Runs the list against each node's work on `tokens`, event by event:
/// whatever fits starts, the running share the free tokens in the list's
/// order, and time goes on to the next node's end or the end of a part of
/// its work -- its serial part first where `serial_first`, else last, as a
/// plan from the end runs its time backwards. Each node's span, by its
/// rank.
fn simulate<K: Ord + Clone, const R: usize>(
    list: &mut Scheduler<K>,
    work: &[Work<R>],
    tokens: u32,
    serial_first: bool,
) -> Vec<Span> {
    let mut spans = vec![Span::default(); work.len()];
    let mut running: BTreeMap<(K, usize), (Running, Left)> = BTreeMap::new();
    let mut now: u64 = 0;
    loop {
        while let Some(started) = list.start() {
            let node = started.node().0;
            spans[node].start = now;
            let left = Left {
                serial: work[node].serial,
                parallel: work[node].parallel,
            };
            running.insert((list.priority[node].clone(), node), (started, left));
        }
        if running.is_empty() {
            return spans;
        }
        // The tokens no running node holds, shared in the list's order.
        let held: u64 = running.keys().map(|&(_, node)| work[node].tokens()).sum();
        let mut spare = u64::from(tokens).saturating_sub(held);
        let rates: Vec<u64> = running
            .iter()
            .map(|(&(_, node), (_, left))| {
                if left.serial_now(serial_first) {
                    return 1;
                }
                let own = work[node].tokens();
                let more = work[node].width(tokens).saturating_sub(own).min(spare);
                spare -= more;
                own + more
            })
            .collect();
        let step = running
            .values()
            .zip(&rates)
            .map(|((_, left), &rate)| {
                if left.serial_now(serial_first) {
                    left.serial
                } else {
                    left.parallel.div_ceil(rate)
                }
            })
            .min()
            .unwrap_or(0);
        now = now.saturating_add(step);
        for ((_, left), rate) in running.values_mut().zip(rates) {
            if left.serial_now(serial_first) {
                left.serial -= step;
            } else {
                left.parallel = left.parallel.saturating_sub(step.saturating_mul(rate));
            }
        }
        // The ended leave in the list's order, as they were kept.
        let ended: Vec<Running> = running
            .extract_if(.., |_, (_, left)| left.serial == 0 && left.parallel == 0)
            .map(|(_, (finished, _))| finished)
            .collect();
        for finished in ended {
            spans[finished.node().0].end = now;
            list.finish(finished);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Reverse;

    use super::{Capacity, Exceeds, Machine, Resources, Span, TOKENS, Unschedulable, Work};
    use crate::closure::Direction;
    use crate::graph::{Builder, Graph, Node};
    use crate::relation::{Relation, Strength};

    /// A graph of these nodes and the edges "`from` requires `to`".
    fn graph(
        nodes: &[&'static str],
        edges: &[(&'static str, &'static str)],
    ) -> Graph<&'static str> {
        let mut builder = Builder::new();
        for &node in nodes {
            builder.node(node);
        }
        for &(from, to) in edges {
            builder.edge(from, Relation::Requires(Strength::Hard), to, "");
        }
        builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The link pool's slots, `amount` of them.
    fn slots(amount: u64) -> Capacity {
        Capacity {
            resource: "the link pool's slots",
            amount,
        }
    }

    /// Work done by one token alone, for `time`.
    fn rigid(time: u64) -> Work<0> {
        Work {
            serial: time,
            parallel: 0,
            width: 1,
            held: 1,
            demand: [],
        }
    }

    /// Each node's span, by name.
    fn spans(
        graph: &Graph<&'static str>,
        schedule: &super::Schedule,
    ) -> Vec<(&'static str, u64, u64)> {
        graph
            .nodes()
            .map(|node| {
                (
                    graph[node],
                    schedule.span(node).start,
                    schedule.span(node).end,
                )
            })
            .collect()
    }

    /// A chain of two of 3 beside two of 2, the chain's first the most
    /// urgent by its bottom level.
    fn chain_and_two() -> (Graph<&'static str>, [u64; 4]) {
        (
            graph(&["c1", "c2", "i1", "i2"], &[("c2", "c1")]),
            [3, 3, 2, 2],
        )
    }

    #[test]
    fn the_longest_way_to_the_end_goes_first_and_a_free_token_is_never_left_idle() {
        // By hand: c1 and i1 start; i2 takes i1's token at 2; c2 waits
        // for c1 until 3; the last ends at 6, the critical path.
        let (graph, length) = chain_and_two();
        let levels = graph
            .bottom_levels(Relation::orders, Direction::Dependencies, |node| {
                length[node.index()]
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(levels, [6, 3, 2, 2]);
        let schedule = graph
            .schedule(
                Relation::orders,
                Direction::Dependencies,
                |node| Reverse(levels[node.index()]),
                &Machine {
                    tokens: 2,
                    capacity: [],
                },
                |node| rigid(length[node.index()]),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            spans(&graph, &schedule),
            [("c1", 0, 3), ("c2", 3, 6), ("i1", 0, 2), ("i2", 2, 4)]
        );
        assert_eq!(schedule.makespan(), 6);
        assert_eq!(
            (
                schedule.critical_path(),
                schedule.energy(),
                schedule.bound()
            ),
            (6, &[5][..], 6)
        );
        let critical: Vec<&str> = schedule
            .critical()
            .iter()
            .map(|&node| graph[node])
            .collect();
        assert_eq!(critical, ["c1", "c2"]);
        assert_eq!(schedule.spans().len(), 4);
    }

    #[test]
    fn planned_from_the_end_every_node_ends_as_late_as_the_list_lets_it() {
        // The same graph backwards: c2 and i1 are planned first, from the
        // end, so i1 ends with the schedule and c1 starts it.
        let (graph, length) = chain_and_two();
        let levels = graph
            .bottom_levels(Relation::orders, Direction::Dependents, |node| {
                length[node.index()]
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(levels, [3, 6, 2, 2]);
        let schedule = graph
            .schedule(
                Relation::orders,
                Direction::Dependents,
                |node| Reverse(levels[node.index()]),
                &Machine {
                    tokens: 2,
                    capacity: [],
                },
                |node| rigid(length[node.index()]),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            spans(&graph, &schedule),
            [("c1", 0, 3), ("c2", 3, 6), ("i1", 4, 6), ("i2", 2, 4)]
        );
        let critical: Vec<&str> = schedule
            .critical()
            .iter()
            .map(|&node| graph[node])
            .collect();
        assert_eq!(critical, ["c2", "c1"], "in the order they are planned in");
    }

    #[test]
    fn planned_from_the_end_a_node_s_serial_part_still_comes_first() {
        // By hand on 2 tokens, backwards: x shares nothing for its parallel
        // part while y holds the other token, 2 long, then x's serial part
        // takes 2 more; turned round, x configures from 0 to 2 and runs its
        // jobs from 2 to 4 beside y -- what running it forwards does.
        let graph = graph(&["x", "y"], &[]);
        let work = [
            Work {
                serial: 2,
                parallel: 2,
                width: 2,
                held: 1,
                demand: [],
            },
            rigid(2),
        ];
        let schedule = graph
            .schedule(
                Relation::orders,
                Direction::Dependents,
                Node::index,
                &Machine {
                    tokens: 2,
                    capacity: [],
                },
                |node| work[node.index()],
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(spans(&graph, &schedule), [("x", 0, 4), ("y", 2, 4)]);
    }

    #[test]
    fn a_job_server_s_free_tokens_go_to_the_first_in_the_list_up_to_its_width() {
        // By hand on 4 tokens: a configures for 2 on its own token while b
        // takes its own and the 2 spare, 3 at once, and is done at 2; then
        // a's 8 go over all 4, done at 4.
        let graph = graph(&["a", "b"], &[]);
        let work = [
            Work {
                serial: 2,
                parallel: 8,
                width: 4,
                held: 1,
                demand: [],
            },
            Work {
                serial: 0,
                parallel: 6,
                width: 4,
                held: 0,
                demand: [],
            },
        ];
        let schedule = graph
            .schedule(
                Relation::orders,
                Direction::Dependencies,
                Node::index,
                &Machine {
                    tokens: 4,
                    capacity: [],
                },
                |node| work[node.index()],
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(spans(&graph, &schedule), [("a", 0, 4), ("b", 0, 2)]);
        // a at its shortest: 2, then 8 over 4; the tokens' work: 10 and 6
        // over 4.
        assert_eq!((schedule.critical_path(), schedule.energy()), (4, &[4][..]));
    }

    #[test]
    fn a_resource_s_slots_are_held_from_start_to_end_and_bound_the_plan() {
        // Two links on one slot of the pool take turns, however many tokens
        // are free; the pool's work over its slot is the bound.
        let graph = graph(&["link-a", "link-b", "nothing"], &[]);
        let work = |node: Node| Work {
            serial: if node.index() == 2 { 0 } else { 5 },
            parallel: 0,
            width: 1,
            held: 1,
            demand: [u64::from(node.index() < 2)],
        };
        let schedule = graph
            .schedule(
                Relation::orders,
                Direction::Dependencies,
                Node::index,
                &Machine {
                    tokens: 4,
                    capacity: [slots(1)],
                },
                work,
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            spans(&graph, &schedule),
            [("link-a", 0, 5), ("link-b", 5, 10), ("nothing", 0, 0)]
        );
        assert_eq!(
            (
                schedule.critical_path(),
                schedule.energy(),
                schedule.bound()
            ),
            (5, &[3, 10][..], 10)
        );

        // A resource there is none of, held by nobody, bounds nothing.
        let schedule = graph
            .schedule(
                Relation::orders,
                Direction::Dependencies,
                Node::index,
                &Machine {
                    tokens: 4,
                    capacity: [slots(0)],
                },
                |node| Work {
                    demand: [0],
                    ..work(node)
                },
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(schedule.energy(), [3, 0]);
    }

    #[test]
    fn a_node_that_asks_more_than_there_is_is_refused_before_anything_starts() {
        let graph = graph(&["small", "wide"], &[]);
        let error = graph
            .resources(
                [
                    Capacity {
                        resource: "the build's threads",
                        amount: 4,
                    },
                    slots(1),
                ],
                |node| [1, 1 + u64::try_from(node.index()).unwrap_or(0)],
            )
            .expect_err("wide asks two of one");
        assert_eq!(
            error,
            Exceeds {
                node: &"wide",
                resource: "the link pool's slots",
                demand: 2,
                capacity: 1
            }
        );
        assert_eq!(
            error.to_string(),
            "wide holds 2 of the link pool's slots while it runs, and there are only 1"
        );
        // The tokens come first in a schedule.
        let error = graph
            .schedule(
                Relation::orders,
                Direction::Dependencies,
                Node::index,
                &Machine {
                    tokens: 2,
                    capacity: [],
                },
                |_| Work {
                    held: 3,
                    ..rigid(1)
                },
            )
            .expect_err("three tokens of two");
        assert_eq!(
            error,
            Unschedulable::Exceeds(Exceeds {
                node: &"small",
                resource: TOKENS,
                demand: 3,
                capacity: 2
            })
        );
        assert_eq!(
            error.to_string(),
            "small holds 3 of the job server's tokens while it runs, and there are only 2"
        );
    }

    #[test]
    fn a_cycle_is_no_plan_and_named_as_the_order_names_it_and_the_list_never_reaches_it() {
        let graph = graph(&["p", "q", "r"], &[("p", "q"), ("q", "p")]);
        let planned = graph
            .schedule(
                Relation::orders,
                Direction::Dependencies,
                Node::index,
                &Machine {
                    tokens: 1,
                    capacity: [],
                },
                |_| rigid(1),
            )
            .expect_err("a cycle");
        assert!(
            matches!(planned, Unschedulable::Cyclic(_)),
            "{}",
            atomos_error::said(&planned)
        );
        assert_eq!(
            planned.to_string(),
            "no order satisfies every edge, because of 1 cycle(s): p requires q, q requires p"
        );
        assert!(
            graph
                .bottom_levels(Relation::orders, Direction::Dependencies, |_| 1)
                .is_err()
        );
        // The list starts what is on no cycle, and then nothing.
        let mut list = graph.scheduler(
            Relation::orders,
            Direction::Dependencies,
            Node::index,
            Resources::unlimited(),
        );
        let r = list.start().expect("r waits for nothing");
        assert_eq!(graph[r.node()], "r");
        list.finish(r);
        assert_eq!(list.start(), None);
        assert!(!list.is_finished());
    }

    #[test]
    fn the_list_starts_what_fits_by_priority_and_frees_what_waited() {
        // b and c wait for a; one slot: a alone, then c before b by its
        // priority, then b.
        let graph = graph(&["a", "b", "c"], &[("b", "a"), ("c", "a")]);
        let priority = [0, 2, 1];
        let one_slot = graph
            .resources([slots(1)], |_| [1])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut list = graph.scheduler(
            Relation::orders,
            Direction::Dependencies,
            |node| priority[node.index()],
            one_slot,
        );
        let names = |list: &super::Scheduler<i32>| -> Vec<&str> {
            list.ready().map(|node| graph[node]).collect()
        };
        assert_eq!(names(&list), ["a"]);
        let a = list.start().expect("a may start");
        assert_eq!(graph[a.node()], "a");
        assert_eq!(list.start(), None, "nothing else is ready");
        list.finish(a);
        assert_eq!(names(&list), ["c", "b"]);
        let c = list.start().expect("c is first");
        assert_eq!(list.start(), None, "the one slot is held");
        assert_eq!(names(&list), ["b"]);
        list.finish(c);
        let b = list.start().expect("b at last");
        assert!(!list.is_finished());
        list.finish(b);
        assert!(list.is_finished());
        assert_eq!(list.start(), None);
    }

    /// Verifies: REQ-MIGRATIONS-72. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_node_the_caller_does_not_admit_keeps_its_place_and_the_next_that_fits_starts() {
        // a, b and c wait for nothing, in that order; the caller admits b
        // alone, then everything: a keeps its place in the list.
        let graph = graph(&["a", "b", "c"], &[]);
        let mut list = graph.scheduler(
            Relation::orders,
            Direction::Dependencies,
            Node::index,
            Resources::unlimited(),
        );
        let mut asked = Vec::new();
        let b = list
            .start_where(|node| {
                asked.push(graph[node]);
                graph[node] == "b"
            })
            .expect("b is admitted");
        assert_eq!(graph[b.node()], "b");
        // The list asks in its order, and no further than the first it
        // admits.
        assert_eq!(asked, ["a", "b"]);
        assert_eq!(list.start_where(|_| false), None, "nothing admitted");
        let ready: Vec<&str> = list.ready().map(|node| graph[node]).collect();
        assert_eq!(ready, ["a", "c"], "a refused keeps its place");
        let a = list.start().expect("a admitted now");
        assert_eq!(graph[a.node()], "a");
        // What does not fit is never asked about.
        let one_slot = graph
            .resources([slots(1)], |_| [1])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut list = graph.scheduler(
            Relation::orders,
            Direction::Dependencies,
            Node::index,
            one_slot,
        );
        let first = list.start().expect("a fits");
        let mut asked = Vec::new();
        assert_eq!(
            list.start_where(|node| {
                asked.push(node);
                true
            }),
            None
        );
        assert!(asked.is_empty(), "the slot is held: {asked:?}");
        list.finish(first);
        list.finish(b);
    }

    #[test]
    fn a_node_another_list_started_changes_nothing_when_it_is_finished_here() {
        let graph = graph(&["a", "b"], &[("b", "a")]);
        let list = || {
            graph.scheduler(
                Relation::orders,
                Direction::Dependencies,
                Node::index,
                Resources::unlimited(),
            )
        };
        let (mut one, mut other) = (list(), list());
        let a = one.start().expect("a may start");
        other.finish(a);
        let ready: Vec<&str> = other.ready().map(|node| graph[node]).collect();
        assert_eq!(ready, ["a"], "b still waits for a in the other list");
        assert!(!other.is_finished());
        let a = other.start().expect("a may start in the other list");
        assert_eq!(graph[a.node()], "a");
        assert_eq!(other.start(), None);
    }

    #[test]
    fn a_value_is_carried_back_from_what_waits_and_forward_from_what_comes_first() {
        // ssh waits for keys, which waits for base: the most urgent that
        // waits decides going back, the latest end going forward.
        let graph = graph(
            &["base", "keys", "ssh"],
            &[("keys", "base"), ("ssh", "keys")],
        );
        let own = [5, 9, 1];
        let urgency = graph
            .carried(
                Relation::orders,
                Direction::Dependents,
                |node, after: &[&u64]| {
                    after
                        .iter()
                        .map(|&&value| value)
                        .fold(own[node.index()], u64::min)
                },
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(urgency, [1, 1, 1]);
        let earliest_end = graph
            .carried(
                Relation::orders,
                Direction::Dependencies,
                |node, before: &[&u64]| {
                    own[node.index()] + before.iter().map(|&&end| end).max().unwrap_or(0)
                },
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(earliest_end, [5, 14, 15]);
    }

    #[test]
    fn an_empty_graph_is_planned_in_no_time() {
        let graph = graph(&[], &[]);
        let schedule = graph
            .schedule(
                Relation::orders,
                Direction::Dependencies,
                Node::index,
                &Machine {
                    tokens: 1,
                    capacity: [],
                },
                |_| rigid(1),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            (schedule.makespan(), schedule.bound(), schedule.critical()),
            (0, 0, &[][..])
        );
        assert_eq!(Span::default(), Span { start: 0, end: 0 });
    }
}
