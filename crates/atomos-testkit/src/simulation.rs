// SPDX-License-Identifier: Apache-2.0

//! Deterministic simulation of atomos's own distributed protocol logic: time
//! in ticks, each member's clock at its own rate, and faults on a schedule
//! a seed draws, so that a failing run is replayed exactly from its seed
//! (decision 0259, roadmap M0.139; the form of FoundationDB's simulation,
//! SIGMOD 2021, and of TigerBeetle's VOPR).
//!
//! The protocol's logic runs as it ships, without I/O: the test's model
//! hands it what it reads and the moment, carries out what it decides, and
//! is the oracle -- it holds each run's history to the properties the
//! protocol must keep. This module is what every such model needs and none
//! writes twice:
//!
//! - a [`Clock`]: real time in ticks of one length, and what a member's
//!   clock reads at its [`Rate`], and once set ahead or back by a
//!   [`Step`];
//! - a [`Schedule`] of [`Fault`]s, each of a kind the model defines, on a
//!   set of [`Members`] -- one member, or the side of a partition -- from
//!   a tick until a tick or for good;
//! - a [`Space`] of the faults a model meets: every placement of them, for
//!   an exhaustive exploration of a small scope, and the schedule a
//!   [`Seed`] draws from it, by swarm testing (Groce et al., ISSTA 2012):
//!   each seed enables some of the kinds and draws its faults among them,
//!   so that a kind's faults are not always diluted by every other's;
//! - [`orders`]: every order of the events a model lets fall in one tick,
//!   each followed;
//! - [`first_failure`], which checks a list of cases on every core and
//!   reports the first that fails in the list's order, as one thread would
//!   find it; [`explore`], which runs an exhaustive exploration's cases
//!   through it; and [`simulate`], which runs a range of seeds through it,
//!   or the one seed [`SEED_VARIABLE`] names, and says a failure with its
//!   seed and the commit the test was built from.
//!
//! **In the build measured for coverage** a model check runs a share of
//! its work, and on one thread. The build counts each line it runs in a
//! counter every thread adds to atomically, so that threads running the
//! same lines wait on each other's counters: the cluster's turn's drawn
//! schedules took 18 s of the processor in the plain build, 447 s on
//! eight threads measured for coverage and 2,886 s on sixty-four, its
//! clock 58 and 92 s ([measurement 0537]). What coverage needs of a model
//! is the lines it reaches, not every state: an exploration there runs
//! one case in [`COVERAGE_SHARE`], drawn by a fixed seed so that every
//! run measures the same lines, with every case the test keeps -- the
//! first a planted fault fails, which the plain build holds to be its
//! first, so that both builds find it alike ([`explore`]); a simulation
//! there runs the first of its seeds ([`seeds_run`]). The plain build,
//! which the tier's test stages run, explores every case and every seed:
//! [`explored`] and [`seeds_run`] cut nothing there, which their own tests
//! hold. What an exploration ran is said by [`Explored`].
//!
//! [measurement 0537]: ../../../docs/measurements/0537-model-checks-measured-for-coverage.md
//!
//! The draws are proptest's generator, seeded: no algorithm of the
//! workspace's own, and the stream proptest promises the same on every
//! system for a seed. A seed names a run at its commit: another commit may
//! draw it otherwise, which is why a failure names both.
//!
//! What it cannot do is drive a program whose logic it does not hold: a
//! foreign daemon runs on the kernel's clock and sockets, and is tested in
//! network namespaces. A simulated component keeps one such test of its own
//! I/O beside its model.

use std::any::Any;
use std::error::Error;
use std::num::NonZero;
use std::ops::{Range, RangeInclusive};
use std::panic::AssertUnwindSafe;
// The earliest failure's atomic is loom's where its model runs
// (CONTRIBUTING §7a rule 13), the standard library's everywhere else.
#[cfg(not(all(test, loom)))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[cfg(all(test, loom))]
use loom::sync::atomic::AtomicUsize;
use proptest::prelude::RngExt;
use proptest::test_runner::{RngAlgorithm, TestRng};

/// The variable that names the one seed a simulation runs, in decimal: a
/// failure's seed, run again alone.
pub const SEED_VARIABLE: &str = "ATOMOS_SIMULATION_SEED";

/// The most members a simulation has: a set of them is a 64-bit word.
pub const MOST_MEMBERS: usize = 64;

/// The share of an exploration's cases, and of a simulation's seeds, the
/// build measured for coverage runs: one in this many ([`explored`],
/// [`seeds_run`]). Sized so that the slowest model check's program, the
/// cluster's turn's, ends within two minutes there ([measurement 0537]).
///
/// [measurement 0537]: ../../../docs/measurements/0537-model-checks-measured-for-coverage.md
pub const COVERAGE_SHARE: usize = 50;

/// The seed the build measured for coverage draws its share of an
/// exploration's cases by: one seed, so that every run measures the same
/// lines.
const COVERAGE_SEED: Seed = Seed(0);

/// How many threads [`first_failure`] checks on in the build measured for
/// coverage: one, since threads running the same lines there contend for
/// their counters, spending more of the processor the more of them there
/// are ([measurement 0537]).
///
/// [measurement 0537]: ../../../docs/measurements/0537-model-checks-measured-for-coverage.md
const COVERAGE_THREADS: usize = 1;

/// Whether this build is the one measured for coverage: cargo-llvm-cov's
/// `cfg(coverage)`.
const MEASURED: bool = cfg!(coverage);

/// A seed: the name of one run of a simulation, at a commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seed(pub u64);

impl std::fmt::Display for Seed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// The choices a seed makes: the same seed draws the same values, in the
/// same order, every time.
#[derive(Debug, Clone)]
pub struct Draws(TestRng);

impl Draws {
    /// The draws of `seed`.
    #[must_use]
    pub fn of(seed: Seed) -> Draws {
        let mut key = [0; 32];
        key[..8].copy_from_slice(&seed.0.to_le_bytes());
        Draws(TestRng::from_seed(RngAlgorithm::ChaCha, &key))
    }

    /// A number below `bound`, each equally likely.
    ///
    /// # Panics
    ///
    /// Where `bound` is nought: no number is below it.
    pub fn below(&mut self, bound: usize) -> usize {
        self.0.random_range(0..bound)
    }

    /// A number of `range`, each equally likely.
    ///
    /// # Panics
    ///
    /// Where `range` is empty.
    pub fn within(&mut self, range: RangeInclusive<u32>) -> u32 {
        self.0.random_range(range)
    }
}

/// A clock's rate against real time, in parts per million: a positive rate
/// runs fast, a negative one slow. Held as the clock's scale, a million
/// parts its real time's, which is never nought or below.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rate(u64);

impl Rate {
    /// Real time's own rate.
    pub const REAL: Rate = Rate(1_000_000);

    /// The rate `parts_per_million` above real time's; none where the
    /// clock would stand still or run backwards, a million or more below,
    /// or run faster than a 64-bit scale holds.
    #[must_use]
    pub fn parts_per_million(parts_per_million: i64) -> Option<Rate> {
        parts_per_million
            .checked_add(1_000_000)
            .and_then(|scale| u64::try_from(scale).ok())
            .filter(|&scale| scale > 0)
            .map(Rate)
    }
}

/// The simulation's time: ticks of one length from a start, and what a
/// clock running at a rate since the start of time reads at each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clock {
    start: Duration,
    tick: Duration,
}

impl Clock {
    /// Time that reads `start` at tick nought and moves `tick` a tick.
    #[must_use]
    pub const fn new(start: Duration, tick: Duration) -> Clock {
        Clock { start, tick }
    }

    /// Real time at `tick`; the end of time where it would count further.
    #[must_use]
    #[inline]
    pub fn real(self, tick: u32) -> Duration {
        self.start.saturating_add(self.tick.saturating_mul(tick))
    }

    /// What a clock running at `rate` reads at `tick`: real time scaled by
    /// it, to the nanosecond below; the end of time where it would count
    /// further.
    #[must_use]
    #[inline]
    pub fn reading(self, tick: u32, rate: Rate) -> Duration {
        let nanos = self
            .real(tick)
            .as_nanos()
            .saturating_mul(u128::from(rate.0))
            / 1_000_000;
        Duration::from_nanos_u128(nanos.min(Duration::MAX.as_nanos()))
    }

    /// What a clock running at `rate` reads at `tick` once it was set by
    /// `step` -- a wall clock an administrator or a time daemon steps: its
    /// reading moved by the step, to nought at the start of time and the
    /// end of time at its end.
    #[must_use]
    #[inline]
    pub fn stepped(self, tick: u32, rate: Rate, step: Step) -> Duration {
        let reading = self.reading(tick, rate);
        match step {
            Step::Ahead(by) => reading.saturating_add(by),
            Step::Back(by) => reading.saturating_sub(by),
        }
    }
}

/// How a clock was set: ahead or back by a span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    /// Set ahead: it reads later than it ran to.
    Ahead(Duration),
    /// Set back: it reads earlier than it ran to.
    Back(Duration),
}

/// A set of a simulation's members, each by its index below
/// [`MOST_MEMBERS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Members(u64);

impl Members {
    /// The set of `members`.
    ///
    /// # Panics
    ///
    /// Where a member's index is [`MOST_MEMBERS`] or more.
    #[must_use]
    pub fn of(members: &[usize]) -> Members {
        members
            .iter()
            .fold(Members::default(), |set, &member| set.with(member))
    }

    /// This set and `member`.
    ///
    /// # Panics
    ///
    /// Where `member`'s index is [`MOST_MEMBERS`] or more.
    #[must_use]
    #[inline]
    pub fn with(self, member: usize) -> Members {
        assert!(
            member < MOST_MEMBERS,
            "member {member} of a simulation of at most {MOST_MEMBERS}"
        );
        Members(self.0 | 1 << member)
    }

    /// Whether `member` is of the set.
    #[must_use]
    #[inline]
    pub fn contains(self, member: usize) -> bool {
        member < MOST_MEMBERS && (self.0 >> member) & 1 == 1
    }

    /// How many members the set holds.
    #[must_use]
    #[inline]
    pub fn count(self) -> usize {
        // At most 64: a u32 that fits any usize.
        self.0.count_ones() as usize
    }
}

/// A fault: its kind, the members it holds -- one, or the side of a
/// partition -- the tick it begins at and the tick it ends at, if it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fault<K> {
    /// What it is: the model's own kinds.
    pub kind: K,
    /// The members it holds.
    pub members: Members,
    /// The first tick it holds at.
    pub begins: u32,
    /// The first tick it no longer holds at; `None` for good.
    pub ends: Option<u32>,
}

impl<K> Fault<K> {
    /// Whether the fault holds at `tick`.
    #[must_use]
    pub fn holds_at(&self, tick: u32) -> bool {
        self.begins <= tick && self.ends.is_none_or(|ends| tick < ends)
    }
}

/// The faults of one run.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Schedule<K> {
    /// Its faults, in the order they were planned.
    pub faults: Vec<Fault<K>>,
}

impl<K> Default for Schedule<K> {
    fn default() -> Self {
        Schedule { faults: Vec::new() }
    }
}

impl<K: Copy + PartialEq> Schedule<K> {
    /// Whether a fault of `kind` holds `member` at `tick`.
    #[must_use]
    pub fn holds(&self, kind: K, member: usize, tick: u32) -> bool {
        self.faults.iter().any(|fault| {
            fault.kind == kind && fault.members.contains(member) && fault.holds_at(tick)
        })
    }

    /// Whether a fault of `kind` -- a partition -- keeps `first` and
    /// `second` apart at `tick`: one of them on its side, the other not.
    /// Two members on one side reach each other; a member on no side reaches
    /// every other on none, and what stands outside the simulation's members.
    #[must_use]
    pub fn apart(&self, kind: K, first: usize, second: usize, tick: u32) -> bool {
        self.faults.iter().any(|fault| {
            fault.kind == kind
                && fault.holds_at(tick)
                && fault.members.contains(first) != fault.members.contains(second)
        })
    }

    /// The latest tick a fault of the schedule ends at; `None` where one
    /// holds for good. A schedule of no faults has ended at tick nought.
    #[must_use]
    pub fn ended(&self) -> Option<u32> {
        self.faults
            .iter()
            .try_fold(0, |latest, fault| fault.ends.map(|ends| latest.max(ends)))
    }
}

atomos_error::error! {
    /// Why a space of faults cannot be explored.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unsound {
        /// No members, or more than a set holds.
        #[error("a simulation has from one to {MOST_MEMBERS} members, not {0}")]
        Members(usize),
        /// No kind of fault.
        #[error("a space of faults has a kind of fault at least")]
        NoKind,
        /// A kind whose sizes are none, or one nought or above the members.
        #[error("each kind of fault holds sets of one member to all of them, not {0:?}")]
        Sizes(Vec<usize>),
        /// A horizon with no tick for a fault to begin at and one to end at.
        #[error(
            "a fault begins at tick one and ends by the horizon, so the horizon is two or more, not {0}"
        )]
        Horizon(u32),
        /// A tick every fault ends by outside the horizon, or with no tick to begin at.
        #[error("every fault ends by tick {settled}, which is not from two to the horizon, {horizon}")]
        Settled {
            /// The tick every fault ends by.
            settled: u32,
            /// The horizon.
            horizon: u32,
        },
        /// No faults to draw.
        #[error("a schedule draws a fault at least")]
        NoFault,
    }
}

/// The faults a model meets: the kinds, each with the sizes of the sets of
/// members it holds; how many members there are; the ticks a run lasts;
/// the tick every fault ends by, where the model's liveness asks that; and
/// how many faults a drawn schedule has at most.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Space<K> {
    kinds: Vec<(K, Vec<usize>)>,
    members: usize,
    horizon: u32,
    settled: Option<u32>,
    most: usize,
}

impl<K: Copy> Space<K> {
    /// The space of `kinds` -- each with the sizes of the sets of members a
    /// fault of it holds -- on `members` members, over runs of `horizon`
    /// ticks, of schedules of `most` faults at most.
    ///
    /// # Errors
    ///
    /// [`Unsound`], where any of them leaves nothing to draw.
    pub fn new(
        kinds: &[(K, &[usize])],
        members: usize,
        horizon: u32,
        most: usize,
    ) -> Result<Space<K>, Unsound> {
        if members == 0 || members > MOST_MEMBERS {
            return Err(Unsound::Members(members));
        }
        if kinds.is_empty() {
            return Err(Unsound::NoKind);
        }
        if let Some((_, sizes)) = kinds.iter().find(|(_, sizes)| {
            sizes.is_empty() || sizes.iter().any(|&size| size == 0 || size > members)
        }) {
            return Err(Unsound::Sizes(sizes.to_vec()));
        }
        if horizon < 2 {
            return Err(Unsound::Horizon(horizon));
        }
        if most == 0 {
            return Err(Unsound::NoFault);
        }
        Ok(Space {
            kinds: kinds
                .iter()
                .map(|&(kind, sizes)| (kind, sizes.to_vec()))
                .collect(),
            members,
            horizon,
            settled: None,
            most,
        })
    }

    /// The same space, its faults each ending by `settled`: the runs a
    /// model holds to its liveness, every fault over in time for it.
    ///
    /// # Errors
    ///
    /// [`Unsound::Settled`], where `settled` leaves no tick to begin at or
    /// lies past the horizon.
    pub fn settled_by(mut self, settled: u32) -> Result<Space<K>, Unsound> {
        if settled < 2 || settled > self.horizon {
            return Err(Unsound::Settled {
                settled,
                horizon: self.horizon,
            });
        }
        self.settled = Some(settled);
        Ok(self)
    }

    /// Every kind with every set of members it may hold: each member, for
    /// a size of one; each side of two, for a size of two; and so on, in
    /// the order of the kinds and, within a size, of the sets' members.
    #[must_use]
    pub fn placements(&self) -> Vec<(K, Members)> {
        let mut placements = Vec::new();
        for (kind, sizes) in &self.kinds {
            for &size in sizes {
                for members in sets(self.members, size) {
                    placements.push((*kind, members));
                }
            }
        }
        placements
    }

    /// The schedule `draws` make: some of the kinds enabled -- at least
    /// one -- and from one to the most faults among them, each on a set of
    /// one of its sizes, beginning at a tick from one and ending by the
    /// horizon or, a time in four, holding for good; every fault ending by
    /// the settled tick where the space has one.
    pub fn draw(&self, draws: &mut Draws) -> Schedule<K> {
        let enabled: Vec<&(K, Vec<usize>)> = loop {
            let chosen: Vec<_> = self.kinds.iter().filter(|_| draws.below(2) == 1).collect();
            if !chosen.is_empty() {
                break chosen;
            }
        };
        let last = self.settled.unwrap_or(self.horizon);
        let count = 1 + draws.below(self.most);
        let faults = (0..count)
            .map(|_| {
                let (kind, sizes) = enabled[draws.below(enabled.len())];
                let size = sizes[draws.below(sizes.len())];
                let begins = draws.within(1..=last - 1);
                let for_good = self.settled.is_none() && draws.below(4) == 0;
                Fault {
                    kind: *kind,
                    members: self.drawn_set(draws, size),
                    begins,
                    ends: (!for_good).then(|| draws.within(begins + 1..=last)),
                }
            })
            .collect();
        Schedule { faults }
    }

    /// A set of `size` members, each set equally likely: selection
    /// sampling (Knuth, TAOCP vol. 2, 3.4.2, algorithm S).
    fn drawn_set(&self, draws: &mut Draws, size: usize) -> Members {
        let mut set = Members::default();
        let mut wanted = size;
        for member in 0..self.members {
            if draws.below(self.members - member) < wanted {
                set = set.with(member);
                wanted -= 1;
            }
        }
        set
    }
}

/// Every set of `size` of `members` members, in the order of their members.
fn sets(members: usize, size: usize) -> Vec<Members> {
    if size == 0 {
        return vec![Members::default()];
    }
    (size - 1..members)
        .flat_map(|last| {
            sets(last, size - 1)
                .into_iter()
                .map(move |set| set.with(last))
        })
        .collect()
}

/// Every order of `count` events, each the list of their indices, each
/// order once and in the order of the lists: `count`! of them, the one
/// order of none among them.
#[must_use]
pub fn orders(count: usize) -> Vec<Vec<usize>> {
    if count == 0 {
        return vec![Vec::new()];
    }
    (0..count)
        .flat_map(|first| {
            orders(count - 1).into_iter().map(move |rest| {
                let mut order = vec![first];
                order.extend(
                    rest.into_iter()
                        .map(|index| if index >= first { index + 1 } else { index }),
                );
                order
            })
        })
        .collect()
}

/// How a case failed: its check's error, or its panic.
enum Failed<E> {
    Error(E),
    Panic(Box<dyn Any + Send>),
}

/// What a thread of [`first_failure`] found: what its checks counted, or
/// the first case it saw fail and how.
type Outcome<E> = Result<usize, (usize, Failed<E>)>;

/// How many threads [`first_failure`] checks on: one a core, or
/// [`COVERAGE_THREADS`] in the build `measured` for coverage.
fn threads(measured: bool) -> usize {
    if measured {
        COVERAGE_THREADS
    } else {
        std::thread::available_parallelism().map_or(1, NonZero::get)
    }
}

/// Which of `count` cases, by their indices in order, a build runs: every
/// one, or in the build `measured` for coverage one in [`COVERAGE_SHARE`]
/// drawn by [`COVERAGE_SEED`], and every index of `kept` with them.
///
/// # Panics
///
/// Where an index of `kept` is no case's: a case kept that is not there
/// would never be run.
fn share(count: usize, kept: &[usize], measured: bool) -> Vec<usize> {
    if let Some(beyond) = kept.iter().find(|&&index| index >= count) {
        panic!("case {beyond} kept, of {count} cases");
    }
    if !measured {
        return (0..count).collect();
    }
    let mut draws = Draws::of(COVERAGE_SEED);
    (0..count)
        .filter(|index| draws.below(COVERAGE_SHARE) == 0 || kept.contains(index))
        .collect()
}

/// Which of `count` cases this build runs, by their indices in order:
/// every one; in the build measured for coverage, one in
/// [`COVERAGE_SHARE`], drawn by one fixed seed, and every index of
/// `kept` -- the cases a test needs run in both builds, such as the first
/// a planted fault fails. The same cases every run of a build.
///
/// # Panics
///
/// Where an index of `kept` is no case's.
#[must_use]
pub fn explored(count: usize, kept: &[usize]) -> Vec<usize> {
    share(count, kept, MEASURED)
}

/// The seeds of `seeds` a simulation runs in a build `measured` for
/// coverage or not: every one, or the first of them, one in
/// [`COVERAGE_SHARE`] of their count rounded up -- seeds draw their schedules alike, so that the first are
/// a sample as good as any.
fn seeds_of(seeds: Range<u64>, measured: bool) -> Range<u64> {
    if !measured {
        return seeds;
    }
    let length = seeds.end.saturating_sub(seeds.start);
    let shared = u64::try_from(COVERAGE_SHARE).map_or(length, |share| length.div_ceil(share));
    seeds.start..seeds.start + shared
}

/// The seeds of `seeds` this build's simulation runs ([`simulate`]):
/// every one; in the build measured for coverage, the first of them, one
/// in [`COVERAGE_SHARE`] of their count rounded up.
#[must_use]
pub fn seeds_run(seeds: Range<u64>) -> Range<u64> {
    seeds_of(seeds, MEASURED)
}

/// What an exhaustive exploration ran ([`explore`]): what its checks
/// counted, how many of its cases it ran, and of how many.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Explored {
    /// What the checks of the cases run counted, together.
    pub counted: usize,
    /// How many cases ran.
    pub ran: usize,
    /// How many cases the exploration has.
    pub of: usize,
}

impl Explored {
    /// Whether every case ran.
    #[must_use]
    pub fn whole(&self) -> bool {
        self.ran == self.of
    }
}

impl std::fmt::Display for Explored {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.whole() {
            write!(formatter, "every one of {} cases", self.of)
        } else {
            write!(
                formatter,
                "{} of {} cases, the share the build measured for coverage draws; the plain \
                 build runs every one",
                self.ran, self.of
            )
        }
    }
}

/// Checks the cases of `cases` this build runs ([`explored`], with every
/// index of `kept`) by [`first_failure`]: what they counted and how many
/// ran, or the first that failed in `cases`' order, by its index in
/// `cases`, and why.
///
/// # Errors
///
/// The first failing case's index in `cases` and its error.
///
/// # Panics
///
/// Where an index of `kept` is no case's, and where the first failing
/// case's check panicked: its panic, carried on.
pub fn explore<T, E>(
    cases: &[T],
    kept: &[usize],
    check: impl Fn(&T) -> Result<usize, E> + Sync,
) -> Result<Explored, (usize, E)>
where
    T: Sync,
    E: Send,
{
    explore_in(cases, kept, MEASURED, check)
}

/// [`explore`] in a build `measured` for coverage or not.
fn explore_in<T, E>(
    cases: &[T],
    kept: &[usize],
    measured: bool,
    check: impl Fn(&T) -> Result<usize, E> + Sync,
) -> Result<Explored, (usize, E)>
where
    T: Sync,
    E: Send,
{
    let indices = share(cases.len(), kept, measured);
    first_failure_on(threads(measured), &indices, |&index| check(&cases[index]))
        .map(|counted| Explored {
            counted,
            ran: indices.len(),
            of: cases.len(),
        })
        .map_err(|(at, error)| (indices[at], error))
}

/// Checks each of `cases` on every core -- on one thread in the
/// build measured for coverage: the sum of what the checks
/// counted, or the index of the first case in `cases`' order that failed,
/// and why -- the one a single thread would have found, whatever the
/// threads, a check that panicked failing as one that returned an error
/// does. A thread stops at a case past one found failing.
///
/// # Errors
///
/// The first failing case's index and its error.
///
/// # Panics
///
/// Where the first failing case's check panicked: its panic, carried on.
pub fn first_failure<T, E>(
    cases: &[T],
    check: impl Fn(&T) -> Result<usize, E> + Sync,
) -> Result<usize, (usize, E)>
where
    T: Sync,
    E: Send,
{
    first_failure_on(threads(MEASURED), cases, check)
}

/// [`first_failure`] on `threads` threads.
fn first_failure_on<T, E>(
    threads: usize,
    cases: &[T],
    check: impl Fn(&T) -> Result<usize, E> + Sync,
) -> Result<usize, (usize, E)>
where
    T: Sync,
    E: Send,
{
    // The lowest index found failing so far: only a hint that spares the
    // threads the cases past it. The verdict is the least index among the
    // outcomes joined below, which the joins order, so no ordering stronger
    // than a relaxed one is needed.
    let earliest = AtomicUsize::new(usize::MAX);
    // A slot for each thread's outcome, which the thread fills: the scope
    // joins every thread, and a thread's own panic -- never a check's,
    // which is caught as a failure -- is the scope's.
    let mut outcomes: Vec<Option<Outcome<E>>> = (0..threads).map(|_| None).collect();
    std::thread::scope(|scope| {
        for (thread, outcome) in outcomes.iter_mut().enumerate() {
            let (check, earliest) = (&check, &earliest);
            scope.spawn(move || {
                *outcome = Some(walked(cases, (thread, threads), check, earliest));
            });
        }
    });
    match joined(outcomes.into_iter().flatten()) {
        Ok(counted) => Ok(counted),
        Err((index, Failed::Error(error))) => Err((index, error)),
        Err((_, Failed::Panic(panic))) => std::panic::resume_unwind(panic),
    }
}

/// What thread `thread` of `threads` finds of `cases` for
/// [`first_failure`]: the cases at its places -- `thread`, `thread +
/// threads` and on -- checked in turn, until one fails, which it lowers
/// `earliest` to, or a case at or past `earliest` is reached.
fn walked<T, E>(
    cases: &[T],
    (thread, threads): (usize, usize),
    check: &impl Fn(&T) -> Result<usize, E>,
    earliest: &AtomicUsize,
) -> Outcome<E> {
    let mut counted = 0;
    // A case past one found failing is no longer the first.
    // Ordering: Relaxed -- only the index's own value is read, and a stale one
    // only runs a case more; what failed comes back by the join.
    let unsettled = cases
        .iter()
        .enumerate()
        .skip(thread)
        .step_by(threads)
        .take_while(|(index, _)| *index < earliest.load(Ordering::Relaxed));
    for (index, case) in unsettled {
        let failed = match std::panic::catch_unwind(AssertUnwindSafe(|| check(case))) {
            Ok(Ok(count)) => {
                counted += count;
                continue;
            }
            Ok(Err(error)) => Failed::Error(error),
            Err(panic) => Failed::Panic(panic),
        };
        // Ordering: Relaxed -- the minimum is atomic and only its own value is
        // read; the failed case is returned by the join.
        earliest.fetch_min(index, Ordering::Relaxed);
        return Err((index, failed));
    }
    Ok(counted)
}

/// The verdict of [`first_failure`]'s threads' outcomes: the sum of what
/// they counted, or the least index among the cases they found failing,
/// and how it failed.
fn joined<E>(outcomes: impl IntoIterator<Item = Outcome<E>>) -> Result<usize, (usize, Failed<E>)> {
    let mut counted = 0;
    let mut first: Option<(usize, Failed<E>)> = None;
    for outcome in outcomes {
        match outcome {
            Ok(count) => counted += count,
            Err((index, failed)) => {
                if first.as_ref().is_none_or(|(earliest, _)| index < *earliest) {
                    first = Some((index, failed));
                }
            }
        }
    }
    first.map_or(Ok(counted), Err)
}

/// What a panic said: its message, where it was text.
fn panicked(panic: &(dyn Any + Send)) -> String {
    panic
        .downcast_ref::<&str>()
        .map(|said| (*said).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic that says nothing".to_owned())
}

atomos_error::error! {
    /// The variable that names a seed names none.
    #[error(
        "{SEED_VARIABLE} is {stated:?}, which names no seed: a seed is a decimal number below 2^64"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unread {
        /// What it says.
        pub stated: String,
    }
}

atomos_error::error! {
    /// What a simulation found.
    #[derive(Debug)]
    pub enum Failure<E: Error + 'static> {
        /// A seed's run failed.
        Seed {
            /// The seed.
            seed: Seed,
            /// The test that ran it, as the harness names it.
            test: String,
            /// The commit the test was built from, as the build states it, or
            /// `unknown`.
            commit: &'static str,
            /// Why it failed.
            #[source]
            cause: E,
        },
        /// A seed's run panicked.
        Panicked {
            /// The seed.
            seed: Seed,
            /// The test that ran it, as the harness names it.
            test: String,
            /// The commit the test was built from, as the build states it, or
            /// `unknown`.
            commit: &'static str,
            /// What the panic said.
            said: String,
        },
        /// The variable that names a seed names none.
        #[error(transparent)]
        Unread(#[from] Unread),
    }
}

impl<E: Error + 'static> std::fmt::Display for Failure<E> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Seed {
                seed, test, commit, ..
            } => write!(
                formatter,
                "seed {seed} of {test} failed, at commit {commit}; {SEED_VARIABLE}={seed} runs it alone again, the test named exactly (`-- --exact {test}`)"
            ),
            Self::Panicked {
                seed,
                test,
                commit,
                said,
            } => write!(
                formatter,
                "seed {seed} of {test} panicked, at commit {commit}: {said}; {SEED_VARIABLE}={seed} runs it alone again, the test named exactly (`-- --exact {test}`)"
            ),
            Self::Unread(inner) => std::fmt::Display::fmt(inner, formatter),
        }
    }
}

/// The commit the test was built from, as the build states it (decision
/// 0068), or `unknown`.
#[must_use]
pub fn commit() -> &'static str {
    atomos_version::COMMIT.unwrap_or("unknown")
}

/// The seeds a simulation runs: the one `stated` names, where the variable
/// says one, or every seed of `seeds` and each of `kept` beyond them, in
/// order.
fn chosen(stated: Option<&str>, seeds: Range<u64>, kept: &[Seed]) -> Result<Vec<Seed>, Unread> {
    let Some(stated) = stated else {
        let mut chosen: Vec<Seed> = seeds.clone().map(Seed).collect();
        chosen.extend(kept.iter().filter(|seed| !seeds.contains(&seed.0)));
        chosen.sort_unstable();
        chosen.dedup();
        return Ok(chosen);
    };
    match stated.parse() {
        Ok(seed) if stated.bytes().all(|byte| byte.is_ascii_digit()) => Ok(vec![Seed(seed)]),
        _ => Err(Unread {
            stated: stated.to_owned(),
        }),
    }
}

/// The one seed of a run that draws a single sequence, where each draw is
/// too costly to run a range of seeds -- a machine booted for each: the one
/// [`SEED_VARIABLE`] names, where it is set, or else the seed of the commit
/// the test was built from, its name's 64-bit FNV-1a hash -- the same for a
/// tree at every run, so that the gate judges the same thing each time,
/// and another as the tree moves on. The run says it, so that a failure is
/// run again by it.
///
/// # Errors
///
/// [`Unread`], where the variable names no seed.
pub fn seed_of_the_run() -> Result<Seed, Unread> {
    let stated =
        std::env::var_os(SEED_VARIABLE).map(|stated| stated.to_string_lossy().into_owned());
    stated_or(stated.as_deref(), of_the_commit(commit()).0)
}

/// The seed of the commit `commit`: its name's 64-bit FNV-1a hash, the
/// workspace's one (`atomos_checksum::fnv`), a function of the name alone.
fn of_the_commit(commit: &str) -> Seed {
    Seed(atomos_checksum::fnv::hash(
        commit.as_bytes(),
        atomos_checksum::fnv::START,
    ))
}

/// The seed `stated` names, where the variable says one, or `drawn`.
fn stated_or(stated: Option<&str>, drawn: u64) -> Result<Seed, Unread> {
    let mut chosen = chosen(stated, drawn..drawn.saturating_add(1), &[])?;
    Ok(chosen.pop().unwrap_or(Seed(drawn)))
}

/// Runs `run` on each seed of `seeds` this build runs ([`seeds_run`]),
/// with each of `kept` that the build measured for coverage would leave
/// out -- the first a planted fault fails, so that both builds find it
/// alike -- or the one [`SEED_VARIABLE`] names, where it is set, on every
/// core ([`first_failure`]): the sum of what the runs
/// counted, or the first seed in order whose run failed or panicked, named
/// with the test, as the harness names the thread it runs it on.
///
/// # Errors
///
/// [`Failure::Seed`] and [`Failure::Panicked`], with the seed, the test and
/// the commit, where a run failed or panicked; [`Failure::Unread`], where
/// the variable names no seed.
///
/// # Panics
///
/// Where a seed of `kept` is none of `seeds`: the plain build would run it
/// beside them.
pub fn simulate<E: Error + Send>(
    seeds: Range<u64>,
    kept: &[Seed],
    run: impl Fn(Seed) -> Result<usize, E> + Sync,
) -> Result<usize, Failure<E>> {
    if let Some(beyond) = kept.iter().find(|seed| !seeds.contains(&seed.0)) {
        panic!(
            "seed {beyond} kept, beyond the seeds {}..{}",
            seeds.start, seeds.end
        );
    }
    let stated =
        std::env::var_os(SEED_VARIABLE).map(|stated| stated.to_string_lossy().into_owned());
    let chosen = chosen(stated.as_deref(), seeds_run(seeds), kept)?;
    let test = std::thread::current()
        .name()
        .unwrap_or("the test")
        .to_owned();
    first_failure(&chosen, |&seed| {
        match std::panic::catch_unwind(AssertUnwindSafe(|| run(seed))) {
            Ok(ran) => ran.map_err(Ended::Failed),
            Err(panic) => Err(Ended::Panicked(panicked(&*panic))),
        }
    })
    .map_err(|(index, ended)| {
        let (seed, commit) = (chosen[index], commit());
        match ended {
            Ended::Failed(cause) => Failure::Seed {
                seed,
                test,
                commit,
                cause,
            },
            Ended::Panicked(said) => Failure::Panicked {
                seed,
                test,
                commit,
                said,
            },
        }
    })
}

/// How a seed's run ended where it did not pass.
enum Ended<E> {
    Failed(E),
    Panicked(String),
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{
        COVERAGE_SHARE, Clock, Draws, Explored, Fault, MOST_MEMBERS, Members, Rate, Schedule, Seed,
        Space, Step, Unread, Unsound, chosen, explore, explore_in, explored, first_failure,
        first_failure_on, of_the_commit, orders, panicked, seeds_of, seeds_run, share, stated_or,
        threads,
    };

    /// A model's kinds of fault, for the tests: a partition and two
    /// others.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    enum Kind {
        Partition,
        Freeze,
        Kill,
    }

    /// Three members; partitions of one or two, freezes and kills of one;
    /// runs of 30 ticks, of up to four faults.
    fn space() -> Space<Kind> {
        Space::new(
            &[
                (Kind::Partition, &[1, 2]),
                (Kind::Freeze, &[1]),
                (Kind::Kill, &[1]),
            ],
            3,
            30,
            4,
        )
        .expect("a sound space")
    }

    fn fault(kind: Kind, members: &[usize], begins: u32, ends: Option<u32>) -> Fault<Kind> {
        Fault {
            kind,
            members: Members::of(members),
            begins,
            ends,
        }
    }

    /// Verifies: REQ-SIMULATION-1. Technique: partition. Oracle: relation.
    #[test]
    fn a_seed_draws_the_same_values_every_time_and_another_seed_others() {
        let values = |seed| {
            let mut draws = Draws::of(Seed(seed));
            (0..64).map(|_| draws.below(1 << 20)).collect::<Vec<_>>()
        };
        assert_eq!(values(7), values(7));
        assert_ne!(values(7), values(8));
        assert_eq!(Seed(7).to_string(), "7");
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        /// Verifies: REQ-SIMULATION-1. Technique: property. Oracle: relation.
        #[test]
        fn a_seed_draws_the_same_schedule_every_time(seed in any::<u64>()) {
            let space = space();
            prop_assert_eq!(
                space.draw(&mut Draws::of(Seed(seed))),
                space.draw(&mut Draws::of(Seed(seed)))
            );
        }

        /// Verifies: REQ-SIMULATION-3. Technique: property, boundary. Oracle: invariant.
        #[test]
        fn a_draw_stays_within_its_bounds(
            seed in any::<u64>(),
            bound in 1..1_000usize,
            low in 0..1_000u32,
            width in 0..1_000u32,
        ) {
            let mut draws = Draws::of(Seed(seed));
            prop_assert!(draws.below(bound) < bound);
            prop_assert!((low..=low + width).contains(&draws.within(low..=low + width)));
        }

        /// Verifies: REQ-SIMULATION-3. Technique: property. Oracle: invariant.
        #[test]
        fn every_drawn_fault_lies_within_its_space(seed in any::<u64>()) {
            for settled in [None, Some(10)] {
                let space = match settled {
                    None => space(),
                    Some(settled) => space().settled_by(settled).expect("within the horizon"),
                };
                let last = settled.unwrap_or(30);
                let schedule = space.draw(&mut Draws::of(Seed(seed)));
                prop_assert!((1..=4).contains(&schedule.faults.len()));
                for fault in &schedule.faults {
                    let sizes: &[usize] = if fault.kind == Kind::Partition { &[1, 2] } else { &[1] };
                    prop_assert!(sizes.contains(&fault.members.count()), "{fault:?}");
                    prop_assert!((0..3).filter(|&member| fault.members.contains(member)).count() == fault.members.count());
                    prop_assert!((1..last).contains(&fault.begins), "{fault:?}");
                    match fault.ends {
                        Some(ends) => prop_assert!(fault.begins < ends && ends <= last, "{fault:?}"),
                        None => prop_assert!(settled.is_none(), "{fault:?}"),
                    }
                }
            }
        }

        /// Verifies: REQ-SIMULATION-4. Technique: property. Oracle: specification.
        #[test]
        fn the_first_failure_is_the_first_in_order_whatever_the_threads(
            failing in proptest::collection::vec(any::<bool>(), 0..300),
            threads in 1_usize..=8,
        ) {
            // The threads named, so that the build measured for coverage,
            // whose `first_failure` runs one, holds it on many alike.
            let found =
                first_failure_on(threads, &failing, |&fails| if fails { Err(()) } else { Ok(2) });
            let first = failing.iter().position(|&fails| fails);
            prop_assert_eq!(found, first.map_or(Ok(2 * failing.len()), |first| Err((first, ()))));
        }
    }

    /// Verifies: REQ-SIMULATION-3. Technique: partition, combinatorial. Oracle: specification.
    #[test]
    fn the_seeds_reach_every_placement_tick_end_and_count_and_swarm_their_kinds() {
        let space = space();
        let (mut placements, mut begins, mut ends, mut counts) = (
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        );
        let mut alone = 0;
        for seed in 0..2_000 {
            let schedule = space.draw(&mut Draws::of(Seed(seed)));
            counts.insert(schedule.faults.len());
            let kinds: BTreeSet<Kind> = schedule.faults.iter().map(|fault| fault.kind).collect();
            if schedule.faults.len() == 4 && kinds.len() == 1 {
                alone += 1;
            }
            for fault in schedule.faults {
                placements.insert((fault.kind, fault.members));
                begins.insert(fault.begins);
                ends.insert(fault.ends);
            }
        }
        assert_eq!(
            placements,
            space.placements().into_iter().collect::<BTreeSet<_>>()
        );
        assert_eq!(begins, (1..30).collect::<BTreeSet<_>>());
        assert_eq!(
            ends,
            (2..=30).map(Some).chain([None]).collect::<BTreeSet<_>>()
        );
        assert_eq!(counts, (1..=4).collect::<BTreeSet<_>>());
        // Swarm testing: a seed enables some of the three kinds, so that
        // four faults of one kind are common -- 3/7 + 3/56 + 1/189, about
        // half the four-fault schedules, where every kind always enabled
        // would give a 27th.
        assert!(alone > 150, "{alone} schedules of four faults of one kind");
    }

    /// Verifies: REQ-SIMULATION-7. Technique: combinatorial, exhaustive. Oracle: specification.
    #[test]
    fn the_placements_are_every_set_of_every_size_once_in_order() {
        assert_eq!(
            space().placements(),
            vec![
                (Kind::Partition, Members::of(&[0])),
                (Kind::Partition, Members::of(&[1])),
                (Kind::Partition, Members::of(&[2])),
                (Kind::Partition, Members::of(&[0, 1])),
                (Kind::Partition, Members::of(&[0, 2])),
                (Kind::Partition, Members::of(&[1, 2])),
                (Kind::Freeze, Members::of(&[0])),
                (Kind::Freeze, Members::of(&[1])),
                (Kind::Freeze, Members::of(&[2])),
                (Kind::Kill, Members::of(&[0])),
                (Kind::Kill, Members::of(&[1])),
                (Kind::Kill, Members::of(&[2])),
            ]
        );
        let binomial =
            |n: usize, k: usize| (0..k).fold(1, |product, i| product * (n - i) / (i + 1));
        for members in 1..=7 {
            for size in 1..=members {
                let sizes = [size];
                let placements = Space::new(&[(Kind::Kill, &sizes[..])], members, 2, 1)
                    .expect("a sound space")
                    .placements();
                let distinct: BTreeSet<_> = placements.iter().collect();
                assert_eq!(placements.len(), binomial(members, size));
                assert_eq!(distinct.len(), placements.len());
                assert!(placements.iter().all(|(_, set)| set.count() == size
                    && (0..members).filter(|&member| set.contains(member)).count() == size));
            }
        }
    }

    /// Verifies: REQ-SIMULATION-7. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_space_that_leaves_nothing_to_draw_is_refused_saying_why() {
        let one: &[usize] = &[1];
        let refused = |kinds: &[(Kind, &[usize])], members, horizon, most| {
            Space::new(kinds, members, horizon, most).expect_err("refused")
        };
        let kinds = [(Kind::Kill, one)];
        assert_eq!(refused(&kinds, 0, 30, 4), Unsound::Members(0));
        assert_eq!(
            refused(&kinds, MOST_MEMBERS + 1, 30, 4),
            Unsound::Members(65)
        );
        assert!(Space::new(&kinds, MOST_MEMBERS, 30, 4).is_ok());
        assert_eq!(refused(&[], 3, 30, 4), Unsound::NoKind);
        assert_eq!(
            refused(&[(Kind::Kill, &[])], 3, 30, 4),
            Unsound::Sizes(vec![])
        );
        assert_eq!(
            refused(&[(Kind::Kill, &[0])], 3, 30, 4),
            Unsound::Sizes(vec![0])
        );
        assert_eq!(
            refused(&[(Kind::Kill, &[1, 4])], 3, 30, 4),
            Unsound::Sizes(vec![1, 4])
        );
        assert!(Space::new(&[(Kind::Kill, &[1, 3])], 3, 30, 4).is_ok());
        assert_eq!(refused(&kinds, 3, 1, 4), Unsound::Horizon(1));
        assert!(Space::new(&kinds, 3, 2, 4).is_ok());
        assert_eq!(refused(&kinds, 3, 30, 0), Unsound::NoFault);
        let settled = |settled| space().settled_by(settled).map(|_| ());
        let beyond = |settled| Unsound::Settled {
            settled,
            horizon: 30,
        };
        assert_eq!(settled(1), Err(beyond(1)));
        assert_eq!(settled(2), Ok(()));
        assert_eq!(settled(30), Ok(()));
        assert_eq!(settled(31), Err(beyond(31)));
        for (unsound, said) in [
            (Unsound::Members(65), "from one to 64 members, not 65"),
            (Unsound::NoKind, "a kind of fault at least"),
            (Unsound::Sizes(vec![0]), "not [0]"),
            (Unsound::Horizon(1), "two or more, not 1"),
            (
                beyond(31),
                "ends by tick 31, which is not from two to the horizon, 30",
            ),
            (Unsound::NoFault, "a fault at least"),
        ] {
            assert!(
                unsound.to_string().contains(said),
                "{}",
                atomos_error::said(&unsound)
            );
        }
    }

    /// Verifies: REQ-SIMULATION-5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_rate_is_a_clock_that_runs_and_nothing_else() {
        assert_eq!(Rate::parts_per_million(0), Some(Rate::REAL));
        assert!(Rate::parts_per_million(-999_999).is_some());
        assert_eq!(Rate::parts_per_million(-1_000_000), None);
        assert_eq!(Rate::parts_per_million(i64::MIN), None);
        assert_eq!(Rate::parts_per_million(i64::MAX), None);
        assert!(Rate::parts_per_million(i64::MAX - 1_000_000).is_some());
    }

    /// Verifies: REQ-SIMULATION-5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_clock_reads_real_time_scaled_by_its_rate() {
        let clock = Clock::new(Duration::from_secs(100), Duration::from_millis(500));
        assert_eq!(clock.real(0), Duration::from_secs(100));
        assert_eq!(clock.real(3), Duration::from_millis(101_500));
        assert_eq!(clock.reading(3, Rate::REAL), Duration::from_millis(101_500));
        let rate = |parts| Rate::parts_per_million(parts).expect("a rate");
        assert_eq!(
            clock.reading(3, rate(50_000)),
            Duration::from_millis(106_575)
        );
        assert_eq!(
            clock.reading(3, rate(-50_000)),
            Duration::from_millis(96_425)
        );
        // A millionth of 101.5 s is 101.5 microseconds: to the nanosecond
        // below.
        assert_eq!(clock.reading(3, rate(1)), Duration::new(101, 500_101_500));
        assert_eq!(
            clock.reading(3, rate(-999_999)),
            Duration::from_nanos(101_500)
        );
        let endless = Clock::new(Duration::MAX, Duration::from_secs(1));
        assert_eq!(endless.real(1), Duration::MAX);
        assert_eq!(endless.reading(0, rate(50_000)), Duration::MAX);
        assert_eq!(
            Clock::new(Duration::ZERO, Duration::MAX).reading(u32::MAX, Rate::REAL),
            Duration::MAX
        );
    }

    /// Verifies: REQ-SIMULATION-5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_stepped_clock_reads_its_reading_moved_by_the_step_within_time() {
        let clock = Clock::new(Duration::from_secs(100), Duration::from_millis(500));
        let fast = Rate::parts_per_million(50_000).expect("a rate");
        let span = Duration::from_secs(4);
        assert_eq!(
            clock.stepped(3, fast, Step::Ahead(span)),
            Duration::from_millis(110_575)
        );
        assert_eq!(
            clock.stepped(3, fast, Step::Back(span)),
            Duration::from_millis(102_575)
        );
        for step in [Step::Ahead(Duration::ZERO), Step::Back(Duration::ZERO)] {
            assert_eq!(clock.stepped(3, fast, step), clock.reading(3, fast));
        }
        // Back to the start of time exactly, and past it: nought, not a
        // reading from before it.
        let reading = clock.reading(3, fast);
        assert_eq!(clock.stepped(3, fast, Step::Back(reading)), Duration::ZERO);
        assert_eq!(
            clock.stepped(3, fast, Step::Back(reading + Duration::from_nanos(1))),
            Duration::ZERO
        );
        assert_eq!(
            clock.stepped(3, fast, Step::Back(Duration::MAX)),
            Duration::ZERO
        );
        // Ahead to the end of time exactly, and past it: the end of time.
        let left = Duration::MAX
            .checked_sub(reading)
            .expect("a reading within time");
        assert_eq!(clock.stepped(3, fast, Step::Ahead(left)), Duration::MAX);
        assert_eq!(
            clock.stepped(3, fast, Step::Ahead(left + Duration::from_nanos(1))),
            Duration::MAX
        );
        let endless = Clock::new(Duration::MAX, Duration::from_secs(1));
        assert_eq!(
            endless.stepped(0, Rate::REAL, Step::Ahead(span)),
            Duration::MAX
        );
        assert_eq!(
            endless.stepped(0, Rate::REAL, Step::Back(span)),
            Duration::MAX.checked_sub(span).expect("a span within time")
        );
    }

    /// Verifies: REQ-SIMULATION-6. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_set_holds_the_members_put_in_it() {
        let set = Members::of(&[0, 2, 63]);
        assert_eq!(set.count(), 3);
        assert!(set.contains(0) && set.contains(2) && set.contains(63));
        assert!(!set.contains(1) && !set.contains(62) && !set.contains(64));
        assert_eq!(Members::default().count(), 0);
        assert_eq!(set.with(2), set);
        assert_eq!(Members::of(&[]), Members::default());
    }

    /// Verifies: REQ-SIMULATION-6. Technique: boundary. Oracle: specification.
    #[test]
    #[should_panic(expected = "member 64 of a simulation of at most 64")]
    fn a_member_beyond_the_most_is_refused() {
        let _ = Members::default().with(MOST_MEMBERS);
    }

    /// Verifies: REQ-SIMULATION-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_fault_holds_from_its_beginning_until_its_end() {
        let ending = fault(Kind::Kill, &[0], 3, Some(5));
        assert_eq!(
            (2..=5)
                .map(|tick| ending.holds_at(tick))
                .collect::<Vec<_>>(),
            [false, true, true, false]
        );
        let for_good = fault(Kind::Kill, &[0], 3, None);
        assert!(!for_good.holds_at(2));
        assert!(for_good.holds_at(3) && for_good.holds_at(u32::MAX));
    }

    /// Verifies: REQ-SIMULATION-6. Technique: partition, decision-table. Oracle: specification.
    #[test]
    fn a_schedule_holds_a_member_by_kind_and_a_partition_keeps_its_side_apart() {
        let schedule = Schedule {
            faults: vec![
                fault(Kind::Partition, &[0, 1], 2, Some(10)),
                fault(Kind::Freeze, &[2], 4, None),
            ],
        };
        assert!(schedule.holds(Kind::Partition, 1, 2));
        assert!(!schedule.holds(Kind::Partition, 2, 2));
        assert!(!schedule.holds(Kind::Freeze, 1, 5));
        assert!(!schedule.holds(Kind::Partition, 1, 10));
        assert!(schedule.holds(Kind::Freeze, 2, 4));
        assert!(!schedule.holds(Kind::Kill, 2, 4));
        // One side reaches itself, and nothing across.
        assert!(!schedule.apart(Kind::Partition, 0, 1, 5));
        assert!(schedule.apart(Kind::Partition, 0, 2, 5));
        assert!(schedule.apart(Kind::Partition, 2, 1, 5));
        assert!(!schedule.apart(Kind::Partition, 0, 2, 10));
        assert!(!schedule.apart(Kind::Kill, 2, 0, 5));
        // Two sides of one member each keep both apart from each other.
        let two = Schedule {
            faults: vec![
                fault(Kind::Partition, &[0], 1, None),
                fault(Kind::Partition, &[1], 1, None),
            ],
        };
        assert!(two.apart(Kind::Partition, 0, 1, 1));
        assert!(!two.apart(Kind::Partition, 2, 2, 1));
    }

    /// Verifies: REQ-SIMULATION-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_schedule_has_ended_by_its_latest_end_and_never_with_a_fault_for_good() {
        assert_eq!(Schedule::<Kind>::default().ended(), Some(0));
        let ending = Schedule {
            faults: vec![
                fault(Kind::Kill, &[0], 1, Some(9)),
                fault(Kind::Freeze, &[1], 2, Some(5)),
            ],
        };
        assert_eq!(ending.ended(), Some(9));
        let lasting = Schedule {
            faults: vec![
                fault(Kind::Kill, &[0], 1, Some(9)),
                fault(Kind::Freeze, &[1], 2, None),
            ],
        };
        assert_eq!(lasting.ended(), None);
    }

    /// Verifies: REQ-SIMULATION-8. Technique: combinatorial, exhaustive. Oracle: specification.
    #[test]
    fn the_orders_of_some_events_are_each_of_their_permutations_once_in_order() {
        assert_eq!(orders(0), vec![Vec::<usize>::new()]);
        assert_eq!(orders(1), vec![vec![0]]);
        assert_eq!(orders(2), vec![vec![0, 1], vec![1, 0]]);
        assert_eq!(
            orders(3),
            vec![
                vec![0, 1, 2],
                vec![0, 2, 1],
                vec![1, 0, 2],
                vec![1, 2, 0],
                vec![2, 0, 1],
                vec![2, 1, 0],
            ]
        );
        for count in 0..=6 {
            let all = orders(count);
            let factorial: usize = (1..=count).product();
            assert_eq!(all.len(), factorial);
            assert!(
                all.windows(2).all(|pair| pair[0] < pair[1]),
                "in order, each once"
            );
            for order in &all {
                let mut sorted = order.clone();
                sorted.sort_unstable();
                assert_eq!(sorted, (0..count).collect::<Vec<_>>());
            }
        }
    }

    /// Verifies: REQ-SIMULATION-4. Technique: scenario -- two threads, each
    /// failing at its first case before either sees the other's failure.
    /// Oracle: specification -- the earlier case in order is the first,
    /// whichever thread found it.
    #[test]
    fn of_two_threads_failing_at_once_the_earlier_case_is_the_first() {
        let both = std::sync::Barrier::new(2);
        let found = first_failure_on(2, &[0, 1], |&case| {
            both.wait();
            Err::<usize, usize>(case)
        });
        assert_eq!(found, Err((0, 0)));
    }

    /// Verifies: REQ-SIMULATION-4. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_panic_after_the_first_failure_is_no_failure_of_its_own() {
        for _ in 0..16 {
            let found = first_failure(&[0, 1, 2, 3, 4, 5, 6, 7], |&case| {
                assert!(case != 5, "a later case that panics");
                if case == 1 { Err(case) } else { Ok(1) }
            });
            assert_eq!(found, Err((1, 1)));
        }
    }

    /// Verifies: REQ-SIMULATION-4. Technique: fault-injection. Oracle: specification.
    #[test]
    #[should_panic(expected = "the first case that fails, by panicking")]
    fn a_panic_that_is_the_first_failure_panics_its_caller() {
        let _ = first_failure(&[0, 1, 2, 3, 4, 5, 6, 7], |&case| {
            assert!(case != 1, "the first case that fails, by panicking");
            if case == 5 { Err(case) } else { Ok(1) }
        });
    }

    /// Verifies: REQ-SIMULATION-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_panic_is_said_by_its_message_where_it_has_one() {
        assert_eq!(panicked(&"a literal"), "a literal");
        assert_eq!(panicked(&String::from("a formatted 7")), "a formatted 7");
        assert_eq!(panicked(&7_u8), "a panic that says nothing");
    }

    /// Verifies: REQ-SIMULATION-4. Technique: fault-injection. Oracle: specification.
    #[test]
    #[should_panic(expected = "a check that panics")]
    fn a_check_that_panics_panics_its_caller() {
        let _ = first_failure(&[1, 2, 3], |&case| -> Result<usize, ()> {
            assert!(case != 2, "a check that panics");
            Ok(case)
        });
    }

    /// Verifies: REQ-SIMULATION-9. Technique: partition (this build,
    /// measured for coverage or not). Oracle: specification -- the plain
    /// build runs every case and every seed; only the build measured for
    /// coverage runs a share.
    #[test]
    fn the_plain_build_runs_every_case_and_every_seed_and_only_coverage_s_a_share() {
        let cases = 10_000;
        #[cfg(not(coverage))]
        {
            assert_eq!(explored(cases, &[]), (0..cases).collect::<Vec<_>>());
            assert_eq!(seeds_run(0..20_000), 0..20_000);
        }
        #[cfg(coverage)]
        {
            assert!(explored(cases, &[]).len() < cases / 10);
            assert_eq!(seeds_run(0..20_000), 0..400);
        }
    }

    /// Verifies: REQ-SIMULATION-9. Technique: partition, boundary. Oracle:
    /// specification -- a build not measured for coverage cuts nothing,
    /// whatever the cases kept and the seeds.
    #[test]
    fn a_build_not_measured_for_coverage_cuts_no_case_and_no_seed() {
        for count in [0, 1, 49, 50, 51, 124_565] {
            assert_eq!(share(count, &[], false), (0..count).collect::<Vec<_>>());
        }
        assert_eq!(share(3, &[0, 2], false), vec![0, 1, 2]);
        for seeds in [0..0, 0..1, 7..20_007, u64::MAX - 1..u64::MAX] {
            assert_eq!(seeds_of(seeds.clone(), false), seeds);
        }
        let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        assert_eq!(threads(false), cores);
        let cases: Vec<usize> = (0..300).collect();
        assert_eq!(
            explore_in(&cases, &[], false, |_| Ok::<_, ()>(2)),
            Ok(Explored {
                counted: 600,
                ran: 300,
                of: 300
            })
        );
    }

    /// Verifies: REQ-SIMULATION-9. Technique: boundary, combinatorial.
    /// Oracle: specification -- one case in the share's number, drawn the
    /// same every time, each kept case among them, in order; the first of
    /// the seeds, rounded up; one thread.
    #[test]
    fn the_build_measured_for_coverage_runs_a_drawn_share_with_every_kept_case() {
        let cases = 100_000;
        let drawn = share(cases, &[], true);
        assert_eq!(drawn, share(cases, &[], true), "the same share every time");
        let expected = cases / COVERAGE_SHARE;
        assert!(
            (expected * 9 / 10..=expected * 11 / 10).contains(&drawn.len()),
            "{} of {cases}",
            drawn.len()
        );
        assert!(drawn.windows(2).all(|pair| pair[0] < pair[1]));
        let kept = [0, 3, 99_999];
        let with = share(cases, &kept, true);
        assert!(kept.iter().all(|index| with.contains(index)));
        assert!(with.windows(2).all(|pair| pair[0] < pair[1]));
        let mut united: Vec<usize> = drawn.iter().chain(&kept).copied().collect();
        united.sort_unstable();
        united.dedup();
        assert_eq!(with, united, "the drawn share and the kept, nothing else");
        assert_eq!(seeds_of(0..20_000, true), 0..400);
        assert_eq!(seeds_of(10..61, true), 10..12);
        assert_eq!(seeds_of(5..6, true), 5..6);
        assert_eq!(seeds_of(5..5, true), 5..5);
        assert_eq!(threads(true), 1, "one thread measured for coverage");
    }

    /// Verifies: REQ-SIMULATION-9, REQ-SIMULATION-4. Technique:
    /// fault-injection, partition. Oracle: specification -- a planted
    /// failure kept is found first in both builds, by its index among all
    /// the cases.
    #[test]
    fn an_exploration_finds_the_first_failure_it_keeps_in_both_builds() {
        let cases: Vec<usize> = (0..5_000).collect();
        let check = |&case: &usize| {
            if case == 2_917 || case == 4_000 {
                Err(case)
            } else {
                Ok(1)
            }
        };
        for measured in [false, true] {
            assert_eq!(
                explore_in(&cases, &[2_917], measured, check),
                Err((2_917, 2_917))
            );
        }
        // This build's, whichever it is, alike.
        assert_eq!(explore(&cases, &[2_917], check), Err((2_917, 2_917)));
        let passing = |_: &usize| Ok::<_, ()>(1);
        let whole = explore_in(&cases, &[], false, passing).expect("nothing fails");
        let shared = explore_in(&cases, &[], true, passing).expect("nothing fails");
        assert!(whole.whole() && !shared.whole());
        assert_eq!(shared.counted, shared.ran);
        assert_eq!(whole.to_string(), "every one of 5000 cases");
        assert_eq!(
            shared.to_string(),
            format!(
                "{} of 5000 cases, the share the build measured for coverage draws; the plain \
                 build runs every one",
                shared.ran
            )
        );
    }

    /// Verifies: REQ-SIMULATION-9. Technique: boundary. Oracle:
    /// specification -- a seed kept beyond the seeds would run beside them.
    #[test]
    #[should_panic(expected = "seed 10 kept, beyond the seeds 0..10")]
    fn a_kept_seed_beyond_the_seeds_is_refused() {
        let _ = super::simulate(0..10, &[Seed(3), Seed(10)], |_| Ok::<_, Unread>(1));
    }

    /// Verifies: REQ-SIMULATION-9. Technique: boundary. Oracle:
    /// specification -- a case kept that is not there would never run.
    #[test]
    #[should_panic(expected = "case 10 kept, of 10 cases")]
    fn a_kept_case_beyond_the_cases_is_refused() {
        let _ = share(10, &[2, 10], false);
    }

    /// Verifies: REQ-SIMULATION-2. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_variable_names_one_seed_in_decimal_or_none() {
        assert_eq!(chosen(None, 3..6, &[]), Ok(vec![Seed(3), Seed(4), Seed(5)]));
        assert_eq!(
            chosen(None, 3..6, &[Seed(9), Seed(4), Seed(1), Seed(9)]),
            Ok(vec![Seed(1), Seed(3), Seed(4), Seed(5), Seed(9)]),
            "each kept seed beyond the range, once, in order"
        );
        assert_eq!(chosen(Some("17"), 3..6, &[Seed(1)]), Ok(vec![Seed(17)]));
        assert_eq!(
            chosen(Some("18446744073709551615"), 0..1, &[]),
            Ok(vec![Seed(u64::MAX)])
        );
        for stated in [
            "18446744073709551616",
            "+5",
            "-1",
            "",
            " 5",
            "5 ",
            "0x10",
            "seed",
        ] {
            assert_eq!(
                chosen(Some(stated), 0..1, &[]),
                Err(Unread {
                    stated: stated.to_owned()
                })
            );
        }
        assert_eq!(
            Unread {
                stated: "x".to_owned()
            }
            .to_string(),
            "ATOMOS_SIMULATION_SEED is \"x\", which names no seed: a seed is a decimal number below 2^64"
        );
    }

    /// Verifies: REQ-SIMULATION-2. Technique: partition, boundary. Oracle: specification.
    ///
    /// A run of one seed runs the one the variable names, read as a range's
    /// is, or else the commit's -- the last of all among them -- and a
    /// variable that names none is said; a commit's seed is FNV-1a's hash of
    /// its name; and the run's own seed is the one the test's process
    /// names, or its commit's.
    #[test]
    fn a_run_of_one_seed_runs_the_one_named_or_the_one_drawn() {
        assert_eq!(stated_or(None, 7), Ok(Seed(7)));
        // FNV-1a's own test vectors: nothing, and "a".
        assert_eq!(of_the_commit(""), Seed(0xcbf2_9ce4_8422_2325));
        assert_eq!(of_the_commit("a"), Seed(0xaf63_dc4c_8601_ec8c));
        assert_eq!(stated_or(None, u64::MAX), Ok(Seed(u64::MAX)));
        assert_eq!(stated_or(Some("17"), 7), Ok(Seed(17)));
        assert_eq!(
            stated_or(Some("0x10"), 7),
            Err(Unread {
                stated: "0x10".to_owned()
            })
        );
        let stated = std::env::var(super::SEED_VARIABLE).ok();
        assert_eq!(
            super::seed_of_the_run(),
            stated_or(stated.as_deref(), of_the_commit(super::commit()).0)
        );
    }

    /// The earliest failing case found under every interleaving loom
    /// explores of two threads checking four cases (CONTRIBUTING §7a rule
    /// 13): compiled with `--cfg loom` alone, and run by the `loom` jobs of
    /// the `affected` and `mechanism` stages.
    #[cfg(loom)]
    mod interleavings {
        use loom::sync::Arc;
        use loom::sync::atomic::AtomicUsize;

        use super::super::{Failed, joined, walked};

        /// The cases: four, each its own index.
        const CASES: [usize; 4] = [0, 1, 2, 3];

        /// Two threads checking [`CASES`], those in `failing` failing: the
        /// verdict is the least failing case, as one thread checking them in
        /// order finds it, or the count of every case where none fails.
        fn explored(failing: &'static [usize]) {
            loom::model(move || {
                let earliest = Arc::new(AtomicUsize::new(usize::MAX));
                let threads: Vec<_> = (0..2)
                    .map(|thread| {
                        let earliest = Arc::clone(&earliest);
                        loom::thread::spawn(move || {
                            let check = |case: &usize| {
                                if failing.contains(case) {
                                    Err(*case)
                                } else {
                                    Ok(1)
                                }
                            };
                            walked(&CASES, (thread, 2), &check, &earliest)
                        })
                    })
                    .collect();
                let outcomes = threads.into_iter().map(|thread| {
                    thread
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                });
                let verdict = match joined(outcomes) {
                    Ok(counted) => Ok(counted),
                    Err((index, Failed::Error(error))) => Err((index, error)),
                    Err((_, Failed::Panic(panic))) => std::panic::resume_unwind(panic),
                };
                let one_thread = CASES
                    .iter()
                    .find(|case| failing.contains(case))
                    .map_or(Ok(CASES.len()), |&case| Err((case, case)));
                assert_eq!(verdict, one_thread, "two threads found otherwise than one");
            });
        }

        /// Verifies: REQ-SIMULATION-4. Technique: exhaustive. Oracle: specification.
        #[test]
        fn two_threads_count_every_case_where_none_fails() {
            explored(&[]);
        }

        /// Verifies: REQ-SIMULATION-4. Technique: exhaustive. Oracle: specification.
        #[test]
        fn two_threads_find_the_first_failure_though_the_other_finds_a_later_one_first() {
            explored(&[2, 3]);
        }
    }
}
