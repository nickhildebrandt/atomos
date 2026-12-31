// SPDX-License-Identifier: Apache-2.0

//! Exploration of unknown ground (roadmap M0.25; `docs/ci.md`,
//! "Exploration"): a [`Generator`] draws a case from a seed -- a valid
//! configuration, a clock moved, a disk filled -- runs it and judges what
//! the run did, and says how often each rare state it names was
//! [`Reached`] (the form of FoundationDB's `TEST()` macro and Antithesis's
//! "sometimes" assertions: a run is counted by what it reached, not by
//! what it drew).
//!
//! A generator runs as a test program of the crate that links what it drives,
//! through [`run`]: in the gate, from the seed of the commit the test was built
//! from ([`simulation::seed_of_the_run`]), so that each tree explores its own
//! ground and the same ground at every run of it, a fixed number of draws;
//! under `cargo xtask exploration run <generator>`, from the seed the driver
//! drew and printed first ([`simulation::SEED_VARIABLE`]), for as long as its
//! budget (`ATOMOS_EXPLORATION_BUDGET`), its report written where the driver
//! says (`ATOMOS_EXPLORATION_REPORT`), each variable and the report's line
//! defined once for both sides by `atomos_test_world::exploration`. Each draw's
//! seed is the one after the draw before it, so that a find names its own seed,
//! which runs it first and alone again.
//!
//! A run that reaches none of the rare states its generator names is red,
//! as loud as a find: an exploration that went nowhere new did not
//! explore. A rare state is a variant of the generator's own type
//! ([`Rare`]), counted by [`Reached::sometimes`] where the generator's code
//! meets it: a state misspelled does not compile, and one left out of the
//! type's list stops the run that counts it. This is test code alone --
//! the kit is a development dependency of every crate that uses it, and
//! of no program an image ships -- so that counting costs a shipped build
//! nothing; a counter of rare states inside the product, under a cfg gate,
//! is 04-explorejobs2's.

use std::marker::PhantomData;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use atomos_test_world::exploration::{BUDGET_VARIABLE, REPORT_VARIABLE, Report, Verdict};

use crate::simulation::{self, Draws, Seed, Unread};

/// A generator's rare states: a type of its own, each state a value of it.
pub trait Rare: Copy + PartialEq + 'static {
    /// Every state, in the order a report counts them: at least one.
    const ALL: &'static [Self];

    /// The state's name in a report: lower-case letters, digits and `-`
    /// (`atomos_test_world::exploration::is_word`).
    fn word(self) -> &'static str;
}

/// How often a run reached each rare state of `S`: counted from any thread.
#[derive(Debug)]
pub struct Reached<S> {
    counts: Vec<AtomicU64>,
    states: PhantomData<fn() -> S>,
}

impl<S: Rare> Default for Reached<S> {
    fn default() -> Self {
        Self {
            counts: S::ALL.iter().map(|_| AtomicU64::new(0)).collect(),
            states: PhantomData,
        }
    }
}

impl<S: Rare> Reached<S> {
    /// `state` counted where `condition` holds: what a generator says at
    /// the place it meets the state. Answers `condition`.
    ///
    /// # Panics
    ///
    /// Where `state` is not among [`Rare::ALL`]: a list that leaves out a
    /// state its generator counts.
    pub fn sometimes(&self, state: S, condition: bool) -> bool {
        if condition {
            // Ordering: Relaxed -- a tally alone, which orders no other memory;
            // it is read once the draws that count it have ended.
            self.counts[Self::index(state)].fetch_add(1, Ordering::Relaxed);
        }
        condition
    }

    /// How often `state` was reached.
    ///
    /// # Panics
    ///
    /// As [`Reached::sometimes`].
    #[must_use]
    pub fn count(&self, state: S) -> u64 {
        // Ordering: Relaxed -- a tally alone, read once the draws that count
        // it have ended; it orders no other memory.
        self.counts[Self::index(state)].load(Ordering::Relaxed)
    }

    /// Every state, by its name, and how often it was reached, in the
    /// order of [`Rare::ALL`].
    #[must_use]
    pub fn counted(&self) -> Vec<(String, u64)> {
        S::ALL
            .iter()
            .map(|state| (state.word().to_owned(), self.count(*state)))
            .collect()
    }

    /// The states not reached, in the order of [`Rare::ALL`].
    #[must_use]
    pub fn unreached(&self) -> Vec<S> {
        S::ALL
            .iter()
            .copied()
            .filter(|state| self.count(*state) == 0)
            .collect()
    }

    /// Where `state` is counted.
    fn index(state: S) -> usize {
        S::ALL
            .iter()
            .position(|each| *each == state)
            .unwrap_or_else(|| panic!("the rare state {} is in no list", state.word()))
    }
}

/// What a generator's judge found in a draw: said whole.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{said}")]
pub struct Find {
    /// What it found: what was drawn, what the run did, and what the judge
    /// held it to.
    pub said: String,
}

/// A generator of `cargo xtask exploration`: a name, a draw from a seed, a run
/// and a judge. The part and the kind of trouble it explores are the
/// driver's registry's, which runs it by its name.
pub trait Generator {
    /// Its name, as `cargo xtask exploration run` is given it
    /// (`atomos_test_world::exploration::is_word`).
    const NAME: &'static str;

    /// Its rare states.
    type Rare: Rare;

    /// What it draws.
    type Draw;

    /// What a run of a draw did.
    type Ran;

    /// A case drawn from `draws`.
    fn draw(&self, draws: &mut Draws) -> Self::Draw;

    /// `draw` run, each rare state it meets counted in `reached`.
    fn run(&self, draw: &Self::Draw, reached: &Reached<Self::Rare>) -> Self::Ran;

    /// What `ran` is held to.
    ///
    /// # Errors
    ///
    /// [`Find`]: what broke.
    fn judge(&self, draw: &Self::Draw, ran: &Self::Ran) -> Result<(), Find>;
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explored {
    /// The report, as the run wrote it where it was asked to.
    pub report: Report,
}

/// Why a run is red, or could not be run.
#[derive(Debug, thiserror::Error)]
pub enum Red {
    /// A draw broke the judge, or the run reached no rare state.
    #[error("{} {}: {}", .0.generator, .0.verdict.word(), .0.said)]
    Report(Report),
    /// The variable that names a seed names none.
    #[error(transparent)]
    Unread(#[from] Unread),
    /// The budget's variable names no whole number of seconds.
    #[error("{BUDGET_VARIABLE} is {0:?}, which names no whole number of seconds")]
    Budget(String),
    /// The report could not be written.
    #[error("the report could not be written to {}", path.display())]
    Unwritten {
        /// Where it was to be written.
        path: PathBuf,
        /// What the file system answered.
        #[source]
        source: std::io::Error,
    },
    /// A report no line can hold: a generator's or a state's name out of
    /// its form.
    #[error("the report has no line")]
    Unformed(#[source] atomos_test_world::exploration::Error),
}

/// When a run stops drawing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Until {
    /// After this many draws: the gate's.
    Draws(u64),
    /// Once this long has passed since its start, the first draw made
    /// whatever its length.
    Spent(Duration),
}

/// `generator` run from the seed of the run, until the budget the driver
/// gave is spent or, in the gate, `gate_draws` draws are made -- each draw
/// judged, a find ending the run --, its report written where
/// `ATOMOS_EXPLORATION_REPORT` names a file.
///
/// # Errors
///
/// [`Red`]: a find, a run that reached no rare state, or a variable that
/// says nothing a run can take.
pub fn run<G: Generator>(generator: &G, gate_draws: u64) -> Result<Explored, Red> {
    let seed = simulation::seed_of_the_run()?;
    let budget =
        std::env::var_os(BUDGET_VARIABLE).map(|stated| stated.to_string_lossy().into_owned());
    let report = std::env::var_os(REPORT_VARIABLE).map(PathBuf::from);
    ran(
        generator,
        seed,
        until(budget.as_deref(), gate_draws)?,
        report.as_deref(),
    )
}

/// When a run stops: once the budget `stated` -- whole seconds -- is
/// spent, where one is stated, or after `gate_draws` draws, one at the
/// least.
fn until(stated: Option<&str>, gate_draws: u64) -> Result<Until, Red> {
    let Some(stated) = stated else {
        return Ok(Until::Draws(gate_draws.max(1)));
    };
    stated
        .parse()
        .ok()
        .filter(|_| stated.bytes().all(|byte| byte.is_ascii_digit()))
        .map(|seconds| Until::Spent(Duration::from_secs(seconds)))
        .ok_or_else(|| Red::Budget(stated.to_owned()))
}

/// `generator`'s draws from `seed` until `until`, judged, the report
/// written to `report` where there is one: green where it explored.
fn ran<G: Generator>(
    generator: &G,
    seed: Seed,
    until: Until,
    report: Option<&std::path::Path>,
) -> Result<Explored, Red> {
    let said = explored(generator, seed, until);
    if let Some(path) = report {
        let line = said.line().map_err(Red::Unformed)?;
        std::fs::write(path, line).map_err(|source| Red::Unwritten {
            path: path.to_owned(),
            source,
        })?;
    }
    if said.verdict.red() {
        return Err(Red::Report(said));
    }
    Ok(Explored { report: said })
}

/// The draws of `generator` from `seed` until `until`, judged: its report.
fn explored<G: Generator>(generator: &G, seed: Seed, until: Until) -> Report {
    let reached = Reached::<G::Rare>::default();
    let started = Instant::now();
    let mut made = 0;
    let mut found = None;
    loop {
        let drawn = Seed(seed.0.wrapping_add(made));
        // A draw that panics -- in the generator or in what it drives --
        // is a find of its own seed, as a judge's is: the run goes on to
        // say it, never ends without a report.
        let judged = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let draw = generator.draw(&mut Draws::of(drawn));
            let ran = generator.run(&draw, &reached);
            generator.judge(&draw, &ran)
        }))
        .unwrap_or_else(|panic| {
            Err(Find {
                said: format!("the draw panicked: {}", simulation::panicked(&*panic)),
            })
        });
        made += 1;
        if let Err(find) = judged {
            found = Some((drawn, find));
            break;
        }
        let done = match until {
            Until::Draws(count) => made >= count,
            Until::Spent(budget) => started.elapsed() >= budget,
        };
        if done {
            break;
        }
    }
    let counted = reached.counted();
    let (verdict, said) = match found {
        Some((drawn, find)) => (
            Verdict::Found,
            format!(
                "draw {drawn} found, at commit {} -- `cargo xtask exploration run {} --seed \
                 {drawn}` draws it first and alone again: {}",
                simulation::commit(),
                G::NAME,
                atomos_error::said(&find)
            ),
        ),
        None if counted.iter().all(|(_, count)| *count == 0) => (
            Verdict::Unexplored,
            format!(
                "{made} draws from seed {seed} reached none of the rare states {}: the \
                 exploration did not explore",
                counted
                    .iter()
                    .map(|(state, _)| state.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
        None => (
            Verdict::Explored,
            format!("{made} draws from seed {seed}, none found"),
        ),
    };
    Report {
        generator: G::NAME.to_owned(),
        seed: seed.0,
        draws: made,
        verdict,
        reached: counted,
        said,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::Duration;

    use atomos_test_world::exploration::Verdict;

    use super::{
        Draws, Find, Generator, Rare, Reached, Red, Seed, Until, explored, ran, run, until,
    };

    /// The rare states of the generators of these tests.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Parity {
        Even,
        Odd,
    }

    impl Rare for Parity {
        const ALL: &'static [Self] = &[Self::Even, Self::Odd];

        fn word(self) -> &'static str {
            match self {
                Self::Even => "even",
                Self::Odd => "odd",
            }
        }
    }

    /// A rare state its own list leaves out.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Listed {
        In,
        Out,
    }

    impl Rare for Listed {
        const ALL: &'static [Self] = &[Self::In];

        fn word(self) -> &'static str {
            match self {
                Self::In => "in",
                Self::Out => "out",
            }
        }
    }

    /// Draws a number below `bound`, counts its parity where `counts`
    /// says, and finds `found` where it draws it.
    struct Numbers {
        bound: usize,
        counts: bool,
        found: Option<usize>,
        falls: Option<usize>,
        drawn: Cell<u64>,
    }

    impl Numbers {
        fn below(bound: usize) -> Self {
            Self {
                bound,
                counts: true,
                found: None,
                falls: None,
                drawn: Cell::new(0),
            }
        }
    }

    impl Generator for Numbers {
        const NAME: &'static str = "numbers";
        type Rare = Parity;
        type Draw = usize;
        type Ran = usize;

        fn draw(&self, draws: &mut Draws) -> usize {
            self.drawn.set(self.drawn.get() + 1);
            draws.below(self.bound)
        }

        fn run(&self, draw: &usize, reached: &Reached<Parity>) -> usize {
            if self.counts {
                reached.sometimes(Parity::Even, draw % 2 == 0);
                reached.sometimes(Parity::Odd, draw % 2 == 1);
            }
            assert_ne!(Some(*draw), self.falls, "drew {draw} and fell");
            *draw
        }

        fn judge(&self, _: &usize, ran: &usize) -> Result<(), Find> {
            match self.found {
                Some(found) if found == *ran => Err(Find {
                    said: format!("drew {ran}"),
                }),
                _ => Ok(()),
            }
        }
    }

    /// [`Numbers`] under a name no report's line holds.
    struct Misnamed(Numbers);

    impl Generator for Misnamed {
        const NAME: &'static str = "Numbers";
        type Rare = Parity;
        type Draw = usize;
        type Ran = usize;

        fn draw(&self, draws: &mut Draws) -> usize {
            self.0.draw(draws)
        }

        fn run(&self, draw: &usize, reached: &Reached<Parity>) -> usize {
            self.0.run(draw, reached)
        }

        fn judge(&self, draw: &usize, ran: &usize) -> Result<(), Find> {
            self.0.judge(draw, ran)
        }
    }

    /// Specification (the module's rare states): a state is counted where
    /// its condition holds, and the condition handed back.
    #[test]
    fn a_rare_state_is_counted_where_its_condition_holds() {
        let reached = Reached::<Parity>::default();
        assert!(reached.sometimes(Parity::Even, true));
        assert!(!reached.sometimes(Parity::Even, false));
        assert!(reached.sometimes(Parity::Even, true));
        assert_eq!(reached.count(Parity::Even), 2);
        assert_eq!(reached.unreached(), vec![Parity::Odd]);
        assert_eq!(
            reached.counted(),
            vec![("even".to_owned(), 2), ("odd".to_owned(), 0)]
        );
    }

    /// Error guessing: a state its own list leaves out is refused where it
    /// is counted, named; what is counted names only the list's states.
    #[test]
    #[should_panic(expected = "the rare state out is in no list")]
    fn a_state_its_list_leaves_out_is_refused_named() {
        let reached = Reached::<Listed>::default();
        assert_eq!(reached.counted(), vec![("in".to_owned(), 0)]);
        reached.sometimes(Listed::Out, true);
    }

    /// Specification (the module's run): the gate's number of draws, each
    /// from the seed after the one before, every state counted, explored.
    #[test]
    fn a_run_makes_its_draws_from_successive_seeds_and_says_what_it_reached() {
        let numbers = Numbers::below(1000);
        let report = explored(&numbers, Seed(u64::MAX), Until::Draws(40));
        assert_eq!(report.verdict, Verdict::Explored);
        assert_eq!(
            (report.generator.as_str(), report.seed),
            ("numbers", u64::MAX)
        );
        assert_eq!((report.draws, numbers.drawn.get()), (40, 40));
        let counts: u64 = report.reached.iter().map(|(_, count)| count).sum();
        assert_eq!(counts, 40, "each draw is even or odd");
        assert!(
            report.reached.iter().all(|(_, count)| *count > 0),
            "{report:?}"
        );
        assert_eq!(
            report.said,
            format!("40 draws from seed {}, none found", u64::MAX)
        );
    }

    /// Specification (a find): the run ends at the draw the judge refuses,
    /// and says that draw's own seed -- the one after the draw before it --
    /// and the command that replays it.
    #[test]
    fn a_find_ends_the_run_and_names_its_draw_s_seed_and_the_replay() {
        let mut numbers = Numbers::below(1000);
        let found = Draws::of(Seed(9)).below(1000);
        numbers.found = Some(found);
        let first = (7..=9)
            .find(|seed| Draws::of(Seed(*seed)).below(1000) == found)
            .unwrap_or(9);
        let report = explored(&numbers, Seed(7), Until::Draws(10));
        assert_eq!((report.verdict, report.draws), (Verdict::Found, first - 6));
        assert!(
            report
                .said
                .starts_with(&format!("draw {first} found, at commit "))
                && report.said.contains(&format!(
                    " -- `cargo xtask exploration run numbers --seed {first}` draws it first \
                     and alone again: "
                ))
                && report.said.ends_with(&format!("drew {found}")),
            "{}",
            report.said
        );
    }

    /// Specification (a draw that panics): a panic in the run is a find of
    /// its draw's seed, said with what the panic said, and the run ends
    /// with its report.
    #[test]
    fn a_draw_that_panics_is_a_find_of_its_seed() {
        let mut numbers = Numbers::below(1000);
        let falls = Draws::of(Seed(3)).below(1000);
        numbers.falls = Some(falls);
        let report = explored(&numbers, Seed(3), Until::Draws(10));
        assert_eq!((report.verdict, report.draws), (Verdict::Found, 1));
        assert!(
            report.said.starts_with("draw 3 found, at commit ")
                && report.said.contains("the draw panicked: ")
                && report.said.contains(&format!("drew {falls} and fell")),
            "{}",
            report.said
        );
    }

    /// Specification (an exploration that went nowhere): a run that
    /// reaches no rare state is red, its states named.
    #[test]
    fn a_run_that_reaches_no_rare_state_is_red_and_names_them() {
        let mut numbers = Numbers::below(10);
        numbers.counts = false;
        let report = explored(&numbers, Seed(1), Until::Draws(3));
        assert_eq!(report.verdict, Verdict::Unexplored);
        assert_eq!(
            report.said,
            "3 draws from seed 1 reached none of the rare states even, odd: the exploration did \
             not explore"
        );
    }

    /// Boundary value of a budget: a spent budget still makes the first
    /// draw, and no second.
    #[test]
    fn a_budget_spent_at_the_start_still_makes_the_first_draw() {
        let numbers = Numbers::below(10);
        let report = explored(&numbers, Seed(1), Until::Spent(Duration::ZERO));
        assert_eq!(report.draws, 1);
    }

    /// Specification (the gate's run): without the driver's variables, the
    /// gate's number of draws from the commit's seed, and green.
    #[test]
    fn without_the_driver_s_variables_a_run_makes_the_gate_s_draws() {
        let numbers = Numbers::below(1000);
        let explored =
            run(&numbers, 5).unwrap_or_else(|red| panic!("{}", atomos_error::said(&red)));
        assert_eq!(explored.report.draws, 5);
        assert_eq!(numbers.drawn.get(), 5);
    }

    /// Partition of a budget's words: none, whole seconds, anything else.
    #[test]
    fn a_budget_is_whole_seconds_and_none_is_the_gate_s_draws() {
        assert_eq!(until(None, 0).ok(), Some(Until::Draws(1)));
        assert_eq!(until(None, 8).ok(), Some(Until::Draws(8)));
        assert!(
            matches!(until(Some("90"), 8), Ok(Until::Spent(spent)) if spent.as_secs() == 90),
            "ninety seconds"
        );
        for stated in ["", "+9", "1.5", "9s", "18446744073709551616"] {
            let refused = until(Some(stated), 8).expect_err(stated);
            assert!(
                matches!(&refused, Red::Budget(said) if said == stated),
                "{stated}"
            );
            assert!(
                atomos_error::said(&refused).starts_with("ATOMOS_EXPLORATION_BUDGET is "),
                "{stated}"
            );
        }
    }

    /// Specification (the driver's report): the line written where the
    /// driver names a file, for a green run and a red alike, and a red run
    /// answered as one.
    #[test]
    fn the_report_is_written_where_the_driver_names_and_a_red_run_is_answered_red() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("report");
        let numbers = Numbers::below(1000);
        let green = ran(&numbers, Seed(3), Until::Draws(2), Some(&path)).expect("green");
        let line = std::fs::read_to_string(&path).expect("written");
        assert_eq!(
            atomos_test_world::exploration::read(&line),
            Ok(green.report)
        );
        let mut silent = Numbers::below(1000);
        silent.counts = false;
        let red = ran(&silent, Seed(3), Until::Draws(2), Some(&path)).expect_err("red");
        let line = std::fs::read_to_string(&path).expect("written");
        assert!(line.starts_with("numbers\t3\t2\tunexplored\t"), "{line}");
        assert!(
            atomos_error::said(&red).starts_with("numbers unexplored: 2 draws from seed 3"),
            "{}",
            atomos_error::said(&red)
        );
        let unwritten = ran(&numbers, Seed(3), Until::Draws(1), Some(directory.path()))
            .expect_err("a directory is no file");
        assert!(matches!(unwritten, Red::Unwritten { .. }));
        let unformed = ran(
            &Misnamed(Numbers::below(10)),
            Seed(3),
            Until::Draws(1),
            Some(&path),
        )
        .expect_err("no name a line holds");
        assert!(
            matches!(unformed, Red::Unformed(_)),
            "{}",
            atomos_error::said(&unformed)
        );
    }
}
