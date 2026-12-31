// SPDX-License-Identifier: Apache-2.0

//! The one deadline rule of the CI (decision 0144, point 4; decision 0051's
//! "every step has a time limit"; decision 0200's supervision): how long
//! something timed may run before it is taken for hung and ended, from the
//! times its own runs took on the same machine in the same tier.
//!
//! **The rule.** Three times the most it took in its last five runs counted,
//! the bound's floor at the least, and the bound of the never measured where
//! no run counts. A run that hung raises it no further than the bound's
//! ceiling, or three times the most a run that did not hang took: something
//! that hangs for good is then given the ceiling at most, never three times
//! as long each run, while something that grew on purpose past its deadline
//! fails once, named, and is given three times as long the next time. Each
//! three times is cut to whole seconds, as the shell's `int()` cut it.
//!
//! **Who holds it.** One function, [`drawn`], over the runs counted of
//! anything timed, in the order they ran -- whatever history they come
//! from -- and [`deadline`] over a history's rows ([`crate::history`]),
//! the first six of their fields: each job the driver starts, by its stage's
//! history and its stage's own bounds ([`of_job`]); and, through `cargo
//! xtask __deadlines`, the shell script's test steps and acceptance tests,
//! whose `deadlines_of` asks the driver rather than keep a rule of its own.
//! A test program's is [`of_program`]: the rule over its tree's runs, and
//! where it has none there, half an hour, lengthened by its runs kept
//! elsewhere and held to its step's deadline, by which the test runner
//! ([`crate::programs`]) bounds each program it runs.
//! A row whose seconds are no finite, non-negative number says nothing of
//! how long anything takes and is passed over, as [`crate::history::rows`]
//! passes over a line that is no row.
//!
//! **The bounds of a job** are its stage's own, each set where it is
//! declared ([`bounds_of`]): five minutes and half an hour where nothing
//! is compiled, as for a test step; more where the stage compiles the
//! workspace cold, runs every test, or runs tests that hold deadlines of
//! their own, which name a hung test before the stage's deadline does
//! where the test started early enough, the stage's deadline the backstop
//! ([`bounds_of`]); and more again where a person asks a stage for more
//! work ([`Work`]).
//! Replayed over the 5 608 stage runs the build machines recorded from
//! 2026-12-20 to 2026-12-22, these bounds would have ended none of them,
//! the least room a passing run had 2.1 times its time ([measurement
//! 0194]).
//!
//! [measurement 0194]: ../../../docs/measurements/0194-stage-durations-and-the-bounds-of-a-job.md

use std::fmt;
use std::time::Duration;

use crate::history::{Fields, Row};
use crate::model::{Stage, Tier};

/// How many of its last runs a deadline is drawn from.
pub const WINDOW: usize = 5;

/// How many times the most of them a deadline is.
pub const FACTOR: f64 = 3.0;

/// The results of a job's or a step's runs the rule counts: a run whose
/// jobs passed -- kept as [`PASSED`], or as the judge's word on its time
/// ([`crate::judge`]: `high`, `moved`, `slow`, or `slow-again`, which
/// failed the run on its time alone, its jobs having run to their end) --
/// and one that hung,
/// which took its deadline at least. A run that failed is measured by
/// nothing: it may have failed at once.
pub const COUNTED: [&str; 6] = [
    crate::judge::PASSING[0],
    crate::judge::PASSING[1],
    crate::judge::PASSING[2],
    crate::judge::SLOW,
    crate::judge::SLOW_AGAIN,
    HUNG,
];

/// Whether a stage's run, kept with `result`, ran its jobs to their end
/// and passed them: one [`COUNTED`] that did not hang.
#[must_use]
pub fn passed(result: &str) -> bool {
    result != HUNG && COUNTED.contains(&result)
}

/// The result a run that passed is kept with.
pub const PASSED: &str = "ok";

/// The result a run that ran past its deadline is kept with.
pub const HUNG: &str = "hung";

/// The bounds the rule is held between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The least a run is given, however fast its runs were.
    pub floor: Duration,
    /// What a run is given where none of its runs counts.
    pub unmeasured: Duration,
    /// How far runs that hung may raise it: no further than this, or three
    /// times the most a run that did not hang took.
    pub ceiling: Duration,
}

impl Bounds {
    /// The bounds the shell script's rule took: a floor, and one bound
    /// both for the never measured and as the ceiling of a run that hung.
    #[must_use]
    pub const fn new(floor: Duration, unmeasured: Duration) -> Self {
        Self {
            floor,
            unmeasured,
            ceiling: unmeasured,
        }
    }
}

/// A test step's bounds (decision 0144, point 4): five minutes at the
/// least, half an hour where it was never measured.
pub const STEP: Bounds = Bounds::new(Duration::from_mins(5), Duration::from_mins(30));

/// What a run counted took, and whether it hung -- took its deadline, at
/// least.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Timed {
    /// Its seconds.
    pub seconds: f64,
    /// Whether it ran past its deadline.
    pub hung: bool,
}

/// What a deadline was drawn from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// Three times the most its last `runs` runs took.
    Measured {
        /// How many runs: one to [`WINDOW`].
        runs: usize,
    },
    /// Held down, as runs of it hung: the ceiling, or three times the most
    /// a run that did not hang took.
    Hung,
    /// No run of it counts: the bound of the never measured.
    Unmeasured,
    /// No run of it counts here, and its runs kept elsewhere -- in another
    /// tier, another tree, or another machine's history the tree keeps --
    /// lengthened the bound of the never measured to three times the most
    /// `runs` of them took that did not hang ([`of_program`]).
    Elsewhere {
        /// How many such runs were kept: one at the least.
        runs: usize,
    },
    /// No run of it counts here, and its step's deadline, the most a
    /// program of the step is given, held it down ([`of_program`]).
    Step,
    /// No run of it counts here, and the tree recorded what it took in the
    /// tier ([`Recorded`]): three times that, no more than the bound of
    /// the never measured.
    Recorded,
    /// No run of it counts here, nor did the tree record what it took in
    /// the tier: three times the longest the tree recorded of any
    /// ([`Recorded`]), no more than the bound of the never measured.
    Longest,
    /// Raised to the floor, the least anything is given.
    Floor,
}

impl fmt::Display for Basis {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Measured { runs: 1 } => {
                formatter.write_str("three times what its one run here took")
            }
            Self::Measured { runs } => {
                write!(
                    formatter,
                    "three times the most its last {runs} runs here took"
                )
            }
            Self::Hung => formatter.write_str("held down, as runs of it here hung"),
            Self::Unmeasured => formatter.write_str("never measured here"),
            Self::Elsewhere { runs: 1 } => formatter
                .write_str("never measured here; three times what its one run kept elsewhere took"),
            Self::Elsewhere { runs } => write!(
                formatter,
                "never measured here; three times the most its {runs} runs kept elsewhere took"
            ),
            Self::Step => formatter
                .write_str("never measured here; its step's deadline, the most it is given"),
            Self::Recorded => formatter.write_str(
                "never measured here; three times what the tree recorded it took, \
                 no more than the never measured's bound",
            ),
            Self::Longest => formatter.write_str(
                "never measured here, nor recorded; three times the longest the tree recorded, \
                 no more than the never measured's bound",
            ),
            Self::Floor => formatter.write_str("the least it is given"),
        }
    }
}

/// How long something may run, and what that was drawn from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline {
    /// How long, from its start.
    pub within: Duration,
    /// What it was drawn from.
    pub basis: Basis,
}

impl fmt::Display for Deadline {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} ({})",
            atomos_output::duration(self.within),
            self.basis
        )
    }
}

/// The deadline of `name` by its runs in `history` kept under `tier`
/// whose result is one of `counted`, held between `bounds` ([`drawn`]).
#[must_use]
pub fn deadline(
    history: &[Row],
    tier: &str,
    counted: &[&str],
    name: &str,
    bounds: Bounds,
) -> Deadline {
    drawn(
        &runs(
            history.iter().map(Row::fields),
            tier,
            counted,
            name.as_bytes(),
        ),
        bounds,
    )
}

/// The runs of `name`, by its bytes, in `history` kept under `tier` whose
/// result is one of `counted`, in the order they ran, whichever case each
/// ran ([`crate::history::without_case`]): what [`drawn`] draws from.
fn runs<'a>(
    history: impl IntoIterator<Item = Fields<'a>>,
    tier: &str,
    counted: &[&str],
    name: &[u8],
) -> Vec<Timed> {
    history
        .into_iter()
        .filter(|row| {
            row.tier == tier.as_bytes()
                && crate::history::without_case(row.name) == name
                && counted.iter().any(|word| word.as_bytes() == row.result)
                && row.seconds.is_finite()
                && row.seconds >= 0.0
        })
        .map(|row| Timed {
            seconds: row.seconds,
            hung: row.result == HUNG.as_bytes(),
        })
        .collect()
}

/// The deadline the rule draws from `runs`, the runs of something timed
/// that count, in the order they ran, held between `bounds`.
#[must_use]
pub fn drawn(runs: &[Timed], bounds: Bounds) -> Deadline {
    let last = &runs[runs.len().saturating_sub(WINDOW)..];
    let drawn = if last.is_empty() {
        Deadline {
            within: bounds.unmeasured,
            basis: Basis::Unmeasured,
        }
    } else {
        let most = last.iter().map(|run| run.seconds).fold(0.0, f64::max);
        let ended = last
            .iter()
            .filter(|run| !run.hung)
            .map(|run| run.seconds)
            .fold(0.0, f64::max);
        // Three times the most a run that did not hang took, cut to whole
        // seconds, or the bound's ceiling, whichever is larger: never below
        // the ceiling, a fractional one too.
        let ceiling = times_three(ended).max(bounds.ceiling);
        let measured = times_three(most);
        if measured > ceiling {
            Deadline {
                within: ceiling,
                basis: Basis::Hung,
            }
        } else {
            Deadline {
                within: measured,
                basis: Basis::Measured { runs: last.len() },
            }
        }
    };
    if drawn.within < bounds.floor {
        return Deadline {
            within: bounds.floor,
            basis: Basis::Floor,
        };
    }
    drawn
}

/// Three times `seconds`, cut to whole seconds; the most a duration holds
/// past that, and none for no number.
fn times_three(seconds: f64) -> Duration {
    Duration::try_from_secs_f64((FACTOR * seconds).trunc()).unwrap_or(Duration::MAX)
}

/// A test program's deadline (decision 0144, point 4, as amended on
/// 2026-12-26): the rule's ([`drawn`]) over `own`, its runs counted in the
/// tree's own history in the tier, held between `bounds` -- a program of
/// the same name another branch split, or hung, moves no verdict here.
/// Where none of them counts, the bound of the never measured -- half an
/// hour for a test step ([`STEP`]) -- or three times the most a run of it
/// in `elsewhere` that did not hang took, where that is more; never more
/// than `step`, its step's deadline, and the floor at the least.
///
/// `elsewhere` is its runs counted in any other tier, tree or machine --
/// a failed run is none, as it is none of `own`, and one that hung
/// lengthens nothing, having taken its deadline, not its time: they only
/// ever lengthen the bound, so that no other tree's run can make a hang of
/// a healthy one, and the most of all of them is read, not of the last
/// five, since the more runs a bound that only lengthens reads, the fewer
/// it ends wrongly. A program that needs more than half an hour and that
/// nothing kept has measured is cut at its first run, kept as hung, and
/// held to half an hour from then on: such a program is split (decision
/// 0144, point 4). Before, such a program had its step's deadline whole: one
/// never measured in its tree in the tier hung 68 minutes under its step's
/// 14 918 s, while the machine held seven runs of it of 90 s at most
/// (roadmap M0.465).
#[must_use]
pub fn of_program(own: &[Timed], elsewhere: &[Timed], step: Duration, bounds: Bounds) -> Deadline {
    if !own.is_empty() {
        return drawn(own, bounds);
    }
    let (runs, most) = elsewhere
        .iter()
        .filter(|run| !run.hung && run.seconds.is_finite() && run.seconds >= 0.0)
        .fold((0, 0.0), |(runs, most), run| {
            (runs + 1, run.seconds.max(most))
        });
    let lengthened = times_three(most);
    let mut deadline = if lengthened > bounds.unmeasured {
        Deadline {
            within: lengthened,
            basis: Basis::Elsewhere { runs },
        }
    } else {
        Deadline {
            within: bounds.unmeasured,
            basis: Basis::Unmeasured,
        }
    };
    if deadline.within > step {
        deadline = Deadline {
            within: step,
            basis: Basis::Step,
        };
    }
    if deadline.within < bounds.floor {
        return Deadline {
            within: bounds.floor,
            basis: Basis::Floor,
        };
    }
    deadline
}

/// What the tree recorded of its acceptance tests' times in a tier whose
/// runs ask more than a merge's -- the release tier, which leaves out
/// nothing (Q-189), its column of `ci/effect-times.tsv`
/// ([`crate::partition::Times`], roadmap M0.693): each test's, by its name,
/// and the longest of all of them. A machine that never ran a test in the
/// tier draws its deadline from it ([`of_recorded`]) rather than from the
/// bound of the never measured, which in the release tier is a night's
/// eight hours: on 2026-12-30 the release host held none of its tests as
/// run, and one that would have taken 25 minutes in a merge ran 2.6 hours
/// and was left to run on.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Recorded {
    times: std::collections::BTreeMap<Vec<u8>, f64>,
    longest: Option<f64>,
}

impl Recorded {
    /// The times of `target`'s tests in the release tier's column of
    /// `times`, and the longest of the whole column.
    #[must_use]
    pub fn released(times: &crate::partition::Times, target: &str) -> Self {
        Self {
            times: times
                .released_of(target)
                .map(|(test, seconds)| (test.as_bytes().to_vec(), seconds))
                .collect(),
            longest: times.longest_released(),
        }
    }
}

/// A test's deadline in a tier whose runs the tree recorded (roadmap
/// M0.693): the rule's ([`drawn`]) over `own`, its runs counted on this
/// machine in the tier, where any counts -- only the machine's own runs
/// judge it, as decision 0144 point 4 has it; where none does, three times
/// what `recorded` holds of `name`, and where it holds nothing of it, three
/// times the longest it holds; where it holds nothing at all, the bound of
/// the never measured, which is also the most either is given: a test the
/// tree recorded as long as a night is held to the night's bound, not three
/// nights. Three times, the factor of every deadline: measurement 0560
/// found a release-tier test on the release loop's host take at most 2.55
/// times what it took in a run six days before. The floor at the least.
#[must_use]
pub fn of_recorded(own: &[Timed], recorded: &Recorded, name: &[u8], bounds: Bounds) -> Deadline {
    if !own.is_empty() {
        return drawn(own, bounds);
    }
    let deadline = match (recorded.times.get(name), recorded.longest) {
        (Some(seconds), _) => Deadline {
            within: times_three(*seconds).min(bounds.unmeasured),
            basis: Basis::Recorded,
        },
        (None, Some(longest)) => Deadline {
            within: times_three(longest).min(bounds.unmeasured),
            basis: Basis::Longest,
        },
        (None, None) => Deadline {
            within: bounds.unmeasured,
            basis: Basis::Unmeasured,
        },
    };
    if deadline.within < bounds.floor {
        return Deadline {
            within: bounds.floor,
            basis: Basis::Floor,
        };
    }
    deadline
}

/// The release tier's flakes rounds where none are asked (measurement
/// 0154), which the stage runs ([`crate::flakes`]) and its bounds are
/// sized for.
pub const FLAKES_ROUNDS: u32 = 42;

/// More work than its default a person asked a stage for, by the
/// variables the stage reads, which its bounds grow with: work that grows
/// with what it is asked to do says by how much (decision 0051), so that
/// the history of the default never ends a larger run asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Work {
    /// The fuzzing `ATOMOS_FUZZ_SECONDS` asks the fuzz stage for, on top
    /// of its builds; none where it asks none.
    pub campaign: Duration,
    /// How many times its default rounds `ATOMOS_FLAKES_ROUNDS` asks the
    /// flakes stage for, rounded up; once at the least.
    pub rounds: u32,
    /// How many units the mutation stage judges at the most, each within
    /// its own bound ([`crate::mutation::units_at_most`]); one at the
    /// least.
    pub units: u32,
    /// Whether the run's tier, the release tier, asks the flakes stage to
    /// repeat every crate's tests, not a change's ([`crate::flakes`]).
    pub every_test: bool,
    /// Whether `ATOMOS_CANDIDATE_TIER` asks the candidate stage for the
    /// release tier, not the feature tier.
    pub release_under_candidate: bool,
}

impl Default for Work {
    fn default() -> Self {
        Self {
            campaign: Duration::ZERO,
            rounds: 1,
            units: 1,
            every_test: false,
            release_under_candidate: false,
        }
    }
}

impl Work {
    /// The work a run in `tier` asks for, with the variables `variable`
    /// gives the value of. A value that is no whole number asks nothing
    /// more: the stage then refuses it, or runs its default, whose runs the
    /// history holds.
    #[must_use]
    pub fn asked(tier: Tier, variable: impl Fn(&str) -> Option<String>) -> Self {
        let number =
            |name| variable(name).and_then(|value: String| value.trim().parse::<u64>().ok());
        // The flakes stage's rounds asked, over its tier's default.
        let default = if tier == Tier::Release {
            FLAKES_ROUNDS
        } else {
            crate::flakes::CHANGE_ROUNDS
        };
        let rounds = number("ATOMOS_FLAKES_ROUNDS").map_or(1, |rounds| {
            u32::try_from(rounds.div_ceil(u64::from(default)))
                .unwrap_or(u32::MAX)
                .max(1)
        });
        Self {
            campaign: number("ATOMOS_FUZZ_SECONDS").map_or(Duration::ZERO, Duration::from_secs),
            rounds,
            units: 1,
            every_test: tier == Tier::Release,
            release_under_candidate: variable(crate::candidate::TIER).as_deref() == Some("release"),
        }
    }
}

/// The bounds a job of `stage` is held between, for the `work` asked: each
/// stage's own, sized from what it took on the build machines
/// ([measurement 0194]) -- the floor about twice the slowest passing run
/// measured anywhere, so that a slow run after five fast ones is never
/// ended; the bound of the never measured about three times it.
///
/// [measurement 0194]: ../../../docs/measurements/0194-stage-durations-and-the-bounds-of-a-job.md
#[must_use]
pub fn bounds_of(stage: Stage, work: &Work) -> Bounds {
    let hours = Duration::from_hours;
    let minutes = Duration::from_mins;
    match stage {
        // Nothing compiled: a test step's bounds (decision 0144); the
        // slowest of 2 241 passing runs took 76 s.
        Stage::Commit
        | Stage::Format
        | Stage::Lint
        | Stage::Secrets
        | Stage::Docs
        | Stage::Outstanding => STEP,
        // Nothing compiled either, but slower on a loaded machine: 347 s
        // (unsafe) and 162 s (deps) at most.
        Stage::Unsafe | Stage::Deps => Bounds::new(minutes(15), minutes(30)),
        // The workspace compiled, cold on a new machine or after a sweep:
        // docbuild took 418 s after five runs of 100 s at most, and 904 s
        // at most anywhere. The replay compiles the fuzz workspace and runs
        // each committed input once, each bounded by its own
        // (crate::replay): 3 min 18 s from nothing on a loaded build VM,
        // 34 s built (2026-12-22).
        // The models stage runs ProVerif over every model and each of its
        // breakers, one run at a time, each bounded by its own
        // (crate::protocol_models): 407 s for 31 runs on a loaded build VM
        // (2026-12-30), its slowest run 177 s; stage 3's alone. The
        // packages a change edits documented build their dependencies'
        // metadata as docbuild's rustdoc does, a part of its build.
        Stage::Rustdoc
        | Stage::Contract
        | Stage::Clippy
        | Stage::Docbuild
        | Stage::Replay
        | Stage::Models => Bounds::new(minutes(30), hours(1)),
        // The .deb built and installed in a machine of its own.
        Stage::Package => Bounds::new(minutes(30), hours(2)),
        // A new Debian 13 booted, and atomos built in it from the README.
        Stage::Readme => Bounds::new(hours(1), hours(2)),
        // Built for coverage into its own directory and every test run:
        // 2 136 s at most.
        Stage::Coverage => Bounds::new(minutes(75), hours(2)),
        // The tests of what a block changed: as long as the change is
        // wide, 3 918 s at most, after five runs of 782 s at most. Every
        // test (mechanism) is the widest change. Each step of either has
        // a deadline of its own, which names a hung test first where the
        // step started at least its own deadline before the stage's.
        Stage::Affected | Stage::Mechanism => Bounds::new(hours(2), hours(4)),
        // The rounds under varied conditions (crate::flakes): the release
        // tier's forty-two of every test, a night's eight hours where
        // never measured; as many times that as the rounds asked are.
        Stage::Flakes if work.every_test => Bounds::new(
            hours(1).saturating_mul(work.rounds),
            hours(8).saturating_mul(work.rounds),
        ),
        // A change's rounds of its own tests (stage 2,
        // [`crate::flakes::CHANGE_ROUNDS`]): no program starts past their
        // budget, and one started before it runs to its own bound, a test
        // step's ([`STEP`]); so the job ends within the budget and that
        // bound, twice that at the least, and within the tests' build
        // before them too where never measured.
        Stage::Flakes => {
            let started = crate::flakes::CHANGE_BUDGET.saturating_add(STEP.unmeasured);
            Bounds::new(
                started.saturating_mul(2).saturating_mul(work.rounds),
                started
                    .saturating_add(crate::flakes::BUILT_WITHIN)
                    .saturating_mul(work.rounds),
            )
        }
        // The mutants (crate::mutation): of each commit of a block's
        // change to the core in stage 2, one after another, each of which
        // its own bound, sized from its mutants, ends at ninety minutes at
        // most -- two hours a unit with its listing and its copies turned,
        // as many as the units are; of the whole core in stage 3 -- 4 576
        // mutants took 1 h 51 at four at a time (measurement 0062), 7 793
        // now (measurement 0224) -- which its own bound ends at twelve
        // hours. The stage's deadline is the backstop: past every bound,
        // never before. Every crate's mutants are the continuous job's, a
        // part a run, in no stage.
        Stage::Mutation => Bounds::new(
            hours(2).saturating_mul(work.units),
            hours(13).max(hours(2).saturating_mul(work.units)),
        ),
        // The feature tier whole under a compiler no build here used
        // before: every crate compiled from nothing, for the tests and
        // for coverage, then each of the tier's jobs within its own
        // deadline. Under 1.101.0's candidate on a build VM (rustbump's
        // log, 2026-12-23) the tier ran 52 min to coverage, and affected
        // over every crate 23 min more: about 75 min, so three hours at
        // the least, and six where never measured. The release tier under
        // it, where asked, adds the effect and measurement stages' nine
        // hours each, side by side: twelve at the least, a day where never
        // measured.
        Stage::Candidate if work.release_under_candidate => Bounds::new(hours(12), hours(24)),
        Stage::Candidate => Bounds::new(hours(3), hours(6)),
        // The acceptance tests, machines booted: each holds a deadline of
        // its own, up to a night's eight hours where never measured in the
        // release tier (decision 0144's rule). That ends a hung test by
        // name before the stage's floor ends the stage where the test
        // started within the floor's first hour; one that started later,
        // its slot freed late, the stage's deadline may end first, and the
        // finding names the stage and its log, not the test. The
        // measurements run their tests the same way, in the same tier,
        // after the same release build (644 s, their one run measured).
        Stage::Effect | Stage::Measurements => Bounds::new(hours(9), hours(10)),
        // The absolute budgets end themselves within their step's twenty
        // minutes, each wait and program bounded by what is left of it
        // (crate::budgets::STEP): the deadline is a hang's alone, five
        // minutes past the step at the least and ten where never measured.
        Stage::Budgets => Bounds::new(
            crate::budgets::STEP.saturating_add(minutes(5)),
            crate::budgets::STEP.saturating_add(minutes(10)),
        ),
        // Two versions built as a release builds them, each project seeded
        // for each, and every scenario's rounds in turn: measurement
        // 0191's medians give some six hours for the scenarios and seeds
        // on a quiet machine, a slower scenario measured again, and wall
        // times three times as long under the other lanes' load. Never
        // measured as a stage: twice that at the floor, a day at most.
        // Both sanitizers' builds and runs, beside the router's VM's
        // fuzzing and mutants: on atomos-build8 a day's round took 2,473 s
        // of a processor to build and 3,916 s to run under
        // AddressSanitizer, 194 s under ThreadSanitizer (measurement 0390),
        // a processor of the router's VM three and a half times as long:
        // about 6.4 hours of one, wall times longer as the VM's six are
        // shared. Never measured as a stage: a night's twelve hours at the
        // floor, a day where never measured.
        Stage::Bench | Stage::Sanitizers => Bounds::new(hours(12), hours(24)),
        // Every target built, its seeds measured, then fuzzed as many at
        // once as the cores granted, each for its share of the campaign on
        // the host's processors (crate::fuzzing): the campaign times the
        // host's processors over the grant, as the run tells it
        // (`fuzzing::stretched`), and at most one share more. 555 s at most
        // with two minutes' campaign when all ran at once.
        Stage::Fuzz => Bounds::new(
            minutes(30).saturating_add(work.campaign),
            hours(1).saturating_add(work.campaign),
        ),
    }
}

/// The deadline of a job of `stage` in a run whose times are kept under
/// `tier`, by its stage's runs in `history`, the machine's `stages.tsv`,
/// for the `work` asked. Each job of a stage is held to the stage's time,
/// which is at least its own.
#[must_use]
pub fn of_job(stage: Stage, tier: &str, history: &[Row], work: &Work) -> Deadline {
    deadline(
        history,
        tier,
        &COUNTED,
        stage.word(),
        bounds_of(stage, work),
    )
}

/// What a replay of a machine's stage history found ([`replay`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Replay {
    /// How many runs of a stage it judged.
    pub runs: usize,
    /// Each run past the deadline its stage's runs before it drew, in the
    /// order they ran, with that deadline: one the deadline would have
    /// ended.
    pub ended: Vec<(Row, Duration)>,
    /// The least room each stage's passing runs had below their deadline,
    /// as the deadline over the run's time, the least first.
    pub room: Vec<(Stage, f64)>,
}

impl Replay {
    /// How many runs that passed the deadline would have ended: none, where
    /// the bounds are right (measurement 0194).
    #[must_use]
    pub fn passed_ended(&self) -> usize {
        self.ended
            .iter()
            .filter(|(row, _)| passed(&row.result))
            .count()
    }
}

impl fmt::Display for Replay {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            formatter,
            "{} stage runs replayed, {} past their deadline, {} of them passed",
            self.runs,
            self.ended.len(),
            self.passed_ended()
        )?;
        for (row, within) in &self.ended {
            writeln!(
                formatter,
                "ended\t{}\t{}\t{:.1} s\t{} s\t{}",
                row.tier,
                row.name,
                row.seconds,
                within.as_secs(),
                row.result
            )?;
        }
        for (stage, room) in &self.room {
            writeln!(formatter, "room\t{stage}\t{room:.2}")?;
        }
        Ok(())
    }
}

/// A machine's stage history replayed against the deadlines of its jobs,
/// as measurement 0194 replayed it: each run of a stage, in the order they
/// ran, judged against the deadline [`of_job`] draws from the runs before
/// it, as the driver would have held it, for the default's work. A row
/// that is no stage's -- a whole tier's, a stage no longer run -- or whose
/// seconds are no time is passed over. What `cargo xtask deadline verify`
/// says, and what the bounds are checked against again as more
/// runs are kept.
#[must_use]
pub fn replay(history: &[Row]) -> Replay {
    let mut replay = Replay {
        runs: 0,
        ended: Vec::new(),
        room: Vec::new(),
    };
    for (index, row) in history.iter().enumerate() {
        let Ok(stage) = row.name.parse::<Stage>() else {
            continue;
        };
        if !(row.seconds.is_finite() && row.seconds >= 0.0) {
            continue;
        }
        let work = Work {
            every_test: row.tier == Tier::Release.word(),
            ..Work::default()
        };
        let within = of_job(stage, &row.tier, &history[..index], &work).within;
        replay.runs += 1;
        if row.seconds > within.as_secs_f64() {
            replay.ended.push((row.clone(), within));
        } else if passed(&row.result) && row.seconds > 0.0 {
            let room = within.as_secs_f64() / row.seconds;
            match replay.room.iter_mut().find(|(seen, _)| *seen == stage) {
                Some((_, least)) => *least = least.min(room),
                None => replay.room.push((stage, room)),
            }
        }
    }
    replay
        .room
        .sort_by(|(_, one), (_, other)| one.total_cmp(other));
    replay
}

/// What `cargo xtask __deadlines` answers: a line for each name of `names`
/// -- its deadline in whole seconds, a tab, the name -- as the shell
/// script's `deadlines_of` printed them, by `history` kept under `tier`,
/// the runs counted those whose result is one of the words of `counted`.
/// A name is its bytes, matched and said as they are, as awk did: one
/// that is no UTF-8 is still the name the script asked for.
#[must_use]
pub fn said(
    history: &[Fields<'_>],
    tier: &str,
    counted: &str,
    names: &[u8],
    bounds: Bounds,
) -> Vec<u8> {
    said_recorded(
        history,
        (tier, counted),
        names,
        bounds,
        &Recorded::default(),
    )
    .0
}

/// The names of `names`, a line each, the last one's end optional, as awk
/// read its input.
fn lines(names: &[u8]) -> Vec<&[u8]> {
    let names = match names {
        [] => None,
        [listed @ .., b'\n'] | listed => Some(listed),
    };
    names
        .into_iter()
        .flat_map(|names| names.split(|byte| *byte == b'\n'))
        .collect()
}

/// [`said`], each name never run here given what `recorded` holds of it
/// ([`of_recorded`]); and each name neither run here nor recorded, with
/// what it was given, which the caller names.
#[must_use]
pub fn said_recorded(
    history: &[Fields<'_>],
    (tier, counted): (&str, &str),
    names: &[u8],
    bounds: Bounds,
    recorded: &Recorded,
) -> (Vec<u8>, Vec<(Vec<u8>, Deadline)>) {
    let counted: Vec<&str> = counted.split_whitespace().collect();
    let mut said = Vec::new();
    let mut unrecorded = Vec::new();
    for name in lines(names) {
        let own = runs(history.iter().copied(), tier, &counted, name);
        let deadline = of_recorded(&own, recorded, name, bounds);
        if own.is_empty() && !recorded.times.contains_key(name) {
            unrecorded.push((name.to_vec(), deadline));
        }
        said.extend_from_slice(deadline.within.as_secs().to_string().as_bytes());
        said.push(b'\t');
        said.extend_from_slice(name);
        said.push(b'\n');
    }
    (said, unrecorded)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{
        Basis, Bounds, COUNTED, Deadline, Recorded, STEP, Timed, Work, bounds_of, deadline, drawn,
        of_job, of_program, of_recorded, passed, replay, said, said_recorded,
    };
    use crate::history::{Fields, Row, fields};
    use crate::model::{Stage, Tier};

    /// A run of `name` in the feature tier that took `seconds` and came
    /// out `result`.
    fn run(seconds: f64, result: &str, name: &str) -> Row {
        Row {
            when: "1797800000".to_owned(),
            tier: "feature".to_owned(),
            tree: "6fa85eb5".to_owned(),
            seconds,
            result: result.to_owned(),
            name: name.to_owned(),
            processor: None,
            work: None,
            load: None,
        }
    }

    /// The step rule's deadline of `name` over `history`, in the feature
    /// tier.
    fn step(history: &[Row], name: &str) -> Deadline {
        deadline(history, "feature", &COUNTED, name, STEP)
    }

    const fn seconds(whole: u64) -> Duration {
        Duration::from_secs(whole)
    }

    // Requirement: a stage's runs are kept with the judge's word on their
    // processor time (decision 0279 section 4), and each that ran its jobs
    // to their end is still a run the deadline rule counts (0144 point 4).
    // Technique: partition over the words a stage's run is kept with.
    // Oracle: the rule's text -- three times the most of the last five
    // counted; a failed run counts for nothing.
    #[test]
    fn a_stage_s_runs_kept_with_the_judge_s_words_count_for_its_deadline() {
        let history: Vec<Row> = [
            (100.0, "ok"),
            (110.0, "high"),
            (120.0, "moved"),
            (130.0, "slow"),
            (900.0, "failed"),
            (140.0, "ok"),
        ]
        .iter()
        .map(|(seconds, result)| run(*seconds, result, "lint"))
        .collect();
        assert_eq!(
            of_job(Stage::Lint, "feature", &history, &Work::default()),
            Deadline {
                within: seconds(420),
                basis: Basis::Measured { runs: 5 },
            }
        );
        for word in ["ok", "high", "moved", "slow", "slow-again"] {
            assert!(passed(word), "{word}");
        }
        for word in ["hung", "failed", "new", ""] {
            assert!(!passed(word), "{word}");
        }
    }

    // Requirement: 0144 point 4, "half an hour where never measured".
    // Technique: partition (no run, no counted run, another tier, another
    // name). Oracle: the decision's text.
    #[test]
    fn a_step_never_measured_is_given_half_an_hour() {
        let unmeasured = Deadline {
            within: Duration::from_mins(30),
            basis: Basis::Unmeasured,
        };
        assert_eq!(step(&[], "t"), unmeasured);
        let others = [
            run(100.0, "failed", "t"),
            run(100.0, "ok", "u"),
            Row {
                tier: "commit".to_owned(),
                ..run(100.0, "ok", "t")
            },
            run(f64::NAN, "ok", "t"),
            run(f64::INFINITY, "ok", "t"),
            run(-1.0, "ok", "t"),
        ];
        assert_eq!(step(&others, "t"), unmeasured);
    }

    // Requirement: 0144 point 4, "three times the most it took in its last
    // five runs". Technique: boundary (the window's edge: the sixth run
    // back is out). Oracle: the decision's text.
    #[test]
    fn three_times_the_most_of_the_last_five_runs() {
        let mut history = vec![run(1_000.0, "ok", "t")];
        history.extend((0..5).map(|_| run(200.0, "ok", "t")));
        assert_eq!(
            step(&history, "t"),
            Deadline {
                within: seconds(600),
                basis: Basis::Measured { runs: 5 },
            }
        );
        history.pop();
        assert_eq!(step(&history, "t").within, seconds(3_000));
        // Cut to whole seconds, as the shell's int() cut it.
        assert_eq!(
            step(&[run(333.3, "ok", "t")], "t"),
            Deadline {
                within: seconds(999),
                basis: Basis::Measured { runs: 1 },
            }
        );
    }

    // Requirement: 0144 point 4, "five minutes at the least". Technique:
    // boundary (just under, at and over the floor). Oracle: the text.
    #[test]
    fn five_minutes_at_the_least() {
        for (took, within, basis) in [
            (99.9, 300, Basis::Floor),
            (100.0, 300, Basis::Measured { runs: 1 }),
            (100.4, 301, Basis::Measured { runs: 1 }),
        ] {
            assert_eq!(
                step(&[run(took, "ok", "t")], "t"),
                Deadline {
                    within: seconds(within),
                    basis,
                },
                "{took}"
            );
        }
    }

    // Requirement: 0144 point 4, "a hang raising it no further than half
    // an hour or three times the most a run that did not hang took".
    // Technique: state transition (a step that grows on purpose, one that
    // hangs for good). Oracle: the decision's text.
    #[test]
    fn a_hang_raises_it_no_further_than_the_ceiling() {
        // Grew on purpose from 100 s to 1 000 s: ended at 300 s once, given
        // three times that, then measured again.
        let mut history = vec![run(100.0, "ok", "t"), run(300.0, "hung", "t")];
        assert_eq!(step(&history, "t").within, seconds(900));
        history.push(run(900.0, "hung", "t"));
        assert_eq!(
            step(&history, "t"),
            Deadline {
                within: seconds(1_800),
                basis: Basis::Hung,
            }
        );
        // A step that ran 1 000 s before it hung is given three times that.
        let slow = [run(1_000.0, "ok", "t"), run(3_000.0, "hung", "t")];
        assert_eq!(step(&slow, "t").within, seconds(3_000));
        let slower = [run(1_000.0, "ok", "t"), run(5_000.0, "hung", "t")];
        assert_eq!(
            step(&slower, "t"),
            Deadline {
                within: seconds(3_000),
                basis: Basis::Hung,
            }
        );
        // Hung for good: half an hour each run, never more.
        let stuck: Vec<Row> = (0..7).map(|_| run(1_800.0, "hung", "t")).collect();
        assert_eq!(step(&stuck, "t").within, seconds(1_800));
        // A ceiling of its own, apart from the bound of the never measured.
        let apart = Bounds {
            ceiling: seconds(2_000),
            ..STEP
        };
        assert_eq!(
            deadline(&stuck, "feature", &COUNTED, "t", apart).within,
            seconds(2_000)
        );
        assert_eq!(
            deadline(&[], "feature", &COUNTED, "t", apart).within,
            seconds(1_800)
        );
    }

    // Requirement: decision 0051, "a limit in hours is justified where it
    // is set", and 0144's bounds for what compiles nothing. Technique:
    // partition over every stage. Oracle: invariants of the bounds.
    #[test]
    fn every_stage_declares_bounds_that_hold_its_floor_below_its_unmeasured() {
        for stage in Stage::ALL {
            let bounds = bounds_of(stage, &Work::default());
            assert!(bounds.floor >= STEP.floor, "{stage}");
            assert!(bounds.unmeasured >= STEP.unmeasured, "{stage}");
            assert!(bounds.floor < bounds.unmeasured, "{stage}");
            assert_eq!(bounds.ceiling, bounds.unmeasured, "{stage}");
        }
        assert_eq!(bounds_of(Stage::Format, &Work::default()), STEP);
    }

    // Requirement: REQ-CI-655 (stage 2's rounds within twenty minutes) and
    // decision 0051, "a limit in hours is justified where it is set".
    // Technique: partition over the tier. Oracle: the stage's budgets --
    // a change's rounds end within their budget, a test step's bound and
    // the tests' build, a hung first run of them within that and not the
    // release tier's night; the release tier's are measurement 0154's.
    #[test]
    fn the_flakes_stage_is_bounded_by_its_tier_s_rounds() {
        let release = Work::asked(Tier::Release, |_| None);
        assert!(release.every_test);
        assert_eq!(
            bounds_of(Stage::Flakes, &release),
            Bounds::new(Duration::from_hours(1), Duration::from_hours(8))
        );
        for tier in [Tier::Commit, Tier::Feature] {
            let change = Work::asked(tier, |_| None);
            assert_eq!(change, Work::default());
            // A change's rounds asked count by its own default of twelve.
            let twice = Work::asked(tier, |name| {
                (name == "ATOMOS_FLAKES_ROUNDS").then(|| "24".to_owned())
            });
            assert_eq!(twice.rounds, 2);
            let bounds = bounds_of(Stage::Flakes, &change);
            assert_eq!(
                bounds.unmeasured,
                crate::flakes::CHANGE_BUDGET + STEP.unmeasured + crate::flakes::BUILT_WITHIN
            );
            assert_eq!(
                bounds.floor,
                (crate::flakes::CHANGE_BUDGET + STEP.unmeasured) * 2
            );
        }
        let hung = run(10_800.0, "timeout", "flakes");
        assert_eq!(
            of_job(Stage::Flakes, "feature", &[], &Work::default()).within,
            Duration::from_mins(170)
        );
        let replayed = replay(&[Row {
            tier: "release".to_owned(),
            ..run(16_620.0, "ok", "flakes")
        }]);
        assert!(replayed.ended.is_empty(), "{replayed:?}");
        assert_eq!(replay(&[hung]).ended.len(), 1);
    }

    // Requirement: decision 0051, "work that grows with what it is asked
    // to do says by how much": a campaign, rounds, a scope asked or the
    // mutation stage's units raise the bounds of their stage alone.
    // Technique: partition (each variable unset, a number, no number; each
    // stage). Oracle: the decision's text, and each variable's documented
    // form.
    #[test]
    fn the_work_asked_raises_its_own_stage_s_bounds() {
        let asked = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, String)> = pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect();
            Work::asked(Tier::Release, |name| {
                pairs
                    .iter()
                    .find(|(asked, _)| asked == name)
                    .map(|(_, value)| value.clone())
            })
        };
        let plain = Work {
            every_test: true,
            ..Work::default()
        };
        assert_eq!(asked(&[]), plain);
        let more = asked(&[
            ("ATOMOS_FUZZ_SECONDS", " 3600\n"),
            ("ATOMOS_FLAKES_ROUNDS", "100"),
            ("ATOMOS_CANDIDATE_TIER", "release"),
        ]);
        assert_eq!(
            more,
            Work {
                campaign: Duration::from_hours(1),
                rounds: 3,
                units: 1,
                every_test: true,
                release_under_candidate: true,
            }
        );
        for (name, value) in [
            ("ATOMOS_FUZZ_SECONDS", "an hour"),
            ("ATOMOS_FUZZ_SECONDS", "-5"),
            ("ATOMOS_FLAKES_ROUNDS", "1.5"),
            ("ATOMOS_FLAKES_ROUNDS", "0"),
            ("ATOMOS_FLAKES_ROUNDS", "42"),
            ("ATOMOS_CANDIDATE_TIER", "feature"),
        ] {
            assert_eq!(asked(&[(name, value)]), plain, "{name}={value}");
        }
        assert_eq!(asked(&[("ATOMOS_FLAKES_ROUNDS", "43")]).rounds, 2);
        assert_eq!(
            asked(&[("ATOMOS_FLAKES_ROUNDS", "18446744073709551615")]).rounds,
            u32::MAX
        );
        let hour = Duration::from_hours(1);
        let day = Duration::from_hours(24);
        // Every bound of the stage asked for more is raised, its floor
        // too: a floor left at the default's lets the default's history
        // end the larger run.
        for (stage, floor, unmeasured) in [
            (Stage::Fuzz, Duration::from_mins(30) + hour, hour * 2),
            (Stage::Flakes, hour * 3, hour * 8 * 3),
            (Stage::Candidate, hour * 12, day),
        ] {
            assert_eq!(
                bounds_of(stage, &more),
                Bounds::new(floor, unmeasured),
                "{stage}"
            );
        }
        for stage in Stage::ALL {
            if ![Stage::Fuzz, Stage::Flakes, Stage::Candidate].contains(&stage) {
                assert_eq!(bounds_of(stage, &more), bounds_of(stage, &plain), "{stage}");
            }
        }
        // The mutation stage's units, each within its own bound: two hours
        // a unit, as many as there are, thirteen at the least unmeasured.
        for (units, floor, unmeasured) in [(1, 2, 13), (4, 8, 13), (10, 20, 20)] {
            assert_eq!(
                bounds_of(Stage::Mutation, &Work { units, ..plain }),
                Bounds::new(hour * floor, hour * unmeasured),
                "{units}"
            );
        }
        // Work past what a duration holds saturates, never overflows; the
        // most units there can be, two hours each, a duration holds.
        let most = Work {
            campaign: Duration::MAX,
            rounds: u32::MAX,
            units: u32::MAX,
            every_test: true,
            release_under_candidate: true,
        };
        assert!(bounds_of(Stage::Flakes, &most).unmeasured >= Duration::from_hours(8));
        assert_eq!(bounds_of(Stage::Fuzz, &most).unmeasured, Duration::MAX);
        assert_eq!(
            bounds_of(Stage::Mutation, &most).floor,
            Duration::from_secs(7_200 * u64::from(u32::MAX))
        );
    }

    // Requirement: decision 0200, the job's deadline from its stage's
    // history in the run's tier. Technique: partition. Oracle: 0144's rule
    // with the stage's bounds.
    #[test]
    fn a_job_s_deadline_is_its_stage_s_by_its_stage_s_runs() {
        let history = [
            run(1_800.0, "ok", "coverage"),
            run(9_000.0, "failed", "coverage"),
        ];
        let plain = Work::default();
        assert_eq!(
            of_job(Stage::Coverage, "feature", &history, &plain),
            Deadline {
                within: seconds(5_400),
                basis: Basis::Measured { runs: 1 },
            }
        );
        assert_eq!(
            of_job(Stage::Coverage, "release", &history, &plain),
            Deadline {
                within: Duration::from_hours(2),
                basis: Basis::Unmeasured,
            }
        );
        assert_eq!(
            of_job(Stage::Format, "feature", &history, &plain).within,
            Duration::from_mins(30)
        );
    }

    // Requirement: the rule over any history's runs, as CI-6's programs
    // will keep theirs. Technique: partition (none, a run that hung, more
    // than the window). Oracle: 0144's rule.
    #[test]
    fn the_rule_draws_from_the_runs_counted_whatever_kept_them() {
        let ran = |seconds, hung| Timed { seconds, hung };
        assert_eq!(drawn(&[], STEP).basis, Basis::Unmeasured);
        assert_eq!(
            drawn(&[ran(200.0, false), ran(5_000.0, true)], STEP),
            Deadline {
                within: seconds(1_800),
                basis: Basis::Hung,
            }
        );
        let many: Vec<Timed> = [900.0, 100.0, 100.0, 100.0, 100.0, 120.0]
            .into_iter()
            .map(|took| ran(took, false))
            .collect();
        assert_eq!(drawn(&many, STEP).within, seconds(360));
        // A time that is no number is the most a duration holds, three
        // times over, never a panic.
        assert_eq!(
            drawn(&[ran(f64::INFINITY, false)], STEP).within,
            Duration::MAX
        );
    }

    /// Verifies: REQ-CI-66. Technique: boundary. Oracle: specification.
    /// Three times the most, cut to whole seconds, below, at and past the
    /// ceiling: without a hang, and with one that alone decides it. Decision
    /// 0144 point 4: a deadline is held down only where a hang would raise it
    /// past the ceiling; one that reaches the ceiling and no further is what
    /// the runs measured.
    #[test]
    fn a_deadline_at_the_ceiling_is_measured_and_one_past_it_held_down() {
        let ran = |seconds, hung| Timed { seconds, hung };
        for (runs, within, basis) in [
            (vec![ran(599.9, false)], 1_799, Basis::Measured { runs: 1 }),
            (vec![ran(600.0, false)], 1_800, Basis::Measured { runs: 1 }),
            (vec![ran(600.1, false)], 1_800, Basis::Measured { runs: 1 }),
            (
                vec![ran(100.0, false), ran(599.9, true)],
                1_799,
                Basis::Measured { runs: 2 },
            ),
            (
                vec![ran(100.0, false), ran(600.0, true)],
                1_800,
                Basis::Measured { runs: 2 },
            ),
            (
                vec![ran(100.0, false), ran(600.4, true)],
                1_800,
                Basis::Hung,
            ),
        ] {
            assert_eq!(
                drawn(&runs, STEP),
                Deadline {
                    within: seconds(within),
                    basis,
                },
                "{runs:?}"
            );
        }
    }

    /// Verifies: REQ-CI-66. Technique: boundary. Oracle: specification.
    /// Three times the most a run that did not hang took just below, at and
    /// just above a ceiling of a fraction of a second, and past its next whole
    /// second. Decision 0144 point 4: that most three times, cut to whole
    /// seconds, or the ceiling as it is, whichever is larger; never below the
    /// ceiling.
    #[test]
    fn a_hang_is_held_to_a_fractional_ceiling_and_never_below_it() {
        let ceiling = Duration::from_millis(1_000_500);
        let bounds = Bounds { ceiling, ..STEP };
        for (ended, within) in [
            (333.4, ceiling),
            (333.5, ceiling),
            (333.6, ceiling),
            (333.9, seconds(1_001)),
        ] {
            let runs = [
                Timed {
                    seconds: ended,
                    hung: false,
                },
                Timed {
                    seconds: 5_000.0,
                    hung: true,
                },
            ];
            assert_eq!(
                drawn(&runs, bounds),
                Deadline {
                    within,
                    basis: Basis::Hung,
                },
                "{ended}"
            );
        }
    }

    // Requirement: the finding names the deadline and what it was drawn
    // from (decision 0154). Technique: partition over the bases. Oracle:
    // the wording each basis is said with.
    #[test]
    fn a_deadline_is_said_with_what_it_was_drawn_from() {
        let said = |within, basis| Deadline { within, basis }.to_string();
        assert_eq!(
            said(seconds(900), Basis::Measured { runs: 5 }),
            "15 min 00 s (three times the most its last 5 runs here took)"
        );
        assert_eq!(
            said(seconds(30), Basis::Measured { runs: 1 }),
            "30.0 s (three times what its one run here took)"
        );
        assert_eq!(
            said(seconds(1_800), Basis::Hung),
            "30 min 00 s (held down, as runs of it here hung)"
        );
        assert_eq!(
            said(seconds(1_800), Basis::Unmeasured),
            "30 min 00 s (never measured here)"
        );
        assert_eq!(
            said(seconds(300), Basis::Floor),
            "5 min 00 s (the least it is given)"
        );
        assert_eq!(
            said(seconds(2_100), Basis::Elsewhere { runs: 7 }),
            "35 min 00 s (never measured here; three times the most its 7 runs kept elsewhere took)"
        );
        assert_eq!(
            said(seconds(1_809), Basis::Elsewhere { runs: 1 }),
            "30 min 09 s (never measured here; three times what its one run kept elsewhere took)"
        );
        assert_eq!(
            said(seconds(900), Basis::Step),
            "15 min 00 s (never measured here; its step's deadline, the most it is given)"
        );
        assert_eq!(
            said(seconds(4_500), Basis::Recorded),
            "75 min 00 s (never measured here; three times what the tree recorded it took, no more \
             than the never measured's bound)"
        );
        assert_eq!(
            said(seconds(4_500), Basis::Longest),
            "75 min 00 s (never measured here, nor recorded; three times the longest the tree \
             recorded, no more than the never measured's bound)"
        );
    }

    /// Verifies: REQ-CI-6213. Technique: partition, boundary. Oracle: specification.
    /// A release-tier acceptance test is given a deadline from the tree's
    /// record where this machine never ran it, and only this machine's runs
    /// judge it where it has any (decision 0144 point 4): runs here,
    /// recorded, unrecorded beside a record, beyond the never measured's
    /// bound, nothing recorded, below the floor; the factor of measurement
    /// 0560.
    #[test]
    fn a_test_never_run_here_is_held_to_three_times_what_the_tree_recorded() {
        let bounds = Bounds::new(seconds(900), seconds(28_800));
        let times = crate::partition::Times::read(
            "# kind: data\n# columns:\ttarget\ttest\tseconds\trelease\n\
             t/q\tslow\t100\t1477.2\nt/q\tquick\t5\t20\nt/q\tmerged\t9\t-\n\
             u/q\tlongest\t-\t9275.5\n",
        )
        .expect("times");
        let recorded = Recorded::released(&times, "t/q");
        let of = |own: &[Timed], name: &[u8]| of_recorded(own, &recorded, name, bounds);
        assert_eq!(
            of(&[], b"slow"),
            Deadline {
                within: seconds(4_431),
                basis: Basis::Recorded
            }
        );
        // Run here: its own runs, however the tree recorded it.
        assert_eq!(
            of(&ended(&[400.0]), b"slow"),
            Deadline {
                within: seconds(1_200),
                basis: Basis::Measured { runs: 1 }
            }
        );
        for unrecorded in [&b"merged"[..], b"new", b"longest"] {
            assert_eq!(
                of(&[], unrecorded),
                Deadline {
                    within: seconds(27_826),
                    basis: Basis::Longest
                },
                "{unrecorded:?}: another target's test is no test of this one"
            );
        }
        assert_eq!(
            of(&[], b"quick"),
            Deadline {
                within: seconds(900),
                basis: Basis::Floor
            }
        );
        // No more than the never measured's bound, recorded or the longest.
        let hour = Bounds::new(seconds(900), seconds(3_600));
        for (name, basis) in [(&b"slow"[..], Basis::Recorded), (b"new", Basis::Longest)] {
            assert_eq!(
                of_recorded(&[], &recorded, name, hour),
                Deadline {
                    within: seconds(3_600),
                    basis
                }
            );
        }
        let nothing = Recorded::released(&crate::partition::Times::default(), "t/q");
        let unmeasured = Deadline {
            within: seconds(28_800),
            basis: Basis::Unmeasured,
        };
        assert_eq!(of_recorded(&[], &nothing, b"slow", bounds), unmeasured);
        // Said a line a name, and those neither run here nor recorded named
        // apart with what they were given.
        let history: Vec<Row> = vec![run(400.0, "ok", "slow"), run(500.0, "ok", "new")];
        let history: Vec<Fields<'_>> = history.iter().map(Row::fields).collect();
        assert_eq!(
            said_recorded(
                &history,
                ("feature", "ok"),
                b"slow\nnew\nquick\nlater",
                bounds,
                &recorded
            ),
            (
                b"1200\tslow\n1500\tnew\n900\tquick\n27826\tlater\n".to_vec(),
                vec![(
                    b"later".to_vec(),
                    Deadline {
                        within: seconds(27_826),
                        basis: Basis::Longest
                    }
                )]
            )
        );
        assert_eq!(
            said_recorded(&[], ("feature", "ok"), b"slow\n", bounds, &nothing),
            (
                b"28800\tslow\n".to_vec(),
                vec![(b"slow".to_vec(), unmeasured)]
            )
        );
    }

    /// Runs of a program that took `seconds` each, none of which hung.
    fn ended(seconds: &[f64]) -> Vec<Timed> {
        seconds
            .iter()
            .map(|seconds| Timed {
                seconds: *seconds,
                hung: false,
            })
            .collect()
    }

    /// The seven runs atomos-build12 kept of the atomos-cli library's test
    /// program, 38.8 s to 90.3 s, when a coverage run of a tree that had
    /// never run it in the tier hung in it for 68 minutes (roadmap
    /// M0.465).
    const BUILD12: [f64; 7] = [38.8, 41.5, 52.0, 64.0, 70.2, 88.1, 90.3];

    /// The deadline of the coverage step that program's hang ran under.
    const COVERAGE_STEP: Duration = seconds(14_918);

    // Requirement: 0144 point 4 as amended 2026-12-26 (roadmap M0.465):
    // "a program the tree never ran in the tier is ended at half an hour,
    // or at three times the most the machine's runs of it took where that
    // is more", "its deadline is the tree's alone" where it ran there,
    // "never past its step's deadline", and the floor. Technique: decision
    // table over the tree's runs in the tier, the runs kept elsewhere and
    // the step's deadline, with boundaries (three times the most at, a
    // fraction past, and well past half an hour; a step below, at and past
    // it, and below the floor) and scenarios: the hang that held
    // atomos-build12 68 minutes, and the coverage histories the build VMs
    // kept on 2026-12-29 (measurement 0537) -- the turn's model only hung
    // (atomos-build23), the volume's passed in 137 to 754 s, the turn's
    // share passed in 46 and 69 s. Oracle: the rule's text, worked by hand.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "a decision table of 20 rows, one tuple each"
    )]
    fn a_program_s_deadline_follows_the_rule_by_table() {
        let hung = |seconds| Timed {
            seconds,
            hung: true,
        };
        let deadline = |within, basis| Deadline { within, basis };
        let half_an_hour = deadline(Duration::from_mins(30), Basis::Unmeasured);
        let mut own_hang = ended(&[100.0]);
        own_hang.push(hung(1_800.0));
        let mut machine = ended(&[700.0]);
        machine.extend(ended(&[10.0; 5]));
        machine.push(hung(9_000.0));
        let rows = [
            (
                "never run anywhere",
                vec![],
                vec![],
                COVERAGE_STEP,
                half_an_hour,
            ),
            (
                "the machine's runs below a third of half an hour",
                vec![],
                ended(&BUILD12),
                COVERAGE_STEP,
                half_an_hour,
            ),
            (
                "the machine's only run hung",
                vec![],
                vec![hung(14_918.0)],
                COVERAGE_STEP,
                half_an_hour,
            ),
            (
                "the turn's model only hung elsewhere",
                vec![],
                vec![hung(1_800.1)],
                COVERAGE_STEP,
                half_an_hour,
            ),
            (
                "seconds that are no time",
                vec![],
                ended(&[f64::NAN, f64::INFINITY, -900.0]),
                COVERAGE_STEP,
                half_an_hour,
            ),
            (
                "three times the most at half an hour",
                vec![],
                ended(&[600.0]),
                COVERAGE_STEP,
                half_an_hour,
            ),
            (
                "three times the most a fraction past it",
                vec![],
                ended(&[600.4]),
                COVERAGE_STEP,
                deadline(seconds(1_801), Basis::Elsewhere { runs: 1 }),
            ),
            (
                "the most of every run elsewhere, not the last five's, a hang not counted",
                vec![],
                machine,
                COVERAGE_STEP,
                deadline(seconds(2_100), Basis::Elsewhere { runs: 6 }),
            ),
            (
                "the volume's model passed elsewhere",
                vec![],
                ended(&[137.0, 412.5, 754.0]),
                COVERAGE_STEP,
                deadline(seconds(2_262), Basis::Elsewhere { runs: 3 }),
            ),
            (
                "three times the most past the step",
                vec![],
                ended(&[6_000.0]),
                COVERAGE_STEP,
                deadline(COVERAGE_STEP, Basis::Step),
            ),
            (
                "three times the most past any time",
                vec![],
                ended(&[1e308]),
                COVERAGE_STEP,
                deadline(COVERAGE_STEP, Basis::Step),
            ),
            (
                "the volume's three times past a smaller step",
                vec![],
                ended(&[754.0]),
                seconds(2_000),
                deadline(seconds(2_000), Basis::Step),
            ),
            (
                "a step below half an hour",
                vec![],
                vec![],
                seconds(900),
                deadline(seconds(900), Basis::Step),
            ),
            (
                "a step of half an hour",
                vec![],
                vec![],
                seconds(1_800),
                half_an_hour,
            ),
            (
                "a step below the floor",
                vec![],
                ended(&[90.0]),
                seconds(60),
                deadline(STEP.floor, Basis::Floor),
            ),
            (
                "the tree's own run, the machine's none",
                ended(&[200.0]),
                vec![],
                COVERAGE_STEP,
                deadline(seconds(600), Basis::Measured { runs: 1 }),
            ),
            (
                "the tree's own run, the machine's longer",
                ended(&[200.0]),
                ended(&[5_000.0]),
                COVERAGE_STEP,
                deadline(seconds(600), Basis::Measured { runs: 1 }),
            ),
            (
                "the tree's own run, the machine's shorter",
                ended(&[200.0]),
                ended(&[1.0]),
                COVERAGE_STEP,
                deadline(seconds(600), Basis::Measured { runs: 1 }),
            ),
            (
                "the tree's own hang holds it down",
                own_hang,
                ended(&[5_000.0]),
                COVERAGE_STEP,
                deadline(seconds(1_800), Basis::Hung),
            ),
            (
                "the turn's own share runs, below the floor",
                ended(&[69.4, 46.0]),
                vec![hung(1_800.1)],
                COVERAGE_STEP,
                deadline(STEP.floor, Basis::Floor),
            ),
        ];
        for (row, own, elsewhere, step, expected) in rows {
            assert_eq!(of_program(&own, &elsewhere, step, STEP), expected, "{row}");
        }
    }

    // Requirement: measurement 0194's replay, a command that checks the
    // bounds again as runs are kept (roadmap). Technique: scenario -- a
    // stage's fast runs, then a slow failing and a slow passing one; a
    // stage measured once; rows that are no stage's run. Oracle: the rule
    // worked by hand, and the measurement's form of the result.
    #[test]
    fn a_history_replayed_names_the_runs_its_deadlines_would_have_ended() {
        let mut history: Vec<Row> = (0..5).map(|_| run(10.0, "ok", "lint")).collect();
        history.extend([
            run(500.0, "failed", "lint"),
            run(400.0, "ok", "lint"),
            run(1_800.0, "ok", "coverage"),
            run(20.0, "failed", "coverage"),
            run(9_000.0, "ok", "the release tier"),
            run(f64::NAN, "ok", "coverage"),
        ]);
        let replay = super::replay(&history);
        // A run that failed within its deadline is neither ended nor room.
        assert_eq!(replay.runs, 9);
        assert_eq!(
            replay.ended,
            [
                (history[5].clone(), seconds(300)),
                (history[6].clone(), seconds(300)),
            ]
        );
        assert_eq!(replay.passed_ended(), 1);
        assert_eq!(replay.room, [(Stage::Coverage, 4.0), (Stage::Lint, 30.0)]);
        assert_eq!(
            replay.to_string(),
            "9 stage runs replayed, 2 past their deadline, 1 of them passed\n\
             ended\tfeature\tlint\t500.0 s\t300 s\tfailed\n\
             ended\tfeature\tlint\t400.0 s\t300 s\tok\n\
             room\tcoverage\t4.00\n\
             room\tlint\t30.00\n"
        );
        assert_eq!(
            super::replay(&[]).to_string(),
            "0 stage runs replayed, 0 past their deadline, 0 of them passed\n"
        );
    }

    /// Verifies: REQ-CI-67. Technique: boundary. Oracle: specification.
    /// A run that took just below, exactly and just above the deadline its
    /// stage's runs before it drew: three times 100 s, the floor. Measurement
    /// 0194's rule: a run is ended only past its deadline; the room a passing
    /// run had is the deadline over its time, the least kept.
    #[test]
    fn a_run_of_exactly_its_deadline_is_not_ended_and_one_past_it_is() {
        for (took, ended, room) in [
            (299.9, false, 300.0 / 299.9),
            (300.0, false, 1.0),
            (300.1, true, 18.0),
        ] {
            let history = [run(100.0, "ok", "lint"), run(took, "ok", "lint")];
            let replay = super::replay(&history);
            assert_eq!(replay.runs, 2, "{took}");
            let past: &[(Row, Duration)] = if ended {
                &[(history[1].clone(), seconds(300))]
            } else {
                &[]
            };
            assert_eq!(replay.ended, past, "{took}");
            assert_eq!(replay.room, [(Stage::Lint, room)], "{took}");
        }
    }

    /// Verifies: REQ-CI-67. Technique: partition. Oracle: specification.
    /// A row's seconds: negative, infinite and no number, the invalid classes;
    /// none, the valid class's edge; its result: passed, failed. Measurement
    /// 0194's rule: a row whose seconds are no finite, non-negative number
    /// says nothing of a run and is passed over; the room is counted over
    /// passed runs of some time alone, a failed run's being no measure of the
    /// stage.
    #[test]
    fn a_replay_judges_only_runs_of_a_time_and_counts_room_only_where_they_passed() {
        let invalid = [
            run(-1.0, "ok", "lint"),
            run(f64::INFINITY, "ok", "lint"),
            run(f64::NAN, "ok", "lint"),
        ];
        let replay = super::replay(&invalid);
        assert_eq!(
            (replay.runs, replay.ended.as_slice(), replay.room.as_slice()),
            (0, [].as_slice(), [].as_slice())
        );
        // No time: judged, and given no room, which no time has.
        let replay = super::replay(&[run(0.0, "ok", "lint")]);
        assert_eq!(
            (replay.runs, replay.ended.as_slice(), replay.room.as_slice()),
            (1, [].as_slice(), [].as_slice())
        );
        // A failed run within its deadline: judged, its room not counted.
        let history = [run(100.0, "ok", "lint"), run(250.0, "failed", "lint")];
        let replay = super::replay(&history);
        assert_eq!(
            (replay.runs, replay.ended.as_slice(), replay.room.as_slice()),
            (2, [].as_slice(), [(Stage::Lint, 18.0)].as_slice())
        );
    }

    /// Text that takes `left` writes and refuses every one after them.
    struct Refusing {
        left: usize,
    }

    impl std::fmt::Write for Refusing {
        fn write_str(&mut self, _: &str) -> std::fmt::Result {
            self.left = self.left.checked_sub(1).ok_or(std::fmt::Error)?;
            Ok(())
        }
    }

    // Requirement: a replay said into text that refuses it says that it
    // failed, wherever the refusal comes, never a part as the whole.
    // Technique: fault injection at each write in turn. Oracle: the
    // formatter's error, then the whole text once nothing is refused.
    #[test]
    fn a_replay_said_into_text_that_refuses_it_fails() {
        use std::fmt::Write as _;
        let mut history: Vec<Row> = (0..5).map(|_| run(10.0, "ok", "lint")).collect();
        history.push(run(400.0, "ok", "lint"));
        let replay = super::replay(&history);
        let refused = (0..1_000)
            .take_while(|&left| write!(Refusing { left }, "{replay}").is_err())
            .count();
        // The heading's, the ended run's and the room's line each refused,
        // and the whole said once its writes are taken.
        assert!((4..1_000).contains(&refused), "{refused}");
        assert_eq!(replay.to_string().lines().count(), 3, "{replay}");
    }

    // Requirement: `cargo xtask __deadlines` answers as `deadlines_of` did:
    // a line a name, in order, an empty name included, each name the
    // bytes it was asked with and matched by them, as awk matched them.
    // Technique: partition (names that are UTF-8, two that are not and
    // differ, the last line's end there or not). Oracle: the shell
    // function's output form.
    #[test]
    fn the_answer_is_a_line_a_name_in_order() {
        let history = [run(200.0, "ok", "a b"), run(900.0, "high", "c")];
        let history: Vec<Fields<'_>> = history.iter().map(Row::fields).collect();
        let answered = |counted, names: &[u8]| said(&history, "feature", counted, names, STEP);
        assert_eq!(answered("ok hung", b"a b\nc\n"), b"600\ta b\n1800\tc\n");
        assert_eq!(answered("ok high", b"c"), b"2700\tc\n");
        assert_eq!(answered("ok", b"\n"), b"1800\t\n");
        assert_eq!(answered("ok", b"c\n\n"), b"1800\tc\n1800\t\n");
        assert_eq!(answered("ok", b""), b"");
        let bytes = b"1\tfeature\ta\t200.0\tok\tt\xff\t-\t-\t-\t-\n\
                      2\tfeature\ta\t400.0\tok\tt\xfe\t-\t-\t-\t-\n";
        let raw = fields(bytes);
        assert_eq!(
            said(&raw, "feature", "ok", b"t\xff\nt\xfe\n", STEP),
            b"600\tt\xff\n1200\tt\xfe\n"
        );
    }

    /// Verifies: REQ-CI-777. Technique: partition. Oracle: specification.
    #[test]
    fn a_test_that_picks_its_case_is_given_the_most_any_case_took() {
        // Which variant a day boots is not known before it starts: its
        // deadline is drawn from every case's runs, those of before
        // without a case among them, and no other test's -- whichever of
        // them took the most.
        let others = [
            run(900.0, "ok", "u[v2]"),
            run(900.0, "ok", "tt[v1]"),
            run(900.0, "ok", "t[]"),
            run(900.0, "ok", "t[v1]x"),
        ];
        for most in ["t", "t[v1]", "t[v2]"] {
            let mut history: Vec<Row> = ["t", "t[v1]", "t[v2]"]
                .into_iter()
                .map(|name| run(if name == most { 400.0 } else { 177.5 }, "ok", name))
                .collect();
            history.extend(others.iter().cloned());
            let history: Vec<Fields<'_>> = history.iter().map(Row::fields).collect();
            assert_eq!(
                said(&history, "feature", "ok", b"t\n", STEP),
                b"1200\tt\n",
                "{most}"
            );
        }
    }

    /// A history of up to forty runs of two names, as `keep_time` writes
    /// them: tenths of seconds, one of four results.
    fn histories() -> impl Strategy<Value = Vec<Row>> {
        prop::collection::vec(
            (
                0_u32..=40_000,
                prop::sample::select(vec!["ok", "hung", "failed", "high"]),
                prop::sample::select(vec!["t", "u"]),
            )
                .prop_map(|(tenths, result, name)| run(f64::from(tenths) / 10.0, result, name)),
            0..40,
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Requirement: 0144 point 4's floor and its bound of the never
        // measured. Technique: property. Oracle: never below the floor;
        // exactly the unmeasured bound where no run counts.
        #[test]
        fn never_below_the_floor_and_the_unmeasured_bound_without_runs(
            history in histories(),
        ) {
            let drawn = step(&history, "t");
            prop_assert!(drawn.within >= STEP.floor);
            let counted = history
                .iter()
                .any(|row| row.name == "t" && COUNTED.contains(&row.result.as_str()));
            if !counted {
                prop_assert_eq!(drawn.within, STEP.unmeasured);
            }
        }

        // Requirement: the rule's three times the most. Technique:
        // metamorphic (a run that took longer never shortens the deadline:
        // monotone in the history). Oracle: the invariant.
        #[test]
        fn a_slower_run_never_shortens_the_deadline(
            history in histories(),
            index in any::<prop::sample::Index>(),
            more in 0_u32..=10_000,
        ) {
            prop_assume!(!history.is_empty());
            let at = index.index(history.len());
            prop_assume!(history[at].result == "ok");
            let mut slower = history.clone();
            slower[at].seconds += f64::from(more) / 10.0;
            prop_assert!(step(&slower, "t").within >= step(&history, "t").within);
        }

        // Requirement: the hang ceiling. Technique: property. Oracle: a
        // deadline is never above the larger of the ceiling and three times
        // the most a run that did not hang took, unless the floor is.
        #[test]
        fn hung_runs_raise_it_no_further_than_the_ceiling(history in histories()) {
            let last: Vec<&Row> = history
                .iter()
                .filter(|row| row.name == "t" && COUNTED.contains(&row.result.as_str()))
                .collect();
            let last = &last[last.len().saturating_sub(5)..];
            let ended = last
                .iter()
                .filter(|row| passed(&row.result))
                .map(|row| row.seconds)
                .fold(0.0, f64::max);
            let cap = STEP.ceiling.as_secs_f64().max(3.0 * ended).max(STEP.floor.as_secs_f64());
            prop_assert!(step(&history, "t").within.as_secs_f64() <= cap);
        }

        /// Verifies: REQ-CI-66. Technique: property. Oracle: invariant.
        /// Runs none of which hung, below, at and past a third of the ceiling.
        /// Decision 0144 point 4 for them: measured from the last five, within a
        /// second below three times their most, or raised to the floor where that
        /// is less; never held down.
        #[test]
        fn runs_without_a_hang_are_measured_or_raised_to_the_floor(
            tenths in prop::collection::vec(0_u32..=12_000, 1..8),
        ) {
            let runs: Vec<Timed> = tenths
                .iter()
                .map(|tenths| Timed { seconds: f64::from(*tenths) / 10.0, hung: false })
                .collect();
            let last = &runs[runs.len().saturating_sub(5)..];
            let three = 3.0 * last.iter().map(|run| run.seconds).fold(0.0, f64::max);
            let drawn = drawn(&runs, STEP);
            let within = drawn.within.as_secs_f64();
            prop_assert!(
                drawn.basis == Basis::Measured { runs: last.len() } || drawn.basis == Basis::Floor,
                "{:?}",
                drawn
            );
            if drawn.basis == Basis::Floor {
                prop_assert_eq!(drawn.within, STEP.floor);
                prop_assert!(three < STEP.floor.as_secs_f64(), "{}", three);
            } else {
                prop_assert!(three - 1.0 < within && within <= three, "{} {}", three, within);
                prop_assert!(drawn.within >= STEP.floor);
            }
        }

        // Requirement: M0.465, "another tree's runs only ever lengthen it,
        // so none can make a hang of a healthy run", never past its
        // step's deadline but for the floor, and a program measured here
        // its own runs' alone. Technique: metamorphic (the machine's runs
        // grown by more, of any length, hung or not). Oracle: the
        // invariants.
        #[test]
        fn another_tree_s_runs_only_ever_lengthen_a_program_s_deadline(
            tenths in prop::collection::vec((0_u32..=200_000, any::<bool>()), 0..10),
            more in prop::collection::vec((0_u32..=200_000, any::<bool>()), 0..10),
            own in prop::collection::vec((0_u32..=12_000, any::<bool>()), 0..7),
            step in 0_u64..=20_000,
        ) {
            let timed = |runs: &[(u32, bool)]| -> Vec<Timed> {
                runs.iter()
                    .map(|(tenths, hung)| Timed { seconds: f64::from(*tenths) / 10.0, hung: *hung })
                    .collect()
            };
            let step = Duration::from_secs(step);
            let machine = timed(&tenths);
            let mut grown = machine.clone();
            grown.extend(timed(&more));
            let fewer = of_program(&[], &machine, step, STEP);
            let lengthened = of_program(&[], &grown, step, STEP);
            prop_assert!(lengthened.within >= fewer.within, "{:?} {:?}", fewer, lengthened);
            prop_assert!(fewer.within >= of_program(&[], &[], step, STEP).within);
            prop_assert!(lengthened.within <= step.max(STEP.floor), "{:?}", lengthened);
            let own = timed(&own);
            if !own.is_empty() {
                prop_assert_eq!(of_program(&own, &grown, step, STEP), drawn(&own, STEP));
            }
        }

        // Requirement: the rule is the history's alone. Technique:
        // metamorphic (runs of other names, other tiers and failed runs
        // added anywhere change nothing). Oracle: the invariant.
        #[test]
        fn runs_that_do_not_count_change_nothing(
            history in histories(),
            at in any::<prop::sample::Index>(),
            noise in 0_u32..=40_000,
        ) {
            let mut noisy = history.clone();
            let seconds = f64::from(noise) / 10.0;
            let place = at.index(noisy.len() + 1);
            noisy.insert(place, run(seconds, "failed", "t"));
            noisy.insert(place, run(seconds, "ok", "u"));
            noisy.insert(place, Row { tier: "release".to_owned(), ..run(seconds, "ok", "t") });
            prop_assert_eq!(step(&noisy, "t"), step(&history, "t"));
        }
    }
}
