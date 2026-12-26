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
//! from -- and [`deadline`] over a history of six fields
//! ([`crate::history`]): each job the driver starts, by its stage's
//! history and its stage's own bounds ([`of_job`]); and, through `cargo
//! xtask deadlines`, the shell script's test steps and acceptance tests,
//! whose `deadlines_of` asks the driver rather than keep a rule of its own.
//! A test program's is [`of_program`]: the rule over its tree's runs, and
//! where it has none there, half an hour, lengthened by its runs kept
//! elsewhere and held to its step's deadline. `ci/test-programs.py` asks it
//! of the driver for every program of the steps it runs, in one batch
//! (`cargo xtask deadlines --programs`, [`of_programs`]), and keeps no rule
//! of its own. The task `cargo xtask deadlines` itself is [`main`], beside
//! the rule it answers by.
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
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;

use crate::history::{Fields, Row};
use crate::model::Stage;

/// How many of its last runs a deadline is drawn from.
pub const WINDOW: usize = 5;

/// How many times the most of them a deadline is.
pub const FACTOR: f64 = 3.0;

/// The results of a job's or a step's runs the rule counts: a run whose
/// jobs passed -- kept as [`PASSED`], or as the judge's word on its time
/// ([`crate::judge`]: `high`, `moved`, or `slow`, which failed the run on
/// its time alone, its jobs having run to their end) -- and one that hung,
/// which took its deadline at least. A run that failed is measured by
/// nothing: it may have failed at once.
pub const COUNTED: [&str; 5] = [
    crate::judge::PASSING[0],
    crate::judge::PASSING[1],
    crate::judge::PASSING[2],
    crate::judge::SLOW,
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
        /// How many such runs the machine kept: one at the least.
        runs: usize,
    },
    /// No run of it counts here, and its step's deadline, the most a
    /// program of the step is given, held it down ([`of_program`]).
    Step,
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

/// Why the programs asked of [`of_programs`] were not answered.
#[derive(Debug, thiserror::Error)]
#[error(
    "line {line} of the programs asked is not a step's deadline in whole seconds, a tab and a \
     program's key"
)]
pub struct Unasked {
    /// The line, from one.
    pub line: usize,
}

/// What `cargo xtask deadlines --programs` answers `ci/test-programs.py`
/// (decision 0144, point 4): for each line of `asked` -- its step's
/// deadline in whole seconds, a tab, a program's key -- a line of its
/// deadline in whole seconds, what it was drawn from ([`Basis`]) and the
/// key, tab-separated, in the order asked, by [`of_program`] between
/// `bounds`. A program's own runs are those of `tree`, the tree's history
/// on this machine (`target/test-times/<machine>/programs.tsv`), kept
/// under `tier`, passed or hung; its runs elsewhere, those that passed in
/// every history of `kept` and in `tree` under any other tier -- the
/// machine's, every tree's, and the tree's of other machines -- each run
/// counted once, though a run is kept in its tree's history and its
/// machine's alike, and two runs alike in every field counted twice.
///
/// # Errors
///
/// A line asked that is no deadline and key.
pub fn of_programs(
    tree: &[u8],
    kept: &[Vec<u8>],
    tier: &str,
    bounds: Bounds,
    asked: &[u8],
) -> Result<Vec<u8>, Unasked> {
    let tree = crate::history::program_runs(tree);
    // A line kept n times in one history is n runs; kept in two, the same
    // runs: each line counts as often as the one history that holds it
    // most often does.
    let mut most = std::collections::HashMap::new();
    let mut elsewhere: Vec<crate::history::ProgramRun<'_>> = Vec::new();
    for runs in kept
        .iter()
        .map(|history| crate::history::program_runs(history))
        .chain(std::iter::once(tree.clone()))
    {
        let mut here = std::collections::HashMap::new();
        for run in runs
            .into_iter()
            .filter(|run| run.result == PASSED.as_bytes())
        {
            let count = here.entry(run.line).or_insert(0_usize);
            *count += 1;
            let counted = most.entry(run.line).or_insert(0_usize);
            if *count > *counted {
                *counted = *count;
                elsewhere.push(run);
            }
        }
    }
    let mut answer = Vec::new();
    for (index, line) in asked.split_inclusive(|byte| *byte == b'\n').enumerate() {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let (step, key) = line
            .iter()
            .position(|byte| *byte == b'\t')
            .and_then(|tab| {
                let step = std::str::from_utf8(&line[..tab])
                    .ok()?
                    .parse::<u64>()
                    .ok()?;
                Some((step, &line[tab + 1..]))
            })
            .ok_or(Unasked { line: index + 1 })?;
        let timed = |run: &crate::history::ProgramRun<'_>| Timed {
            seconds: run.seconds,
            hung: run.result == HUNG.as_bytes(),
        };
        let own: Vec<Timed> = tree
            .iter()
            .filter(|run| {
                run.program == key
                    && run.tier == tier.as_bytes()
                    && (run.result == PASSED.as_bytes() || run.result == HUNG.as_bytes())
                    && run.seconds.is_finite()
                    && run.seconds >= 0.0
            })
            .map(timed)
            .collect();
        let others: Vec<Timed> = elsewhere
            .iter()
            .filter(|run| run.program == key)
            .map(timed)
            .collect();
        let deadline = of_program(&own, &others, Duration::from_secs(step), bounds);
        answer.extend_from_slice(
            format!("{}\t{}\t", deadline.within.as_secs(), deadline.basis).as_bytes(),
        );
        answer.extend_from_slice(key);
        answer.push(b'\n');
    }
    Ok(answer)
}

/// The flakes stage's rounds where none are asked, as `ci/legacy.sh`
/// runs them (measurement 0154); a test holds the two the same.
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
    /// Whether `ATOMOS_MUTATION_SCOPE` asks for the mutants of every file,
    /// not the core's or a change's.
    pub every_file: bool,
}

impl Default for Work {
    fn default() -> Self {
        Self {
            campaign: Duration::ZERO,
            rounds: 1,
            every_file: false,
        }
    }
}

impl Work {
    /// The work the variables `variable` gives the value of ask for. A
    /// value that is no whole number asks nothing more: the stage then
    /// refuses it, or runs its default, whose runs the history holds.
    #[must_use]
    pub fn asked(variable: impl Fn(&str) -> Option<String>) -> Self {
        let number =
            |name| variable(name).and_then(|value: String| value.trim().parse::<u64>().ok());
        let rounds = number("ATOMOS_FLAKES_ROUNDS").map_or(1, |rounds| {
            u32::try_from(rounds.div_ceil(u64::from(FLAKES_ROUNDS)))
                .unwrap_or(u32::MAX)
                .max(1)
        });
        Self {
            campaign: number("ATOMOS_FUZZ_SECONDS").map_or(Duration::ZERO, Duration::from_secs),
            rounds,
            every_file: variable("ATOMOS_MUTATION_SCOPE").as_deref() == Some("all"),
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
        Stage::Contract | Stage::Clippy | Stage::Docbuild | Stage::Replay => {
            Bounds::new(minutes(30), hours(1))
        }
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
        // Forty-two rounds of the changed tests under varied conditions,
        // a night's eight hours where never measured; as many times that
        // as the rounds asked are.
        Stage::Flakes => Bounds::new(
            hours(1).saturating_mul(work.rounds),
            hours(8).saturating_mul(work.rounds),
        ),
        // The mutants of the core: 4 576 in 1 h 51 at four at a time
        // (measurement 0062), a night where never measured. Every file's,
        // 2 079 files to the core's 87: about two days at that pace -- the
        // router VM's loop took 80 h 33 for them at two at a time -- so
        // twice that at the least, as every floor, and a week where never
        // measured: the history of the core's rounds never ends one.
        Stage::Mutation if work.every_file => Bounds::new(hours(4 * 24), hours(7 * 24)),
        Stage::Mutation => Bounds::new(hours(1), hours(8)),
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
        // Two versions built as a release builds them, each project seeded
        // for each, and every scenario's rounds in turn: measurement
        // 0191's medians give some six hours for the scenarios and seeds
        // on a quiet machine, a slower scenario measured again, and wall
        // times three times as long under the other lanes' load. Never
        // measured as a stage: twice that at the floor, a day at most.
        Stage::Bench => Bounds::new(hours(12), hours(24)),
        // Every target built, then fuzzed side by side for the campaign:
        // 555 s at most with two minutes' campaign.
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
/// seconds are no time is passed over. What `cargo xtask deadlines
/// --replay` says, and what the bounds are checked against again as more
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
        let within = of_job(stage, &row.tier, &history[..index], &Work::default()).within;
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

/// What `cargo xtask deadlines` answers: a line for each name of `names`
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
    let counted: Vec<&str> = counted.split_whitespace().collect();
    // A line each, the last one's end optional, as awk read its input.
    let names = match names {
        [] => None,
        [listed @ .., b'\n'] | listed => Some(listed),
    };
    let mut said = Vec::new();
    for name in names
        .into_iter()
        .flat_map(|names| names.split(|byte| *byte == b'\n'))
    {
        let within = drawn(&runs(history.iter().copied(), tier, &counted, name), bounds).within;
        said.extend_from_slice(within.as_secs().to_string().as_bytes());
        said.push(b'\t');
        said.extend_from_slice(name);
        said.push(b'\n');
    }
    said
}

/// `cargo xtask deadlines <history> <tier> <floor> <unmeasured> <counted>`:
/// the deadline of each name on standard input, a line each -- its whole
/// seconds, a tab, the name -- by the CI's one rule over its runs in the
/// history kept under the tier whose result is one of the words of
/// `counted`, `floor` seconds at the least and `unmeasured` where none
/// counts, which is the ceiling of a run that hung too. The shell script's
/// test steps and acceptance tests are held to it, rather than to a rule
/// of the script's own.
pub fn main(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    if let Some((first, histories)) = arguments.split_first()
        && first == "--replay"
    {
        return replayed(&output, histories);
    }
    if let Some((first, rest)) = arguments.split_first()
        && first == "--programs"
    {
        return programs(&output, rest);
    }
    let [path, tier, floor, unmeasured, counted] = arguments else {
        crate::task::usage_error(
            "deadlines takes a history, a tier, a floor, a bound and the results counted: \
             deadlines <history> <tier> <floor> <unmeasured> <counted>",
        );
        return ExitCode::from(crate::task::USAGE);
    };
    let (Ok(floor), Ok(unmeasured)) = (floor.parse::<u64>(), unmeasured.parse::<u64>()) else {
        crate::task::usage_error("deadlines takes its floor and its bound in whole seconds");
        return ExitCode::from(crate::task::USAGE);
    };
    let history = match crate::history::read(Path::new(path)) {
        Ok(history) => history,
        Err(error) => return crate::task::failed(&output, &atomos_error::said(&error)),
    };
    // Read, matched and answered as the script's awk did, by their bytes,
    // whatever they are: a name is answered as it was asked, never refused.
    let mut names = Vec::new();
    if let Err(error) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut names) {
        return crate::task::failed(
            &output,
            &format!(
                "the names could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    atomos_output::answer_bytes(&said(
        &crate::history::fields(&history),
        tier,
        counted,
        &names,
        Bounds::new(Duration::from_secs(floor), Duration::from_secs(unmeasured)),
    ));
    ExitCode::SUCCESS
}

/// `cargo xtask deadlines --programs <tier> <floor> <ceiling> <tree's>
/// [<history>...]`: the deadline of each test program `ci/test-programs.py`
/// asks on standard input, a line each -- its step's deadline in whole
/// seconds, a tab, its key -- by its runs in the tree's history and in every
/// history named after it ([`of_programs`]), `floor` seconds at
/// the least and `ceiling` where it was never measured, which is the
/// ceiling of a run that hung too. A history that cannot be read is said
/// and counts as none, as one not there yet: the runner's run goes on
/// without it, as it goes on where its times cannot be kept.
fn programs(output: &Output, arguments: &[String]) -> ExitCode {
    let [tier, floor, ceiling, histories @ ..] = arguments else {
        crate::task::usage_error(
            "deadlines --programs takes a tier, a floor, a bound and the histories, the tree's \
             first: deadlines --programs <tier> <floor> <ceiling> <tree's> [<history>...]",
        );
        return ExitCode::from(crate::task::USAGE);
    };
    let (Ok(floor), Ok(ceiling), false) = (
        floor.parse::<u64>(),
        ceiling.parse::<u64>(),
        histories.is_empty(),
    ) else {
        crate::task::usage_error(
            "deadlines --programs takes its floor and its bound in whole seconds, then the \
             tree's history at least",
        );
        return ExitCode::from(crate::task::USAGE);
    };
    let mut read: Vec<Vec<u8>> = histories
        .iter()
        .map(|path| {
            crate::history::read(Path::new(path)).unwrap_or_else(|error| {
                output.note(&format!(
                    "{}; it counts as none",
                    atomos_error::said(&error)
                ));
                Vec::new()
            })
        })
        .collect();
    let tree = read.remove(0);
    let mut asked = Vec::new();
    if let Err(error) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut asked) {
        return crate::task::failed(
            output,
            &format!(
                "the programs asked could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    let bounds = Bounds::new(Duration::from_secs(floor), Duration::from_secs(ceiling));
    match of_programs(&tree, &read, tier, bounds, &asked) {
        Ok(answer) => {
            atomos_output::answer_bytes(&answer);
            ExitCode::SUCCESS
        }
        Err(error) => crate::task::failed(output, &error.to_string()),
    }
}

/// `cargo xtask deadlines --replay <history>...`: each machine's stage
/// history replayed against the deadlines the driver holds its jobs to
/// ([`replay`], measurement 0194), what each would have ended
/// and the least room each stage's passing runs had said: 0 where no run
/// that passed would have been ended, 1 where one would, or where a
/// history could not be read.
fn replayed(output: &Output, histories: &[String]) -> ExitCode {
    if histories.is_empty() {
        crate::task::usage_error(
            "deadlines --replay takes the stage histories to replay: \
             deadlines --replay <history>...",
        );
        return ExitCode::from(crate::task::USAGE);
    }
    let mut passed_ended = 0;
    for path in histories {
        let history = match crate::history::read_file(Path::new(path)) {
            Ok(history) => history,
            Err(error) => return crate::task::failed(output, &atomos_error::said(&error)),
        };
        let replay = replay(&history);
        passed_ended += replay.passed_ended();
        atomos_output::answer(&format!("{path}\n{replay}"));
    }
    if passed_ended == 0 {
        return ExitCode::SUCCESS;
    }
    crate::task::failed(
        output,
        &format!(
            "the deadlines would have ended {passed_ended} run(s) that passed: \
             raise their stages' bounds (atomos_ci::deadline::bounds_of, measurement 0194)"
        ),
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{
        Basis, Bounds, COUNTED, Deadline, FLAKES_ROUNDS, STEP, Timed, Work, bounds_of, deadline,
        drawn, of_job, of_program, of_programs, passed, said,
    };
    use crate::history::{Fields, Row, fields};
    use crate::model::Stage;

    /// A run of `name` in the feature tier that took `seconds` and came
    /// out `result`.
    fn run(seconds: f64, result: &str, name: &str) -> Row {
        Row {
            when: "1797800000".to_owned(),
            tier: "feature".to_owned(),
            commit: "6fa85eb5".to_owned(),
            seconds,
            result: result.to_owned(),
            name: name.to_owned(),
            processor: None,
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
        for word in ["ok", "high", "moved", "slow"] {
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

    // Requirement: decision 0051, "work that grows with what it is asked
    // to do says by how much": a campaign, rounds or a scope asked raise
    // the bounds of their stage alone. Technique: partition (each variable
    // unset, a number, no number; each stage). Oracle: the decision's
    // text, and each variable's documented form.
    #[test]
    fn the_work_asked_raises_its_own_stage_s_bounds() {
        let asked = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, String)> = pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect();
            Work::asked(|name| {
                pairs
                    .iter()
                    .find(|(asked, _)| asked == name)
                    .map(|(_, value)| value.clone())
            })
        };
        assert_eq!(asked(&[]), Work::default());
        let more = asked(&[
            ("ATOMOS_FUZZ_SECONDS", " 3600\n"),
            ("ATOMOS_FLAKES_ROUNDS", "100"),
            ("ATOMOS_MUTATION_SCOPE", "all"),
        ]);
        assert_eq!(
            more,
            Work {
                campaign: Duration::from_hours(1),
                rounds: 3,
                every_file: true,
            }
        );
        for (name, value) in [
            ("ATOMOS_FUZZ_SECONDS", "an hour"),
            ("ATOMOS_FUZZ_SECONDS", "-5"),
            ("ATOMOS_FLAKES_ROUNDS", "1.5"),
            ("ATOMOS_FLAKES_ROUNDS", "0"),
            ("ATOMOS_FLAKES_ROUNDS", "42"),
            ("ATOMOS_MUTATION_SCOPE", "core"),
        ] {
            assert_eq!(asked(&[(name, value)]), Work::default(), "{name}={value}");
        }
        assert_eq!(asked(&[("ATOMOS_FLAKES_ROUNDS", "43")]).rounds, 2);
        assert_eq!(
            asked(&[("ATOMOS_FLAKES_ROUNDS", "18446744073709551615")]).rounds,
            u32::MAX
        );
        let plain = Work::default();
        let hour = Duration::from_hours(1);
        let day = Duration::from_hours(24);
        // Every bound of the stage asked for more is raised, its floor
        // too: a floor left at the default's lets the default's history
        // end the larger run.
        for (stage, floor, unmeasured) in [
            (Stage::Fuzz, Duration::from_mins(30) + hour, hour * 2),
            (Stage::Flakes, hour * 3, hour * 8 * 3),
            (Stage::Mutation, day * 4, day * 7),
        ] {
            assert_eq!(
                bounds_of(stage, &more),
                Bounds::new(floor, unmeasured),
                "{stage}"
            );
        }
        for stage in Stage::ALL {
            if ![Stage::Fuzz, Stage::Flakes, Stage::Mutation].contains(&stage) {
                assert_eq!(bounds_of(stage, &more), bounds_of(stage, &plain), "{stage}");
            }
        }
        // Work past what a duration holds saturates, never overflows.
        let most = Work {
            campaign: Duration::MAX,
            rounds: u32::MAX,
            every_file: true,
        };
        assert!(bounds_of(Stage::Flakes, &most).unmeasured >= Duration::from_hours(8));
        assert_eq!(bounds_of(Stage::Fuzz, &most).unmeasured, Duration::MAX);
    }

    // Requirement: decision 0051, the history of the default never ends a
    // larger run asked for. Technique: scenario from the review of the
    // block: five rounds of the core's mutants as measurement 0062 timed
    // them, then the mutants of every file asked, which take about two
    // days. Oracle: that estimate, twice over (measurement 0194's floor).
    #[test]
    fn the_core_s_rounds_never_end_a_round_of_every_file() {
        let core: Vec<Row> = (0..5).map(|_| run(6_660.0, "ok", "mutation")).collect();
        let every_file = Work {
            every_file: true,
            ..Work::default()
        };
        assert_eq!(
            of_job(Stage::Mutation, "feature", &core, &Work::default()).within,
            seconds(19_980)
        );
        assert_eq!(
            of_job(Stage::Mutation, "feature", &core, &every_file),
            Deadline {
                within: Duration::from_hours(24) * 4,
                basis: Basis::Floor,
            }
        );
    }

    // Requirement: the flakes stage's bounds are sized for the rounds
    // `ci/legacy.sh` runs where none are asked, and grow by how many times
    // those a person asks. Technique: consistency check of the two
    // declarations. Oracle: the script's own assignment, read from it.
    #[test]
    fn the_default_rounds_are_the_script_s() {
        let script =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh"))
                .expect("the script read");
        let assigned = format!("FLAKES_ROUNDS=\"${{ATOMOS_FLAKES_ROUNDS:-{FLAKES_ROUNDS}}}\"");
        assert!(
            script.lines().any(|line| line == assigned),
            "ci/legacy.sh runs other rounds than {FLAKES_ROUNDS} where none are asked"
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

    // Requirement: 0144 point 4 as amended 2026-12-26 (roadmap M0.465), "a
    // program the tree never ran in the tier is ended at half an hour".
    // Technique: scenario (the hang that held atomos-build12 68 minutes)
    // and partition (no run anywhere; the machine's runs shorter than a
    // third of it; the machine's only runs hung). Oracle: the row's text.
    #[test]
    fn a_program_never_measured_in_its_tree_is_given_half_an_hour() {
        let unmeasured = Deadline {
            within: Duration::from_mins(30),
            basis: Basis::Unmeasured,
        };
        assert_eq!(of_program(&[], &[], COVERAGE_STEP, STEP), unmeasured);
        assert_eq!(
            of_program(&[], &ended(&BUILD12), COVERAGE_STEP, STEP),
            unmeasured
        );
        let hung = [Timed {
            seconds: 14_918.0,
            hung: true,
        }];
        assert_eq!(of_program(&[], &hung, COVERAGE_STEP, STEP), unmeasured);
        // Seconds that are no time say nothing of how long it takes.
        let no_time = ended(&[f64::NAN, f64::INFINITY, -900.0]);
        assert_eq!(of_program(&[], &no_time, COVERAGE_STEP, STEP), unmeasured);
    }

    // Requirement: 0144 point 4, "its deadline is the tree's alone": a
    // program measured here is held to its own runs, which the machine's,
    // longer or shorter, never move. Technique: partition over the
    // machine's runs. Oracle: the rule's text, worked by hand.
    #[test]
    fn a_program_measured_in_its_tree_is_held_to_its_own_runs() {
        let own = ended(&[200.0]);
        let measured = Deadline {
            within: seconds(600),
            basis: Basis::Measured { runs: 1 },
        };
        for machine in [vec![], ended(&[5_000.0]), ended(&[1.0])] {
            assert_eq!(of_program(&own, &machine, COVERAGE_STEP, STEP), measured);
        }
        // Its own hang holds it down, as the rule does.
        let hung = [
            Timed {
                seconds: 100.0,
                hung: false,
            },
            Timed {
                seconds: 1_800.0,
                hung: true,
            },
        ];
        assert_eq!(
            of_program(&hung, &ended(&[5_000.0]), COVERAGE_STEP, STEP),
            Deadline {
                within: seconds(1_800),
                basis: Basis::Hung,
            }
        );
    }

    // Requirement: M0.465, "or at three times the most the machine's runs
    // of it took where that is more". Technique: boundary (three times the
    // most at, a second past and well past half an hour) and the most of
    // every run, not the last five's. Oracle: the row's text.
    #[test]
    fn the_machine_s_longer_runs_lengthen_a_program_s_half_hour() {
        let half_an_hour = Deadline {
            within: Duration::from_mins(30),
            basis: Basis::Unmeasured,
        };
        assert_eq!(
            of_program(&[], &ended(&[600.0]), COVERAGE_STEP, STEP),
            half_an_hour
        );
        assert_eq!(
            of_program(&[], &ended(&[600.4]), COVERAGE_STEP, STEP),
            Deadline {
                within: seconds(1_801),
                basis: Basis::Elsewhere { runs: 1 },
            }
        );
        let mut machine = ended(&[700.0]);
        machine.extend(ended(&[10.0; 5]));
        machine.push(Timed {
            seconds: 9_000.0,
            hung: true,
        });
        assert_eq!(
            of_program(&[], &machine, COVERAGE_STEP, STEP),
            Deadline {
                within: seconds(2_100),
                basis: Basis::Elsewhere { runs: 6 },
            }
        );
    }

    // Requirement: decision 0144 point 4 as amended 2026-12-26 (decision 3
    // of the coordinator's ruling on the review): the runner asks the
    // driver for every program's deadline in one batch, and a program's
    // runs kept anywhere the runner reaches -- another tier of its tree,
    // the machine's history, the tree's history of another machine -- are
    // its basis on a machine whose own history is empty. Technique:
    // scenario (an empty machine history; a run kept twice; the tree's own
    // runs in the tier; failed, hung and malformed lines; the order asked).
    // Oracle: the rule worked by hand.
    #[test]
    fn the_runner_s_programs_are_answered_in_one_batch_from_every_history_kept() {
        let tree = b"1\tfeature\tc1\t200.0\tok\t1.00\tmeasured\n\
            2\trelease\tc2\t700.0\tok\t1.00\tlong\n\
            3\tfeature\tc3\t9000.0\tfailed\t1.00\tlong\n\
            4\tfeature\tc4\t1800.0\thung\t1.00\tcut\n\
            5\tfeature\tc5\tno time\tok\t1.00\tcut\n\
            8\trelease\tc8\t800.0\tok\t1.00\ttiered\n";
        // The tree's own run kept in the machine's history too, counted
        // once, and two runs of another machine the tree keeps, alike in
        // every field, counted twice; a run the tree alone kept, in
        // another tier, lengthens too.
        let machine = b"2\trelease\tc2\t700.0\tok\t1.00\tlong\n".to_vec();
        let other = b"6\tcommit\tc6\t650.0\tok\t1.00\tlong\n\
            6\tcommit\tc6\t650.0\tok\t1.00\tlong\n\
            7\tcommit\tc7\t9000.0\thung\t1.00\tnever\n"
            .to_vec();
        let answered = of_programs(
            tree,
            &[Vec::new(), machine, other],
            "feature",
            STEP,
            b"14918\tmeasured\n14918\tlong\n900\tlong\n14918\tcut\n14918\tnever\n60\tnever\n14918\ttiered",
        )
        .expect("answered");
        assert_eq!(
            String::from_utf8(answered).expect("text"),
            "600\tthree times what its one run here took\tmeasured\n\
             2100\tnever measured here; three times the most its 3 runs kept elsewhere took\tlong\n\
             900\tnever measured here; its step's deadline, the most it is given\tlong\n\
             1800\theld down, as runs of it here hung\tcut\n\
             1800\tnever measured here\tnever\n\
             300\tthe least it is given\tnever\n\
             2400\tnever measured here; three times what its one run kept elsewhere took\ttiered\n"
        );
        assert_eq!(
            of_programs(tree, &[], "feature", STEP, b"").expect("answered"),
            b""
        );
    }

    // Requirement: a line asked that is no deadline and key is refused by
    // its number, never answered by a guess. Technique: partition (no tab,
    // seconds that are no whole number, no UTF-8, an empty line). Oracle:
    // the task's form.
    #[test]
    fn a_program_asked_otherwise_is_refused_by_its_line() {
        for (asked, line) in [
            (&b"60\tkey\nkey\n"[..], 2),
            (b"sixty\tkey\n", 1),
            (b"6.5\tkey\n", 1),
            (b"\xff\tkey\n", 1),
            (b"60\tkey\n\n", 2),
        ] {
            let refused = of_programs(b"", &[], "feature", STEP, asked).expect_err("refused");
            assert_eq!(refused.line, line, "{asked:?}");
            assert_eq!(
                refused.to_string(),
                format!(
                    "line {line} of the programs asked is not a step's deadline in whole \
                     seconds, a tab and a program's key"
                )
            );
        }
    }

    // Requirement: M0.465, "never past its step's deadline", and the
    // floor. Technique: boundary (the machine's three times past the step;
    // a step below half an hour, at it, and below the floor). Oracle: the
    // row's text and 0144 point 4's floor.
    #[test]
    fn a_program_never_measured_here_is_given_no_more_than_its_step() {
        // Three times the most past any time, too.
        for most in [6_000.0, 1e308] {
            assert_eq!(
                of_program(&[], &ended(&[most]), COVERAGE_STEP, STEP),
                Deadline {
                    within: COVERAGE_STEP,
                    basis: Basis::Step,
                },
                "{most}"
            );
        }
        assert_eq!(
            of_program(&[], &[], seconds(900), STEP),
            Deadline {
                within: seconds(900),
                basis: Basis::Step,
            }
        );
        assert_eq!(
            of_program(&[], &[], seconds(1_800), STEP),
            Deadline {
                within: seconds(1_800),
                basis: Basis::Unmeasured,
            }
        );
        assert_eq!(
            of_program(&[], &ended(&[90.0]), seconds(60), STEP),
            Deadline {
                within: STEP.floor,
                basis: Basis::Floor,
            }
        );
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

    // Requirement: `cargo xtask deadlines` answers as `deadlines_of` did:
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
        let bytes = b"1\tfeature\ta\t200.0\tok\tt\xff\n2\tfeature\ta\t400.0\tok\tt\xfe\n";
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
