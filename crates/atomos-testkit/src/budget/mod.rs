// SPDX-License-Identifier: Apache-2.0

//! A performance budget (CONTRIBUTING §5d rule 45): its trial in a
//! `harness = false` target ([`trial`]), and the one judgement of an
//! absolute budget ([`Absolute`]).
//!
//! A budget is judged in every build but the one measured for coverage, and
//! listed as ignored there -- what `#[cfg_attr(coverage, ignore = "a
//! performance budget: judged in a build not measured for coverage")]` does
//! for a test of libtest's own harness (§5d rule 33). In the build measured
//! for coverage every counter the code passes is processor time of its own:
//! what a budget counts there is the measurement's work beside the code's,
//! and the libraries of C it does not instrument weigh less beside it, so
//! that a share of two processes' times is no longer the shipped programs'
//! share (measurement 0195, its appendix of 2026-12-24). The code's lines
//! are covered by the tests of its behaviour.
//!
//! An absolute budget -- the code's cost held to a number of nanoseconds of
//! processor time, not a share of a reference beside it -- grows with what
//! runs beside it on a shared machine, by a fifth to nearly a half
//! (atomos-picture-loader's first frame, flakemends, 2026-12-25), and no
//! count of the kernel's says by how much. So it is judged on the runs that
//! had their core to themselves ([`held`]), by the statistic its source
//! names ([`Statistic`]). Even runs alone are slowed by other cores' work
//! through the cache and memory all share, as slower code would be -- nine
//! of them over the first frame's limit in 2 of 300 tests at a heavy load
//! (measurement 0427) -- and load only adds time: so on a shared machine a
//! figure within the limit passes and one over it is not judged there --
//! said, with its count and the figure -- and the budget fails only on the
//! machine reserved for the budgets, over its limit or with too few runs
//! alone: the `budgets` stage of stage 3, which owns its machine and says
//! so to the tests it runs by [`RESERVED_MACHINE`]. Every absolute
//! budget is judged this way, through [`Absolute`], and is a row of
//! `ci/budgets.tsv` whose instrument is [`Absolute::judged_where`] and
//! whose scope is its test, `test:<crate>/<target>/<test>`, which that
//! stage runs.
//!
//! Its runs are a fixed set judged once by their point: its verdict says
//! whether the median's or the percentile's confidence sequence over them
//! decided that point, or that it is "undecided, judged by its point" --
//! as the least always is, which no quantile's sequence decides (§5d rule
//! 45, decision 0343 as amended 2026-12-28).

pub mod held;

use std::fmt;
use std::time::Duration;

use atomos_statistics::{BudgetSequence, DECIDED, JUDGED_BY_ITS_POINT, Level, Sample};
use atomos_test_harness::{Failed, Trial};

use self::held::{Count, Counts, Held, Measure};

/// The variable by which the step that owns its machine -- the `budgets`
/// stage, nothing else at work beside it -- tells the tests it runs that
/// the machine is reserved for them: `1`.
pub const RESERVED_MACHINE: &str = "ATOMOS_RESERVED_MACHINE";

/// The trial of the performance budget `name`, which `check` judges: run
/// in every build but the one measured for coverage, and ignored there.
pub fn trial(name: &str, check: impl FnOnce() -> Result<(), Failed> + Send + 'static) -> Trial {
    Trial::test(name, check).with_ignored_flag(cfg!(coverage))
}

/// Whether this test runs on a machine reserved for the budgets, as
/// [`RESERVED_MACHINE`] says.
///
/// # Panics
///
/// Where the variable says anything but `1`: a word the step did not
/// write, which must not pass for a shared machine.
#[must_use]
pub fn reserved_machine() -> bool {
    reserved(std::env::var_os(RESERVED_MACHINE).as_deref())
        .expect("ATOMOS_RESERVED_MACHINE says 1, or nothing")
}

/// Whether `said`, the value of [`RESERVED_MACHINE`], says the machine is
/// reserved; the value where it is no word of the step's.
fn reserved(said: Option<&std::ffi::OsStr>) -> Result<bool, std::ffi::OsString> {
    match said {
        None => Ok(false),
        Some(word) if word == "1" => Ok(true),
        Some(other) => Err(other.to_owned()),
    }
}

/// The statistic of the runs an absolute budget holds to its limit, as the
/// budget's source names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Statistic {
    /// The least of the runs: the work's own cost, which whatever else the
    /// machine does only adds to.
    Least,
    /// The given percentile, a requirement's tail, by the one definition
    /// of a quantile (`atomos_statistics::Sample::quantile`, Hyndman and
    /// Fan's eighth), to the nearest nanosecond. A share of 1 to 99.
    Percentile(usize),
}

impl Statistic {
    /// The statistic of `values`: none where there are none, or where it
    /// is a percentile outside 1 to 99.
    #[must_use]
    pub fn of(self, values: &[u64]) -> Option<u64> {
        let sample = Sample::of_integers(&integers(values)).ok()?;
        let value = match self {
            Self::Least => sample.least_rounded(),
            Self::Percentile(_) => sample.quantile_rounded(self.level()?),
        };
        u64::try_from(value).ok()
    }

    /// Whether the confidence sequence of `values` at this statistic
    /// decided its point against `limit`, at 99 %
    /// ([`BudgetSequence::of_integer_set`]): never for the least, which no
    /// quantile's sequence decides.
    #[must_use]
    pub fn decides(self, values: &[u64], limit: u64) -> bool {
        self.level().is_some_and(|level| {
            let limit = i64::try_from(limit).unwrap_or(i64::MAX);
            BudgetSequence::of_integer_set(level, limit, &integers(values)).decides_its_point()
        })
    }

    /// The quantile's level: a percentile's of 1 to 99; none of the least
    /// or of any other share.
    fn level(self) -> Option<Level> {
        match self {
            Self::Least => None,
            Self::Percentile(share) => {
                let share = u8::try_from(share)
                    .ok()
                    .filter(|share| (1..=99).contains(share))?;
                Level::new(f64::from(share) / 100.0).ok()
            }
        }
    }
}

/// `values` as whole numbers of `i64`, one past its range at its end.
fn integers(values: &[u64]) -> Vec<i64> {
    values
        .iter()
        .map(|value| i64::try_from(*value).unwrap_or(i64::MAX))
        .collect()
}

/// What a verdict says of how its point was judged: [`DECIDED`] or
/// [`JUDGED_BY_ITS_POINT`].
const fn how(decided: bool) -> &'static str {
    if decided {
        DECIDED
    } else {
        JUDGED_BY_ITS_POINT
    }
}

impl fmt::Display for Statistic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Least => formatter.write_str("the least"),
            Self::Percentile(share) => write!(formatter, "the {share}th percentile"),
        }
    }
}

/// An absolute budget: a cost in nanoseconds of processor time, held by
/// its statistic of the runs alone on their core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Absolute {
    /// The test that judges it, as its program lists it -- the name each
    /// run apart is run again by ([`held::runs`]), and the last part of
    /// its row's scope in `ci/budgets.tsv`.
    pub test: &'static str,
    /// What is measured, as its failure names it: `the first frame`.
    pub what: &'static str,
    /// The limit.
    pub limit: Duration,
    /// The statistic held to it.
    pub statistic: Statistic,
    /// The runs it takes.
    pub count: Count,
}

atomos_error::error! {
    /// Why an absolute budget fails.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Broken {
        /// The statistic of enough runs alone is over the limit.
        #[error(
            "{what} took {value} ns of processor time at {statistic} of {alone} runs alone on their \
             core, over the budget of {limit} ns, {how}; the runs: {runs}",
            how = how(*decided)
        )]
        Over {
            /// What was measured.
            what: &'static str,
            /// The statistic.
            value: u64,
            /// Which statistic.
            statistic: Statistic,
            /// The runs alone.
            alone: usize,
            /// The limit, in nanoseconds.
            limit: u64,
            /// Whether the statistic's confidence sequence decided it
            /// ([`Statistic::decides`]).
            decided: bool,
            /// The runs, said one by one.
            runs: String,
        },
        /// Too few runs alone on a machine reserved for the budgets.
        #[error(
            "absolute budget not judged on a machine reserved for it: {alone} of {of} runs had their \
             core to themselves, fewer than {fewest}; the runs: {runs}"
        )]
        TooFew {
            /// The runs alone.
            alone: usize,
            /// The runs.
            of: usize,
            /// The runs alone the budget is judged on.
            fewest: usize,
            /// The runs, said one by one.
            runs: String,
        },
        /// The statistic is none of the runs: there are none, or it is a
        /// percentile outside 1 to 99.
        #[error("{what}: {statistic} is no statistic of {of} runs")]
        NoStatistic {
            /// What was measured.
            what: &'static str,
            /// Which statistic.
            statistic: Statistic,
            /// The runs it was asked of.
            of: usize,
        },
    }
}

/// How an absolute budget was judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum On {
    /// On the runs alone on their core, enough of them.
    Alone,
    /// On every run, too few alone: their statistic within the limit even
    /// so, as what the machine did beside them only added to them.
    Every,
    /// Not here but on the machine reserved for the budgets: on a shared
    /// machine the statistic -- of the runs alone, enough of them, or of
    /// every run -- over the limit, which the machine's other work may have
    /// made so. Load only adds time, so on a shared machine a figure within
    /// the limit is proof and one over it is none (measurement 0427: nine
    /// runs alone on their core, slowed by other cores' work through the
    /// cache and memory they share, over in 2 of 300 tests at a heavy
    /// load).
    Elsewhere,
}

/// An absolute budget's verdict where it did not fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// The budget.
    pub budget: Absolute,
    /// How it was judged.
    pub on: On,
    /// The runs alone on their core.
    pub alone: usize,
    /// The runs.
    pub of: usize,
    /// The statistic, of the runs it was judged on, or of every run where
    /// it was not judged.
    pub value: u64,
    /// Whether the statistic's confidence sequence over those runs decided
    /// it ([`Statistic::decides`]); where not, the verdict is said
    /// "undecided, judged by its point".
    pub decided: bool,
}

impl fmt::Display for Judged {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Absolute {
            what,
            statistic,
            count,
            ..
        } = self.budget;
        let limit = self.budget.nanoseconds();
        let (alone, of, value) = (self.alone, self.of, self.value);
        let how = how(self.decided);
        match self.on {
            On::Alone => write!(
                formatter,
                "absolute budget judged on {alone} of {of} runs, those alone on their core: \
                 {what} took {value} ns at {statistic}, within {limit} ns, {how}"
            ),
            On::Every => write!(
                formatter,
                "absolute budget judged on every one of {of} runs, {alone} alone on their core, \
                 fewer than {}: {what} took {value} ns at {statistic}, within {limit} ns even so, \
                 {how}",
                count.alone
            ),
            On::Elsewhere => write!(
                formatter,
                "absolute budget not judged here, on a shared machine: it is judged on the \
                 machine reserved for the budgets; {alone} of {of} runs had their core to \
                 themselves; {what} took {value} ns at {statistic} of {}, over {limit} ns, which \
                 the machine's other work may have made so",
                if alone >= count.alone {
                    "those alone"
                } else {
                    "every run"
                }
            ),
        }
    }
}

impl Absolute {
    /// The limit in nanoseconds, as the runs are measured.
    #[must_use]
    pub fn nanoseconds(&self) -> u64 {
        u64::try_from(self.limit.as_nanos()).unwrap_or(u64::MAX)
    }

    /// The runs of `measure`, as many as the budget takes, each apart --
    /// [`Absolute::test`] run again in a process of its own -- held to the
    /// processor this thread may run on whose core was charged the least
    /// since the run before, the first since `since`, the test's
    /// [`held::counts`] at its start ([`held::runs`]). What the measure
    /// needs `prepare` makes in each run apart, never here; there the test
    /// measures once untimed and once more, and ends.
    #[must_use]
    pub fn runs<P, T: Measure>(
        &self,
        since: Counts,
        prepare: impl FnOnce() -> P,
        measure: impl Fn(&P) -> T,
    ) -> Vec<Held<T>> {
        held::runs(
            self.count,
            &held::processors(),
            since,
            self.test,
            prepare,
            measure,
        )
    }

    /// The verdict on `runs`, on the machine this test runs on
    /// ([`reserved_machine`]).
    ///
    /// # Errors
    ///
    /// Why the budget fails ([`Absolute::judged_where`]).
    pub fn judged(&self, runs: &[Held<u64>]) -> Result<Judged, Broken> {
        self.judged_where(runs, reserved_machine())
    }

    /// The verdict on `runs`, on a machine reserved for the budgets where
    /// `reserved` says so. With enough runs alone on their core the
    /// statistic of those decides, as what the machine's other work does to
    /// a run -- its core's other thread, the cache and memory all processors
    /// share -- only adds to it; with too few, the statistic of every run.
    /// Within the limit it passes on any machine. Over it, it fails only on
    /// a reserved machine: on a shared one it is not judged here but there
    /// ([`On::Elsewhere`]), as other cores' work slows even runs alone on
    /// their core; and on a reserved machine too few runs alone fail it.
    ///
    /// # Errors
    ///
    /// On a reserved machine, the statistic of enough runs alone is over
    /// the limit, or there were too few runs alone; on any, there were none
    /// at all.
    pub fn judged_where(&self, runs: &[Held<u64>], reserved: bool) -> Result<Judged, Broken> {
        let alone: Vec<u64> = runs
            .iter()
            .filter(|run| run.alone)
            .map(|run| run.value)
            .collect();
        let every: Vec<u64> = runs.iter().map(|run| run.value).collect();
        let said = || {
            let runs: Vec<String> = runs
                .iter()
                .map(|run| {
                    format!(
                        "{} ns {}",
                        run.value,
                        if run.alone { "alone" } else { "shared" }
                    )
                })
                .collect();
            format!("[{}]", runs.join(", "))
        };
        let Self {
            what,
            statistic,
            count,
            ..
        } = *self;
        let limit = self.nanoseconds();
        let judged = |on, value, decided| Judged {
            budget: *self,
            on,
            alone: alone.len(),
            of: runs.len(),
            value,
            decided,
        };
        let none = |of: usize| Broken::NoStatistic {
            what,
            statistic,
            of,
        };
        if alone.len() >= count.alone {
            let value = statistic.of(&alone).ok_or_else(|| none(alone.len()))?;
            let decided = statistic.decides(&alone, limit);
            if value > limit {
                if !reserved {
                    return Ok(judged(On::Elsewhere, value, decided));
                }
                return Err(Broken::Over {
                    what,
                    value,
                    statistic,
                    alone: alone.len(),
                    limit,
                    decided,
                    runs: said(),
                });
            }
            return Ok(judged(On::Alone, value, decided));
        }
        if reserved {
            return Err(Broken::TooFew {
                alone: alone.len(),
                of: runs.len(),
                fewest: count.alone,
                runs: said(),
            });
        }
        let value = statistic.of(&every).ok_or_else(|| none(every.len()))?;
        Ok(judged(
            if value <= limit {
                On::Every
            } else {
                On::Elsewhere
            },
            value,
            statistic.decides(&every, limit),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::time::Duration;

    use atomos_error::said;

    use super::held::{Count, Held};
    use super::{Absolute, On, Statistic, reserved, trial};

    /// Verifies: REQ-CI-619. Technique: partition (this build, measured for
    /// coverage or not). Oracle: specification -- §5d rule 45, a budget is
    /// judged in every build but the one measured for coverage.
    #[test]
    fn a_budget_is_judged_in_every_build_but_the_one_measured_for_coverage() {
        let budget = trial("the_start_keeps_its_budget", || Ok(()));
        assert_eq!(budget.name(), "the_start_keeps_its_budget");
        #[cfg(coverage)]
        assert!(
            budget.has_ignored_flag(),
            "a budget run in the build measured for coverage"
        );
        #[cfg(not(coverage))]
        assert!(
            !budget.has_ignored_flag(),
            "a budget ignored in a build not measured for coverage"
        );
    }

    /// Verifies: REQ-CI-6086. Technique: partition (unset, the step's word,
    /// another word). Oracle: specification -- only the step's `1` says a
    /// machine is reserved, and a word it did not write is no shared one.
    #[test]
    fn a_machine_is_reserved_where_the_step_says_1_and_nothing_else_passes_for_shared() {
        assert_eq!(reserved(None), Ok(false));
        assert_eq!(reserved(Some(OsStr::new("1"))), Ok(true));
        assert_eq!(reserved(Some(OsStr::new("yes"))), Err("yes".into()));
        assert_eq!(reserved(Some(OsStr::new(""))), Err("".into()));
    }

    /// Verifies: REQ-CI-6086. Technique: boundary. Oracle: specification --
    /// the least, and a percentile by Hyndman and Fan's eighth definition
    /// worked by hand: of forty values the 95th lies at the rank
    /// `(40 + 1/3) 0.95 + 1/3` = 38.65, 38.65 of the values 1 to 40, said
    /// 39; the 50th at 20.5, said 21, a half away from nought.
    #[test]
    fn the_statistics_are_the_least_and_the_quantile_at_a_share() {
        let values: Vec<u64> = (1..=40).rev().collect();
        assert_eq!(Statistic::Least.of(&values), Some(1));
        assert_eq!(Statistic::Percentile(95).of(&values), Some(39));
        assert_eq!(Statistic::Percentile(50).of(&values), Some(21));
        assert_eq!(Statistic::Percentile(1).of(&[7]), Some(7));
        assert_eq!(Statistic::Least.of(&[]), None);
        assert_eq!(Statistic::Percentile(95).of(&[]), None);
        assert_eq!(Statistic::Percentile(99).of(&values), Some(40));
        assert_eq!(Statistic::Percentile(100).of(&values), None);
        assert_eq!(Statistic::Percentile(101).of(&values), None);
        assert_eq!(Statistic::Percentile(0).of(&values), None);
        assert_eq!(Statistic::Least.to_string(), "the least");
        assert_eq!(Statistic::Percentile(95).to_string(), "the 95th percentile");
    }

    /// The budget the verdicts below are asked of: nine runs alone of 27,
    /// by the least, within 100.
    const BUDGET: Absolute = Absolute {
        test: "the_work_keeps_its_budget",
        what: "the work",
        limit: Duration::from_nanos(100),
        statistic: Statistic::Least,
        count: Count { alone: 9, most: 27 },
    };

    fn run(value: u64, alone: bool) -> Held<u64> {
        Held { value, alone }
    }

    /// Verifies: REQ-CI-6086. Technique: use case (a budget's runs taken
    /// apart from its own test, then judged on the machine the test runs
    /// on). Oracle: specification -- §5d rule 45: each run is the test run
    /// again apart, saying its measure back, and the verdict is the
    /// machine's own, which is not reserved where no step said so.
    #[test]
    fn a_budget_s_runs_are_its_test_run_apart_and_judged_on_its_machine() {
        const APART: Absolute = Absolute {
            test: "budget::tests::a_budget_s_runs_are_its_test_run_apart_and_judged_on_its_machine",
            what: "a number said back",
            limit: Duration::MAX,
            statistic: Statistic::Least,
            count: Count { alone: 1, most: 2 },
        };
        let runs = APART.runs(super::held::counts(), || 7_u64, |seven| *seven);
        assert!(!runs.is_empty() && runs.len() <= 2, "{runs:?}");
        assert!(runs.iter().all(|run| run.value == 7), "{runs:?}");
        assert!(
            !super::reserved_machine(),
            "no step said the machine is reserved"
        );
        let judged = APART.judged(&runs).map_err(|error| said(&error));
        assert!(judged.is_ok(), "{judged:?}");
    }

    /// Verifies: REQ-CI-6086. Technique: partition (enough runs alone,
    /// within and over; too few, every run within and over; shared and
    /// reserved machine). Oracle: specification -- §5d rule 45 as
    /// flakemends and measurement 0427 measured it: runs on a shared core
    /// do not decide, enough alone decide by their statistic, and over the
    /// limit -- of enough runs alone or of every run -- leaves it not judged
    /// on a shared machine and fails it on a reserved one, as too few alone
    /// do there.
    #[test]
    fn an_absolute_budget_is_judged_on_its_runs_alone_and_fails_too_few_where_reserved() {
        // Eighteen on a shared core, however slow, and nine alone, eight of
        // them slowed through the cache and one within: judged by the least
        // of those alone.
        let mut runs = vec![run(500, false); 18];
        runs.extend([run(200, true); 8]);
        runs.push(run(100, true));
        let judged = BUDGET.judged_where(&runs, false).expect("judged");
        assert_eq!(
            (judged.on, judged.alone, judged.of, judged.value),
            (On::Alone, 9, 27, 100)
        );
        assert_eq!(
            judged.to_string(),
            "absolute budget judged on 9 of 27 runs, those alone on their core: the work took \
             100 ns at the least, within 100 ns, undecided, judged by its point"
        );
        assert_eq!(BUDGET.judged_where(&runs, true), Ok(judged));
        // Nine alone over the limit fail it on the reserved machine; on a
        // shared one, which slows even runs alone, they leave it to that
        // machine, said with the figure.
        let over = vec![run(101, true); 9];
        let why = said(&BUDGET.judged_where(&over, true).expect_err("over"));
        assert!(
            why.starts_with(
                "the work took 101 ns of processor time at the least of 9 runs alone on their \
                 core, over the budget of 100 ns, undecided, judged by its point; the runs: [101 \
                 ns alone"
            ),
            "{why}"
        );
        let elsewhere = BUDGET.judged_where(&over, false).expect("not judged here");
        assert_eq!(
            (elsewhere.on, elsewhere.alone, elsewhere.value),
            (On::Elsewhere, 9, 101)
        );
        assert_eq!(
            elsewhere.to_string(),
            "absolute budget not judged here, on a shared machine: it is judged on the machine \
             reserved for the budgets; 9 of 9 runs had their core to themselves; the work took \
             101 ns at the least of those alone, over 100 ns, which the machine's other work may \
             have made so"
        );
        // Eight alone are too few: every run within passes it, every run
        // over leaves it to the reserved machine on a shared one.
        let few = &runs[..runs.len() - 1];
        let not_judged = BUDGET.judged_where(few, false).expect("not judged");
        assert_eq!(
            (not_judged.on, not_judged.alone, not_judged.value),
            (On::Elsewhere, 8, 200)
        );
        assert_eq!(
            not_judged.to_string(),
            "absolute budget not judged here, on a shared machine: it is judged on the machine \
             reserved for the budgets; 8 of 26 runs had their core to themselves; the work took \
             200 ns at the least of every run, over 100 ns, which the machine's other work may \
             have made so"
        );
        let mut within = few.to_vec();
        within.push(run(90, false));
        let every = BUDGET.judged_where(&within, false).expect("within");
        assert_eq!((every.on, every.value), (On::Every, 90));
        assert_eq!(
            every.to_string(),
            "absolute budget judged on every one of 27 runs, 8 alone on their core, fewer than 9: \
             the work took 90 ns at the least, within 100 ns even so, undecided, judged by its \
             point"
        );
        // On a machine reserved for the budgets, too few alone fail it,
        // whatever every run says.
        for runs in [few, &within[..]] {
            let why = said(&BUDGET.judged_where(runs, true).expect_err("too few"));
            assert!(
                why.starts_with("absolute budget not judged on a machine reserved for it: 8 of"),
                "{why}"
            );
        }
        assert_eq!(
            BUDGET
                .judged_where(&[], false)
                .map_err(|error| said(&error)),
            Err("the work: the least is no statistic of 0 runs".to_owned())
        );
        let beyond = Absolute {
            statistic: Statistic::Percentile(150),
            ..BUDGET
        };
        assert_eq!(
            beyond
                .judged_where(&over, false)
                .map_err(|error| said(&error)),
            Err("the work: the 150th percentile is no statistic of 9 runs".to_owned())
        );
    }

    /// Verifies: REQ-CI-6086. Technique: boundary (the 95th percentile of
    /// forty runs alone at the limit, and one nanosecond past it). Oracle:
    /// specification -- a requirement's tail, Hyndman and Fan's eighth
    /// quantile: of forty runs, 0.65 of the way from the 38th to the 39th.
    #[test]
    fn a_percentile_budget_is_held_at_the_quantile_at_its_share() {
        let budget = Absolute {
            test: "the_start_keeps_its_budget",
            what: "the start",
            limit: Duration::from_millis(3),
            statistic: Statistic::Percentile(95),
            count: Count {
                alone: 40,
                most: 120,
            },
        };
        let mut runs: Vec<Held<u64>> = (0..37).map(|_| run(150_000, true)).collect();
        runs.extend([
            run(3_000_000, true),
            run(3_000_000, true),
            run(9_000_000, true),
        ]);
        assert_eq!(
            budget.judged_where(&runs, true).map(|judged| judged.value),
            Ok(3_000_000)
        );
        // 0.65 of a nanosecond more, said to the nearest: one over.
        runs[38].value = 3_000_001;
        assert!(budget.judged_where(&runs, true).is_err());
        assert_eq!(
            budget.judged_where(&runs, false).map(|judged| judged.on),
            Ok(On::Elsewhere)
        );
    }

    /// Verifies: REQ-CI-6086, REQ-CI-619. Technique: partition (a median
    /// its runs' sequence decides, within and over; a 95th percentile of
    /// forty it cannot; the least, which none can). Oracle: specification
    /// -- the coordinator's ruling of 2026-12-28 (decision 0343 as
    /// amended): a fixed set says whether the sequence decided its point,
    /// and is never called a pass without "undecided, judged by its point"
    /// where it did not; ten runs on one side decide a median at 99 %, as
    /// worked by hand at `atomos_statistics::FEWEST_RUNS`.
    #[test]
    fn a_verdict_says_whether_the_sequence_of_its_runs_decided_it() {
        let median = Absolute {
            statistic: Statistic::Percentile(50),
            count: Count {
                alone: 10,
                most: 30,
            },
            ..BUDGET
        };
        let ten = vec![run(90, true); 10];
        let judged = median.judged_where(&ten, true).expect("within");
        assert!(judged.decided);
        assert_eq!(
            judged.to_string(),
            "absolute budget judged on 10 of 10 runs, those alone on their core: the work took 90 \
             ns at the 50th percentile, within 100 ns, decided by its 99 % confidence sequence"
        );
        let over = vec![run(120, true); 10];
        let why = said(&median.judged_where(&over, true).expect_err("over"));
        assert!(
            why.contains("over the budget of 100 ns, decided by its 99 % confidence sequence;"),
            "{why}"
        );
        // Nine are one too few to decide: the same verdict, said undecided.
        let nine = Absolute {
            count: Count { alone: 9, most: 27 },
            ..median
        };
        let judged = nine.judged_where(&ten[..9], true).expect("within");
        assert!(!judged.decided);
        assert!(
            judged
                .to_string()
                .ends_with("within 100 ns, undecided, judged by its point"),
            "{judged}"
        );
        // Every run, too few alone, decided all the same where they decide.
        let mut every = vec![run(90, false); 10];
        every.push(run(90, true));
        let judged = median.judged_where(&every, false).expect("within");
        assert_eq!((judged.on, judged.decided), (On::Every, true));
        assert!(Statistic::Percentile(95).decides(&[90; 160], 100));
        assert!(!Statistic::Percentile(95).decides(&[90; 40], 100));
        assert!(!Statistic::Least.decides(&[90; 160], 100));
        assert!(!Statistic::Percentile(100).decides(&[90; 160], 100));
    }
}
