// SPDX-License-Identifier: Apache-2.0

//! The desktop's QEMU suites (roadmap M22.32) with their noise model
//! stated beside them (desktop-quality SP-23, the rulebook's R22.7): how
//! many runs a suite takes, the statistic it says, the spread, and the
//! guard by which a run on a loaded host is repeated and never counted;
//! and the records the suites read of the compositor and of the kernel's
//! trace ([`first_presented`], [`launched`]).
//!
//! ## What is gated, and what is measured
//!
//! The crash cycle is a gate: the compositor's descriptors and memory after
//! a hundred crashes ([`leaks`]), counts the code controls (CONTRIBUTING
//! §5d rule 45). An app's processor time from its spawn -- its unit's
//! `ExecMainStartTimestampMonotonic`, before the `execve` -- to the
//! presentation of its first frame is a measurement, ignored by the stages:
//! a speed bound judged in QEMU is liveness only, and the gate it would be
//! needs a quiet machine of its own and a verdict that may stay
//! [`Verdict::Undecided`], neither green nor red. What a person waits --
//! the wall clock from the start to the frame, the same under load -- is
//! the measurement's too.
//!
//! ## The noise model
//!
//! - **The host's load** ([`Guard`]): a machine of the suites is a guest
//!   whose processors are threads of the host's. A guest whose processor
//!   the host took away counts the time it was away as the running task's
//!   processor time -- Debian's kernel accounts no steal into a task's
//!   time (`CONFIG_PARAVIRT_TIME_ACCOUNTING` is off) -- so the most the
//!   host's load can have added to a run's processor time is what it stole
//!   from the guest's processors over the run, which the guest's
//!   `/proc/stat` counts. A run whose steal is at most a fiftieth of the
//!   processor time it measured is quiet and judged; a run with more is
//!   loaded, and one whose steal could not be read is unknown: both are
//!   repeated, never judged ([`Runs`]). The host's processors' pressure is
//!   said beside each run and judges nothing: at the pressures measurement
//!   0380 met, up to 12 %, an app's processor time was the same as below
//!   5 %, and between two build VMs of one size, both quiet by it, it
//!   differed by a third -- what the host's caches and memory give a guest
//!   is no queue's wait, and the budgets' margin carries it.
//! - **The statistic** ([`judged`]): the median of the quiet runs by the
//!   nearest rank, with its distribution-free 95 % interval
//!   ([`crate::statistics::interval`]), against a bound -- the last
//!   measured figure, or a gate's budget: within where the median is,
//!   decisively where the interval's upper end is too. A median is what a
//!   regression of the code moves and one slow run does not.
//! - **The runs** ([`Runs`]): the runs end once as many are quiet as are
//!   asked for; runs that end past their most without them are undecided
//!   ([`Verdict::Undecided`]) and say how many were loaded -- a host that
//!   stayed loaded, which is no fault of the code: neither a pass nor a
//!   failure.

use std::fmt;
use std::time::Duration;

use crate::statistics::{Estimate, Standing, interval};

/// How loaded the host was during a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Load {
    /// Below both bounds of the guard: the run is judged.
    Quiet,
    /// Above one of them: the run is repeated.
    Loaded,
    /// One of them could not be read: the run is repeated.
    Unknown,
}

/// The bound of a quiet run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guard {
    /// The most the host may have stolen from the guest's processors over
    /// a run, in thousandths of the processor time the run measured.
    pub steal_per_mille: u32,
}

/// The guard of the desktop's suites: a fiftieth of the processor time
/// measured, so that the host's load can have moved a quiet run by 2 % at
/// most.
pub const GUARD: Guard = Guard {
    steal_per_mille: 20,
};

impl Guard {
    /// The load a run that measured `spent` of processor time met: the
    /// host having stolen `stolen` from the guest's processors over it,
    /// where both readings of the steal were taken.
    #[must_use]
    pub fn load(self, stolen: Option<Duration>, spent: Duration) -> Load {
        let Some(stolen) = stolen.filter(|_| !spent.is_zero()) else {
            return Load::Unknown;
        };
        if stolen.as_micros().saturating_mul(1000)
            > spent
                .as_micros()
                .saturating_mul(u128::from(self.steal_per_mille))
        {
            Load::Loaded
        } else {
            Load::Quiet
        }
    }
}

/// The runs a gate took: the values of its quiet runs, and how many runs
/// were not judged.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Runs {
    /// The quiet runs' values, in the order they ran.
    quiet: Vec<i64>,
    /// The loaded runs.
    loaded: usize,
    /// The runs whose load was unknown.
    unknown: usize,
}

impl Runs {
    /// A run of `value` that met `load`: kept where it was quiet, counted
    /// where it was not.
    pub fn add(&mut self, value: i64, load: Load) {
        match load {
            Load::Quiet => self.quiet.push(value),
            Load::Loaded => self.loaded += 1,
            Load::Unknown => self.unknown += 1,
        }
    }

    /// Whether the gate has the `wanted` quiet runs it judges, or has run
    /// its `most` and ends without them.
    #[must_use]
    pub fn ended(&self, wanted: usize, most: usize) -> bool {
        self.quiet.len() >= wanted || self.taken() >= most
    }

    /// How many runs were taken.
    #[must_use]
    pub fn taken(&self) -> usize {
        self.quiet.len() + self.loaded + self.unknown
    }

    /// The quiet runs' values.
    #[must_use]
    pub fn quiet(&self) -> &[i64] {
        &self.quiet
    }

    /// The verdict of the runs against `budget`, the gate asking `wanted`
    /// quiet runs.
    #[must_use]
    pub fn verdict(&self, budget: i64, wanted: usize) -> Verdict {
        if self.quiet.len() < wanted {
            return Verdict::Undecided {
                quiet: self.quiet.len(),
                loaded: self.loaded,
                unknown: self.unknown,
            };
        }
        judged(&self.quiet, budget)
    }
}

/// A gate's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The median within the budget.
    Within(Estimate, Standing),
    /// The median above it.
    Above(Estimate, Standing),
    /// Too few quiet runs: the host was loaded, or its load unknown, in
    /// the others. Neither green nor red: the runs are to be taken again.
    Undecided {
        /// The quiet runs.
        quiet: usize,
        /// The loaded ones.
        loaded: usize,
        /// Those whose load was unknown.
        unknown: usize,
    },
}

impl Verdict {
    /// Whether the median is within its bound, or none where the runs are
    /// undecided.
    #[must_use]
    pub const fn holds(&self) -> Option<bool> {
        match self {
            Self::Within(..) => Some(true),
            Self::Above(..) => Some(false),
            Self::Undecided { .. } => None,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let said = |f: &mut fmt::Formatter<'_>, estimate: &Estimate, standing: &Standing| {
            let bound =
                |value: Option<i64>| value.map_or_else(|| "-".to_owned(), |v| v.to_string());
            write!(
                f,
                "median {} ({}; 95 % between {} and {})",
                estimate.point,
                standing.word(),
                bound(estimate.lower),
                bound(estimate.upper)
            )
        };
        match self {
            Self::Within(estimate, standing) | Self::Above(estimate, standing) => {
                said(f, estimate, standing)
            }
            Self::Undecided {
                quiet,
                loaded,
                unknown,
            } => write!(
                f,
                "undecided: {quiet} quiet run(s), {loaded} on a loaded host, {unknown} whose \
                 load was unknown"
            ),
        }
    }
}

/// The verdict of `values` against `budget`: their median by the nearest
/// rank, with its 95 % interval, within the budget or above it. No values
/// are undecided.
#[must_use]
pub fn judged(values: &[i64], budget: i64) -> Verdict {
    match interval(values, 500, 950) {
        Some(estimate) => {
            let standing = estimate.against(budget);
            if standing.holds() {
                Verdict::Within(estimate, standing)
            } else {
                Verdict::Above(estimate, standing)
            }
        }
        None => Verdict::Undecided {
            quiet: 0,
            loaded: 0,
            unknown: 0,
        },
    }
}

/// What a process of the compositor held, read before a cycle of crashes
/// and after it: its open descriptors and its proportional set size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// Its open file descriptors.
    pub descriptors: u32,
    /// Its proportional set size, in KiB.
    pub pss_kib: u64,
}

/// The most the compositor's descriptors may differ from before a crash
/// cycle after it, either way (desktop-quality ST-5).
pub const DESCRIPTOR_SLACK: u32 = 2;

/// The most its proportional set size may have grown, in KiB: 1 MiB
/// (desktop-quality ST-5).
pub const PSS_SLACK_KIB: u64 = 1024;

/// What a cycle of crashes left held, where it left more than ST-5
/// allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leak {
    /// Descriptors more or fewer than [`DESCRIPTOR_SLACK`] away.
    Descriptors {
        /// Before.
        before: u32,
        /// After.
        after: u32,
    },
    /// Memory grown past [`PSS_SLACK_KIB`].
    Memory {
        /// Before, in KiB.
        before_kib: u64,
        /// After, in KiB.
        after_kib: u64,
    },
}

impl fmt::Display for Leak {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Descriptors { before, after } => write!(
                f,
                "{after} descriptors open after the cycle, {before} before: more than \
                 {DESCRIPTOR_SLACK} apart"
            ),
            Self::Memory {
                before_kib,
                after_kib,
            } => write!(
                f,
                "{after_kib} KiB proportional set size after the cycle, {before_kib} KiB before: \
                 grown by more than {PSS_SLACK_KIB} KiB"
            ),
        }
    }
}

/// What a cycle of crashes left, `after` against `before`: nothing more
/// than ST-5 allows, or each leak.
#[must_use]
pub fn leaks(before: Held, after: Held) -> Vec<Leak> {
    let mut leaks = Vec::new();
    if before.descriptors.abs_diff(after.descriptors) > DESCRIPTOR_SLACK {
        leaks.push(Leak::Descriptors {
            before: before.descriptors,
            after: after.descriptors,
        });
    }
    if after.pss_kib > before.pss_kib.saturating_add(PSS_SLACK_KIB) {
        leaks.push(Leak::Memory {
            before_kib: before.pss_kib,
            after_kib: after.pss_kib,
        });
    }
    leaks
}

/// What starts the compositor's line of a window's first presentation
/// (`atomos-compositor`'s `session::first_presentation`), held to the
/// compositor's `data/first-presentation.said`, which the compositor's own
/// test holds its line to.
pub const FIRST_PRESENTED: &str = "a window was first presented: process ";

/// A window's first presentation, as the compositor said it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstPresented {
    /// The window's client's process.
    pub pid: i64,
    /// The application's ID, `unnamed` where the window gave none.
    pub application: String,
    /// The presentation's time, in microseconds of `CLOCK_MONOTONIC`.
    pub at_us: i64,
    /// The processor time the process had spent by then, in microseconds.
    pub processor_us: i64,
}

/// The first presentation `line` says -- the compositor's line, whatever
/// the console or the journal put before it -- where it names a process
/// and the processor time it spent; none for any other line.
#[must_use]
pub fn first_presented(line: &str) -> Option<FirstPresented> {
    let rest = line.split_once(FIRST_PRESENTED)?.1;
    let (pid, rest) = rest.split_once(", application ")?;
    let (application, rest) = rest.split_once(", at ")?;
    let (at, rest) = rest.split_once(" us, after ")?;
    let spent = rest.strip_suffix(" us of its processor time")?;
    Some(FirstPresented {
        pid: pid.parse().ok()?,
        application: application.to_owned(),
        at_us: at.parse().ok()?,
        processor_us: spent.parse().ok()?,
    })
}

/// The time of `line`, an event `name` of a tracefs trace, in microseconds
/// of the trace's clock, and what the event says after its name.
fn traced<'a>(line: &'a str, name: &str) -> Option<(i64, &'a str)> {
    let (head, fields) = line.split_once(&format!(": {name}: "))?;
    let (seconds, micros) = head.split_whitespace().last()?.split_once('.')?;
    if micros.len() != 6 {
        return None;
    }
    let at = seconds
        .parse::<i64>()
        .ok()?
        .checked_mul(1_000_000)?
        .checked_add(micros.parse().ok()?)?;
    Some((at, fields))
}

/// The program and process of a `sched_process_exec` event's fields.
fn executed(fields: &str) -> Option<(&str, i64)> {
    let mut words = fields.split_whitespace();
    let filename = words.next()?.strip_prefix("filename=")?;
    let pid = words.next()?.strip_prefix("pid=")?.parse().ok()?;
    Some((filename, pid))
}

/// An app's launch in the kernel's trace (desktop-quality SE-3's launch
/// request to `execve`), in microseconds: from the last `execve` of a
/// program at `launcher` before the process `pid` was first executed --
/// the launcher's request, `busctl` asking the session bus for the
/// activation -- to the last `execve` of `pid`, the app's own after
/// systemd's executor's, both `sched_process_exec` events of `trace`,
/// tracefs's `trace` file as read; none where either is missing.
#[must_use]
pub fn launched(trace: &str, launcher: &str, pid: i64) -> Option<i64> {
    let events: Vec<(i64, &str, i64)> = trace
        .lines()
        .filter_map(|line| {
            let (at, fields) = traced(line, "sched_process_exec")?;
            let (filename, process) = executed(fields)?;
            Some((at, filename, process))
        })
        .collect();
    let first = events.iter().position(|(_, _, process)| *process == pid)?;
    let requested = events[..=first]
        .iter()
        .rev()
        .find(|(_, filename, _)| *filename == launcher)?
        .0;
    let started = events
        .iter()
        .rev()
        .find(|(_, _, process)| *process == pid)?
        .0;
    started.checked_sub(requested)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        DESCRIPTOR_SLACK, FirstPresented, GUARD, Held, Leak, Load, PSS_SLACK_KIB, Runs, Verdict,
        first_presented, judged, launched, leaks,
    };
    use crate::statistics::Standing;

    /// Verifies: M22.32 (SP-23's host-load guard). Technique: boundary --
    /// the steal at a fiftieth of the processor time measured and a
    /// microsecond past it; partition -- the steal unread, no processor
    /// time measured. Oracle: specification -- the guard's partition into
    /// quiet, loaded and unknown in the module's noise model.
    #[test]
    fn a_run_is_quiet_loaded_or_of_unknown_load_by_what_the_host_stole_from_it() {
        let spent = Duration::from_millis(500);
        let stolen = |micros| Some(Duration::from_micros(micros));
        assert_eq!(GUARD.load(stolen(10_000), spent), Load::Quiet);
        assert_eq!(GUARD.load(stolen(0), spent), Load::Quiet);
        assert_eq!(GUARD.load(stolen(10_001), spent), Load::Loaded);
        assert_eq!(GUARD.load(None, spent), Load::Unknown);
        assert_eq!(GUARD.load(stolen(0), Duration::ZERO), Load::Unknown);
    }

    /// Verifies: M22.32 (SP-5's budgets judged by their median, SP-23).
    /// Technique: boundary -- the median at the budget, one over it; the
    /// interval's upper end at the budget and past it. Oracle:
    /// specification -- the median by the nearest rank within its budget,
    /// decisively where its 95 % interval is.
    #[test]
    fn a_gate_holds_where_the_median_of_its_runs_is_within_the_budget() {
        let runs: Vec<i64> = (1..=15).map(|value| value * 10).collect();
        // The median of fifteen is the eighth, 80; its 95 % interval runs
        // from the fourth to the twelfth, 40 to 120.
        let Verdict::Within(estimate, standing) = judged(&runs, 120) else {
            panic!("{}", judged(&runs, 120));
        };
        assert_eq!(
            (estimate.point, estimate.lower, estimate.upper),
            (80, Some(40), Some(120))
        );
        assert_eq!(standing, Standing::Within);
        assert_eq!(
            judged(&runs, 80),
            Verdict::Within(estimate, Standing::WithinNarrowly)
        );
        assert_eq!(
            judged(&runs, 79).holds(),
            Some(false),
            "{}",
            judged(&runs, 79)
        );
        assert_eq!(judged(&runs, 39), Verdict::Above(estimate, Standing::Above));
        assert_eq!(
            judged(&runs, 79).to_string(),
            "median 80 (above, not decisively; 95 % between 40 and 120)"
        );
        assert_eq!(judged(&[], 1).holds(), None);
    }

    /// Verifies: M22.32 (SP-23: a run on a loaded host repeated, never
    /// judged). Technique: state transition -- quiet, loaded and unknown
    /// runs added until the runs end. Oracle: specification -- only quiet
    /// runs are judged; too few of them is undecided, neither green nor
    /// red, said with the others.
    #[test]
    fn quiet_runs_alone_are_judged_and_too_few_of_them_are_undecided() {
        let mut runs = Runs::default();
        runs.add(10, Load::Quiet);
        runs.add(1_000_000, Load::Loaded);
        runs.add(1_000_000, Load::Unknown);
        runs.add(20, Load::Quiet);
        assert_eq!(runs.quiet(), [10, 20]);
        assert_eq!(runs.taken(), 4);
        assert!(!runs.ended(3, 5));
        assert!(runs.ended(2, 5));
        assert!(runs.ended(3, 4));
        let verdict = runs.verdict(15, 3);
        assert_eq!(
            verdict,
            Verdict::Undecided {
                quiet: 2,
                loaded: 1,
                unknown: 1
            }
        );
        assert_eq!(verdict.holds(), None);
        assert_eq!(
            verdict.to_string(),
            "undecided: 2 quiet run(s), 1 on a loaded host, 1 whose load was unknown"
        );
        runs.add(30, Load::Quiet);
        assert_eq!(runs.verdict(20, 3).holds(), Some(true));
        assert_eq!(runs.verdict(19, 3).holds(), Some(false));
    }

    /// Verifies: M22.32 (SP-5's starts judged by their median, SP-23).
    /// Technique: boundary -- recorded samples: the calculator's fifteen
    /// first quiet warm starts of measurement 0380's run on build18, in two
    /// groups (317 to 368 ms and 467 to 654 ms of processor time), judged
    /// at their median and a microsecond under it, and with one slower
    /// sample more. Oracle: specification -- the median by the nearest rank
    /// and its 95 % interval from the fourth sample to the twelfth.
    #[test]
    fn the_calculator_s_recorded_starts_are_judged_by_their_median_and_not_by_their_slow_group() {
        let recorded: [i64; 15] = [
            653_788, 467_115, 326_849, 317_544, 466_529, 542_804, 514_688, 323_529, 316_898,
            324_191, 358_493, 330_613, 351_826, 336_258, 367_652,
        ];
        let Verdict::Within(estimate, standing) = judged(&recorded, 351_826) else {
            panic!("{}", judged(&recorded, 351_826));
        };
        assert_eq!(
            (estimate.point, estimate.lower, estimate.upper),
            (351_826, Some(324_191), Some(467_115))
        );
        assert_eq!(standing, Standing::WithinNarrowly);
        assert_eq!(judged(&recorded, 351_825).holds(), Some(false));
        let mut slower = recorded.to_vec();
        slower.push(653_788);
        assert_eq!(
            judged(&slower, 351_826).holds(),
            Some(true),
            "the median of sixteen by the nearest rank is the eighth, still 351826: {}",
            judged(&slower, 351_826)
        );
        slower.push(653_788);
        assert_eq!(judged(&slower, 351_826).holds(), Some(false));
    }

    /// Verifies: M22.32 (desktop-quality SP-5's start, read from the
    /// compositor's record). Technique: partition -- the fixture's line as
    /// the console carries it, a process unknown, a processor time unread,
    /// another line. Oracle: specification -- the compositor's line, held to
    /// the same fixture by the compositor's own test.
    #[test]
    fn a_first_presentation_is_read_from_the_compositor_s_line_and_no_other() {
        let fixture =
            include_str!("../../atomos-compositor/data/first-presentation.said").trim_end();
        assert_eq!(
            first_presented(&format!("[   12.345678] atomos-compositor[812]: {fixture}")),
            Some(FirstPresented {
                pid: 1234,
                application: "org.example.App".to_owned(),
                at_us: 5_678_901,
                processor_us: 234_567,
            })
        );
        assert_eq!(
            first_presented(
                "a window was first presented: process unknown, application unnamed, at 7 us, \
                 its processor time unknown"
            ),
            None
        );
        assert_eq!(
            first_presented(
                "a window was first presented: process 9, application unnamed, at 7 us, its \
                 processor time unread: ESRCH"
            ),
            None
        );
        assert_eq!(first_presented("a window was shown"), None);
    }

    /// Verifies: M22.32 (desktop-quality SE-3's launch request to
    /// `execve`). Technique: partition -- the launcher's `execve` and the
    /// app's, systemd's executor's `execve` of the same process before the
    /// app's, another launcher's before and after, another process's, the
    /// app's missing, the order reversed.
    /// Oracle: specification -- tracefs's `sched_process_exec` line, its
    /// time in seconds to the microsecond.
    #[test]
    fn a_launch_runs_from_the_launcher_s_execve_to_the_app_s_own() {
        let trace = "# tracer: nop\n\
            #\n\
            #           TASK-PID     CPU#  |||||  TIMESTAMP  FUNCTION\n\
            #              | |         |   |||||     |         |\n\
            \x20         busctl-690     [001] .....  1233.000000: sched_process_exec: filename=/usr/bin/busctl pid=690 old_pid=690\n\
            \x20         busctl-700     [001] .....  1234.500000: sched_process_exec: filename=/usr/bin/busctl pid=700 old_pid=700\n\
            \x20        systemd-701     [000] .....  1234.509000: sched_process_exec: filename=/usr/lib/systemd/systemd-executor pid=701 old_pid=701\n\
            \x20  (sd-executor)-701     [000] .....  1234.512345: sched_process_exec: filename=/usr/bin/atomos-calculator pid=701 old_pid=701\n\
            \x20         busctl-702     [001] .....  1235.000000: sched_process_exec: filename=/usr/bin/busctl pid=702 old_pid=702\n";
        assert_eq!(launched(trace, "/usr/bin/busctl", 701), Some(12_345));
        assert_eq!(launched(trace, "/usr/bin/busctl", 703), None);
        assert_eq!(launched(trace, "/usr/bin/gdbus", 701), None);
        assert_eq!(launched(trace, "/usr/bin/busctl", 700), Some(0));
        let reversed = "  x-701 [000] ..... 1.000000: sched_process_exec: filename=/usr/bin/a pid=701 old_pid=701\n\
            \x20 busctl-9 [000] ..... 2.000000: sched_process_exec: filename=/usr/bin/busctl pid=9 old_pid=9\n";
        assert_eq!(launched(reversed, "/usr/bin/busctl", 701), None);
        assert_eq!(
            launched(
                "  x-1 [000] ..... 1.5: sched_process_exec: filename=/a pid=1 old_pid=1",
                "/a",
                1
            ),
            None
        );
    }

    /// Verifies: M22.32 (ST-5's crash cycle). Technique: boundary -- the
    /// descriptors two and three apart either way, the memory 1 MiB and a
    /// KiB more grown. Oracle: specification -- desktop-quality ST-5:
    /// descriptors the baseline's +- 2, PSS at most the baseline's + 1 MiB.
    #[test]
    fn a_crash_cycle_leaks_where_descriptors_or_memory_pass_st_5_s_slack() {
        let before = Held {
            descriptors: 40,
            pss_kib: 50_000,
        };
        let after = |descriptors, pss_kib| Held {
            descriptors,
            pss_kib,
        };
        assert_eq!(leaks(before, after(42, 51_024)), []);
        assert_eq!(leaks(before, after(38, 40_000)), []);
        assert_eq!(
            leaks(before, after(43, 51_025)),
            [
                Leak::Descriptors {
                    before: 40,
                    after: 43
                },
                Leak::Memory {
                    before_kib: 50_000,
                    after_kib: 51_025
                }
            ]
        );
        assert_eq!(
            leaks(before, after(37, 50_000))[0].to_string(),
            format!(
                "37 descriptors open after the cycle, 40 before: more than {DESCRIPTOR_SLACK} apart"
            )
        );
        assert_eq!(
            leaks(before, after(40, 60_000))[0].to_string(),
            format!(
                "60000 KiB proportional set size after the cycle, 50000 KiB before: grown by \
                 more than {PSS_SLACK_KIB} KiB"
            )
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M22.32 (SP-23). Technique: property -- any quiet
        /// values and budget. Oracle: invariant -- the verdict holds
        /// exactly where the median by the nearest rank is within the
        /// budget, and adding loaded runs changes nothing.
        #[test]
        fn a_verdict_holds_exactly_where_the_median_is_within_and_loaded_runs_change_none(
            values in proptest::collection::vec(0_i64..1_000_000, 1..60),
            budget in 0_i64..1_000_000,
            loaded in 0_usize..10,
        ) {
            let mut runs = Runs::default();
            for (index, value) in values.iter().enumerate() {
                runs.add(*value, Load::Quiet);
                if index < loaded {
                    runs.add(value.saturating_mul(100), Load::Loaded);
                }
            }
            let median = crate::statistics::median(&values).expect("a median");
            let verdict = runs.verdict(budget, values.len());
            prop_assert_eq!(verdict.holds(), Some(median <= budget));
            prop_assert_eq!(runs.quiet(), &values[..]);
            prop_assert!(runs.ended(values.len(), usize::MAX));
        }
    }
}
