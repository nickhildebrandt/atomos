// SPDX-License-Identifier: Apache-2.0

//! `suspend`: the machine sleeps in s2idle, spends the sleep in its deepest
//! hardware state, and wakes at its alarm within the resume's bound, its
//! session still there (roadmap M22.33's suspend cycles with S0ix
//! residency; the rulebook's R22.55 and SP-16, a sleep judged by the wall
//! clock; decision 0263).
//!
//! Each cycle arms the RTC's alarm `seconds` ahead -- at least
//! [`crate::command::LEAST_SLEEP`], which the command line holds it to --
//! ([`crate::sleep`]) and
//! writes `mem` to `/sys/power/state`, which returns once the machine runs
//! again; `/sys/power/mem_sleep` selects s2idle first, and is put back
//! after. A cycle holds when the kernel counted it, the machine woke at its
//! alarm and not before, the resume stayed within
//! [`crate::sleep::RESUME_MOST_US`] and the platform's deepest state held
//! at least [`crate::sleep::HARDWARE_SLEEP_LEAST`] thousandths of the time
//! asleep; the claim holds when every cycle did and the compositor that
//! slept is the one that woke.
//!
//! Each cycle's resume is split into its phases by the kernel's own trace
//! of it ([`crate::resume`]), read after the cycle's pause to settle, so
//! that a resume over its bound says which phase grew against the run's
//! resumes within it; the slowest resume's phases are measured.
//!
//! With `--tone` (roadmap M22.400's laptop part, measurement 0363), the
//! machine is held before its first sleep and after each cycle's pause
//! until the controller has checked the tone it plays in the person's
//! session ([`crate::hold`]): the harness says the wake on the service
//! manager's status line and goes on at the controller's signal, within
//! [`crate::hold::HELD_MOST`]. The controller hands each listening over,
//! judged by the harness's own `tone` ([`crate::claims::tone`]), and this
//! claim folds it into its record ([`crate::claims::tone::folded`]), so
//! that the machine's journal and the controller's trend say the same; a
//! wake not held or not handed over fails it, with its reason. Without
//! `--tone` the record says that M22.400's check was not made, and
//! `tone-played` keeps the two kinds of run apart.

use std::time::Duration;

use atomos_frametrace::statistics::quantile;

use crate::claims::tone;
use crate::command::Settings;
use crate::hold::{self, Controller, Free, Hold, Unholdable};
use crate::machine::{self, Machine};
use crate::pace::{Pace, Wall, microseconds};
use crate::record::{Measure, Record, Unit, Verdict};
use crate::resume::recorder::Recorder;
use crate::resume::{self, Split};
use crate::session;
use crate::sleep::{self, Slept, Statistics};

/// The claim's word.
pub const CLAIM: &str = "suspend";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 4] = ["R22.55", "SP-16", "M22.33", "0263"];

/// Cycles asked where none are given.
pub const CYCLES: u32 = 3;

/// Seconds asleep a cycle where none are given: a minute, the length the
/// deepest state's share is bounded over ([`crate::sleep::HARDWARE_SLEEP_LEAST`]).
pub const SECONDS: u32 = 60;

/// Where the kernel offers its kinds of sleep, the chosen one bracketed.
pub const MEM_SLEEP: &str = "/sys/power/mem_sleep";

/// Where a sleep is asked for.
pub const STATE: &str = "/sys/power/state";

/// How long the machine is left between cycles, for its devices to settle;
/// the cycle's trace runs on as long ([`resume::FOLLOWED`]).
const SETTLE: Duration = resume::FOLLOWED;

/// How the machine is put to sleep.
pub trait Sleep {
    /// The machine asleep until it wakes.
    ///
    /// # Errors
    ///
    /// Where the kernel refused or failed the sleep.
    fn sleep(&mut self, machine: &Machine) -> Result<(), machine::Error>;
}

/// The kernel asked: `mem` written to [`STATE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Kernel;

impl Sleep for Kernel {
    fn sleep(&mut self, machine: &Machine) -> Result<(), machine::Error> {
        machine.write(STATE, "mem")
    }
}

/// The kind of sleep `/sys/power/mem_sleep` has chosen, the word in
/// brackets; none where it brackets none.
#[must_use]
pub fn chosen(offered: &str) -> Option<&str> {
    offered
        .split_whitespace()
        .find_map(|word| word.strip_prefix('[')?.strip_suffix(']'))
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Record {
    notified(machine, settings, std::env::var("NOTIFY_SOCKET").ok())
}

/// The claim asked of the machine, a held wake said on `socket`, the
/// service manager's notification socket, where it gave one.
fn notified(machine: &Machine, settings: &Settings, socket: Option<String>) -> Record {
    if !settings.tone {
        return resume::recording(machine, |recorder| {
            measured(
                machine,
                settings,
                &mut Wall,
                &mut Kernel,
                &mut Free,
                recorder,
            )
        });
    }
    // Asked for before anything starts a thread: the controller's signal
    // is blocked in every thread from here.
    match Controller::new(socket, hold::HELD_MOST) {
        Ok(mut controller) => resume::recording(machine, |recorder| {
            measured(
                machine,
                settings,
                &mut Wall,
                &mut Kernel,
                &mut controller,
                recorder,
            )
        }),
        Err(why) => resume::recording(machine, |recorder| {
            measured(
                machine,
                settings,
                &mut Wall,
                &mut Kernel,
                &mut Unholdable(atomos_error::said(&why)),
                recorder,
            )
        }),
    }
}

/// One cycle measured: its number, its sleep and its resume's phases,
/// where they were split.
#[derive(Debug)]
struct Cycle {
    /// Its number, from one.
    number: u32,
    /// Its sleep.
    slept: Slept,
    /// Its resume's phases.
    split: Option<Split>,
}

/// The claim asked of `machine`, its time read and its waits made by
/// `pace`, its sleeps by `sleep`, the machine held before its first sleep
/// and each wake after its pause by `hold`, for the tone's listening it
/// folds in, and each resume recorded by `recorder`, where there is one.
pub fn measured<R: Recorder>(
    machine: &Machine,
    settings: &Settings,
    pace: &mut impl Pace,
    sleep: &mut impl Sleep,
    hold: &mut impl Hold,
    mut recorder: Option<&mut R>,
) -> Record {
    let cycles = settings.cycles.unwrap_or(CYCLES);
    let seconds = settings.seconds.unwrap_or(SECONDS);
    let mut record = Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Held,
        measures: Vec::new(),
        evidence: Vec::new(),
    };
    let offered = match machine.text(MEM_SLEEP) {
        Ok(offered) => offered,
        Err(error) => return unmet(record, &atomos_error::said(&error)),
    };
    let before = chosen(&offered).map(str::to_owned);
    if !offered
        .split_whitespace()
        .any(|word| word.trim_matches(['[', ']']) == "s2idle")
    {
        return unmet(
            record,
            &format!("the machine offers no s2idle: {}", offered.trim()),
        );
    }
    if before.as_deref() != Some("s2idle")
        && let Err(error) = machine.write(MEM_SLEEP, "s2idle")
    {
        return unmet(record, &atomos_error::said(&error));
    }
    let sessions = session::compositors(machine);
    // Each wake's listening, where the wakes are held for the tone.
    let mut heard: Option<Heard> = None;
    listened(hold, machine, (0, cycles), &mut heard);
    let mut measured = Vec::new();
    // Each failed cycle's faults, and the cycles that failed: a cycle with
    // several faults is one failed cycle.
    let mut faults = Vec::new();
    let mut failed: u32 = 0;
    for number in 1..=cycles {
        let began = recorder
            .as_deref_mut()
            .map(|recorder| recorder.begin(pace.now()));
        let cycle = one(machine, pace, sleep, seconds);
        pace.pause(SETTLE);
        let found = match cycle {
            Ok(slept) => {
                record.evidence.push(format!(
                    "cycle {number}: asleep {} ms, resumed {} ms after the alarm (to within {} ms), the deepest state {} per mille",
                    slept.asleep / 1_000_000,
                    slept.resume / 1_000_000,
                    (slept.uncertainty + 999_999) / 1_000_000,
                    slept.hardware_share()
                ));
                let split = recorder
                    .as_deref_mut()
                    .zip(began)
                    .and_then(|(recorder, began)| {
                        resume::noted(
                            resume::recorded(recorder, began, pace.now(), &slept),
                            &format!("cycle {number}: its resume"),
                            &mut record.evidence,
                        )
                    });
                let found = slept.faults();
                measured.push(Cycle {
                    number,
                    slept,
                    split,
                });
                found
            }
            Err(error) => vec![atomos_error::said(&error)],
        };
        if !found.is_empty() {
            failed += 1;
        }
        faults.extend(
            found
                .into_iter()
                .map(|fault| format!("cycle {number}: {fault}")),
        );
        listened(hold, machine, (number, cycles), &mut heard);
    }
    if let Some(chosen) = before.filter(|chosen| chosen != "s2idle")
        && let Err(error) = machine.write(MEM_SLEEP, &chosen)
    {
        faults.push(atomos_error::said(&error));
    }
    let woke = session::compositors(machine);
    if woke == sessions {
        record.evidence.push(format!(
            "the compositor's processes before and after: {sessions:?}"
        ));
    } else {
        faults.push(format!(
            "the compositor's processes were {sessions:?} and are {woke:?}"
        ));
    }
    tone::folded(
        judged(record, &measured, (cycles, failed), faults),
        heard.as_deref(),
    )
}

/// Each held wake's listening, by its wake, or why there was none, said
/// whole.
type Heard = Vec<(u32, Result<Record, String>)>;

/// Wake `wake` of `wakes` held by `hold` on `machine`, its listening noted
/// in `heard`, where the wakes are held for the tone.
fn listened(
    hold: &mut impl Hold,
    machine: &Machine,
    (wake, wakes): (u32, u32),
    heard: &mut Option<Heard>,
) {
    if let Some(listening) = hold.listened(machine, wake, wakes) {
        heard
            .get_or_insert_with(Vec::new)
            .push((wake, listening.map_err(|why| atomos_error::said(&why))));
    }
}

/// Why one cycle was not measured.
#[derive(Debug, thiserror::Error)]
enum Unslept {
    /// The kernel's sleep statistics could not be read.
    #[error("the kernel's sleep statistics were not read")]
    Statistics(#[source] machine::Error),
    /// The wake alarm could not be armed.
    #[error("the wake alarm was not armed")]
    Armed(#[source] sleep::Error),
    /// The machine slept, and its alarm could not be cleared after: one
    /// that fired early, or not at all, would wake a later sleep.
    #[error("the alarm stayed set after the sleep")]
    Disarmed(#[source] machine::Error),
    /// The kernel refused or failed the sleep, and its alarm was cleared.
    #[error("the sleep failed")]
    Failed(#[source] machine::Error),
    /// The kernel refused or failed the sleep, and its alarm could not be
    /// cleared either.
    #[error("the sleep failed, and the alarm stayed set ({left})")]
    FailedArmed {
        /// Why the sleep failed.
        #[source]
        source: machine::Error,
        /// Why the alarm could not be cleared, said whole.
        left: String,
    },
}

/// One cycle: the alarm armed, the machine asleep, the sleep measured; or
/// why it could not be.
fn one(
    machine: &Machine,
    pace: &mut impl Pace,
    sleep: &mut impl Sleep,
    seconds: u32,
) -> Result<Slept, Unslept> {
    let before = Statistics::of(machine).map_err(Unslept::Statistics)?;
    let alarm = sleep::arm(machine, pace, seconds).map_err(Unslept::Armed)?;
    let start = pace.now();
    let asleep = sleep.sleep(machine);
    let back = pace.now();
    // The alarm is cleared after every sleep, so that one the machine woke
    // before -- or a failed sleep's -- wakes no later sleep; where the
    // sleep failed too, that is the greater fault, and both are said.
    match (asleep, sleep::disarm(machine)) {
        (Ok(()), Ok(())) => {}
        (Ok(()), Err(left)) => return Err(Unslept::Disarmed(left)),
        (Err(error), Ok(())) => return Err(Unslept::Failed(error)),
        (Err(error), Err(left)) => {
            return Err(Unslept::FailedArmed {
                source: error,
                left: atomos_error::said(&left),
            });
        }
    }
    let after = Statistics::of(machine).map_err(Unslept::Statistics)?;
    Ok(Slept::measured(&alarm, start, back, &before, &after))
}

/// The claim's record, its measures and verdict from the cycles
/// `measured`, the cycles asked and failed, and every fault found.
fn judged(
    mut record: Record,
    measured: &[Cycle],
    (cycles, failed): (u32, u32),
    mut faults: Vec<String>,
) -> Record {
    let slept: Vec<&Slept> = measured.iter().map(|cycle| &cycle.slept).collect();
    let resumes: Vec<i64> = slept
        .iter()
        .map(|sleep| microseconds(sleep.resume))
        .collect();
    let shares: Vec<i64> = slept.iter().map(|sleep| sleep.hardware_share()).collect();
    record
        .measures
        .push(Measure::new("cycles", i64::from(cycles), Unit::Count));
    record.measures.push(Measure::new(
        "cycles-failed",
        i64::from(failed),
        Unit::Count,
    ));
    for (name, value) in [
        ("resume-p50", quantile(&resumes, 500)),
        ("resume-max", quantile(&resumes, 1_000)),
    ] {
        if let Some(value) = value {
            record
                .measures
                .push(Measure::new(name, value, Unit::Microseconds));
        }
    }
    if let Some(most) = slept.iter().map(|sleep| sleep.awake()).max() {
        record
            .measures
            .push(Measure::new("awake-in-sleep-max", most, Unit::Microseconds));
    }
    if let Some(most) = slept.iter().map(|sleep| sleep.uncertainty).max() {
        record.measures.push(Measure::new(
            "alarm-uncertainty-max",
            microseconds(most),
            Unit::Microseconds,
        ));
    }
    if let Some(least) = shares.iter().min() {
        record
            .measures
            .push(Measure::new("deepest-state-least", *least, Unit::PerMille));
    }
    // The slowest resume's phases, where it was split.
    if let Some(split) = measured
        .iter()
        .max_by_key(|cycle| cycle.slept.resume)
        .and_then(|cycle| cycle.split.as_ref())
    {
        record.measures.extend(split.measures("resume-max"));
    }
    // Each resume over its bound against the run's resumes within it.
    let within: Vec<&Split> = measured
        .iter()
        .filter(|cycle| !cycle.slept.over())
        .filter_map(|cycle| cycle.split.as_ref())
        .collect();
    for cycle in measured.iter().filter(|cycle| cycle.slept.over()) {
        if let Some(split) = &cycle.split {
            faults.push(format!("cycle {}: {}", cycle.number, split.grown(&within)));
        }
    }
    record.evidence.push(format!(
        "bounds: a resume within {} ms, the deepest state at least {} per mille of each sleep",
        sleep::RESUME_MOST_US / 1_000,
        sleep::HARDWARE_SLEEP_LEAST
    ));
    if !faults.is_empty() {
        record.verdict = Verdict::Failed;
        record.evidence.extend(faults);
    }
    record
}

/// `record` unmet, for `why`.
fn unmet(mut record: Record, why: &str) -> Record {
    record.verdict = Verdict::Unmet;
    record.evidence.push(why.to_owned());
    record
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::{Kernel, MEM_SLEEP, STATE, Sleep, chosen, measured};
    use crate::command::Settings;
    use crate::hold::{Free, Hold, Released, Unheard, Unholdable};
    use crate::machine::{self, Machine};
    use crate::record::{Measure, Record, Unit, Verdict};
    use crate::resume::recorder::{Instance, Recorder};
    use crate::resume::tests::Tracing;
    use crate::sleep::tests::{Ticking, laid_out};

    /// No recorder: the claims' tests that are not about the split.
    const UNRECORDED: Option<&mut Instance> = None;

    /// A sleep of a test's own: the clock moves on to `resume_ms` after the
    /// alarm, and the kernel's counts move as `counted` says.
    struct Asleep<'a> {
        clock: &'a std::cell::RefCell<i64>,
        resume_ms: i64,
        /// The first sleep's resume, where it differs.
        first_resume_ms: Option<i64>,
        /// Each sleep's alarm and the moment it ended, on the wall clock.
        sleeps: &'a RefCell<Vec<(i64, i64)>>,
        hardware_per_mille: i64,
        counted: bool,
        refused: bool,
    }

    impl Sleep for Asleep<'_> {
        fn sleep(&mut self, machine: &Machine) -> Result<(), machine::Error> {
            if self.refused {
                return machine.write("/none/state", "mem");
            }
            let alarm: i64 = machine.integer("/sys/class/rtc/rtc0/wakealarm")?;
            let start = *self.clock.borrow();
            let at = alarm * 1_000_000_000;
            let resume_ms = self.first_resume_ms.take().unwrap_or(self.resume_ms);
            let back = at + resume_ms * 1_000_000;
            *self.clock.borrow_mut() = back;
            self.sleeps.borrow_mut().push((at, back));
            let hardware = (at - start) / 1_000 * self.hardware_per_mille / 1_000;
            machine.write(
                "/sys/power/suspend_stats/last_hw_sleep",
                &hardware.to_string(),
            )?;
            if self.counted {
                let success = machine.integer("/sys/power/suspend_stats/success")?;
                machine.write(
                    "/sys/power/suspend_stats/success",
                    &(success + 1).to_string(),
                )?;
            }
            Ok(())
        }
    }

    /// A clock shared between the pace and the sleep.
    struct Shared<'a> {
        ticking: Ticking,
        clock: &'a std::cell::RefCell<i64>,
    }

    impl crate::pace::Pace for Shared<'_> {
        fn now(&mut self) -> i64 {
            self.ticking.now = *self.clock.borrow();
            let now = self.ticking.now();
            *self.clock.borrow_mut() = now;
            now
        }

        fn pause(&mut self, duration: std::time::Duration) {
            self.ticking.now = *self.clock.borrow();
            self.ticking.pause(duration);
            *self.clock.borrow_mut() = self.ticking.now;
        }
    }

    fn machine(directory: &std::path::Path, offered: &str) -> Machine {
        let machine = laid_out(directory);
        machine.write(MEM_SLEEP, offered).expect("written");
        machine
    }

    /// How the test's sleeps go: each resume's length, the first's where
    /// it differs, the deepest state's share, and whether the kernel counts
    /// or refuses each.
    #[derive(Clone, Copy)]
    struct Going {
        resume_ms: i64,
        first_resume_ms: Option<i64>,
        hardware_per_mille: i64,
        counted: bool,
        refused: bool,
    }

    fn asked(
        machine: &Machine,
        resume_ms: i64,
        hardware_per_mille: i64,
        counted: bool,
        refused: bool,
    ) -> crate::record::Record {
        let going = Going {
            resume_ms,
            first_resume_ms: None,
            hardware_per_mille,
            counted,
            refused,
        };
        asked_with(
            machine,
            going,
            &RefCell::new(Vec::new()),
            (&mut Free, UNRECORDED),
        )
    }

    /// Two cycles of ten seconds asked of `machine` as `going` says, each
    /// sleep's alarm and end logged in `sleeps`, each wake held by `hold`
    /// and each resume recorded by `recorder`.
    fn asked_with<R: Recorder>(
        machine: &Machine,
        going: Going,
        sleeps: &RefCell<Vec<(i64, i64)>>,
        (hold, recorder): (&mut impl Hold, Option<&mut R>),
    ) -> crate::record::Record {
        let clock = std::cell::RefCell::new(1_000_700_000_000);
        let mut pace = Shared {
            ticking: Ticking {
                machine: machine.clone(),
                now: 0,
                step: 0,
            },
            clock: &clock,
        };
        let mut sleep = Asleep {
            clock: &clock,
            resume_ms: going.resume_ms,
            first_resume_ms: going.first_resume_ms,
            sleeps,
            hardware_per_mille: going.hardware_per_mille,
            counted: going.counted,
            refused: going.refused,
        };
        measured(
            machine,
            &Settings {
                cycles: Some(2),
                seconds: Some(10),
                ..Settings::default()
            },
            &mut pace,
            &mut sleep,
            hold,
            recorder,
        )
    }

    #[test]
    fn each_resume_is_split_and_a_slow_one_says_which_phase_grew() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        let sleeps = Rc::new(RefCell::new(Vec::new()));
        let going = Going {
            resume_ms: 420,
            first_resume_ms: Some(1_140),
            hardware_per_mille: 980,
            counted: true,
            refused: false,
        };
        let record = asked_with(
            &machine,
            going,
            &sleeps,
            (&mut Free, Some(&mut Tracing::of(&sleeps, (false, false)))),
        );
        assert_eq!(record.verdict, Verdict::Failed);
        let said = record.evidence.join("\n");
        for line in [
            "cycle 1: its resume's phases: wake 1.5 ms, platform-resume 5.0 ms, noirq 1019.0 ms, \
             early 10.0 ms, devices 100.0 ms, complete 1.0 ms, thaw 2.0 ms, program 2.0 ms; the \
             platform woke once; no blank delivered in the 3002.0 ms the trace ran on after the thaw",
            "cycle 2: its resume's phases: wake 1.5 ms, platform-resume 5.0 ms, noirq 299.0 ms,",
            "cycle 1: the resume took 1140 ms, more than 1000 ms",
            "cycle 1: its noirq grew most, to 1019.0 ms against 299.0 ms in the run's resumes within the bound",
        ] {
            assert!(said.contains(line), "{line}\n{said}");
        }
        let value = |name: &str| {
            record
                .measures
                .iter()
                .find(|measure| measure.name == name)
                .map(|measure| measure.value)
        };
        // The slowest resume's phases.
        assert_eq!(value("resume-max-noirq"), Some(1_019_000));
        assert_eq!(value("resume-max-wakes"), Some(1));
        assert_eq!(value("resume-max-first-blank"), None);
    }

    #[test]
    fn a_recorder_that_fails_leaves_each_resume_unsplit_and_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        let going = Going {
            resume_ms: 420,
            first_resume_ms: None,
            hardware_per_mille: 980,
            counted: true,
            refused: false,
        };
        for (failing, why) in [
            ((true, false), "written: permission denied"),
            ((false, true), "read: entity not found"),
        ] {
            let sleeps = Rc::new(RefCell::new(Vec::new()));
            let record = asked_with(
                &machine,
                going,
                &sleeps,
                (&mut Free, Some(&mut Tracing::of(&sleeps, failing))),
            );
            assert_eq!(record.verdict, Verdict::Held, "{record:?}");
            assert!(
                record.evidence.contains(&format!(
                    "cycle 1: its resume was not split: the recorder failed: \
                     /sys/kernel/tracing/instances/atomos-hardware-harness/trace could not be {why}"
                )),
                "{:?}",
                record.evidence
            );
            assert!(
                !record
                    .measures
                    .iter()
                    .any(|measure| measure.name.starts_with("resume-max-")),
                "{record:?}"
            );
        }
    }

    #[test]
    fn the_bracketed_kind_is_the_chosen_one() {
        assert_eq!(chosen("[s2idle] deep\n"), Some("s2idle"));
        assert_eq!(chosen("s2idle [deep]"), Some("deep"));
        assert_eq!(chosen("s2idle deep"), None);
    }

    #[test]
    fn good_cycles_hold_with_their_resume_and_deepest_state_measured() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle] deep\n");
        let record = asked(&machine, 420, 980, true, false);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        let value = |name: &str| {
            record
                .measures
                .iter()
                .find(|measure| measure.name == name)
                .map(|measure| (measure.value, measure.unit))
        };
        assert_eq!(value("cycles"), Some((2, Unit::Count)));
        assert_eq!(value("cycles-failed"), Some((0, Unit::Count)));
        // The tick is taken half the poll's gap early: within the alarm's
        // uncertainty, which the record says.
        assert_eq!(value("resume-max"), Some((420_500, Unit::Microseconds)));
        assert_eq!(value("resume-p50"), Some((420_500, Unit::Microseconds)));
        assert_eq!(
            value("alarm-uncertainty-max"),
            Some((500, Unit::Microseconds))
        );
        assert!(
            record.evidence[0].contains("after the alarm (to within 1 ms)"),
            "{:?}",
            record.evidence
        );
        assert_eq!(
            machine.text("/sys/class/rtc/rtc0/wakealarm").expect("read"),
            "0",
            "the alarm is cleared after every sleep"
        );
        let awake = value("awake-in-sleep-max").expect("measured");
        assert_eq!(awake.1, Unit::Microseconds);
        // Less the half poll the tick is taken early by.
        assert!((199_000..=250_000).contains(&awake.0), "{awake:?}");
        let least = value("deepest-state-least").expect("measured");
        assert!((975..=980).contains(&least.0), "{least:?}");
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.starts_with("cycle 2: asleep"))
        );
        assert_eq!(
            machine.text(MEM_SLEEP).expect("read"),
            "[s2idle] deep\n",
            "a chosen s2idle is left as it was"
        );
    }

    #[test]
    fn deep_sleep_is_turned_to_s2idle_and_put_back() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "s2idle [deep]\n");
        let record = asked(&machine, 300, 990, true, false);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(machine.text(MEM_SLEEP).expect("read"), "deep");
    }

    #[test]
    fn a_slow_shallow_or_uncounted_sleep_fails_the_claim() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        let record = asked(&machine, 1_500, 500, false, false);
        assert_eq!(record.verdict, Verdict::Failed);
        let said = record.evidence.join("\n");
        assert!(said.contains("cycle 1: the resume took 1500 ms"), "{said}");
        assert!(said.contains("cycle 2: the kernel did not count"), "{said}");
        assert!(said.contains("500 per mille"), "{said}");
        let failed = record
            .measures
            .iter()
            .find(|measure| measure.name == "cycles-failed")
            .map(|measure| measure.value);
        // Two cycles, each with two or three faults: two failed cycles.
        assert_eq!(failed, Some(2));
    }

    #[test]
    fn an_alarm_that_cannot_be_cleared_after_a_sleep_fails_its_cycle() {
        struct Locking;
        impl Sleep for Locking {
            fn sleep(&mut self, machine: &Machine) -> Result<(), machine::Error> {
                // The alarm's file made a directory: it cannot be cleared.
                let alarm = machine.path("/sys/class/rtc/rtc0/wakealarm");
                std::fs::remove_file(&alarm).expect("removed");
                std::fs::create_dir(&alarm).expect("made");
                Ok(())
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        let mut pace = Ticking {
            machine: machine.clone(),
            now: 1_000_700_000_000,
            step: 0,
        };
        let record = measured(
            &machine,
            &Settings {
                cycles: Some(1),
                ..Settings::default()
            },
            &mut pace,
            &mut Locking,
            &mut Free,
            UNRECORDED,
        );
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence.iter().any(|line| line.starts_with(
                "cycle 1: the alarm stayed set after the sleep: /sys/class/rtc/rtc0/wakealarm could not be written"
            )),
            "{:?}",
            record.evidence
        );
        assert_eq!(record.measures[1].value, 1, "one failed cycle");
    }

    #[test]
    fn a_refused_sleep_fails_its_cycle_and_clears_the_alarm() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        let record = asked(&machine, 300, 990, true, true);
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence.iter().any(|line| line
                .starts_with("cycle 1: the sleep failed: /none/state could not be written")),
            "{:?}",
            record.evidence
        );
        assert_eq!(
            machine.text("/sys/class/rtc/rtc0/wakealarm").expect("read"),
            "0"
        );
        assert!(
            !record
                .measures
                .iter()
                .any(|measure| measure.name == "resume-max")
        );
    }

    #[test]
    fn a_refused_sleep_whose_alarm_cannot_be_cleared_says_both() {
        struct Unclearing;
        impl Sleep for Unclearing {
            fn sleep(&mut self, machine: &Machine) -> Result<(), machine::Error> {
                // The alarm's file made a directory: it cannot be written.
                let alarm = machine.path("/sys/class/rtc/rtc0/wakealarm");
                std::fs::remove_file(&alarm).expect("removed");
                std::fs::create_dir(&alarm).expect("made");
                machine.write("/none/state", "mem")
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        let mut pace = Ticking {
            machine: machine.clone(),
            now: 1_000_700_000_000,
            step: 0,
        };
        let record = measured(
            &machine,
            &Settings {
                cycles: Some(1),
                ..Settings::default()
            },
            &mut pace,
            &mut Unclearing,
            &mut Free,
            UNRECORDED,
        );
        assert!(
            record.evidence.iter().any(|line| line.contains(
                "the sleep failed, and the alarm stayed set (/sys/class/rtc/rtc0/wakealarm could not be written"
            )),
            "{:?}",
            record.evidence
        );
    }

    #[test]
    fn a_compositor_that_changed_over_the_sleep_fails_the_claim() {
        struct Crashing;
        impl Sleep for Crashing {
            fn sleep(&mut self, machine: &Machine) -> Result<(), machine::Error> {
                std::fs::remove_file(machine.path("/proc/2999/exe")).expect("removed");
                Ok(())
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        std::fs::create_dir_all(machine.path("/proc/2999")).expect("laid out");
        std::os::unix::fs::symlink(crate::session::COMPOSITOR, machine.path("/proc/2999/exe"))
            .expect("linked");
        let mut pace = Ticking {
            machine: machine.clone(),
            now: 1_000_700_000_000,
            step: 0,
        };
        let record = measured(
            &machine,
            &Settings {
                cycles: Some(1),
                ..Settings::default()
            },
            &mut pace,
            &mut Crashing,
            &mut Free,
            UNRECORDED,
        );
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record
                .evidence
                .contains(&"the compositor's processes were [2999] and are []".to_owned())
        );
    }

    #[test]
    fn a_machine_without_s2idle_or_its_files_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[deep]\n");
        let record = asked(&machine, 300, 990, true, false);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(record.evidence, ["the machine offers no s2idle: [deep]"]);
        let none = Machine::under(directory.path().join("none"));
        let record = asked(&none, 300, 990, true, false);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            ["/sys/power/mem_sleep could not be read: No such file or directory (os error 2)"]
        );
    }

    #[test]
    fn a_choice_the_kernel_refuses_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "s2idle [deep]\n");
        // The gates run as a person, whom a read-only file refuses.
        std::fs::set_permissions(
            machine.path(MEM_SLEEP),
            std::os::unix::fs::PermissionsExt::from_mode(0o444),
        )
        .expect("read-only");
        let record = measured(
            &machine,
            &Settings::default(),
            &mut crate::pace::Wall,
            &mut Kernel,
            &mut Free,
            UNRECORDED,
        );
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            ["/sys/power/mem_sleep could not be written: Permission denied (os error 13)"]
        );
    }

    #[test]
    fn a_choice_that_cannot_be_put_back_is_said() {
        struct Replacing;
        impl Sleep for Replacing {
            fn sleep(&mut self, machine: &Machine) -> Result<(), machine::Error> {
                // mem_sleep made a directory: the choice cannot be put back.
                let path = machine.path(MEM_SLEEP);
                std::fs::remove_file(&path).expect("removed");
                std::fs::create_dir(&path).expect("made");
                Ok(())
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "s2idle [deep]\n");
        let mut pace = Ticking {
            machine: machine.clone(),
            now: 1_000_700_000_000,
            step: 0,
        };
        let record = measured(
            &machine,
            &Settings {
                cycles: Some(1),
                ..Settings::default()
            },
            &mut pace,
            &mut Replacing,
            &mut Free,
            UNRECORDED,
        );
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence.contains(
                &"/sys/power/mem_sleep could not be written: Is a directory (os error 21)"
                    .to_owned()
            ),
            "{:?}",
            record.evidence
        );
    }

    /// A hold of the test's own: each wake it was asked to hold, the wake
    /// it lets go without the word, and the tone's level at every other.
    struct Holding {
        held: Vec<(u32, u32)>,
        unanswered: Option<u32>,
        level: i64,
    }

    impl Hold for Holding {
        fn listened(
            &mut self,
            _machine: &Machine,
            wake: u32,
            wakes: u32,
        ) -> Option<Result<Record, Unheard>> {
            self.held.push((wake, wakes));
            if self.unanswered == Some(wake) {
                return Some(Err(Unheard::Unheld(Released::Unanswered(
                    crate::hold::HELD_MOST,
                ))));
            }
            let mut tone = crate::claims::tone::unheard(&format!("wake {wake} heard"));
            tone.verdict = if self.level > 50 {
                Verdict::Held
            } else {
                Verdict::Failed
            };
            tone.measures = vec![
                Measure::new("tone-level", self.level - i64::from(wake), Unit::PerMille),
                Measure::new("tone-deviation", i64::from(wake), Unit::PerMille),
            ];
            Some(Ok(tone))
        }
    }

    fn holding(unanswered: Option<u32>, level: i64) -> Holding {
        Holding {
            held: Vec::new(),
            unanswered,
            level,
        }
    }

    fn going() -> Going {
        Going {
            resume_ms: 420,
            first_resume_ms: None,
            hardware_per_mille: 980,
            counted: true,
            refused: false,
        }
    }

    fn measure(record: &Record, name: &str) -> Option<i64> {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| measure.value)
    }

    /// The machine is held before its first sleep and after each cycle --
    /// the sleep's own judgement made first -- and each listening handed
    /// over is folded into the record, which holds where the tone played on
    /// at every wake.
    #[test]
    fn each_wake_is_held_and_its_listening_folded_into_the_record() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        let mut hold = holding(None, 353);
        let record = asked_with(
            &machine,
            going(),
            &RefCell::new(Vec::new()),
            (&mut hold, UNRECORDED),
        );
        assert_eq!(hold.held, [(0, 2), (1, 2), (2, 2)]);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(measure(&record, "tone-played"), Some(1));
        assert_eq!(measure(&record, "tone-level-least"), Some(351));
        assert_eq!(measure(&record, "tone-deviation-most"), Some(2));
        assert_eq!(measure(&record, "tone-listenings-failed"), Some(0));
        assert!(record.requirements.iter().any(|id| id == "M22.400"));
        let at = |line: &str| record.evidence.iter().position(|said| said == line);
        let cycle = |number: u32| {
            record
                .evidence
                .iter()
                .position(|line| line.starts_with(&format!("cycle {number}: asleep")))
        };
        assert!(at("before the first sleep: the tone: wake 0 heard").is_some());
        assert!(
            at("cycle 2: the tone: wake 2 heard") > cycle(2),
            "{:?}",
            record.evidence
        );
    }

    /// The breakers: a wake whose tone did not play on, one the bound let go
    /// without the word, and wakes that could not be held at all each fail
    /// a record whose sleeps held, with the reason.
    #[test]
    fn a_wake_that_did_not_play_on_or_was_not_held_fails_the_record_with_its_reason() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        let mut silent = holding(None, 0);
        let record = asked_with(
            &machine,
            going(),
            &RefCell::new(Vec::new()),
            (&mut silent, UNRECORDED),
        );
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(measure(&record, "tone-listenings-failed"), Some(3));
        let mut unanswered = holding(Some(2), 353);
        let record = asked_with(
            &machine,
            going(),
            &RefCell::new(Vec::new()),
            (&mut unanswered, UNRECORDED),
        );
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence.iter().any(|line| line
                == "cycle 2: the tone was not listened to: the wake was not held for it: no word \
                    of the controller came within 300 s"),
            "{:?}",
            record.evidence
        );
        let record = asked_with(
            &machine,
            going(),
            &RefCell::new(Vec::new()),
            (&mut Unholdable("no socket".to_owned()), UNRECORDED),
        );
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(measure(&record, "tone-listenings-failed"), Some(3));
        assert!(record.evidence.iter().any(|line| line
            == "before the first sleep: the tone was not listened to: the wakes could not be \
                held: no socket"));
        // A refused sleep's wake is held as well: the tone is checked
        // after every cycle the claim ran.
        let mut hold = holding(None, 353);
        let refused = asked_with(
            &machine,
            Going {
                refused: true,
                ..going()
            },
            &RefCell::new(Vec::new()),
            (&mut hold, UNRECORDED),
        );
        assert_eq!(refused.verdict, Verdict::Failed);
        assert_eq!(hold.held, [(0, 2), (1, 2), (2, 2)]);
    }

    /// A run whose wakes are not held for the tone says so, and its kind:
    /// it never reads as if M22.400's check had passed.
    #[test]
    fn a_run_without_the_tone_says_the_check_was_not_made() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        let record = asked_with(
            &machine,
            going(),
            &RefCell::new(Vec::new()),
            (&mut Free, UNRECORDED),
        );
        assert_eq!(record.verdict, Verdict::Held);
        assert_eq!(measure(&record, "tone-played"), Some(0));
        assert_eq!(measure(&record, "tone-listenings-failed"), None);
        assert!(!record.requirements.iter().any(|id| id == "M22.400"));
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "M22.400's check of the tone after each wake was not made: the wakes were not \
                 held for it (suspend --tone)"
            )
        );
    }

    /// Asked for the tone where the service manager gave no notification
    /// socket, the wakes cannot be held; a machine without its files is
    /// unmet before any is.
    #[test]
    fn the_tone_asked_without_the_service_manager_s_socket_holds_no_wake() {
        let directory = tempfile::tempdir().expect("a directory");
        let record = super::notified(
            &Machine::under(directory.path()),
            &Settings {
                tone: true,
                ..Settings::default()
            },
            None,
        );
        assert_eq!(record.verdict, Verdict::Unmet);
    }

    #[test]
    fn the_claim_on_a_machine_without_its_files_is_unmet_at_once() {
        let directory = tempfile::tempdir().expect("a directory");
        let record = super::run(&Machine::under(directory.path()), &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(record.claim, "suspend");
    }

    #[test]
    fn the_kernel_is_asked_by_mem_in_its_state_file() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        Kernel.sleep(&machine).expect("written");
        assert_eq!(machine.text(STATE).expect("read"), "mem");
    }
}
