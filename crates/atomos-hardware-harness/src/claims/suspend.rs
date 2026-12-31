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
//! [`crate::sleep::RESUME_MOST_US`], the platform's deepest state (S0ix)
//! held at least [`crate::sleep::HARDWARE_SLEEP_LEAST`] thousandths of the
//! time asleep and the processor's package was in C10 for at least
//! [`crate::sleep::PACKAGE_C10_LEAST`] of it; the claim holds when every
//! cycle did and the compositor that slept is the one that woke.
//!
//! The package's C10 is read from its counter ([`crate::sleep::PACKAGE_C10`])
//! just before and after each sleep. Where the counter was read and did not
//! say it ([`crate::sleep::Package`]) -- it wrapped, as the kernel's
//! microseconds do every 2^64 / frequency of them, or went back, each said
//! with both readings, or it could not be read as a number -- the package
//! is held by the deepest state where that held its bound and is the
//! platform's `SLP_S0` as `intel_pmc_core` counts it, "achieved only when
//! CPU is in PKG C10" (Linux's
//! `Documentation/firmware-guide/acpi/lpit.rst:32-33`), so that each of its
//! microseconds is one of the package's in C10
//! ([`crate::sleep::Slept::package_by_deepest_state`]); where it did not hold
//! its bound, the cycle fails on it. A machine that has no counter's file,
//! or whose deepest state `intel_pmc_core` does not count, leaves such a
//! cycle unjudged and the claim unmet where no cycle failed: half of what
//! it asks went unanswered.
//!
//! Each cycle says what woke it ([`crate::sleep::Wakeup`]), and the record
//! names the first cycle that failed with its wake: a run of M22.33's 200
//! cycles (`--cycles 200`) that fails says where it began to, and by what
//! the machine was woken then.
//!
//! Each cycle's resume is split into its phases by the kernel's own trace
//! of it ([`crate::resume`]), read after the cycle's pause to settle, so
//! that a resume over its bound says which phase grew against the run's
//! resumes within it; the slowest resume's phases are measured.

use std::time::Duration;

use atomos_statistics::Sample;

use crate::command::Settings;
use crate::machine::{self, Machine};
use crate::pace::{Pace, Wall, microseconds};
use crate::record::{Measure, Record, Unit, Verdict};
use crate::resume::recorder::{Recorder, Span};
use crate::resume::{self, Split};
use crate::session;
use crate::sleep::{self, Package, Slept, Sources, Statistics, Wakeup};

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

/// The switches that make the kernel print a sleep's timeline -- each
/// device's callback and its time, each phase's time -- which lengthen the
/// resume by their printing.
pub const TIMELINE: [&str; 2] = ["/sys/power/pm_print_times", "/sys/power/pm_debug_messages"];

/// How the machine is put to sleep.
pub trait Sleep {
    /// The machine asleep until it wakes.
    ///
    /// # Errors
    ///
    /// Where the kernel refused or failed the sleep.
    fn sleep(&mut self, machine: &Machine) -> Result<(), machine::Error>;

    /// What is done once a cycle is measured, outside the time it is
    /// measured in: nothing, but where the sleep's timeline is kept.
    fn woken(&mut self, _machine: &Machine) {}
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
    resume::recording(machine, Span::Resume, |recorder| {
        measured(machine, settings, &mut Wall, &mut Kernel, recorder)
    })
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
/// `pace`, its sleeps by `sleep` and each resume recorded by `recorder`,
/// where there is one.
pub fn measured<R: Recorder>(
    machine: &Machine,
    settings: &Settings,
    pace: &mut impl Pace,
    sleep: &mut impl Sleep,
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
    timeline_said(machine, &mut record.evidence);
    let sessions = session::compositors(machine);
    let slp_s0 = sleep::deepest_state_is_slp_s0(machine);
    let mut measured = Vec::new();
    // Each failed cycle's faults, and the cycles that failed: a cycle with
    // several faults is one failed cycle.
    let mut faults = Vec::new();
    let mut failed: u32 = 0;
    // The first cycle that failed, with what woke it where it slept.
    let mut first_failed: Option<(u32, Option<Wakeup>)> = None;
    for number in 1..=cycles {
        let began = recorder
            .as_deref_mut()
            .map(|recorder| recorder.begin(&mut || pace.now()));
        let cycle = one(machine, pace, sleep, (seconds, slp_s0));
        pace.pause(SETTLE);
        let mut woken = None;
        let found = match cycle {
            Ok((slept, woke)) => {
                record.evidence.push(cycle_said(number, &slept, &woke));
                woken = Some(woke);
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
        // Outside the time the cycle is measured in, and after its resume's
        // trace is read, so that neither holds it.
        sleep.woken(machine);
        if !found.is_empty() {
            failed += 1;
            first_failed.get_or_insert((number, woken));
        }
        faults.extend(
            found
                .into_iter()
                .map(|fault| format!("cycle {number}: {fault}")),
        );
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
    judged(record, &measured, (cycles, failed, first_failed), faults)
}

/// What cycle `number` said of its sleep `slept`, woken by `woke`: how
/// long it slept and resumed, and its shares of the deepest states.
fn cycle_said(number: u32, slept: &Slept, woke: &Wakeup) -> String {
    format!(
        "cycle {number}: asleep {} ms, resumed {} ms after the alarm (to within {} ms), the deepest state {} per mille, the package in C10 {}, woken by {woke}",
        slept.asleep / 1_000_000,
        slept.resume / 1_000_000,
        (slept.uncertainty + 999_999) / 1_000_000,
        slept.hardware_share(),
        slept.package_said(),
    )
}

/// Each of the kernel's switches of the sleeps' timeline ([`TIMELINE`])
/// that is on, said in `evidence`: the timeline it prints lengthens each
/// resume.
fn timeline_said(machine: &Machine, evidence: &mut Vec<String>) {
    for switch in TIMELINE {
        if machine
            .text(switch)
            .is_ok_and(|switched| switched.trim() == "1")
        {
            evidence.push(format!(
                "{switch} is on: the kernel prints the sleeps' timeline, which lengthens each resume"
            ));
        }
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
    (seconds, slp_s0): (u32, bool),
) -> Result<(Slept, Wakeup), Unslept> {
    let before = Statistics::of(machine).map_err(Unslept::Statistics)?;
    let sources = Sources::of(machine);
    let alarm = sleep::arm(machine, pace, seconds).map_err(Unslept::Armed)?;
    // The package's residency is read just around the sleep, so that it is
    // the sleep's alone: not the wait for the alarm, nor what is read after
    // the wake; the wall clock around both readings bounds what a wrap of
    // its counter leaves.
    let reading = pace.now();
    let c10_before = sleep::package_c10(machine);
    let start = pace.now();
    let asleep = sleep.sleep(machine);
    let back = pace.now();
    let c10_after = sleep::package_c10(machine);
    let read = pace.now();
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
    Ok((
        Slept::measured(&alarm, start, back, &before, &after).with_package(
            (c10_before, c10_after),
            read - reading,
            slp_s0,
        ),
        Wakeup::of(machine, &sources),
    ))
}

/// The claim's record, its measures and verdict from the cycles
/// `measured`, the cycles asked and failed and the first that failed with
/// what woke it, where it slept, and every fault found.
fn judged(
    mut record: Record,
    measured: &[Cycle],
    (cycles, failed, first_failed): (u32, u32, Option<(u32, Option<Wakeup>)>),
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
    if let Some((number, woke)) = first_failed {
        record.measures.push(Measure::new(
            "first-failed-cycle",
            i64::from(number),
            Unit::Count,
        ));
        faults.insert(0, first_failed_said(number, woke.as_ref()));
    }
    if let Ok(resumes) = Sample::of_integers(&resumes) {
        for (name, value) in [
            ("resume-p50", resumes.median_rounded()),
            ("resume-max", resumes.most_rounded()),
        ] {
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
    let packages: Vec<i64> = slept
        .iter()
        .filter_map(|sleep| sleep.package_share())
        .collect();
    for (name, shares) in [
        ("deepest-state-least", &shares),
        ("package-c10-least", &packages),
    ] {
        if let Some(least) = shares.iter().min() {
            record
                .measures
                .push(Measure::new(name, *least, Unit::PerMille));
        }
    }
    let (held, unjudged) = package_unsaid(&slept);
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
        "bounds: a resume within {} ms, the deepest state at least {} per mille and the package in C10 at least {} per mille of each sleep",
        sleep::RESUME_MOST_US / 1_000,
        sleep::HARDWARE_SLEEP_LEAST,
        sleep::PACKAGE_C10_LEAST
    ));
    record.evidence.extend(held);
    if !faults.is_empty() {
        record.verdict = Verdict::Failed;
        record.evidence.extend(faults);
    } else if !unjudged.is_empty() {
        record.verdict = Verdict::Unmet;
        record.evidence.extend(unjudged);
    }
    record
}

/// What the cycles `slept` left unsaid of their package's C10: a line of
/// the cycles whose deepest state held it, where any did, and a line for
/// each kind of cycle whose package was not judged, none where it was
/// judged in each. A cycle whose counter was read and did not say it is
/// held by its deepest state where that held its bound on a machine whose
/// deepest state `intel_pmc_core` counts
/// ([`Slept::package_by_deepest_state`]), and fails on the deepest state
/// where it did not hold: in a cycle that held, the package is left
/// unjudged only on a machine without the counter's file, or whose
/// deepest state `intel_pmc_core` does not count.
fn package_unsaid(slept: &[&Slept]) -> (Option<String>, Vec<String>) {
    let count = |kind: fn(&Slept) -> bool| slept.iter().filter(|cycle| kind(cycle)).count();
    let by_deepest_state = count(Slept::package_by_deepest_state);
    let held = (by_deepest_state > 0).then(|| {
        format!(
            "the package's C10 of {by_deepest_state} of the {} sleeps held by the deepest state: its counter did not say it, and the deepest state, reached only with the package in C10, held at least {} per mille",
            slept.len(),
            sleep::HARDWARE_SLEEP_LEAST
        )
    });
    let no_file = count(|cycle| matches!(cycle.package, Package::NoFile));
    let elsewhere = count(|cycle| {
        matches!(
            cycle.package,
            Package::Wrapped { .. } | Package::WentBack { .. } | Package::Unread
        ) && !cycle.slp_s0
    });
    let mut unjudged = Vec::new();
    if no_file > 0 {
        unjudged.push(format!(
            "the package's C10 was not said of {no_file} of the {} sleeps: the machine has no {} -- its firmware names no low-power idle residency",
            slept.len(),
            sleep::PACKAGE_C10
        ));
    }
    if elsewhere > 0 {
        unjudged.push(format!(
            "the package's C10 was not said of {elsewhere} of the {} sleeps by its counter, and the deepest state holds it only as intel_pmc_core counts it, which serves no device here",
            slept.len()
        ));
    }
    (held, unjudged)
}

/// What the first cycle that failed, `number`, says: what woke it, or
/// that it was not measured.
fn first_failed_said(number: u32, woke: Option<&Wakeup>) -> String {
    match woke {
        Some(woke) => format!("the first cycle that failed: cycle {number}, woken by {woke}"),
        None => format!("the first cycle that failed: cycle {number}, which was not measured"),
    }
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

    use super::{Kernel, MEM_SLEEP, STATE, Sleep, TIMELINE, chosen, measured};
    use crate::command::Settings;
    use crate::machine::{self, Machine};
    use crate::record::{Unit, Verdict};
    use crate::resume::recorder::{Instance, Recorder};
    use crate::resume::tests::Tracing;
    use crate::sleep::PACKAGE_C10;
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
        /// Where the package's counter wraps, where it does.
        c10_modulus: Option<i64>,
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
            // The package in C10 as long as the platform in S0ix, where the
            // machine says it, wrapped where it wraps; the RTC's wakeup
            // source counts its alarm.
            if let Ok(package) = machine.integer(PACKAGE_C10) {
                let counted = package + hardware;
                let said = self
                    .c10_modulus
                    .map_or(counted, |modulus| counted % modulus);
                machine.write(PACKAGE_C10, &said.to_string())?;
            }
            if let Ok(events) = machine.integer(RTC_EVENTS) {
                machine.write(RTC_EVENTS, &(events + 1).to_string())?;
            }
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

    /// Where the test's RTC counts its wakeup events.
    const RTC_EVENTS: &str = "/sys/class/wakeup/wakeup1/event_count";

    /// Where the test's `intel_pmc_core` serves its device.
    const PMC_DEVICE: &str = "/sys/bus/platform/drivers/intel_pmc_core/INT33A1:00";

    /// A machine that offers `offered`, says its package's C10, counts its
    /// deepest state by `intel_pmc_core` and says what woke it: the ACPI's
    /// interrupt and the RTC's wakeup source.
    fn machine(directory: &std::path::Path, offered: &str) -> Machine {
        let machine = laid_out(directory);
        machine.write(MEM_SLEEP, offered).expect("written");
        for directory in [
            "/sys/devices/system/cpu/cpuidle",
            PMC_DEVICE,
            "/sys/class/wakeup/wakeup1",
            "/sys/kernel/irq/9",
        ] {
            std::fs::create_dir_all(machine.path(directory)).expect("laid out");
        }
        for (file, value) in [
            (PACKAGE_C10, "70000000\n"),
            ("/sys/class/wakeup/wakeup1/name", "rtc0\n"),
            (RTC_EVENTS, "3\n"),
            (crate::sleep::WAKEUP_IRQ, "9\n"),
            ("/sys/kernel/irq/9/actions", "acpi\n"),
        ] {
            machine.write(file, value).expect("written");
        }
        machine
    }

    /// How the test's sleeps go: each resume's length, the first's where
    /// it differs, the deepest state's share, where the package's counter
    /// wraps, and whether the kernel counts or refuses each.
    #[derive(Clone, Copy)]
    struct Going {
        resume_ms: i64,
        first_resume_ms: Option<i64>,
        hardware_per_mille: i64,
        c10_modulus: Option<i64>,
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
            c10_modulus: None,
            counted,
            refused,
        };
        asked_with(machine, going, &RefCell::new(Vec::new()), UNRECORDED)
    }

    /// Two cycles of ten seconds asked of `machine` as `going` says, each
    /// sleep's alarm and end logged in `sleeps`, each resume recorded by
    /// `recorder`.
    fn asked_with<R: Recorder>(
        machine: &Machine,
        going: Going,
        sleeps: &RefCell<Vec<(i64, i64)>>,
        recorder: Option<&mut R>,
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
            c10_modulus: going.c10_modulus,
            counted: going.counted,
            refused: going.refused,
        };
        measured(
            machine,
            &Settings {
                cycles: Some(2),
                seconds: Some(10),
                samples: None,
                app: None,
            },
            &mut pace,
            &mut sleep,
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
            c10_modulus: None,
            counted: true,
            refused: false,
        };
        let record = asked_with(
            &machine,
            going,
            &sleeps,
            Some(&mut Tracing::of(&sleeps, (false, false))),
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
            c10_modulus: None,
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
                Some(&mut Tracing::of(&sleeps, failing)),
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
    fn a_timeline_switched_on_is_said_for_what_it_costs_the_resume() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle] deep\n");
        machine.write(TIMELINE[0], "1\n").expect("written");
        machine.write(TIMELINE[1], "0\n").expect("written");
        let record = asked(&machine, 420, 980, true, false);
        assert_eq!(
            record.evidence[0],
            "/sys/power/pm_print_times is on: the kernel prints the sleeps' timeline, which lengthens each resume"
        );
        assert!(
            !record.evidence[1].contains("pm_debug_messages"),
            "{:?}",
            record.evidence
        );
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

    /// Verifies: REQ-TEST-905. Technique: partition. Oracle: specification.
    #[test]
    fn the_first_cycle_that_failed_is_named_with_what_woke_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        let record = asked(&machine, 1_500, 980, true, false);
        assert_eq!(record.verdict, Verdict::Failed);
        let value = |name: &str| {
            record
                .measures
                .iter()
                .find(|measure| measure.name == name)
                .map(|measure| measure.value)
        };
        assert_eq!(value("cycles-failed"), Some(2));
        assert_eq!(value("first-failed-cycle"), Some(1));
        assert_eq!(value("package-c10-least"), value("deepest-state-least"));
        let least = value("deepest-state-least").expect("measured");
        assert!(
            record.evidence[0].ends_with(&format!(
                "the deepest state {least} per mille, the package in C10 {least} per mille, \
                 woken by IRQ 9 (acpi), the wakeup sources that counted an event over it: rtc0"
            )),
            "{:?}",
            record.evidence
        );
        // The first failure leads the faults, after the bounds.
        let bounds = record
            .evidence
            .iter()
            .position(|line| line.starts_with("bounds: "))
            .expect("said");
        assert_eq!(
            record.evidence[bounds + 1],
            "the first cycle that failed: cycle 1, woken by IRQ 9 (acpi), the wakeup sources that \
             counted an event over it: rtc0"
        );
    }

    /// Verifies: REQ-TEST-905. Technique: partition. Oracle: specification.
    #[test]
    fn a_cycle_that_was_not_measured_is_named_first_as_one() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        let record = asked(&machine, 300, 990, true, true);
        assert!(
            record.evidence.contains(
                &"the first cycle that failed: cycle 1, which was not measured".to_owned()
            ),
            "{:?}",
            record.evidence
        );
    }

    /// Verifies: REQ-TEST-905. Technique: partition. Oracle: specification.
    #[test]
    fn a_wake_no_interrupt_and_no_source_names_is_said_so() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        for gone in [RTC_EVENTS, crate::sleep::WAKEUP_IRQ] {
            std::fs::remove_file(machine.path(gone)).expect("removed");
        }
        let record = asked(&machine, 420, 980, true, false);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert!(
            record.evidence[0].ends_with(
                "woken by no interrupt the kernel names, no wakeup source counting an event"
            ),
            "{:?}",
            record.evidence
        );
    }

    /// Verifies: REQ-TEST-905. Technique: partition. Oracle: specification.
    #[test]
    fn a_machine_that_does_not_say_its_package_s_c10_leaves_good_cycles_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        std::fs::remove_file(machine.path(PACKAGE_C10)).expect("removed");
        let record = asked(&machine, 420, 980, true, false);
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "the package's C10 was not said of 2 of the 2 sleeps: the machine has no \
                 /sys/devices/system/cpu/cpuidle/low_power_idle_cpu_residency_us -- its \
                 firmware names no low-power idle residency"
            )
        );
        assert!(
            record.evidence[0].contains(
                "the package in C10 unsaid: the machine has no \
                 /sys/devices/system/cpu/cpuidle/low_power_idle_cpu_residency_us, woken by"
            ),
            "{:?}",
            record.evidence
        );
        assert!(
            !record
                .measures
                .iter()
                .any(|measure| measure.name == "package-c10-least")
        );
        // A cycle that failed outweighs what was not said.
        let record = asked(&machine, 1_500, 980, true, false);
        assert_eq!(record.verdict, Verdict::Failed);
    }

    /// Verifies: REQ-TEST-905. Technique: partition. Oracle: specification.
    #[test]
    fn a_cycle_whose_counter_wrapped_is_held_by_its_deepest_state_or_fails_on_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), "[s2idle]\n");
        // The counter at 70 s wraps at 72 s: within the first sleep.
        let going = |hardware_per_mille| Going {
            resume_ms: 420,
            first_resume_ms: None,
            hardware_per_mille,
            c10_modulus: Some(72_000_000),
            counted: true,
            refused: false,
        };
        let record = asked_with(&machine, going(980), &RefCell::new(Vec::new()), UNRECORDED);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        let after = machine.integer(PACKAGE_C10).expect("read");
        for line in [
            "the package in C10 unsaid by its counter, which wrapped: 70000000 us before the \
             sleep, "
                .to_owned(),
            " us after; held by the deepest state, reached only with the package in C10, woken by"
                .to_owned(),
            "the package's C10 of 1 of the 2 sleeps held by the deepest state: its counter did \
             not say it, and the deepest state, reached only with the package in C10, held at \
             least 900 per mille"
                .to_owned(),
            "cycle 2: asleep".to_owned(),
        ] {
            assert!(
                record.evidence.iter().any(|said| said.contains(&line)),
                "{line}\n{:?}",
                record.evidence
            );
        }
        // The second sleep counted on from the wrapped value, and was spent.
        assert!(after < 70_000_000, "{after}");
        assert!(
            record
                .measures
                .iter()
                .any(|measure| measure.name == "package-c10-least"),
            "{record:?}"
        );
        // A deepest state short of its bound holds no package: the cycle
        // fails on the deepest state, its counter said to have wrapped.
        machine.write(PACKAGE_C10, "70000000\n").expect("written");
        let record = asked_with(&machine, going(500), &RefCell::new(Vec::new()), UNRECORDED);
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence[0].contains(
                "the package in C10 unsaid by its counter, which wrapped: 70000000 us before the \
                 sleep, "
            ) && record.evidence[0].contains(" us after, woken by"),
            "{:?}",
            record.evidence
        );
        assert!(
            !record
                .evidence
                .iter()
                .any(|said| said.contains("held by the deepest state")),
            "{:?}",
            record.evidence
        );
        // A deepest state `intel_pmc_core` does not count holds no package:
        // the cycle is left unjudged, and the claim unmet.
        machine.write(PACKAGE_C10, "70000000\n").expect("written");
        std::fs::remove_dir(machine.path(PMC_DEVICE)).expect("removed");
        let record = asked_with(&machine, going(980), &RefCell::new(Vec::new()), UNRECORDED);
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "the package's C10 was not said of 1 of the 2 sleeps by its counter, and the \
                 deepest state holds it only as intel_pmc_core counts it, which serves no device \
                 here"
            )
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
