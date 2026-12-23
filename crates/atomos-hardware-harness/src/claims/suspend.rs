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

use std::time::Duration;

use atomos_frametrace::statistics::quantile;

use crate::command::Settings;
use crate::machine::{self, Machine};
use crate::pace::{Pace, Wall, microseconds};
use crate::record::{Measure, Record, Unit, Verdict};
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

/// How long the machine is left between cycles, for its devices to settle.
const SETTLE: Duration = Duration::from_secs(3);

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
    measured(machine, settings, &mut Wall, &mut Kernel)
}

/// The claim asked of `machine`, its time read and its waits made by
/// `pace` and its sleeps by `sleep`.
pub fn measured(
    machine: &Machine,
    settings: &Settings,
    pace: &mut impl Pace,
    sleep: &mut impl Sleep,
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
    for switch in TIMELINE {
        if machine
            .text(switch)
            .is_ok_and(|switched| switched.trim() == "1")
        {
            record.evidence.push(format!(
                "{switch} is on: the kernel prints the sleeps' timeline, which lengthens each resume"
            ));
        }
    }
    let sessions = session::compositors(machine);
    let mut slept = Vec::new();
    // Each failed cycle's faults, and the cycles that failed: a cycle with
    // several faults is one failed cycle.
    let mut faults = Vec::new();
    let mut failed: u32 = 0;
    for cycle in 1..=cycles {
        let measured = one(machine, pace, sleep, seconds);
        sleep.woken(machine);
        let found = match measured {
            Ok(sleep) => {
                record.evidence.push(format!(
                    "cycle {cycle}: asleep {} ms, resumed {} ms after the alarm (to within {} ms), the deepest state {} per mille",
                    sleep.asleep / 1_000_000,
                    sleep.resume / 1_000_000,
                    (sleep.uncertainty + 999_999) / 1_000_000,
                    sleep.hardware_share()
                ));
                let found = sleep.faults();
                slept.push(sleep);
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
                .map(|fault| format!("cycle {cycle}: {fault}")),
        );
        pace.pause(SETTLE);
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
    judged(record, &slept, (cycles, failed), faults)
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

/// The claim's record, its measures and verdict from the cycles `slept`,
/// the cycles asked and failed, and every fault found.
fn judged(
    mut record: Record,
    slept: &[Slept],
    (cycles, failed): (u32, u32),
    faults: Vec<String>,
) -> Record {
    let resumes: Vec<i64> = slept
        .iter()
        .map(|sleep| microseconds(sleep.resume))
        .collect();
    let shares: Vec<i64> = slept.iter().map(Slept::hardware_share).collect();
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
    if let Some(most) = slept.iter().map(Slept::awake).max() {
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
    use super::{Kernel, MEM_SLEEP, STATE, Sleep, TIMELINE, chosen, measured};
    use crate::command::Settings;
    use crate::machine::{self, Machine};
    use crate::record::{Unit, Verdict};
    use crate::sleep::tests::{Ticking, laid_out};

    /// A sleep of a test's own: the clock moves on to `resume_ms` after the
    /// alarm, and the kernel's counts move as `counted` says.
    struct Asleep<'a> {
        clock: &'a std::cell::RefCell<i64>,
        resume_ms: i64,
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
            *self.clock.borrow_mut() = at + self.resume_ms * 1_000_000;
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

    fn asked(
        machine: &Machine,
        resume_ms: i64,
        hardware_per_mille: i64,
        counted: bool,
        refused: bool,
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
            resume_ms,
            hardware_per_mille,
            counted,
            refused,
        };
        measured(
            machine,
            &Settings {
                cycles: Some(2),
                seconds: Some(10),
                samples: None,
            },
            &mut pace,
            &mut sleep,
        )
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
