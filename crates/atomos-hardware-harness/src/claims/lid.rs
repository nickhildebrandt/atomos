// SPDX-License-Identifier: Apache-2.0

//! `lid`: closing the lid puts the machine to sleep, and it wakes (the
//! rulebook's R21.4, "lid closed: suspend", and its resume within 1.0 s on
//! the laptop; roadmap M22.33's lid; decision 0263). It traces to what it
//! asks alone: the lock (R22.48, M22.11) is named in its evidence, unasked.
//!
//! The lid is the harness's own ([`crate::input::Lid`]): a switch made
//! through uinput, which udev tags as a power switch and logind opens as it
//! opens the machine's. The claim waits until logind holds the switch's
//! event node, arms the RTC's alarm ([`crate::sleep`]), closes the lid and
//! watches the kernel's count of sleeps every 10 ms (`LOOK`): logind, not the
//! harness, puts the machine to sleep. Once the count has grown the machine
//! is awake again -- the harness was frozen with every process -- and the
//! lid is opened and the alarm cleared.
//!
//! **The sleep is the widest gap between two looks**, on the wall clock:
//! it began after the look before that gap and the harness ran again at the
//! look after it. The count alone cannot place it: the kernel thaws the
//! processes before it counts the sleep (`pm_suspend` counts it after
//! `enter_state` returned), so the first look after a resume can still find
//! the count unchanged -- on the test laptop it did, and a sleep placed
//! after that look was measured as 780 ms long and ending before it began
//! (2026-12-22). The sleep is judged as `suspend` judges one, from the
//! alarm to the harness running again.
//!
//! **The alarm is always far enough ahead.** logind ignores the lid for
//! [`HOLDOFF`] after a boot or a resume, and then sleeps at once if it is
//! still closed: a lid closed just after a resume sleeps the machine up to
//! [`HOLDOFF`] later. An alarm that had fired by then would leave the
//! machine asleep with nothing to wake it. So the alarm is set `seconds`
//! plus [`HOLDOFF`] plus [`LEAD`] after its tick -- no `seconds` can make it
//! nearer -- and the lid is closed only while the alarm is still
//! [`HOLDOFF`] plus [`LEAD`] away.
//!
//! The resume is split into its phases by the kernel's own trace of it
//! ([`crate::resume`]), read once the trace has run on for
//! [`resume::FOLLOWED`] after the harness ran again, so that a resume over
//! its bound says which of its phases was the longest; the phases are
//! measured. Its `program` phase holds up to one `LOOK` more than
//! `suspend`'s: the pause between two looks that the sleep froze runs on to
//! its end after the thaw.
//!
//! The lock is not asked: the lock before sleep and the lock screen as the
//! first frame after it are roadmap M22.11, not built; until then the claim
//! is the sleep's alone.

use std::time::Duration;

use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use crate::command::Settings;
use crate::injection;
use crate::input::{self, Lid, Maker, Uinput};
use crate::machine::{self, Machine};
use crate::pace::{Pace, Wall, microseconds};
use crate::resume;
use crate::resume::recorder::{self, Recorder};
use crate::session;
use crate::sleep::{self, Slept, Statistics};

/// The claim's word.
pub const CLAIM: &str = "lid";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 3] = ["R21.4", "M22.33", "0263"];

/// Seconds asleep at the least where none are given: the alarm fires this
/// long after logind's [`HOLDOFF`] and the [`LEAD`] would have ended.
pub const SECONDS: u32 = 20;

/// How long logind ignores the lid after a boot or a resume, its
/// `HoldoffTimeoutSec=`, systemd's default, which the images keep.
pub const HOLDOFF: Duration = Duration::from_secs(30);

/// How much further ahead than [`HOLDOFF`] the alarm is kept, for logind's
/// own steps to the sleep.
pub const LEAD: Duration = Duration::from_secs(10);

/// The login manager's program, whose descriptors say it holds the lid.
pub const LOGIND: &str = "/usr/lib/systemd/systemd-logind";

/// How long logind is given to open the lid, and to sleep the machine
/// after the alarm was due.
const PATIENCE: Duration = Duration::from_secs(30);

/// How often the machine is looked at while it is waited for.
const LOOK: Duration = Duration::from_millis(10);

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Conclusion {
    resume::recording(machine, |recorder| {
        measured(machine, settings, &mut Wall, &Uinput::of(machine), recorder)
    })
}

/// Waits, looking every [`LOOK`], until `done` or `until` on the wall
/// clock; whether it was done.
fn waited(pace: &mut impl Pace, until: i64, mut done: impl FnMut() -> bool) -> bool {
    loop {
        if done() {
            return true;
        }
        if pace.now() >= until {
            return false;
        }
        pace.pause(LOOK);
    }
}

/// The claim asked of `machine`, its time read and its waits made by
/// `pace`, its lid made by `maker` and its resume recorded by `recorder`,
/// where there is one.
pub fn measured<M: Maker, R: Recorder>(
    machine: &Machine,
    settings: &Settings,
    pace: &mut impl Pace,
    maker: &M,
    mut recorder: Option<&mut R>,
) -> Conclusion {
    let seconds = settings.seconds.unwrap_or(SECONDS);
    let mut record = Conclusion {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Failed,
        measures: Vec::new(),
        evidence: vec![
            "the lock is not asked: the lock before sleep and the lock screen after it (R22.48) are roadmap M22.11, not built".to_owned(),
        ],
    };
    let lid = match Lid::made_by(maker) {
        Ok(lid) => lid,
        Err(error) => {
            record.verdict = Verdict::Unmet;
            record.evidence.push(format!(
                "the virtual lid was not made: {}",
                atomos_error::said(&error)
            ));
            return record;
        }
    };
    let node = lid
        .system_name()
        .ok()
        .and_then(|system| injection::event_node(machine, &system));
    let Some(node) = node else {
        record
            .evidence
            .push("the virtual lid has no event node".to_owned());
        return record;
    };
    let patience = i64::try_from(PATIENCE.as_nanos()).unwrap_or(i64::MAX);
    let until = pace.now() + patience;
    if !waited(pace, until, || session::holds(machine, LOGIND, &node)) {
        record.evidence.push(format!(
            "logind did not open the lid's {node} within {PATIENCE:?}"
        ));
        return record;
    }
    record
        .evidence
        .push(format!("logind holds the lid's {node}"));
    let sessions = session::compositors(machine);
    let began = recorder
        .as_deref_mut()
        .map(|recorder| recorder.begin(pace.now()));
    let slept = match closed(machine, pace, &lid, seconds, patience) {
        Ok(slept) => slept,
        Err(error) => {
            record.evidence.push(atomos_error::said(&error));
            return record;
        }
    };
    record.measures.extend([
        Measure::new(
            "closed-to-sleep",
            microseconds(slept.closed),
            Unit::Microseconds,
        ),
        Measure::new(
            "resume",
            microseconds(slept.sleep.resume),
            Unit::Microseconds,
        ),
        Measure::new(
            "deepest-state",
            slept.sleep.hardware_share(),
            Unit::PerMille,
        ),
    ]);
    record.evidence.push(format!(
        "logind slept the machine {} ms after the lid closed (to within {} ms); asleep {} ms, resumed {} ms after the alarm (to within {} ms), the deepest state {} per mille",
        slept.closed / 1_000_000,
        LOOK.as_millis(),
        slept.sleep.asleep / 1_000_000,
        slept.sleep.resume / 1_000_000,
        (slept.sleep.uncertainty + 999_999) / 1_000_000,
        slept.sleep.hardware_share()
    ));
    let mut faults = slept.sleep.faults();
    if let Some((recorder, began)) = recorder.zip(began) {
        faults.extend(split(&mut record, pace, recorder, began, &slept.sleep));
    }
    let woke = session::compositors(machine);
    if woke != sessions {
        faults.push(format!(
            "the compositor's processes were {sessions:?} and are {woke:?}"
        ));
    }
    if faults.is_empty() {
        record.verdict = Verdict::Held;
    }
    record.evidence.extend(faults);
    record
}

/// The resume of `slept` split from what `recorder` recorded since it
/// `began`, once the trace has run on for [`resume::FOLLOWED`]: said in
/// `record` and its phases measured; where the resume was over its bound,
/// the fault that names its longest phase.
fn split(
    record: &mut Conclusion,
    pace: &mut impl Pace,
    recorder: &mut impl Recorder,
    began: Result<(), recorder::Error>,
    slept: &Slept,
) -> Option<String> {
    pace.pause(resume::FOLLOWED);
    let split = resume::noted(
        resume::recorded(recorder, began, pace.now(), slept),
        "the resume",
        &mut record.evidence,
    )?;
    record.measures.extend(split.measures("resume"));
    slept.over().then(|| split.grown(&[]).to_string())
}

/// Why a closing of the lid was not measured as a sleep.
#[derive(Debug, thiserror::Error)]
enum Unslept {
    /// The kernel's sleep statistics could not be read.
    #[error("the kernel's sleep statistics were not read")]
    Statistics(#[source] machine::Error),
    /// The wake alarm could not be armed.
    #[error("the wake alarm was not armed")]
    Armed(#[source] sleep::Error),
    /// The virtual lid did not close.
    #[error("the lid was not closed")]
    Shut(#[source] input::Error),
    /// The alarm was nearer than logind's holdoff and the lead when the lid
    /// was to close: it was cleared, and the lid not closed.
    #[error(
        "the alarm was {0} ms away when the lid was to close, nearer than logind's holdoff and the lead"
    )]
    Near(i64),
    /// logind did not sleep the machine in time.
    #[error("logind did not sleep the machine by {0:?} after the alarm was due")]
    Unanswered(Duration),
    /// The machine slept, and its alarm could not be cleared after.
    #[error("the alarm stayed set after the sleep")]
    Disarmed(#[source] machine::Error),
    /// The virtual lid did not open again.
    #[error("the lid was not opened again")]
    Opened(#[source] input::Error),
}

/// A sleep the lid's closing began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Closed {
    /// Nanoseconds from the closing to the sleep: the look before the
    /// widest gap between two looks.
    closed: i64,
    /// The sleep, from that look to the alarm and on to the look after the
    /// gap, the harness running again.
    sleep: Slept,
}

/// The lid closed with the alarm armed, the sleep waited for and the lid
/// opened again: the sleep measured, or why there was none. The alarm is
/// cleared after, whatever happened.
fn closed<E: crate::input::Emitter>(
    machine: &Machine,
    pace: &mut impl Pace,
    lid: &Lid<E>,
    seconds: u32,
    patience: i64,
) -> Result<Closed, Unslept> {
    let lead = HOLDOFF + LEAD;
    let lead_ns = i64::try_from(lead.as_nanos()).unwrap_or(i64::MAX);
    let ahead = u32::try_from(lead.as_secs()).unwrap_or(u32::MAX);
    let before = Statistics::of(machine).map_err(Unslept::Statistics)?;
    let alarm = sleep::arm(machine, pace, seconds.saturating_add(ahead)).map_err(Unslept::Armed)?;
    let start = pace.now();
    if alarm.at - start < lead_ns {
        let _cleared = sleep::disarm(machine);
        return Err(Unslept::Near((alarm.at - start) / 1_000_000));
    }
    let shut = lid.set(true);
    // The widest gap between two looks yet, as the looks before and after
    // it, and whether the kernel has counted a sleep.
    let mut gap = (start, start);
    let mut looked = start;
    let mut counted = false;
    if shut.is_ok() {
        loop {
            let now = pace.now();
            if now - looked > gap.1 - gap.0 {
                gap = (looked, now);
            }
            looked = now;
            if Statistics::of(machine).is_ok_and(|now| now.success > before.success) {
                counted = true;
                break;
            }
            if now >= alarm.at + patience {
                break;
            }
            pace.pause(LOOK);
        }
    }
    // The lid is opened whatever happened, so that logind does not sleep
    // the machine again, and the alarm cleared, so that it wakes no later
    // sleep.
    let opened = lid.set(false);
    let cleared = sleep::disarm(machine);
    if !counted {
        return Err(match shut {
            Err(error) => Unslept::Shut(error),
            Ok(()) => Unslept::Unanswered(PATIENCE),
        });
    }
    let (awake, back) = gap;
    opened.map_err(Unslept::Opened)?;
    cleared.map_err(Unslept::Disarmed)?;
    let after = Statistics::of(machine).map_err(Unslept::Statistics)?;
    Ok(Closed {
        closed: awake - start,
        sleep: Slept::measured(&alarm, awake, back, &before, &after),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_syscall::uinput::{Description, Event};
    use atomos_syscall_process::Errno;
    use atomos_test_record::{Conclusion, Unit, Verdict};

    use super::{LOGIND, measured};
    use crate::command::Settings;
    use crate::input::{Emitter, Error, Maker};
    use crate::machine::Machine;
    use crate::pace::Pace;
    use crate::resume::recorder::{Instance, Recorder};
    use crate::resume::tests::Tracing;
    use crate::sleep::tests::{Ticking, laid_out};

    /// No recorder: the claim's tests that are not about the split.
    const UNRECORDED: Option<&mut Instance> = None;

    /// What the test's logind does once the lid is closed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Logind {
        /// It sleeps the machine `after_s` seconds later -- 0, or its
        /// holdoff after a resume -- until the alarm, plus the resume.
        Sleeps { after_s: i64, resume_ms: i64 },
        /// It ignores the lid.
        Ignores,
    }

    /// The test's machine: its clock, and its logind acting as the clock
    /// moves.
    struct World {
        ticking: Ticking,
        logind: Logind,
        closed_at: Option<i64>,
        slept: bool,
        /// The compositor ends in the sleep.
        losing: bool,
        /// How far the clock jumps at its first reading after the alarm is
        /// armed: a harness held up before it closes the lid.
        stall: i64,
        /// When the kernel counts the sleep.
        count: Count,
        /// Each sleep's alarm and the moment it ended, on the wall clock.
        sleeps: Rc<RefCell<Vec<(i64, i64)>>>,
    }

    /// When the test's kernel counts a sleep.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Count {
        /// As the harness runs again.
        AtOnce,
        /// At the harness's first pause after it, as Linux counts it after
        /// thawing the processes.
        Late,
        /// A sleep is left for that pause to count.
        Pending,
    }

    impl World {
        fn new(machine: &Machine, logind: Logind) -> Self {
            Self {
                ticking: Ticking {
                    machine: machine.clone(),
                    now: 1_000_700_000_000,
                    step: 0,
                },
                logind,
                closed_at: None,
                slept: false,
                losing: false,
                stall: 0,
                count: Count::AtOnce,
                sleeps: Rc::new(RefCell::new(Vec::new())),
            }
        }

        /// logind's sleep, where its time has come: to the alarm, 95 % of
        /// it in the deepest state, and the resume after.
        fn act(&mut self) {
            if self.count == Count::Pending {
                self.count = Count::AtOnce;
                self.ticking
                    .machine
                    .write("/sys/power/suspend_stats/success", "5")
                    .expect("written");
            }
            let (Some(closed_at), Logind::Sleeps { after_s, resume_ms }) =
                (self.closed_at, self.logind)
            else {
                return;
            };
            if self.slept || self.ticking.now < closed_at + after_s * 1_000_000_000 {
                return;
            }
            let machine = self.ticking.machine.clone();
            let alarm = machine
                .integer("/sys/class/rtc/rtc0/wakealarm")
                .expect("armed")
                * 1_000_000_000;
            let start = self.ticking.now;
            assert!(
                alarm > start,
                "the machine slept after its alarm: nothing would wake it"
            );
            self.ticking.now = alarm + resume_ms * 1_000_000;
            self.sleeps.borrow_mut().push((alarm, self.ticking.now));
            let hardware = (alarm - start) / 1_000 * 95 / 100;
            machine
                .write(
                    "/sys/power/suspend_stats/last_hw_sleep",
                    &hardware.to_string(),
                )
                .expect("written");
            if self.count == Count::Late {
                self.count = Count::Pending;
            } else {
                machine
                    .write("/sys/power/suspend_stats/success", "5")
                    .expect("written");
            }
            if self.losing {
                std::fs::remove_file(machine.path("/proc/2999/exe")).expect("removed");
            }
            self.slept = true;
        }
    }

    struct Shared(Rc<RefCell<World>>);

    impl Pace for Shared {
        fn now(&mut self) -> i64 {
            let mut world = self.0.borrow_mut();
            let armed = world
                .ticking
                .machine
                .integer("/sys/class/rtc/rtc0/wakealarm")
                .is_ok_and(|alarm| alarm != 0);
            if armed && world.stall > 0 {
                world.ticking.now += world.stall;
                world.stall = 0;
            }
            world.ticking.now()
        }

        fn pause(&mut self, duration: Duration) {
            let mut world = self.0.borrow_mut();
            world.ticking.pause(duration);
            world.act();
        }
    }

    /// The test's lid, which tells the world when it closes and opens.
    struct Switch {
        world: Rc<RefCell<World>>,
        refuse_close: bool,
        refuse_open: bool,
        name: Option<&'static str>,
    }

    impl Emitter for Switch {
        fn emit(&self, events: &[Event]) -> Result<(), Error> {
            let closing = events[0].value == 1;
            if (closing && self.refuse_close) || (!closing && self.refuse_open) {
                return Err(Error::Sent(Errno::NODEV));
            }
            let mut world = self.world.borrow_mut();
            world.closed_at = closing.then_some(world.ticking.now);
            Ok(())
        }

        fn system_name(&self) -> Result<String, Error> {
            self.name
                .map(str::to_owned)
                .ok_or(Error::Named(Errno::NOENT))
        }
    }

    struct Making {
        switch: RefCell<Option<Switch>>,
    }

    impl Maker for Making {
        type Made = Switch;

        fn make(&self, _description: &Description) -> Result<Switch, Error> {
            self.switch.borrow_mut().take().ok_or(Error::Made {
                name: "lid".to_owned(),
                source: Errno::ACCESS,
            })
        }
    }

    /// The machine laid out with logind holding `held`, and the switch's
    /// node `/dev/input/event23`, which another program holds too.
    fn holding(directory: &std::path::Path, held: &str) -> Machine {
        let machine = laid_out(directory);
        std::fs::create_dir_all(machine.path("/sys/class/input/input42/event23"))
            .expect("laid out");
        std::fs::create_dir_all(machine.path("/sys/class/input/input42/capabilities"))
            .expect("laid out");
        std::fs::create_dir_all(machine.path("/proc/600/fd")).expect("laid out");
        std::fs::create_dir_all(machine.path("/proc/700/fd")).expect("laid out");
        std::os::unix::fs::symlink(LOGIND, machine.path("/proc/600/exe")).expect("linked");
        std::os::unix::fs::symlink("/usr/bin/udevadm", machine.path("/proc/700/exe"))
            .expect("linked");
        std::os::unix::fs::symlink("/dev/input/event23", machine.path("/proc/700/fd/4"))
            .expect("linked");
        std::os::unix::fs::symlink(held, machine.path("/proc/600/fd/17")).expect("linked");
        machine
    }

    /// The claim asked of `machine` in `world`, the lid refusing to close
    /// or open as `refuse` says, named `name`.
    fn asked_in(
        machine: &Machine,
        world: World,
        refuse: (bool, bool),
        name: Option<&'static str>,
    ) -> Conclusion {
        asked_recording(machine, world, refuse, name, UNRECORDED)
    }

    /// The claim asked as [`asked_in`] does, its resume recorded by
    /// `recorder`.
    fn asked_recording<R: Recorder>(
        machine: &Machine,
        world: World,
        refuse: (bool, bool),
        name: Option<&'static str>,
        recorder: Option<&mut R>,
    ) -> Conclusion {
        let world = Rc::new(RefCell::new(world));
        let switch = Switch {
            world: Rc::clone(&world),
            refuse_close: refuse.0,
            refuse_open: refuse.1,
            name,
        };
        let making = Making {
            switch: RefCell::new(Some(switch)),
        };
        measured(
            machine,
            &Settings {
                seconds: Some(10),
                ..Settings::default()
            },
            &mut Shared(world),
            &making,
            recorder,
        )
    }

    fn asked(
        machine: &Machine,
        logind: Logind,
        refuse: (bool, bool),
        name: Option<&'static str>,
    ) -> Conclusion {
        asked_in(machine, World::new(machine, logind), refuse, name)
    }

    fn value(record: &Conclusion, name: &str) -> Option<(i64, Unit)> {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| (measure.value, measure.unit))
    }

    #[test]
    fn closing_the_lid_sleeps_the_machine_and_it_wakes_at_its_alarm() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        let record = asked(
            &machine,
            Logind::Sleeps {
                after_s: 0,
                resume_ms: 450,
            },
            (false, false),
            Some("input42"),
        );
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(
            value(&record, "closed-to-sleep"),
            Some((0, Unit::Microseconds))
        );
        // The tick is taken half the poll's gap early: within the alarm's
        // uncertainty, which the evidence says.
        assert_eq!(
            value(&record, "resume"),
            Some((450_500, Unit::Microseconds))
        );
        let share = value(&record, "deepest-state").expect("measured").0;
        assert!((945..=950).contains(&share), "{share}");
        assert!(
            record
                .evidence
                .contains(&"logind holds the lid's /dev/input/event23".to_owned())
        );
        assert!(record.evidence[0].starts_with("the lock is not asked"));
        assert!(
            record.evidence[2].contains("after the alarm (to within 1 ms)"),
            "{:?}",
            record.evidence
        );
        assert_eq!(
            machine.text("/sys/class/rtc/rtc0/wakealarm").expect("read"),
            "0",
            "the alarm is cleared after the sleep"
        );
    }

    #[test]
    fn the_resume_is_split_into_its_phases_and_a_slow_one_names_its_longest() {
        for (resume_ms, verdict, longest) in [
            (450, Verdict::Held, None),
            (
                2_000,
                Verdict::Failed,
                Some(
                    "its longest phase was noirq, 1879.0 ms, with no resume of the run within the bound to hold it to",
                ),
            ),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let machine = holding(directory.path(), "/dev/input/event23");
            let world = World::new(
                &machine,
                Logind::Sleeps {
                    after_s: 0,
                    resume_ms,
                },
            );
            let mut tracing = Tracing::of(&world.sleeps, (false, false));
            let record = asked_recording(
                &machine,
                world,
                (false, false),
                Some("input42"),
                Some(&mut tracing),
            );
            assert_eq!(record.verdict, verdict, "{record:?}");
            let phases = record
                .evidence
                .iter()
                .find(|line| line.starts_with("the resume's phases: wake "))
                .expect("split");
            assert!(
                phases.contains("platform-resume 5.0 ms, noirq "),
                "{phases}"
            );
            let noirq = record
                .measures
                .iter()
                .find(|measure| measure.name == "resume-noirq")
                .map(|measure| (measure.value, measure.unit));
            assert_eq!(noirq, Some(((resume_ms - 121) * 1_000, Unit::Microseconds)));
            assert_eq!(
                record.evidence.last().map(String::as_str) == longest,
                longest.is_some(),
                "{:?}",
                record.evidence
            );
        }
        // A recorder that could not begin leaves the resume unsplit, said.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        let world = World::new(
            &machine,
            Logind::Sleeps {
                after_s: 0,
                resume_ms: 450,
            },
        );
        let mut tracing = Tracing::of(&world.sleeps, (true, false));
        let record = asked_recording(
            &machine,
            world,
            (false, false),
            Some("input42"),
            Some(&mut tracing),
        );
        assert_eq!(record.verdict, Verdict::Held);
        assert!(
            record.evidence.contains(
                &"the resume was not split: the recorder failed: \
                  /sys/kernel/tracing/instances/atomos-hardware-harness/trace could not be \
                  written: permission denied"
                    .to_owned()
            ),
            "{:?}",
            record.evidence
        );
    }

    #[test]
    fn a_sleep_counted_only_after_the_harness_runs_again_is_placed_by_the_clock() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        let mut world = World::new(
            &machine,
            Logind::Sleeps {
                after_s: 0,
                resume_ms: 450,
            },
        );
        // A look after the resume finds the count unchanged: the sleep is
        // still the gap before that look, not one after it.
        world.count = Count::Late;
        let record = asked_in(&machine, world, (false, false), Some("input42"));
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(
            value(&record, "closed-to-sleep"),
            Some((0, Unit::Microseconds))
        );
        assert_eq!(
            value(&record, "resume"),
            Some((450_500, Unit::Microseconds))
        );
        let share = value(&record, "deepest-state").expect("measured").0;
        assert!((945..=950).contains(&share), "{share}");
    }

    #[test]
    fn logind_that_sleeps_only_after_its_holdoff_still_has_an_alarm_to_wake_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        // The world's logind asserts that it never sleeps after the alarm.
        let record = asked(
            &machine,
            Logind::Sleeps {
                after_s: 30,
                resume_ms: 450,
            },
            (false, false),
            Some("input42"),
        );
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        let closed = value(&record, "closed-to-sleep").expect("measured").0;
        assert!((29_990_000..=30_000_000).contains(&closed), "{closed}");
        // Asleep from the holdoff's end to the alarm: 10 s and the lead.
        assert!(
            record.evidence[2].contains("asleep 1999")
                || record.evidence[2].contains("asleep 2000"),
            "{:?}",
            record.evidence
        );
    }

    #[test]
    fn an_alarm_nearer_than_the_holdoff_when_the_lid_is_to_close_closes_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        let mut world = World::new(
            &machine,
            Logind::Sleeps {
                after_s: 0,
                resume_ms: 450,
            },
        );
        // Held up 45 s after the alarm, set 50 s ahead, was armed.
        world.stall = 45_000_000_000;
        let record = asked_in(&machine, world, (false, false), Some("input42"));
        assert_eq!(record.verdict, Verdict::Failed);
        let last = record.evidence.last().expect("said");
        assert!(
            last.starts_with("the alarm was 4999 ms away when the lid was to close"),
            "{last}"
        );
        assert_eq!(
            machine.text("/sys/class/rtc/rtc0/wakealarm").expect("read"),
            "0"
        );
    }

    #[test]
    fn a_slow_resume_fails_the_claim() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        let record = asked(
            &machine,
            Logind::Sleeps {
                after_s: 0,
                resume_ms: 2_000,
            },
            (false, false),
            Some("input42"),
        );
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record
                .evidence
                .contains(&"the resume took 2000 ms, more than 1000 ms".to_owned()),
            "{:?}",
            record.evidence
        );
    }

    #[test]
    fn a_lid_logind_never_holds_or_never_acts_on_fails_and_clears_the_alarm() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event9");
        let record = asked(&machine, Logind::Ignores, (false, false), Some("input42"));
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("logind did not open the lid's /dev/input/event23 within 30s")
        );
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        let record = asked(&machine, Logind::Ignores, (false, false), Some("input42"));
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("logind did not sleep the machine by 30s after the alarm was due")
        );
        assert_eq!(
            machine.text("/sys/class/rtc/rtc0/wakealarm").expect("read"),
            "0"
        );
    }

    #[test]
    fn a_lid_that_cannot_be_made_named_closed_or_opened_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        let record = asked(&machine, Logind::Ignores, (false, false), None);
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the virtual lid has no event node")
        );
        let record = asked(&machine, Logind::Ignores, (true, false), Some("input42"));
        assert!(
            record.evidence.last().is_some_and(
                |line| line.starts_with("the lid was not closed: an event was not sent")
            ),
            "{:?}",
            record.evidence
        );
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        let record = asked(
            &machine,
            Logind::Sleeps {
                after_s: 0,
                resume_ms: 300,
            },
            (false, true),
            Some("input42"),
        );
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record
                .evidence
                .last()
                .is_some_and(|line| line.starts_with("the lid was not opened again")),
            "{:?}",
            record.evidence
        );
        let making = Making {
            switch: RefCell::new(None),
        };
        let record = measured(
            &machine,
            &Settings::default(),
            &mut crate::pace::Wall,
            &making,
            UNRECORDED,
        );
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "the virtual lid was not made: the virtual device \"lid\" was not made: Permission denied (os error 13)"
            )
        );
    }

    #[test]
    fn an_alarm_that_cannot_be_cleared_after_the_sleep_fails_the_claim() {
        struct Locking(Switch, Machine);
        impl Emitter for Locking {
            fn emit(&self, events: &[Event]) -> Result<(), Error> {
                if events[0].value == 0 {
                    // The alarm's file made a directory: it cannot be cleared.
                    let alarm = self.1.path("/sys/class/rtc/rtc0/wakealarm");
                    std::fs::remove_file(&alarm).expect("removed");
                    std::fs::create_dir(&alarm).expect("made");
                }
                self.0.emit(events)
            }
            fn system_name(&self) -> Result<String, Error> {
                self.0.system_name()
            }
        }
        struct MakingLocking(RefCell<Option<Locking>>);
        impl Maker for MakingLocking {
            type Made = Locking;
            fn make(&self, _description: &Description) -> Result<Locking, Error> {
                Ok(self.0.borrow_mut().take().expect("once"))
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        let world = Rc::new(RefCell::new(World::new(
            &machine,
            Logind::Sleeps {
                after_s: 0,
                resume_ms: 300,
            },
        )));
        let switch = Switch {
            world: Rc::clone(&world),
            refuse_close: false,
            refuse_open: false,
            name: Some("input42"),
        };
        let making = MakingLocking(RefCell::new(Some(Locking(switch, machine.clone()))));
        let record = measured(
            &machine,
            &Settings::default(),
            &mut Shared(world),
            &making,
            UNRECORDED,
        );
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence.last().is_some_and(|line| line
                .starts_with("the alarm stayed set after the sleep: /sys/class/rtc/rtc0/wakealarm could not be written")),
            "{:?}",
            record.evidence
        );
    }

    #[test]
    fn the_claim_without_uinput_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let record = super::run(&Machine::under(directory.path()), &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(
            record.evidence[1].starts_with("the virtual lid was not made: "),
            "{:?}",
            record.evidence
        );
    }

    #[test]
    fn a_machine_without_its_counts_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        std::fs::remove_file(machine.path("/sys/power/suspend_stats/fail")).expect("removed");
        let record = asked(&machine, Logind::Ignores, (false, false), Some("input42"));
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "the kernel's sleep statistics were not read: /sys/power/suspend_stats/fail could \
                 not be read: No such file or directory (os error 2)"
            )
        );
    }

    #[test]
    fn a_compositor_lost_in_the_sleep_fails_the_claim() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        std::fs::create_dir_all(machine.path("/proc/2999")).expect("laid out");
        std::os::unix::fs::symlink(crate::session::COMPOSITOR, machine.path("/proc/2999/exe"))
            .expect("linked");
        let mut world = World::new(
            &machine,
            Logind::Sleeps {
                after_s: 0,
                resume_ms: 300,
            },
        );
        world.losing = true;
        let record = asked_in(&machine, world, (false, false), Some("input42"));
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the compositor's processes were [2999] and are []")
        );
    }
}
