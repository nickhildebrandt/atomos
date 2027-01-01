// SPDX-License-Identifier: Apache-2.0

//! `lid`: closing the lid puts the machine to sleep, and it wakes (the
//! rulebook's R21.4, "lid closed: suspend", and its resume within 1.0 s on
//! the laptop; roadmap M22.33's lid; decision 0263). It traces to what it
//! asks alone: the lock (R22.48, M22.11) is named in its evidence, unasked.
//!
//! The lid is the injector's ([`atomos_session_driver::input::Lid`]): a
//! switch made through uinput, which udev tags as a power switch and logind
//! opens as it opens the machine's. The claim waits until logind holds the
//! switch's event node, arms the RTC's alarm ([`crate::sleep`]), closes the
//! lid and watches the kernel's count of sleeps every 10 ms (`LOOK`):
//! logind, not the harness, puts the machine to sleep. Once the count has
//! grown the machine is awake again -- the harness was frozen with every
//! process -- and the lid is opened and the alarm cleared.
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
//! **The closing is split too** ([`crate::closing`]), from the same trace:
//! the recorder records it from before the lid closes
//! ([`Span::Closing`]), so that a slow closing says where its time went --
//! logind's answer and systemd-sleep's start, its call to PID 1, the
//! person's slice's freeze with the last control group to freeze and who
//! slept uninterruptibly in it, and the sleep's entry -- the first time it
//! happens: one closing of fourteen on the test laptop took 943 ms, and
//! nothing recorded could say why (the lidfreeze study, 2026-12-26). The
//! phases are measured (`closing-<phase>`), and so is the sleep from its
//! entry to the machine's suspend (`closing-suspend`), whether or not the
//! phases are split, with the kernel's sync of the file systems in it
//! (`closing-sync`) and what the kernel had not yet written when the lid
//! closed (`dirty-before-closing`, `writeback-before-closing`): the test
//! laptop's slow closings were that sync's (2026-12-26). A closing longer than
//! [`KEPT_ABOVE`] by the looks keeps its whole trace in the harness's own
//! directory ([`crate::machine::DIRECTORY`]), which only root reads and the
//! machine's next boot empties, for a person to read it whole.
//!
//! **What the system disk read is measured around every lid** ([`disk`],
//! decision 0400): its reads and their time from just before the lid
//! closes until the resume is recorded (`system-disk-reads`,
//! `system-disk-read-time`), so that a slow closing says whether the disk
//! was its cause -- a disk that sleeps inside itself answers its first read
//! late where the kernel cannot see it, and the way to sleep held in memory
//! reads nothing.
//!
//! **No bound judges a closing yet.** Its own part, from the lid to the
//! person's slice frozen (`closed-to-frozen`), is measured and said: its
//! bound comes with a measurement record of QA's rounds on the laptop, as
//! every bound of decision 0263 does (roadmap M22.466). The sync gets none:
//! it is the disk's and the person's own writes'. The closing's recording
//! ends as soon as the harness runs again, so that nothing after it -- the
//! resume's trace runs on for [`resume::FOLLOWED`] -- can overwrite it.
//!
//! The lock is not asked: the lock before sleep and the lock screen as the
//! first frame after it are roadmap M22.11, not built; until then the claim
//! is the sleep's alone.

use std::time::Duration;

use atomos_session_driver::input::{self, Lid, Maker};
use atomos_syscall::uinput::Emitter;

use crate::closing;
use crate::command::Settings;
use crate::disk;
use crate::injection;
use crate::machine::{self, DIRECTORY, Machine};
use crate::pace::{Pace, Wall, microseconds};
use crate::record::{Measure, Record, Unit, Verdict};
use crate::resume;
use crate::resume::recorder::{self, Recorder, Span};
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

/// A closing longer than this by the looks keeps its trace: the test
/// laptop's closings took 51 to 82 ms, ten of them to within 10 ms
/// (2026-12-26), and the one slow one 943 ms.
pub const KEPT_ABOVE: Duration = Duration::from_millis(200);

/// How long logind is given to open the lid, and to sleep the machine
/// after the alarm was due.
const PATIENCE: Duration = Duration::from_secs(30);

/// How often the machine is looked at while it is waited for.
const LOOK: Duration = Duration::from_millis(10);

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Record {
    resume::recording(machine, Span::Closing, |recorder| {
        measured(machine, settings, &mut Wall, &machine.uinput(), recorder)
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
) -> Record {
    let seconds = settings.seconds.unwrap_or(SECONDS);
    let mut record = Record {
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
    let disk_before = disk::system(machine)
        .and_then(|disk| disk::reads(machine, &disk).map(|reads| (disk, reads)));
    let began = recorder
        .as_deref_mut()
        .map(|recorder| recorder.begin(&mut || pace.now()));
    unwritten(&mut record, machine);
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
            microseconds(slept.to_sleep),
            Unit::Microseconds,
        ),
        Measure::new(
            "resume",
            microseconds(slept.sleep.resume),
            Unit::Microseconds,
        ),
    ]);
    if let Some(share) = slept.sleep.hardware_share() {
        record
            .measures
            .push(Measure::new("deepest-state", share, Unit::PerMille));
    }
    record.evidence.push(format!(
        "logind slept the machine {} ms after the lid closed (to within {} ms); asleep {} ms, resumed {} ms after the alarm (to within {} ms), the deepest state {}",
        slept.to_sleep / 1_000_000,
        LOOK.as_millis(),
        slept.sleep.asleep / 1_000_000,
        slept.sleep.resume / 1_000_000,
        (slept.sleep.uncertainty + 999_999) / 1_000_000,
        slept.sleep.said_share()
    ));
    let mut faults = slept.sleep.faults();
    if let Some((recorder, began)) = recorder.zip(began) {
        faults.extend(split(&mut record, machine, pace, recorder, began, &slept));
    }
    read_from_disk(&mut record, machine, disk_before);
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

/// What the kernel had not yet written to the disks just before the lid
/// closed, measured and said in `record`, or why it could not be read.
fn unwritten(record: &mut Record, machine: &Machine) {
    match closing::unwritten(machine) {
        Ok([dirty, writeback]) => {
            record.measures.extend([
                Measure::new(
                    "dirty-before-closing",
                    i64::try_from(dirty).unwrap_or(i64::MAX),
                    Unit::Bytes,
                ),
                Measure::new(
                    "writeback-before-closing",
                    i64::try_from(writeback).unwrap_or(i64::MAX),
                    Unit::Bytes,
                ),
            ]);
            record.evidence.push(format!(
                "before the lid closed the kernel held {} KiB not yet written to the disks and \
                 {} KiB being written",
                dirty / 1_024,
                writeback / 1_024
            ));
        }
        Err(error) => record.evidence.push(format!(
            "what the kernel had not yet written before the lid closed was not read: {}",
            atomos_error::said(&error)
        )),
    }
}

/// What the system disk read from just before the lid closed, `before`,
/// to now -- the closing, the sleep and the resume recorded -- measured and
/// said in `record` (decision 0400): a slow closing with no read is not the
/// disk's, and one with a read that took long is.
fn read_from_disk(
    record: &mut Record,
    machine: &Machine,
    before: Result<(String, disk::Reads), disk::Unread>,
) {
    let read = before.and_then(|(disk, before)| {
        disk::reads(machine, &disk).map(|after| (disk, before.since(after)))
    });
    match read {
        Ok((disk, read)) => {
            record.measures.extend([
                Measure::new(
                    "system-disk-reads",
                    i64::try_from(read.count).unwrap_or(i64::MAX),
                    Unit::Count,
                ),
                Measure::new(
                    "system-disk-read-time",
                    i64::try_from(read.milliseconds).unwrap_or(i64::MAX),
                    Unit::Milliseconds,
                ),
            ]);
            record.evidence.push(format!(
                "the system disk {disk} was read {} times, for {} ms together, from just before \
                 the lid closed until the resume was recorded",
                read.count, read.milliseconds
            ));
        }
        Err(error) => record.evidence.push(format!(
            "what the system disk read around the lid was not read: {}",
            atomos_error::said(&error)
        )),
    }
}

/// The closing and the resume of `slept` split from what `recorder`
/// recorded since it `began` -- the closing's recording ended at once, the
/// resume's once the trace has run on for [`resume::FOLLOWED`] -- said in
/// `record`, their phases measured and a closing longer than [`KEPT_ABOVE`]
/// kept on `machine`; where the resume was over its bound, the fault that
/// names its longest phase.
fn split(
    record: &mut Record,
    machine: &Machine,
    pace: &mut impl Pace,
    recorder: &mut impl Recorder,
    began: Result<(), recorder::Error>,
    slept: &Closed,
) -> Option<String> {
    let text = match &began {
        Err(error) => Err(atomos_error::said(error)),
        Ok(()) => recorder
            .closing(pace.now())
            .map_err(|error| atomos_error::said(&error)),
    };
    if slept.to_sleep > i64::try_from(KEPT_ABOVE.as_nanos()).unwrap_or(i64::MAX) {
        record
            .evidence
            .push(kept(machine, slept, text.as_deref().ok()));
    }
    let closing = text.and_then(|text| {
        closing::recorded(&text, slept.lid).map_err(|unsplit| atomos_error::said(&unsplit))
    });
    match closing {
        Ok(closing) => {
            record
                .evidence
                .push(format!("the closing's phases: {}", closing.said(machine)));
            record.measures.extend(closing.phases.iter().map(|split| {
                Measure::new(
                    "closed-to-frozen",
                    microseconds(split.own()),
                    Unit::Microseconds,
                )
            }));
            record.measures.extend(closing.measures("closing"));
        }
        Err(why) => record
            .evidence
            .push(format!("the closing was not split: {why}")),
    }
    pace.pause(resume::FOLLOWED);
    let resume = resume::recorded(recorder, began, pace.now(), &slept.sleep);
    let split = resume::noted(resume, "the resume", &mut record.evidence)?;
    record.measures.extend(split.measures("resume"));
    slept.sleep.over().then(|| split.grown(&[]).to_string())
}

/// The trace `text` of the closing `slept`, longer than [`KEPT_ABOVE`],
/// kept in the harness's own directory on `machine`: where, or why not.
fn kept(machine: &Machine, slept: &Closed, text: Option<&str>) -> String {
    let took = format!(
        "the closing took {} ms by the looks, more than {} ms",
        slept.to_sleep / 1_000_000,
        KEPT_ABOVE.as_millis()
    );
    let Some(text) = text else {
        return format!("{took}, and no trace was recorded to keep");
    };
    let path = format!("{DIRECTORY}/{CLAIM}-{}.trace", slept.lid);
    match machine.kept(&path, text.as_bytes()) {
        Ok(()) => format!("{took}: its trace is kept in {path} until the machine's next boot"),
        Err(error) => format!(
            "{took}, and its trace was not kept: {}",
            atomos_error::said(&error)
        ),
    }
}

atomos_error::error! {
    /// Why a closing of the lid was not measured as a sleep.
    #[derive(Debug)]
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
}

/// A sleep the lid's closing began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Closed {
    /// When the lid closed, on the wall clock: read just before it did.
    lid: i64,
    /// Nanoseconds from the closing to the sleep: the look before the
    /// widest gap between two looks.
    to_sleep: i64,
    /// The sleep, from that look to the alarm and on to the look after the
    /// gap, the harness running again.
    sleep: Slept,
}

/// The lid closed with the alarm armed, the sleep waited for and the lid
/// opened again: the sleep measured, or why there was none. The alarm is
/// cleared after, whatever happened.
fn closed<E: Emitter>(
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
        lid: start,
        to_sleep: awake - start,
        sleep: Slept::measured(&alarm, awake, back, &before, &after),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt as _;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_session_driver::input::{Error, Maker};
    use atomos_syscall::uinput::{Description, Emitter, Event};
    use atomos_syscall_process::Errno;

    use super::{LOGIND, measured};
    use crate::command::Settings;
    use crate::machine::{DIRECTORY, Machine};
    use crate::pace::Pace;
    use crate::record::{Record, Unit, Verdict};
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
        /// The platform reports no deepest state: its firmware does not
        /// idle in low power.
        unreported: bool,
        /// How far the clock jumps at its first reading after the alarm is
        /// armed: a harness held up before it closes the lid.
        stall: i64,
        /// When the kernel counts the sleep.
        count: Count,
        /// Each sleep's alarm and the moment it ended, on the wall clock.
        sleeps: Rc<RefCell<Vec<(i64, i64)>>>,
        /// When the lid closed each time, on the wall clock.
        closings: Rc<RefCell<Vec<i64>>>,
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
                unreported: false,
                stall: 0,
                count: Count::AtOnce,
                sleeps: Rc::new(RefCell::new(Vec::new())),
                closings: Rc::new(RefCell::new(Vec::new())),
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
            if !self.unreported {
                machine
                    .write(
                        "/sys/power/suspend_stats/last_hw_sleep",
                        &hardware.to_string(),
                    )
                    .expect("written");
            }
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
        fn emit(&self, events: &[Event]) -> Result<(), Errno> {
            let closing = events[0].value == 1;
            if (closing && self.refuse_close) || (!closing && self.refuse_open) {
                return Err(Errno::NODEV);
            }
            let mut world = self.world.borrow_mut();
            world.closed_at = closing.then_some(world.ticking.now);
            if closing {
                let now = world.ticking.now;
                world.closings.borrow_mut().push(now);
            }
            Ok(())
        }

        fn system_name(&self) -> Result<String, Errno> {
            self.name.map(str::to_owned).ok_or(Errno::NOENT)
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
    ) -> Record {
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
    ) -> Record {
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
    ) -> Record {
        asked_in(machine, World::new(machine, logind), refuse, name)
    }

    fn value(record: &Record, name: &str) -> Option<(i64, Unit)> {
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
            record.evidence[3].contains("after the alarm (to within 1 ms)"),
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
        // The closing was not begun either: its instance is not read.
        assert!(
            record.evidence.contains(
                &"the closing was not split: \
                  /sys/kernel/tracing/instances/atomos-hardware-harness/trace could not be \
                  written: permission denied"
                    .to_owned()
            ),
            "{:?}",
            record.evidence
        );
    }

    /// The claim asked with logind sleeping `after_s` after the lid closed,
    /// its cycle recorded by `tracing`.
    fn asked_tracing(
        machine: &Machine,
        after_s: i64,
        tracing: impl FnOnce(&World) -> Tracing,
    ) -> Record {
        let world = World::new(
            machine,
            Logind::Sleeps {
                after_s,
                resume_ms: 450,
            },
        );
        let mut tracing = tracing(&world);
        asked_recording(
            machine,
            world,
            (false, false),
            Some("input42"),
            Some(&mut tracing),
        )
    }

    fn said<'a>(record: &'a Record, start: &str) -> &'a str {
        record
            .evidence
            .iter()
            .find(|line| line.starts_with(start))
            .unwrap_or_else(|| panic!("nothing begins {start:?}: {:?}", record.evidence))
    }

    #[test]
    fn the_closing_is_split_into_its_phases_beside_the_resume() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        // The image's own slice of the people's sessions.
        std::fs::create_dir_all(machine.path("/usr/lib/systemd/system")).expect("laid out");
        machine
            .write("/usr/lib/systemd/system/user.slice", "[Unit]\n")
            .expect("written");
        // 200 MiB not yet written when the lid closed.
        std::fs::create_dir_all(machine.path("/proc")).expect("laid out");
        machine
            .write(
                "/proc/meminfo",
                "Dirty:            204800 kB\nWriteback:           512 kB\n",
            )
            .expect("written");
        let record = asked_tracing(&machine, 0, |world| {
            let mut tracing = Tracing::of(&world.sleeps, (false, false));
            tracing.closings = Some(Rc::clone(&world.closings));
            tracing
        });
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(
            said(&record, "the closing's phases: "),
            "the closing's phases: exec 4.0 ms, request 2.0 ms, freeze 1.0 ms, entry 1.0 ms, \
             8.0 ms from the lid to suspend_enter, 7.0 ms of it the closing's own to the slice \
             frozen; suspend 3.0 ms from suspend_enter to machine_suspend, the kernel's sync of \
             the file systems 0.3 ms in it; 11.0 ms from the lid to machine_suspend; PID 1 wrote \
             the slice's own freeze 0.0 ms after its first; the last control group to freeze was \
             /user.slice/user-40907.slice/session-c1.scope, 0.5 ms after the first write, its \
             last task pid 2101, ended before it could be named; in it no task went into an \
             uninterruptible sleep from the lid to the slice frozen"
        );
        assert!(
            record.evidence.contains(
                &"before the lid closed the kernel held 204800 KiB not yet written to the disks \
              and 512 KiB being written"
                    .to_owned()
            )
        );
        assert_eq!(
            value(&record, "dirty-before-closing"),
            Some((209_715_200, Unit::Bytes))
        );
        assert_eq!(
            value(&record, "writeback-before-closing"),
            Some((524_288, Unit::Bytes))
        );
        for (name, micros) in [
            ("closed-to-frozen", 7_000),
            ("closing-exec", 4_000),
            ("closing-request", 2_000),
            ("closing-freeze", 1_000),
            ("closing-entry", 1_000),
            ("closing-suspend", 3_000),
            ("closing-sync", 300),
        ] {
            assert_eq!(
                value(&record, name),
                Some((micros, Unit::Microseconds)),
                "{name}"
            );
        }
        assert!(said(&record, "the resume's phases: ").contains("noirq 329.0 ms"));
        // Fast: nothing kept.
        assert!(!machine.path(DIRECTORY).exists());
    }

    #[test]
    fn a_slow_closing_s_own_part_is_measured_and_said_and_judged_by_no_bound_yet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        let record = asked_tracing(&machine, 0, |world| {
            let mut tracing = Tracing::of(&world.sleeps, (false, false));
            tracing.closings = Some(Rc::clone(&world.closings));
            tracing.frozen_after = 206_000;
            tracing
        });
        // No bound has been measured on it yet (decision 0263): it holds.
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(
            value(&record, "closed-to-frozen"),
            Some((206_000, Unit::Microseconds))
        );
        assert!(
            said(&record, "the closing's phases: ").contains(
                "freeze 200.0 ms, entry 1.0 ms, 207.0 ms from the lid to suspend_enter, 206.0 ms \
                 of it the closing's own to the slice frozen;"
            ),
            "{:?}",
            record.evidence
        );
        // What the kernel had not yet written could not be read: said.
        said(
            &record,
            "what the kernel had not yet written before the lid closed was not read: \
             /proc/meminfo could not be read",
        );
    }

    #[test]
    fn a_closing_the_kernel_or_the_recorder_did_not_record_is_said_unsplit() {
        // A machine for each ask: the kernel's count of sleeps stays where
        // a sleep left it.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = |name: &str| holding(&directory.path().join(name), "/dev/input/event23");
        let record = asked_tracing(&machine("1"), 0, |world| {
            let mut tracing = Tracing::of(&world.sleeps, (false, false));
            tracing.unoffered = Some("cgroup:cgroup_notify_frozen");
            tracing
        });
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(
            said(&record, "the closing was not split: "),
            "the closing was not split: the kernel offers no cgroup:cgroup_notify_frozen, so \
             the closing was not recorded"
        );
        assert!(value(&record, "closing-exec").is_none());
        let record = asked_tracing(&machine("2"), 0, |world| {
            Tracing::of(&world.sleeps, (false, false))
        });
        assert_eq!(
            said(&record, "the closing was not split: "),
            "the closing was not split: the claim records no closing"
        );
        // The resume is split all the same.
        said(&record, "the resume's phases: ");
        let record = asked_tracing(&machine("3"), 0, |world| {
            Tracing::of(&world.sleeps, (false, true))
        });
        assert_eq!(
            said(&record, "the closing was not split: "),
            "the closing was not split: \
             /sys/kernel/tracing/instances/atomos-hardware-harness-closing/trace could not be \
             read: entity not found"
        );
        assert!(said(&record, "the resume was not split: ").ends_with("entity not found"));
    }

    #[test]
    fn a_slow_closing_keeps_its_trace_for_root_alone_or_says_why_it_could_not() {
        // A machine for each ask: the kernel's count of sleeps stays where
        // a sleep left it.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = |name: &str| holding(&directory.path().join(name), "/dev/input/event23");
        // No directory of the harness's own: the trace cannot be kept.
        let record = asked_tracing(&machine("4"), 1, |world| {
            let mut tracing = Tracing::of(&world.sleeps, (false, false));
            tracing.closings = Some(Rc::clone(&world.closings));
            tracing
        });
        let closed = value(&record, "closed-to-sleep").expect("measured").0 / 1_000;
        let kept = said(&record, "the closing took ");
        assert!(
            kept.starts_with(&format!(
                "the closing took {closed} ms by the looks, more than 200 ms, and its trace was not kept: {DIRECTORY}/lid-"
            )),
            "{kept}"
        );
        let keeping = machine("5");
        std::fs::create_dir_all(keeping.path(DIRECTORY)).expect("laid out");
        let record = asked_tracing(&keeping, 1, |world| {
            let mut tracing = Tracing::of(&world.sleeps, (false, false));
            tracing.closings = Some(Rc::clone(&world.closings));
            tracing
        });
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        let kept = said(&record, "the closing took ");
        let path = kept
            .split_once(": its trace is kept in ")
            .and_then(|(_, rest)| rest.strip_suffix(" until the machine's next boot"))
            .unwrap_or_else(|| panic!("{kept}"));
        assert!(path.starts_with(&format!("{DIRECTORY}/lid-")), "{path}");
        assert_eq!(
            std::path::Path::new(path).extension(),
            Some(std::ffi::OsStr::new("trace"))
        );
        let trace = std::fs::read_to_string(keeping.path(path)).expect("kept");
        assert!(trace.contains("sched_process_exec: filename=/usr/lib/systemd/systemd-sleep"));
        assert_eq!(
            std::fs::metadata(keeping.path(path))
                .expect("kept")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // A trace that was never recorded has nothing to keep.
        let record = asked_tracing(&machine("6"), 1, |world| {
            Tracing::of(&world.sleeps, (false, true))
        });
        assert_eq!(
            said(&record, "the closing took "),
            format!(
                "the closing took {closed} ms by the looks, more than 200 ms, and no trace was recorded to keep"
            )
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
            record.evidence[3].contains("asleep 1999")
                || record.evidence[3].contains("asleep 2000"),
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
            fn emit(&self, events: &[Event]) -> Result<(), Errno> {
                if events[0].value == 0 {
                    // The alarm's file made a directory: it cannot be cleared.
                    let alarm = self.1.path("/sys/class/rtc/rtc0/wakealarm");
                    std::fs::remove_file(&alarm).expect("removed");
                    std::fs::create_dir(&alarm).expect("made");
                }
                self.0.emit(events)
            }
            fn system_name(&self) -> Result<String, Errno> {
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

    #[test]
    fn the_system_disk_s_reads_around_the_lid_are_measured_and_a_share_unreported_is_none() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = holding(directory.path(), "/dev/input/event23");
        crate::disk::tests::lay(
            directory.path(),
            "sda",
            Some("sda2"),
            crate::disk::tests::STAT,
        );
        std::fs::remove_file(machine.path("/sys/power/suspend_stats/last_hw_sleep"))
            .expect("removed");
        let mut world = World::new(
            &machine,
            Logind::Sleeps {
                after_s: 0,
                resume_ms: 300,
            },
        );
        world.unreported = true;
        let record = asked_in(&machine, world, (false, false), Some("input42"));
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(value(&record, "deepest-state"), None);
        // The test's disk read nothing while the lid was closed.
        assert_eq!(value(&record, "system-disk-reads"), Some((0, Unit::Count)));
        assert_eq!(
            value(&record, "system-disk-read-time"),
            Some((0, Unit::Milliseconds))
        );
        assert!(
            record.evidence.contains(
                &"the system disk sda was read 0 times, for 0 ms together, from just before the \
                  lid closed until the resume was recorded"
                    .to_owned()
            ),
            "{:?}",
            record.evidence
        );
    }
}
