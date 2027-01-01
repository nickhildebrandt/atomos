// SPDX-License-Identifier: Apache-2.0

//! A resume split into its phases by the kernel's own account of it
//! (roadmap M22.33; decision 0263). `suspend` and `lid` record each of their
//! cycles ([`recorder`], read by [`trace`]), so that a resume over its bound
//! says which phase grew the first time it happens: a slow resume that does
//! not come back cannot be split after the fact -- the test laptop's
//! 1.14 s of 2026-12-22 did not come back in 13 traced cycles over two
//! boots (measurement 0336).
//!
//! The phases follow each other without a gap, from the alarm to the
//! harness running again, so that together they are the resume the wall
//! clock measured ([`crate::sleep`]):
//!
//! | Phase | Ends at | What it holds |
//! | --- | --- | --- |
//! | `wake` | the kernel's clock running again: in a sleep to idle (s2idle) the sleep's last `timekeeping_freeze` end, or its last `machine_suspend` end where the clock was never frozen; in a sleep to memory (S3), whose clock stands until the kernel resumes it, `syscore_resume` ended | the platform's and the firmware's wake from the alarm |
//! | `platform-resume` | `dpm_resume_noirq` begun | the sleep state's end and the platform's resume before the devices' (`platform_resume_noirq`) |
//! | `noirq` | `dpm_resume_noirq` ended | the devices' resume with their interrupts off |
//! | `early` | `dpm_resume_early` ended | the platform's early resume (`platform_resume_early`) and the devices' |
//! | `devices` | `dpm_resume` ended | the devices' resume |
//! | `complete` | `thaw_processes` begun | the devices' completion and the console's resume |
//! | `thaw` | `thaw_processes` ended | every process running again |
//! | `program` | the harness running again, by the wall clock | the scheduler's way back to the harness |
//!
//! Each step is the first of its name after the one before it, from the
//! sleep's last `machine_suspend` end on: a platform that woke and went back to
//! sleep shows a `machine_suspend` for each time, counted as the sleep's
//! wakes. The alarm and the harness's return are measured by the wall
//! clock and put on the trace's boot clock by the recorder's first mark;
//! the second mark says how far the wall clock moved against the boot clock
//! in the cycle (a step or a slew), which is the most the two phases at the
//! ends may be off by: they are signed, and a short `wake` may be measured
//! below zero.
//!
//! Beside the phases a split names the resume's slowest devices' callbacks
//! ([`SLOWEST`]) and the phase each began in, any callback that failed, and
//! the first blank DRM delivered after the thaw -- the display's first
//! frame after the resume, which the lock screen's bound will be held to
//! (R22.48, M22.11).

pub mod recorder;
pub mod trace;

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use atomos_statistics::Sample;

use crate::machine::Machine;
use crate::pace::microseconds;
use crate::record::{Measure, Record, Unit};
use crate::sleep::Slept;
use recorder::{Instance, Recorder, Span};
use trace::{Kind, Trace};

/// How many of the slowest devices' callbacks a split names.
pub const SLOWEST: usize = 3;

/// The state `machine_suspend` names for a sleep to idle (`s2idle`),
/// whose clock runs on where it is not frozen (`PM_SUSPEND_TO_IDLE`).
const TO_IDLE: u64 = 1;

/// How long the trace runs on after the program runs again before it is
/// read, so that the display's first blank after the thaw is in it: the
/// test laptop's came 15 to 839 ms after the thaw (measurement 0336).
pub const FOLLOWED: Duration = Duration::from_secs(3);

/// A phase of a resume, in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Phase {
    /// From the alarm to the kernel's clock running again.
    Wake,
    /// On to the devices' resume with their interrupts off.
    PlatformResume,
    /// The devices' resume with their interrupts off.
    Noirq,
    /// On to the end of the devices' early resume.
    Early,
    /// On to the end of the devices' resume.
    Devices,
    /// On to the processes' thaw.
    Complete,
    /// The processes' thaw.
    Thaw,
    /// From the thaw to the harness running again.
    Program,
}

impl Phase {
    /// Every phase, in the order of a resume.
    pub const ALL: [Self; 8] = [
        Self::Wake,
        Self::PlatformResume,
        Self::Noirq,
        Self::Early,
        Self::Devices,
        Self::Complete,
        Self::Thaw,
        Self::Program,
    ];

    /// The word the record writes.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Wake => "wake",
            Self::PlatformResume => "platform-resume",
            Self::Noirq => "noirq",
            Self::Early => "early",
            Self::Devices => "devices",
            Self::Complete => "complete",
            Self::Thaw => "thaw",
            Self::Program => "program",
        }
    }
}

/// A device's callback in a resume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callback {
    /// The device, as its driver and its name: `e1000e 0000:00:1f.6`.
    pub device: String,
    /// The phase it began in.
    pub phase: Phase,
    /// How long it took, in nanoseconds.
    pub nanoseconds: i64,
}

/// A resume split.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Split {
    /// Each phase's length in nanoseconds, in [`Phase::ALL`]'s order. The
    /// first and the last are measured from and to the wall clock and
    /// carry its uncertainty: the alarm's own lateness, and how far the
    /// wall clock moved against the boot clock ([`Split::drift`]), which
    /// may make a short one negative -- the test laptop's lid wake was
    /// -0.25 ms (measurement 0336).
    pub phases: [i64; 8],
    /// How many times the platform woke in the sleep: once, and once more
    /// for each time the kernel sent it back to sleep.
    pub wakes: u32,
    /// The slowest devices' callbacks, at most [`SLOWEST`], slowest first.
    pub slowest: Vec<Callback>,
    /// The callbacks that failed, each device with what it returned.
    pub failed: Vec<(String, i32)>,
    /// The first blank delivered after the thaw, in nanoseconds after it;
    /// none where the trace holds none.
    pub first_blank: Option<i64>,
    /// Whether the display's blanks were recorded: not on a machine
    /// without a DRM driver loaded ([`recorder::BLANKS`]).
    pub blanks: bool,
    /// How long the trace ran on after the thaw, in nanoseconds.
    pub followed: i64,
    /// How far the wall clock moved against the boot clock between the
    /// cycle's two marks, in nanoseconds.
    pub drift: i64,
}

atomos_error::error! {
    /// Why a resume was not split.
    #[derive(Debug)]
    pub enum Unsplit {
        /// The recorder failed.
        #[error("the recorder failed")]
        Recorder(#[source] recorder::Error),
        /// The trace does not read.
        #[error("its trace does not read")]
        Unread(#[source] trace::Error),
        /// The trace lost events.
        #[error("its trace lost {0} events")]
        Lost(u64),
        /// The trace holds no mark of the wall clock.
        #[error("its trace holds no mark of the wall clock")]
        Unmarked,
        /// The trace holds no step the split needs.
        #[error("its trace holds no {0} after the sleep")]
        Missing(&'static str),
    }
}

/// The resume in `trace` split against the wall clock's `alarm` and
/// `back`, when the program ran again, in nanoseconds since the epoch;
/// `blanks` says whether the trace recorded the display's blanks.
///
/// # Errors
///
/// [`Unsplit`] for a trace that lost events, holds no mark of the wall
/// clock or lacks a step of the resume.
pub fn split(trace: &Trace, alarm: i64, back: i64, blanks: bool) -> Result<Split, Unsplit> {
    let lost = trace.lost();
    if lost > 0 {
        return Err(Unsplit::Lost(lost));
    }
    let events = &trace.events;
    let marks: Vec<(i64, i64)> = events
        .iter()
        .filter_map(|event| match event.kind {
            Kind::Wall(wall) => Some((event.time_ns, wall)),
            _ => None,
        })
        .collect();
    let (Some(&(first_boot, first_wall)), Some(&(last_boot, last_wall))) =
        (marks.first(), marks.last())
    else {
        return Err(Unsplit::Unmarked);
    };
    let offset = first_wall.saturating_sub(first_boot);
    let steps = Steps::of(events)?;
    let time = |index: usize| events[index].time_ns;
    let points = [
        alarm.saturating_sub(offset),
        time(steps.woken),
        time(steps.noirq_begun),
        time(steps.noirq_ended),
        time(steps.early_ended),
        time(steps.devices_ended),
        time(steps.thaw_begun),
        time(steps.thawed),
        back.saturating_sub(offset),
    ];
    let mut phases = [0; 8];
    for (phase, pair) in phases.iter_mut().zip(points.windows(2)) {
        *phase = pair[1].saturating_sub(pair[0]);
    }
    let (slowest, failed) = callbacks(events, &steps);
    let thawed = time(steps.thawed);
    Ok(Split {
        phases,
        wakes: steps.wakes,
        slowest,
        failed,
        first_blank: events[steps.thawed..]
            .iter()
            .filter(|_| blanks)
            .find(|event| event.kind == Kind::Blank && event.time_ns > thawed)
            .map(|event| event.time_ns - thawed),
        blanks,
        followed: last_boot.saturating_sub(thawed).max(0),
        drift: last_wall.saturating_sub(last_boot).saturating_sub(offset),
    })
}

/// Where in a trace's events a resume's steps are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Steps {
    /// The kernel's clock running again.
    woken: usize,
    /// `dpm_resume_noirq` begun.
    noirq_begun: usize,
    /// `dpm_resume_noirq` ended.
    noirq_ended: usize,
    /// `dpm_resume_early` ended.
    early_ended: usize,
    /// `dpm_resume` ended.
    devices_ended: usize,
    /// `thaw_processes` begun.
    thaw_begun: usize,
    /// `thaw_processes` ended.
    thawed: usize,
    /// How many times the platform woke in the sleep.
    wakes: u32,
}

impl Steps {
    /// The steps of the resume in `events`, each the first of its name
    /// after the one before, from the kernel's clock running again after
    /// the sleep's last `machine_suspend`.
    fn of(events: &[trace::Event]) -> Result<Self, Unsplit> {
        let is = |index: usize, name: &str, begin: bool| matches!(&events[index].kind, Kind::Step { step, begun, .. } if step == name && *begun == begin);
        let slept = (0..events.len())
            .rev()
            .find(|&index| is(index, "machine_suspend", false))
            .ok_or(Unsplit::Missing("end of machine_suspend"))?;
        let entered = (0..slept)
            .rev()
            .find(|&index| is(index, "machine_suspend", true))
            .unwrap_or(0);
        let frozen = (entered..slept)
            .rev()
            .find(|&index| is(index, "timekeeping_freeze", false));
        let mut from = slept;
        let mut next = |name: &str, begin: bool, missing: &'static str| {
            let found = (from..events.len())
                .find(|&index| is(index, name, begin))
                .ok_or(Unsplit::Missing(missing))?;
            from = found;
            Ok::<usize, Unsplit>(found)
        };
        let woken = match (frozen, &events[slept].kind) {
            (Some(frozen), _) => frozen,
            (None, Kind::Step { value: TO_IDLE, .. }) => slept,
            (None, _) => next("syscore_resume", false, "end of syscore_resume")?,
        };
        Ok(Self {
            woken,
            noirq_begun: next("dpm_resume_noirq", true, "begin of dpm_resume_noirq")?,
            noirq_ended: next("dpm_resume_noirq", false, "end of dpm_resume_noirq")?,
            early_ended: next("dpm_resume_early", false, "end of dpm_resume_early")?,
            devices_ended: next("dpm_resume", false, "end of dpm_resume")?,
            thaw_begun: next("thaw_processes", true, "begin of thaw_processes")?,
            thawed: next("thaw_processes", false, "end of thaw_processes")?,
            wakes: u32::try_from(
                (0..events.len())
                    .filter(|&index| is(index, "machine_suspend", false))
                    .count(),
            )
            .unwrap_or(u32::MAX),
        })
    }
}

/// The resume's devices' callbacks in `events`, between the devices'
/// resume and the thaw: the slowest, at most [`SLOWEST`], slowest first,
/// and those that failed.
fn callbacks(events: &[trace::Event], steps: &Steps) -> (Vec<Callback>, Vec<(String, i32)>) {
    let time = |index: usize| events[index].time_ns;
    let phase_of = |at: i64| {
        if at < time(steps.noirq_ended) {
            Phase::Noirq
        } else if at < time(steps.early_ended) {
            Phase::Early
        } else if at < time(steps.devices_ended) {
            Phase::Devices
        } else {
            Phase::Complete
        }
    };
    let mut open: BTreeMap<&str, (i64, Phase)> = BTreeMap::new();
    let mut callbacks = Vec::new();
    let mut failed = Vec::new();
    for event in &events[steps.noirq_begun..steps.thaw_begun] {
        match &event.kind {
            Kind::CallbackBegun {
                device,
                event: kind,
            } if kind == "resume" => {
                open.insert(device, (event.time_ns, phase_of(event.time_ns)));
            }
            Kind::CallbackEnded { device, error } => {
                if let Some((began, phase)) = open.remove(device.as_str()) {
                    callbacks.push(Callback {
                        device: device.clone(),
                        phase,
                        nanoseconds: event.time_ns - began,
                    });
                    if *error != 0 {
                        failed.push((device.clone(), *error));
                    }
                }
            }
            _ => {}
        }
    }
    callbacks.sort_by(|one, other| {
        other
            .nanoseconds
            .cmp(&one.nanoseconds)
            .then_with(|| one.device.cmp(&other.device))
    });
    callbacks.truncate(SLOWEST);
    (callbacks, failed)
}

/// A cycle's resume, `slept`, split from what `recorder` recorded since
/// it `began` -- or why it could not begin -- its end marked at `wall`.
///
/// # Errors
///
/// [`Unsplit`] for a recorder that failed, a trace that does not read, or
/// one that cannot be split.
pub fn recorded(
    recorder: &mut impl Recorder,
    began: Result<(), recorder::Error>,
    wall: i64,
    slept: &Slept,
) -> Result<Split, Unsplit> {
    began.map_err(Unsplit::Recorder)?;
    let text = recorder.recorded(wall).map_err(Unsplit::Recorder)?;
    let trace = trace::read(&text).map_err(Unsplit::Unread)?;
    split(
        &trace,
        slept.alarm,
        slept.alarm + slept.resume,
        recorder.blanks(),
    )
}

/// `split` said in `evidence` after `whose` -- `cycle 2: its resume` --
/// and kept where there is one.
pub fn noted(
    split: Result<Split, Unsplit>,
    whose: &str,
    evidence: &mut Vec<String>,
) -> Option<Split> {
    match split {
        Ok(split) => {
            evidence.push(format!("{whose}'s phases: {split}"));
            Some(split)
        }
        Err(unsplit) => {
            evidence.push(format!(
                "{whose} was not split: {}",
                atomos_error::said(&unsplit)
            ));
            None
        }
    }
}

/// A claim asked with the harness's instance recording `span` of each
/// sleep, the instance taken away after; where it cannot be made, the
/// claim is asked without one and its record says why no resume was split.
pub fn recording(
    machine: &Machine,
    span: Span,
    asked: impl FnOnce(Option<&mut Instance>) -> Record,
) -> Record {
    asked_with(Instance::made(machine, span), asked)
}

/// A claim asked with the instance `made`, as [`recording`] asks it.
fn asked_with(
    made: Result<Instance, recorder::Error>,
    asked: impl FnOnce(Option<&mut Instance>) -> Record,
) -> Record {
    match made {
        Ok(mut instance) => {
            let mut record = asked(Some(&mut instance));
            if !instance.blanks() {
                record.evidence.push(format!(
                    "the kernel offers no {} -- no DRM driver is loaded -- so no resume \
                     says the display's first frame after it",
                    recorder::BLANKS
                ));
            }
            if let Err(error) = instance.removed() {
                record.evidence.push(format!(
                    "the recorder of each resume was left behind, for the next run to take away: {}",
                    atomos_error::said(&error)
                ));
            }
            record
        }
        Err(error) => {
            let mut record = asked(None);
            record.evidence.push(format!(
                "no resume was split into its phases: {}",
                atomos_error::said(&error)
            ));
            record
        }
    }
}

impl Split {
    /// The phase that grew most against `within`, the run's resumes within
    /// their bound -- each phase against its median there -- or the longest
    /// where there are none.
    #[must_use]
    pub fn grown(&self, within: &[&Self]) -> Growth {
        let mut grown = Growth {
            phase: Phase::Wake,
            nanoseconds: self.phases[0],
            usual: None,
        };
        let mut most = i64::MIN;
        for (index, phase) in Phase::ALL.into_iter().enumerate() {
            let lengths: Vec<i64> = within.iter().map(|split| split.phases[index]).collect();
            let usual = Sample::of_integers(&lengths)
                .ok()
                .map(|sample| sample.median_rounded());
            let growth = self.phases[index].saturating_sub(usual.unwrap_or(0));
            if growth > most {
                most = growth;
                grown = Growth {
                    phase,
                    nanoseconds: self.phases[index],
                    usual,
                };
            }
        }
        grown
    }

    /// The split's measures, each named after `prefix`: every phase, the
    /// wakes and the first blank after the thaw.
    #[must_use]
    pub fn measures(&self, prefix: &str) -> Vec<Measure> {
        let mut measures: Vec<Measure> = Phase::ALL
            .into_iter()
            .zip(self.phases)
            .map(|(phase, length)| {
                Measure::new(
                    &format!("{prefix}-{}", phase.word()),
                    microseconds(length),
                    Unit::Microseconds,
                )
            })
            .collect();
        measures.push(Measure::new(
            &format!("{prefix}-wakes"),
            i64::from(self.wakes),
            Unit::Count,
        ));
        if let Some(first) = self.first_blank {
            measures.push(Measure::new(
                &format!("{prefix}-first-blank"),
                microseconds(first),
                Unit::Microseconds,
            ));
        }
        measures
    }
}

impl fmt::Display for Split {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let phases: Vec<String> = Phase::ALL
            .into_iter()
            .zip(self.phases)
            .map(|(phase, length)| format!("{} {}", phase.word(), milliseconds(length)))
            .collect();
        write!(formatter, "{}", phases.join(", "))?;
        match self.wakes {
            1 => write!(formatter, "; the platform woke once")?,
            wakes => write!(formatter, "; the platform woke {wakes} times")?,
        }
        if !self.slowest.is_empty() {
            let slowest: Vec<String> = self
                .slowest
                .iter()
                .map(|callback| {
                    format!(
                        "{} in {} {}",
                        callback.device,
                        callback.phase.word(),
                        milliseconds(callback.nanoseconds)
                    )
                })
                .collect();
            write!(formatter, "; the slowest devices: {}", slowest.join(", "))?;
        }
        for (device, returned) in &self.failed {
            write!(formatter, "; {device}'s callback failed with {returned}")?;
        }
        let blank = match (self.blanks, self.first_blank) {
            (false, _) => "; the display's blanks were not recorded".to_owned(),
            (true, Some(first)) => {
                format!("; the first blank {} after the thaw", milliseconds(first))
            }
            (true, None) => format!(
                "; no blank delivered in the {} the trace ran on after the thaw",
                milliseconds(self.followed)
            ),
        };
        formatter.write_str(&blank)?;
        if self.drift.unsigned_abs() >= 1_000_000 {
            let moved = format!(
                "; the wall clock moved {} against the boot clock in the cycle",
                milliseconds(self.drift)
            );
            formatter.write_str(&moved)?;
        }
        Ok(())
    }
}

/// The phase of a resume that grew ([`Split::grown`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Growth {
    /// The phase.
    pub phase: Phase,
    /// Its length in the resume, in nanoseconds.
    pub nanoseconds: i64,
    /// Its median length in the resumes within the bound; none where there
    /// were none.
    pub usual: Option<i64>,
}

impl fmt::Display for Growth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.usual {
            Some(usual) => write!(
                formatter,
                "its {} grew most, to {} against {} in the run's resumes within the bound",
                self.phase.word(),
                milliseconds(self.nanoseconds),
                milliseconds(usual)
            ),
            None => write!(
                formatter,
                "its longest phase was {}, {}, with no resume of the run within the bound to hold it to",
                self.phase.word(),
                milliseconds(self.nanoseconds)
            ),
        }
    }
}

/// `nanoseconds` said in milliseconds to a tenth, rounded towards zero.
pub(crate) fn milliseconds(nanoseconds: i64) -> String {
    let tenths = nanoseconds / 100_000;
    let sign = if tenths < 0 { "-" } else { "" };
    let tenths = tenths.unsigned_abs();
    format!("{sign}{}.{} ms", tenths / 10, tenths % 10)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;
    use std::fmt::Write as _;
    use std::rc::Rc;

    use proptest::prelude::{prop_assert_eq, proptest};

    use super::recorder::{self, INSTANCE, Recorder, Span};
    use super::trace::read;
    use super::{Phase, Split, Unsplit, asked_with, milliseconds, recorded, recording, split};
    use crate::machine::Machine;
    use crate::record::{Record, Unit, Verdict};
    use crate::sleep::Slept;

    /// What the wall clock reads less the boot clock in the tests' traces.
    const OFFSET: i64 = 1_798_000_000_000_000_000;

    /// A trace of `lines`, each at its time in microseconds of the boot
    /// clock, as tracefs writes one out.
    fn traced(lines: &[(i64, String)]) -> String {
        let mut text = format!(
            "# tracer: nop\n#\n# entries-in-buffer/entries-written: {0}/{0}   #P:4\n#\n",
            lines.len()
        );
        for (micros, line) in lines {
            writeln!(
                text,
                "   systemd-sleep-4130    [003] .....   {}.{:06}: {line}",
                micros / 1_000_000,
                micros % 1_000_000
            )
            .expect("a string takes it");
        }
        text
    }

    fn mark(micros: i64) -> (i64, String) {
        (
            micros,
            format!(
                "tracing_mark_write: hardware-harness wall-clock {}",
                micros * 1_000 + OFFSET
            ),
        )
    }

    fn step(micros: i64, step: &str, edge: &str) -> (i64, String) {
        (micros, format!("suspend_resume: {step} {edge}"))
    }

    fn begun(micros: i64, device: &str, callback: &str) -> (i64, String) {
        (
            micros,
            format!("device_pm_callback_start: {device}, parent: pci0000:00, {callback}[resume]"),
        )
    }

    fn ended(micros: i64, device: &str, returned: i32) -> (i64, String) {
        (
            micros,
            format!("device_pm_callback_end: {device}, err={returned}"),
        )
    }

    /// A cycle as the test laptop's are, in round numbers: the alarm at
    /// 160 s of the boot clock, the program back at 160.727 s.
    fn cycle() -> Vec<(i64, String)> {
        vec![
            mark(100_000_000),
            step(101_000_000, "suspend_enter[1]", "begin"),
            begun(101_100_000, "e1000e 0000:00:1f.6", "bus "),
            ended(101_200_000, "e1000e 0000:00:1f.6", 0),
            step(101_500_000, "machine_suspend[1]", "begin"),
            step(101_500_100, "timekeeping_freeze[1]", "begin"),
            step(160_000_200, "timekeeping_freeze[0]", "end"),
            step(160_000_300, "machine_suspend[1]", "end"),
            step(160_005_000, "dpm_resume_noirq[16]", "begin"),
            begun(160_006_000, "pcieport 0000:00:06.0", "noirq bus "),
            ended(160_305_000, "pcieport 0000:00:06.0", 0),
            step(160_310_000, "dpm_resume_noirq[16]", "end"),
            step(160_320_000, "dpm_resume_early[16]", "begin"),
            begun(
                160_321_000,
                "i2c_hid_acpi i2c-ELAN07A4:00",
                "early power domain ",
            ),
            ended(160_322_000, "i2c_hid_acpi i2c-ELAN07A4:00", -110),
            step(160_330_000, "dpm_resume_early[16]", "end"),
            step(160_330_000, "dpm_resume[16]", "begin"),
            begun(160_331_000, "e1000e 0000:00:1f.6", "bus "),
            begun(160_332_000, "i915 0000:00:02.0", "bus "),
            ended(160_600_000, "i915 0000:00:02.0", 0),
            // An end no begin of the resume's is paired with.
            ended(160_610_000, "thunderbolt 0-0", 0),
            ended(160_720_000, "e1000e 0000:00:1f.6", 0),
            step(160_721_000, "dpm_resume[16]", "end"),
            step(160_721_001, "dpm_complete[16]", "begin"),
            begun(160_721_500, "net home", ""),
            ended(160_721_600, "net home", 0),
            step(160_722_000, "dpm_complete[16]", "end"),
            step(160_722_000, "thaw_processes[0]", "begin"),
            (
                160_723_000,
                "drm_vblank_event: crtc=0, seq=1, time=1, high-prec=true".to_owned(),
            ),
            step(160_725_000, "thaw_processes[0]", "end"),
            (
                160_740_000,
                "drm_vblank_event: crtc=0, seq=2, time=2, high-prec=true".to_owned(),
            ),
            mark(163_800_000),
        ]
    }

    fn alarm() -> i64 {
        160_000_000_000 + OFFSET
    }

    fn back() -> i64 {
        160_727_000_000 + OFFSET
    }

    fn of(lines: &[(i64, String)]) -> Result<Split, Unsplit> {
        split(&read(&traced(lines)).expect("reads"), alarm(), back(), true)
    }

    #[test]
    fn a_resume_is_split_into_phases_that_together_are_the_resume() {
        let split = of(&cycle()).expect("split");
        assert_eq!(
            split.phases,
            [
                200_000,
                4_800_000,
                305_000_000,
                20_000_000,
                391_000_000,
                1_000_000,
                3_000_000,
                2_000_000
            ]
        );
        assert_eq!(split.phases.iter().sum::<i64>(), back() - alarm());
        assert_eq!(split.wakes, 1);
        assert_eq!(split.first_blank, Some(15_000_000));
        assert_eq!(split.followed, 3_075_000_000);
        assert_eq!(split.drift, 0);
        assert_eq!(
            split.to_string(),
            "wake 0.2 ms, platform-resume 4.8 ms, noirq 305.0 ms, early 20.0 ms, devices 391.0 ms, \
             complete 1.0 ms, thaw 3.0 ms, program 2.0 ms; the platform woke once; the slowest \
             devices: e1000e 0000:00:1f.6 in devices 389.0 ms, pcieport 0000:00:06.0 in noirq \
             299.0 ms, i915 0000:00:02.0 in devices 268.0 ms; i2c_hid_acpi i2c-ELAN07A4:00's \
             callback failed with -110; the first blank 15.0 ms after the thaw"
        );
        let measures = split.measures("resume-max");
        let names: Vec<&str> = measures
            .iter()
            .map(|measure| measure.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "resume-max-wake",
                "resume-max-platform-resume",
                "resume-max-noirq",
                "resume-max-early",
                "resume-max-devices",
                "resume-max-complete",
                "resume-max-thaw",
                "resume-max-program",
                "resume-max-wakes",
                "resume-max-first-blank"
            ]
        );
        assert_eq!(
            (measures[2].value, measures[2].unit),
            (305_000, Unit::Microseconds)
        );
        assert_eq!((measures[8].value, measures[8].unit), (1, Unit::Count));
        assert_eq!(measures[9].value, 15_000);
    }

    #[test]
    fn a_platform_that_woke_and_slept_again_counts_its_wakes_and_resumes_from_the_last() {
        let mut lines = cycle();
        // Woken at 130 s and sent back to sleep.
        lines.splice(
            6..6,
            [
                step(130_000_000, "timekeeping_freeze[0]", "end"),
                step(130_000_100, "machine_suspend[1]", "end"),
                step(130_001_000, "machine_suspend[1]", "begin"),
                step(130_001_100, "timekeeping_freeze[2]", "begin"),
            ],
        );
        let split = of(&lines).expect("split");
        assert_eq!(split.wakes, 2);
        assert_eq!(split.phases[0], 200_000);
        assert!(split.to_string().contains("the platform woke 2 times"));
    }

    #[test]
    fn a_sleep_to_idle_whose_clock_never_froze_wakes_at_machine_suspend_s_end() {
        let lines: Vec<_> = cycle()
            .into_iter()
            .filter(|(_, line)| !line.contains("timekeeping_freeze"))
            .collect();
        let split = of(&lines).expect("split");
        assert_eq!(split.phases[0], 300_000);
        assert_eq!(split.phases[1], 4_700_000);
    }

    #[test]
    fn a_sleep_to_memory_wakes_when_the_kernel_resumed_its_clock() {
        // S3's clock stands from the sleep to `syscore_resume`, which
        // resumes it: `machine_suspend`'s end bears the time the sleep began.
        let mut lines: Vec<_> = cycle()
            .into_iter()
            .filter(|(_, line)| !line.contains("timekeeping_freeze"))
            .map(|(at, line)| (at, line.replace("machine_suspend[1]", "machine_suspend[3]")))
            .collect();
        lines[5].0 = 101_500_001;
        lines.splice(
            6..6,
            [
                step(101_500_002, "syscore_resume[0]", "begin"),
                step(160_001_000, "syscore_resume[0]", "end"),
            ],
        );
        let split = of(&lines).expect("split");
        assert_eq!(split.phases[0], 1_000_000);
        assert_eq!(split.phases[1], 4_000_000);
        let unresumed: Vec<_> = lines
            .into_iter()
            .filter(|(_, line)| !line.contains("syscore_resume[0] end"))
            .collect();
        assert!(matches!(
            of(&unresumed).expect_err("unsplit"),
            Unsplit::Missing("end of syscore_resume")
        ));
    }

    #[test]
    fn each_step_a_split_needs_is_named_where_it_is_missing() {
        for (left_out, missing) in [
            ("machine_suspend[1] end", "end of machine_suspend"),
            ("dpm_resume_noirq[16] begin", "begin of dpm_resume_noirq"),
            ("dpm_resume_noirq[16] end", "end of dpm_resume_noirq"),
            ("dpm_resume_early[16] end", "end of dpm_resume_early"),
            ("dpm_resume[16] end", "end of dpm_resume"),
            ("thaw_processes[0] begin", "begin of thaw_processes"),
            ("thaw_processes[0] end", "end of thaw_processes"),
        ] {
            let lines: Vec<_> = cycle()
                .into_iter()
                .filter(|(_, line)| !line.ends_with(left_out))
                .collect();
            let refused = of(&lines).expect_err("unsplit");
            assert!(
                matches!(refused, Unsplit::Missing(said) if said == missing),
                "{refused:?}"
            );
            assert_eq!(
                refused.to_string(),
                format!("its trace holds no {missing} after the sleep")
            );
        }
    }

    #[test]
    fn a_trace_that_lost_events_or_holds_no_mark_is_not_split() {
        let text = traced(&cycle()).replace("32/32", "30/32");
        let refused = split(&read(&text).expect("reads"), alarm(), back(), true).expect_err("lost");
        assert_eq!(refused.to_string(), "its trace lost 2 events");
        let lines: Vec<_> = cycle()
            .into_iter()
            .filter(|(_, line)| !line.contains("wall-clock"))
            .collect();
        let refused = of(&lines).expect_err("no mark");
        assert_eq!(
            refused.to_string(),
            "its trace holds no mark of the wall clock"
        );
    }

    #[test]
    fn a_trace_without_a_blank_after_the_thaw_says_how_long_it_ran_on_and_a_moved_clock_is_said() {
        let mut lines: Vec<_> = cycle()
            .into_iter()
            .filter(|(micros, line)| !(line.contains("drm_vblank_event") && *micros > 160_725_000))
            .collect();
        // The end's mark finds the wall clock 2.5 ms on against the boot
        // clock: a step of the wall clock in the cycle.
        let last = lines.len() - 1;
        lines[last] = (
            163_800_000,
            format!(
                "tracing_mark_write: hardware-harness wall-clock {}",
                163_800_000_000 + OFFSET + 2_500_000
            ),
        );
        let split = of(&lines).expect("split");
        assert_eq!(split.first_blank, None);
        assert_eq!(split.drift, 2_500_000);
        assert!(
            split
                .measures("resume")
                .iter()
                .all(|measure| measure.name != "resume-first-blank")
        );
        let said = split.to_string();
        assert!(
            said.ends_with(
                "; no blank delivered in the 3075.0 ms the trace ran on after the thaw; \
                 the wall clock moved 2.5 ms against the boot clock in the cycle"
            ),
            "{said}"
        );
    }

    #[test]
    fn the_phase_that_grew_is_found_against_the_resumes_within_the_bound() {
        let usual = of(&cycle()).expect("split");
        let mut slow = usual.clone();
        slow.phases[0] = 402_000_000;
        slow.phases[4] = 400_000_000;
        let grown = slow.grown(&[&usual, &usual]);
        assert_eq!(
            (grown.phase, grown.nanoseconds, grown.usual),
            (Phase::Wake, 402_000_000, Some(200_000))
        );
        assert_eq!(
            grown.to_string(),
            "its wake grew most, to 402.0 ms against 0.2 ms in the run's resumes within the bound"
        );
        let alone = usual.grown(&[]);
        assert_eq!((alone.phase, alone.usual), (Phase::Devices, None));
        assert_eq!(
            alone.to_string(),
            "its longest phase was devices, 391.0 ms, with no resume of the run within the bound to hold it to"
        );
    }

    #[test]
    fn milliseconds_are_said_to_a_tenth_towards_zero() {
        assert_eq!(milliseconds(305_349_999), "305.3 ms");
        assert_eq!(milliseconds(-250_000), "-0.2 ms");
        assert_eq!(milliseconds(-50_000), "0.0 ms");
        assert_eq!(milliseconds(0), "0.0 ms");
    }

    /// `instance`'s `file` failed to be `action` -- `read`, `written` --
    /// for `kind`, as [`recorder::Instance`] fails.
    pub(crate) fn unreached(
        instance: &str,
        file: &str,
        action: &'static str,
        kind: std::io::ErrorKind,
    ) -> recorder::Error {
        recorder::Error::Machine(crate::machine::Error::Reached {
            path: format!("{instance}/{file}"),
            action,
            source: kind.into(),
        })
    }

    /// A recorder of a test's own, which hands back `text`, or fails, and
    /// records the display's blanks or not.
    struct Handing(Option<String>, bool);

    /// A cycle begun by the test's own recorder.
    fn handing_begun() -> Result<(), recorder::Error> {
        Handing(None, true).begin(&mut || 0)
    }

    impl Recorder for Handing {
        fn begin(&mut self, _wall: &mut dyn FnMut() -> i64) -> Result<(), recorder::Error> {
            Ok(())
        }

        fn recorded(&mut self, _wall: i64) -> Result<String, recorder::Error> {
            self.0
                .clone()
                .ok_or_else(|| unreached(INSTANCE, "trace", "read", std::io::ErrorKind::NotFound))
        }

        fn closing(&mut self, _wall: i64) -> Result<String, recorder::Error> {
            Err(recorder::Error::Unasked)
        }

        fn blanks(&self) -> bool {
            self.1
        }
    }

    #[test]
    fn what_the_recorder_recorded_is_read_and_split_or_said_why_not() {
        let slept = Slept {
            asleep: 58_500_000_000,
            resume: back() - alarm(),
            hardware: Some(58_000_000),
            counted: true,
            uncertainty: 0,
            alarm: alarm(),
        };
        let mut handing = Handing(Some(traced(&cycle())), true);
        let split = recorded(&mut handing, handing_begun(), 0, &slept).expect("split");
        // The test's own recorder records no closing.
        assert!(matches!(handing.closing(0), Err(recorder::Error::Unasked)));
        assert_eq!(split.phases[2], 305_000_000);
        assert_eq!((split.blanks, split.first_blank), (true, Some(15_000_000)));
        // Without the display's blanks recorded, the split says so, and no
        // first frame.
        let mut unblanked = Handing(Some(traced(&cycle())), false);
        let split = recorded(&mut unblanked, Ok(()), 0, &slept).expect("split");
        assert_eq!(split.phases[2], 305_000_000);
        assert_eq!((split.blanks, split.first_blank), (false, None));
        let said = split.to_string();
        assert!(
            said.ends_with("; the display's blanks were not recorded"),
            "{said}"
        );
        assert!(
            !split
                .measures("resume")
                .iter()
                .any(|measure| measure.name == "resume-first-blank")
        );
        let said = atomos_error::said(
            &recorded(&mut Handing(None, true), Ok(()), 0, &slept).expect_err("failed"),
        );
        assert_eq!(
            said,
            "the recorder failed: /sys/kernel/tracing/instances/atomos-hardware-harness/trace \
             could not be read: entity not found"
        );
        let said = atomos_error::said(
            &recorded(&mut Handing(Some(String::new()), true), Ok(()), 0, &slept)
                .expect_err("unread"),
        );
        assert!(
            said.starts_with("its trace does not read: the trace says nowhere"),
            "{said}"
        );
    }

    fn blank_record() -> Record {
        Record {
            claim: "suspend".to_owned(),
            requirements: Vec::new(),
            verdict: Verdict::Held,
            measures: Vec::new(),
            evidence: Vec::new(),
        }
    }

    #[test]
    fn a_claim_is_asked_with_the_instance_which_is_taken_away_after_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/sys/kernel/tracing/instances")).expect("laid out");
        let record = recording(&machine, Span::Resume, |instance| {
            assert!(instance.is_some());
            // The kernel takes an instance's files away with it: here the
            // claim empties it as the kernel would.
            std::fs::remove_dir_all(machine.path(INSTANCE)).expect("emptied");
            std::fs::create_dir(machine.path(INSTANCE)).expect("made");
            blank_record()
        });
        // No DRM driver here: the blanks are not recorded, and said.
        let unblanked = "the kernel offers no drm:drm_vblank_event -- no DRM driver is loaded -- \
                         so no resume says the display's first frame after it";
        assert_eq!(record.evidence, [unblanked]);
        assert!(!machine.path(INSTANCE).exists());
        // Where the kernel offers the display's blanks, they are recorded
        // and nothing is said of them.
        let offering = recorder::Instance::made_by(&machine, Span::Resume, |made| {
            std::fs::create_dir_all(made.join(recorder::BLANKS_OFFERED))
        });
        let record = asked_with(offering, |instance| {
            assert!(instance.is_some_and(|instance| instance.blanks()));
            std::fs::remove_dir_all(machine.path(INSTANCE)).expect("emptied");
            std::fs::create_dir(machine.path(INSTANCE)).expect("made");
            blank_record()
        });
        assert!(record.evidence.is_empty(), "{:?}", record.evidence);
        assert!(!machine.path(INSTANCE).exists());
        // Left behind where it could not be taken away, and said.
        let record = recording(&machine, Span::Resume, |_| blank_record());
        assert_eq!(record.evidence[0], unblanked);
        assert!(
            record.evidence[1].starts_with(
                "the recorder of each resume was left behind, for the next run to take away: the tracefs instance"
            ),
            "{:?}",
            record.evidence
        );
        // Asked without one where none can be made.
        let none = Machine::under(directory.path().join("none"));
        let record = recording(&none, Span::Resume, |instance| {
            assert!(instance.is_none());
            blank_record()
        });
        assert_eq!(
            record.evidence,
            [format!(
                "no resume was split into its phases: the tracefs instance {INSTANCE} could not be made: No such file or directory (os error 2)"
            )]
        );
    }

    /// A recorder of the claims' tests, which writes the trace the kernel
    /// would of the last sleep `sleeps` logged -- its alarm and its end on
    /// the wall clock -- the boot clock 100 s behind the wall clock: its
    /// noirq phase taking what the resume has beyond 121 ms, the other
    /// phases fixed, wake 1 ms, platform-resume 5, early 10, devices 100,
    /// complete 1, thaw 2 and the program's 2. It fails to begin or to give
    /// the trace as `failing` says.
    pub(crate) struct Tracing {
        sleeps: Rc<RefCell<Vec<(i64, i64)>>>,
        begun: i64,
        failing: (bool, bool),
        /// Where the lid's closings are logged on the wall clock: the
        /// closing after the last is recorded, as the lid's recorder
        /// records it, its phases 4, 2, 1 -- or as [`Tracing::frozen_after`]
        /// says -- and 1 ms long, then 3 ms to the machine's suspend with a
        /// sync of 0.3 ms in it; none where the
        /// claim records no closing.
        pub(crate) closings: Option<Rc<RefCell<Vec<i64>>>>,
        /// The closing's event the kernel is said not to offer.
        pub(crate) unoffered: Option<&'static str>,
        /// When the person's slice froze, in microseconds after the lid.
        pub(crate) frozen_after: i64,
    }

    impl Tracing {
        /// The recorder of what `sleeps` logs, failing as `failing` says.
        pub(crate) fn of(sleeps: &Rc<RefCell<Vec<(i64, i64)>>>, failing: (bool, bool)) -> Self {
            Self {
                sleeps: Rc::clone(sleeps),
                begun: 0,
                failing,
                closings: None,
                unoffered: None,
                frozen_after: 7_000,
            }
        }

        /// The boot clock's microsecond at `wall`: 100 s behind.
        const fn boot(wall: i64) -> i64 {
            (wall - 100_000_000_000) / 1_000
        }

        /// A mark of the wall clock `wall`.
        fn mark(wall: i64) -> (i64, String) {
            (
                Self::boot(wall),
                format!("tracing_mark_write: hardware-harness wall-clock {wall}"),
            )
        }
    }

    impl Recorder for Tracing {
        fn begin(&mut self, wall: &mut dyn FnMut() -> i64) -> Result<(), recorder::Error> {
            self.begun = wall();
            if self.failing.0 {
                return Err(unreached(
                    INSTANCE,
                    "trace",
                    "written",
                    std::io::ErrorKind::PermissionDenied,
                ));
            }
            Ok(())
        }

        fn recorded(&mut self, wall: i64) -> Result<String, recorder::Error> {
            if self.failing.1 {
                return Err(unreached(
                    INSTANCE,
                    "trace",
                    "read",
                    std::io::ErrorKind::NotFound,
                ));
            }
            let (alarm, back) = *self.sleeps.borrow().last().expect("slept");
            let mut at = Self::boot(alarm);
            let noirq = (back - alarm) / 1_000 - 121_000;
            let mut lines = vec![
                Self::mark(self.begun),
                step(Self::boot(self.begun) + 1, "machine_suspend[1]", "begin"),
            ];
            for (gap, name, edge) in [
                (1_000, "timekeeping_freeze[0]", "end"),
                (0, "machine_suspend[1]", "end"),
                (5_000, "dpm_resume_noirq[16]", "begin"),
                (noirq, "dpm_resume_noirq[16]", "end"),
                (10_000, "dpm_resume_early[16]", "end"),
                (100_000, "dpm_resume[16]", "end"),
                (1_000, "thaw_processes[0]", "begin"),
                (2_000, "thaw_processes[0]", "end"),
            ] {
                at += gap;
                lines.push(step(at, name, edge));
            }
            lines.push(Self::mark(wall));
            Ok(traced(&lines))
        }

        fn closing(&mut self, wall: i64) -> Result<String, recorder::Error> {
            if self.failing.1 {
                return Err(unreached(
                    recorder::CLOSING_INSTANCE,
                    "trace",
                    "read",
                    std::io::ErrorKind::NotFound,
                ));
            }
            if let Some(event) = self.unoffered {
                return Err(recorder::Error::Unoffered(event));
            }
            let closings = self.closings.as_ref().ok_or(recorder::Error::Unasked)?;
            let lid = Self::boot(*closings.borrow().last().expect("closed"));
            let (begun, begun_text) = Self::mark(self.begun);
            let (ended, ended_text) = Self::mark(wall);
            Ok(crate::closing::tests::traced(&[
                (begun, "bash", 4040, 10, begun_text),
                (
                    lid + 4_000,
                    "systemd-sleep",
                    4130,
                    5,
                    "sched_process_exec: filename=/usr/lib/systemd/systemd-sleep pid=4130 old_pid=4130"
                        .to_owned(),
                ),
                (
                    lid + 6_000,
                    "systemd",
                    1,
                    2,
                    "cgroup_freeze: root=0 id=9 level=3 path=/user.slice/user-40907.slice/session-c1.scope"
                        .to_owned(),
                ),
                (
                    lid + 6_010,
                    "systemd",
                    1,
                    2,
                    "cgroup_freeze: root=0 id=4 level=1 path=/user.slice".to_owned(),
                ),
                (
                    lid + 6_500,
                    "atomos-composit",
                    2101,
                    4,
                    "cgroup_notify_frozen: root=0 id=9 level=3 path=/user.slice/user-40907.slice/session-c1.scope val=1"
                        .to_owned(),
                ),
                (
                    lid + self.frozen_after,
                    "atomos-composit",
                    2101,
                    4,
                    "cgroup_notify_frozen: root=0 id=4 level=1 path=/user.slice val=1".to_owned(),
                ),
                (
                    lid + self.frozen_after + 1_000,
                    "systemd-sleep",
                    4130,
                    5,
                    "suspend_resume: suspend_enter[1] begin".to_owned(),
                ),
                (
                    lid + self.frozen_after + 1_100,
                    "systemd-sleep",
                    4130,
                    5,
                    "suspend_resume: sync_filesystems[0] begin".to_owned(),
                ),
                (
                    lid + self.frozen_after + 1_400,
                    "systemd-sleep",
                    4130,
                    5,
                    "suspend_resume: sync_filesystems[0] end".to_owned(),
                ),
                (
                    lid + self.frozen_after + 4_000,
                    "systemd-sleep",
                    4130,
                    5,
                    "suspend_resume: machine_suspend[1] begin".to_owned(),
                ),
                (ended, "bash", 4247, 8, ended_text),
            ]))
        }

        fn blanks(&self) -> bool {
            true
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_phases_are_the_gaps_between_the_steps_and_sum_to_the_resume(
            gaps in proptest::array::uniform8(0_i64..2_000_000),
            offset in 0_i64..4_000_000_000_000_000_000,
        ) {
            let names = [
                ("timekeeping_freeze[0]", "end"),
                ("dpm_resume_noirq[16]", "begin"),
                ("dpm_resume_noirq[16]", "end"),
                ("dpm_resume_early[16]", "end"),
                ("dpm_resume[16]", "end"),
                ("thaw_processes[0]", "begin"),
                ("thaw_processes[0]", "end"),
            ];
            let alarm_micros = 200_000_000_i64;
            let mut at = alarm_micros;
            let wall = |micros: i64| micros * 1_000 + offset;
            let mut lines = vec![
                (1_000_000, format!("tracing_mark_write: hardware-harness wall-clock {}", wall(1_000_000))),
                step(2_000_000, "machine_suspend[1]", "begin"),
            ];
            for ((name, edge), gap) in names.iter().zip(gaps) {
                at += gap;
                lines.push(step(at, name, edge));
                if *name == "timekeeping_freeze[0]" {
                    lines.push(step(at, "machine_suspend[1]", "end"));
                }
            }
            let back_micros = at + gaps[7];
            let trace = read(&traced(&lines)).expect("reads");
            let split = split(&trace, wall(alarm_micros), wall(back_micros), true).expect("split");
            prop_assert_eq!(split.phases, gaps.map(|gap| gap * 1_000));
            prop_assert_eq!(split.phases.iter().sum::<i64>(), (back_micros - alarm_micros) * 1_000);
        }
    }
}
