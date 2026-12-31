// SPDX-License-Identifier: Apache-2.0

//! `pointer-latency` and `touchpad-latency`: an input reaches the screen
//! within a refresh and a millisecond at the 95th percentile
//! (desktop-quality FL-8, the rulebook's R22.28), measured in software from
//! the injected input to the blank its answer was latched at -- the
//! fluidity harness's measure (decision 0225), taken on the real display
//! (the owner's R-112 of 2026-12-20: no photodiode, the panel's own time
//! outside).
//!
//! A run is recordings of the kernel's frame trace:
//!
//! 1. **The idle baseline**, [`BASELINE`] without input: a motion is
//!    measured in an idle scene (decision 0225), so a desktop that drew a
//!    new frame by itself -- an animation, a blinking caret -- leaves the
//!    claim unmet.
//! 2. **The motions**: a virtual device attached until the compositor said
//!    it took it (`crate::injection`), a wait no measured interval holds
//!    -- a touchpad's finger put down and moved a few times before the
//!    first recording begins, so that its frames are no part of it -- then
//!    steps, each to a place the one before it was not, each marked in the
//!    trace just before it is written, [`GAP`] and a random phase of up to
//!    [`PHASE_SPAN`] apart, so that the inputs fall at every phase of the
//!    refresh; [`BATCH`] steps a recording.
//!
//! **A run measures until its samples decide** (decision 0343): after each
//! recording, the 95th percentile's confidence sequence is read against
//! the budget, and the run stops once it lies wholly on one side -- held
//! or failed -- or at `samples` steps at the most ([`SAMPLES`] by
//! default), where it is `undecided`: neither a pass nor a failure, to be
//! run again. The sequence holds at whatever count a run stops, so
//! stopping early, or measuring on, never makes a verdict more likely
//! wrong than its 95 % say. Each run records the two e-values it stopped
//! at ([`EVIDENCE_AGAINST_WITHIN`], [`EVIDENCE_AGAINST_ABOVE`]), which
//! `cargo xtask hardware` multiplies with those of the claim's runs before
//! it on the machine and image, so that a run again after a red continues
//! the test rather than looking at a fresh one.
//!
//! The recordings of a run are judged as one ([`Pooled`]): the budget fixed
//! by the first valid one that knows the refresh, a motion left unanswered
//! counted beyond the budget. A recording invalid by FL-22's rules -- events
//! lost, the vblank handlers late -- is dropped whole, said, and its
//! motions measured again, at most [`DROPPED_MOST`] times a run.
//!
//! The answers are found by `atomos_frametrace::latency`. Where the
//! compositor draws the pointer into the frame rather than on a cursor
//! plane, every motion latches a new frame, which the fluidity harness
//! reads as a busy scene; with an idle baseline and no more new frames
//! than answered motions in each recording, they are the motions' own and
//! the run counts -- the evidence says so.
//!
//! The virtual touchpad goes through libinput's touchpad path, as the
//! laptop's ELAN07A4 touchpad's events do; the physical touchpad's own
//! sampling and its I2C-HID transport are outside what this measures.
//!
//! **Under load** (desktop-quality FL-10, roadmap M22.253): the
//! `-under-load` claims measure the same motions, judged against the same
//! budget, while the harness's own load spins every processor
//! ([`crate::load`]), begun before the idle baseline -- so that a desktop
//! that draws because of the load, a meter of it, leaves the claim unmet
//! as any busy scene does -- and ended after the device was taken away.
//! The record says the load and each thread's share of its processor, as
//! the kernel counted it, and what the compositor's threads ran and waited
//! for a processor meanwhile ([`contended`]); a load whose threads did not
//! hold half of their processors' time was not there, and the run is
//! invalid ([`under_load`]). The scene stays idle under the load, so the answer
//! found by its time is the motion's own, as at rest; the injector's
//! thread runs under the same load, so that one taken off its processor
//! between its mark and its write makes the latency longer, never shorter.
//! This is no "scene under load" of decision 0289 -- a frame drawn long,
//! an animation --: no frame is drawn while the pointer moves, so the
//! plane's `Carried` and `Busy` turns are not reached, and D-15 stays
//! open. Neither the GPU's half of the load nor FL-10's mode during an
//! animation -- whose answer must be found by content, the cursor plane's
//! `CRTC_X` and `CRTC_Y` -- is measured here (roadmap M22.253).

use std::collections::BTreeMap;
use std::time::Duration;

use atomos_frametrace::latency::{self, Pooled};
use atomos_frametrace::marker::{Input, Marker};
use atomos_frametrace::run;
use atomos_frametrace::trace;
use atomos_statistics::{BudgetSequence, Level, Sample, Standing};
use atomos_syscall_process::Errno;
use atomos_syscall_process::proc_pid::Scheduled;

use crate::command::Settings;
use crate::injection::{self, Blanks, Device, Hardware, Pointing, Recording};
use crate::load::{Load, Spinning, Spun};
use crate::machine::Machine;
use crate::pace::Wall;
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;

/// The requirements the claims trace to.
pub const REQUIREMENTS: [&str; 10] = [
    "FL-8",
    "R22.28",
    "M22.102",
    "M22.33",
    "R-112",
    "0225",
    "0263",
    "REQ-CI-633",
    "REQ-CI-661",
    "REQ-CI-662",
];

/// The most motions a run takes where it names none: about a minute of
/// steps, [`GAP`] and half a [`PHASE_SPAN`] each on average, past which a
/// 95th percentile that close to its budget is said undecided rather than
/// measured on (measurement 0344).
pub const SAMPLES: u32 = 1_000;

/// The motions of one recording, after each of which the run reads what
/// its samples decide.
pub const BATCH: u32 = 50;

/// The most recordings a run drops as invalid (FL-22: events lost, the
/// vblank handlers late) and records again; one more, and the run is
/// invalid -- a machine that cannot record cleanly that often says nothing
/// of its latency. A dropped recording's motions count toward `samples`.
pub const DROPPED_MOST: u32 = 3;

/// The idle baseline's length.
pub const BASELINE: Duration = Duration::from_secs(2);

/// The least time between two motions: three refreshes at 60 Hz, so that
/// each answer is latched before the next motion.
pub const GAP: Duration = Duration::from_millis(50);

/// The span a motion's random phase is drawn from: a refresh at 60 Hz.
pub const PHASE_SPAN: Duration = Duration::from_micros(16_667);

/// What the touchpad claim's record says it measures, and what it leaves
/// outside.
pub const TOUCHPAD_SCOPE: &str = "the virtual touchpad goes through libinput's touchpad path; the laptop's own touchpad's sampling and its I2C-HID transport are outside this measure";

/// What the requirements of a claim measured under load add: FL-10's
/// modes, and the row that gave the harness them.
pub const UNDER_LOAD_REQUIREMENTS: [&str; 4] = ["FL-10", "M22.253", "REQ-TEST-427", "REQ-TEST-907"];

/// What a motion is measured beside (desktop-quality FL-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The desktop at rest.
    Idle,
    /// The harness's own load on every processor ([`crate::load`]).
    UnderLoad,
}

/// The claim's word for `device` in `mode`.
#[must_use]
pub const fn claim(device: Device, mode: Mode) -> &'static str {
    match (device, mode) {
        (Device::Pointer, Mode::Idle) => "pointer-latency",
        (Device::Touchpad, Mode::Idle) => "touchpad-latency",
        (Device::Pointer, Mode::UnderLoad) => "pointer-latency-under-load",
        (Device::Touchpad, Mode::UnderLoad) => "touchpad-latency-under-load",
    }
}

/// The claim asked of the machine.
#[must_use]
pub fn run(device: Device, mode: Mode, machine: &Machine, settings: &Settings) -> Record {
    let measure = || {
        randomised(
            device,
            machine,
            settings,
            atomos_syscall_process::random::fill,
        )
    };
    match mode {
        Mode::Idle => measure(),
        Mode::UnderLoad => under_load(
            device,
            &mut Spinning::default(),
            || session::scheduled(machine, session::COMPOSITOR),
            measure,
        ),
    }
}

/// What the compositor's threads were given of the processors while a
/// load ran: their time on a processor and waiting for one, summed over
/// the threads read both before and after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contended {
    /// The threads read at both ends.
    pub threads: usize,
    /// Their time on a processor, in nanoseconds.
    pub ran_ns: i64,
    /// Their time waiting on a run queue for one, in nanoseconds.
    pub waited_ns: i64,
}

/// What the threads read `before` a load and `after` it were given
/// meanwhile: none where no thread was read at both ends.
#[must_use]
pub fn contended(
    before: &BTreeMap<u32, Scheduled>,
    after: &BTreeMap<u32, Scheduled>,
) -> Option<Contended> {
    let nanoseconds = |duration: Duration| i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX);
    let mut found = Contended {
        threads: 0,
        ran_ns: 0,
        waited_ns: 0,
    };
    for (thread, then) in before {
        if let Some(now) = after.get(thread) {
            found.threads += 1;
            found.ran_ns = found
                .ran_ns
                .saturating_add(nanoseconds(now.ran.saturating_sub(then.ran)));
            found.waited_ns = found
                .waited_ns
                .saturating_add(nanoseconds(now.waited.saturating_sub(then.waited)));
        }
    }
    (found.threads > 0).then_some(found)
}

/// The claim for `device` that `measure` measures, under `load`: the load
/// begun before it and ended after it, the record named the claim's under
/// load, the load said first in its evidence -- its threads, its time and
/// the least and the mean share of a processor a thread held -- and its
/// shares among its measures; invalid where the load was not there
/// ([`Spun::held`]), since it then says nothing of the latency under it.
/// What the compositor's threads were given meanwhile -- `compositor`
/// read before the load began and after it ended -- is said beside it
/// ([`contended`]): the load is proven to have held its processors, and
/// how much it took from the compositor is said, not judged.
pub fn under_load(
    device: Device,
    load: &mut impl Load,
    mut compositor: impl FnMut() -> BTreeMap<u32, Scheduled>,
    measure: impl FnOnce() -> Record,
) -> Record {
    let before = compositor();
    load.begin();
    let record = measure();
    let spun = load.end();
    let after = compositor();
    loaded(device, record, &spun, contended(&before, &after))
}

/// `record`, measured under a load that held `spun` while the
/// compositor's threads were given `given`, said as the claim's under
/// load.
fn loaded(device: Device, mut record: Record, spun: &Spun, given: Option<Contended>) -> Record {
    claim(device, Mode::UnderLoad).clone_into(&mut record.claim);
    record
        .requirements
        .extend(UNDER_LOAD_REQUIREMENTS.map(str::to_owned));
    record.measures.push(Measure::new(
        "load-threads",
        i64::try_from(spun.threads.len()).unwrap_or(i64::MAX),
        Unit::Count,
    ));
    let said = match spun.held() {
        Ok(held) => {
            record.measures.extend([
                Measure::new("load-held-least", held.least, Unit::PerMille),
                Measure::new("load-held-mean", held.mean, Unit::PerMille),
            ]);
            format!(
                "the motions were measured under the harness's own load: {} threads, as many as the processors the harness may run on, each spinning an integer count in the harness's unit at its priority for {} ms, held their processors {} thousandths of that time at the least and {} on average (each thread's processor time, the scheduler's count); the GPU carried no load of the harness's",
                held.threads,
                held.span_ns / 1_000_000,
                held.least,
                held.mean
            )
        }
        Err(refused) => {
            record.verdict = Verdict::Invalid;
            format!(
                "the load the motions were to be measured under was not there: {}; the run says nothing of the latency under load",
                atomos_error::said(&refused)
            )
        }
    };
    let given = match given {
        Some(given) => {
            record.measures.extend([
                Measure::new("compositor-ran", given.ran_ns, Unit::Nanoseconds),
                Measure::new("compositor-waited", given.waited_ns, Unit::Nanoseconds),
            ]);
            format!(
                "meanwhile the compositor's threads read before and after the load ({}) ran {} us and waited {} us on a run queue for a processor (their schedstat, the scheduler's count)",
                given.threads,
                given.ran_ns / 1_000,
                given.waited_ns / 1_000
            )
        }
        None => "the compositor's threads were not read before and after the load: what it took from the compositor is not said".to_owned(),
    };
    record.evidence.splice(0..0, [said, given]);
    record
}

/// The claim asked of the machine, its phases drawn from `fill`.
fn randomised(
    device: Device,
    machine: &Machine,
    settings: &Settings,
    fill: impl FnOnce(&mut [u8]) -> Result<(), Errno>,
) -> Record {
    let samples = settings.samples.unwrap_or(SAMPLES);
    let mut drive = Hardware::new(machine, machine.uinput(), Wall);
    let (phases, unrandom) = phases(samples, fill);
    let mut record = measured(device, samples, &phases, &mut drive);
    if let Some(error) = unrandom {
        record.evidence.push(unrandom_phases(error));
    }
    record
}

/// What a run says where the kernel gave no randomness for the phases.
fn unrandom_phases(error: Errno) -> String {
    format!(
        "every motion's phase was nought, the kernel's randomness refused ({}): the inputs fell at one phase of the refresh, not at every phase",
        atomos_error::said(&error)
    )
}

/// `samples` random phases within [`PHASE_SPAN`], from the randomness
/// `fill` gives; where it refuses, every phase nought, and why.
pub fn phases(
    samples: u32,
    fill: impl FnOnce(&mut [u8]) -> Result<(), Errno>,
) -> (Vec<Duration>, Option<Errno>) {
    let mut bytes = vec![0_u8; 8 * samples as usize];
    let refused = fill(&mut bytes).err();
    if refused.is_some() {
        bytes.fill(0);
    }
    let span = u64::try_from(PHASE_SPAN.as_nanos()).unwrap_or(u64::MAX);
    let phases = bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| Duration::from_nanos(u64::from_le_bytes(*chunk) % span))
        .collect();
    (phases, refused)
}

/// A record of the claim for `device` with `verdict`, `measures` and
/// `evidence`.
fn record(
    device: Device,
    verdict: Verdict,
    measures: Vec<Measure>,
    evidence: Vec<String>,
) -> Record {
    Record {
        claim: claim(device, Mode::Idle).to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

/// The motions of a run's recordings, measured so far.
#[derive(Debug)]
struct Motions {
    /// The steps injected, those of dropped recordings among them.
    injected: u32,
    /// The valid recordings judged as one: their samples against the
    /// budget.
    pooled: Pooled,
    /// Why each dropped recording was invalid, in their order.
    dropped: Vec<String>,
    /// The recordings that latched more new frames than motions they
    /// answered: their scene was busy.
    busy: Vec<String>,
    /// The new frames recordings latched that were their motions' own
    /// answers: a pointer drawn into the frame.
    drawn: u32,
}

impl Motions {
    /// No recording yet.
    const fn new() -> Self {
        Self {
            injected: 0,
            pooled: Pooled::new(Input::Motion),
            dropped: Vec::new(),
            busy: Vec::new(),
            drawn: 0,
        }
    }

    /// The recording `measured` taken in, its `injected` steps among them;
    /// dropped whole, and why said, where it is invalid (FL-22).
    fn take(&mut self, injected: u32, measured: &latency::Latency) {
        self.injected += injected;
        let invalid = self.pooled.take(measured);
        if !invalid.is_empty() {
            let said: Vec<String> = invalid.iter().map(ToString::to_string).collect();
            self.dropped.push(format!(
                "recording {} of the motions was dropped and its motions measured again: {}",
                self.dropped.len() + 1,
                said.join("; ")
            ));
            return;
        }
        let answered = measured.samples_ns.len();
        for busy in &measured.unmet {
            let latency::Unmet::Busy { new_frames } = busy;
            if *new_frames as usize > answered {
                self.busy.push(busy.to_string());
            } else {
                self.drawn += new_frames;
            }
        }
    }

    /// Whether more recordings than [`DROPPED_MOST`] were dropped: the
    /// run is invalid.
    fn invalid(&self) -> bool {
        self.dropped.len() > DROPPED_MOST as usize
    }

    /// Whether the run has what it can learn: too many recordings dropped,
    /// a busy scene, which the next would not mend, or the budget decided.
    fn done(&self) -> bool {
        self.invalid()
            || !self.busy.is_empty()
            || self
                .pooled
                .judged()
                .and_then(BudgetSequence::decided_at)
                .is_some()
    }
}

/// The claim for `device` measured through `drive`: motions in recordings
/// of [`BATCH`], the `index`th after a pause of [`GAP`] and
/// `phases[index]`, until their samples decide the budget or `samples` were
/// taken.
pub fn measured(
    device: Device,
    samples: u32,
    phases: &[Duration],
    drive: &mut (impl Pointing + Recording),
) -> Record {
    let failed = |verdict, why: String| record(device, verdict, Vec::new(), vec![why]);
    // The idle baseline.
    let baseline = drive
        .record(Blanks::Found)
        .map(|()| drive.pause(BASELINE))
        .and_then(|()| drive.recorded());
    let idle = match baseline.map(|text| trace::read(&text)) {
        Ok(Ok(read)) => run::idled(&read),
        Ok(Err(error)) => {
            return failed(
                Verdict::Invalid,
                format!(
                    "the idle baseline's trace does not read: {}",
                    atomos_error::said(&error)
                ),
            );
        }
        Err(error) => {
            return failed(
                Verdict::Invalid,
                format!(
                    "the idle baseline was not recorded: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    };
    let idle = match idle {
        Ok(idle) => idle,
        Err(refused) => {
            return failed(
                Verdict::Invalid,
                format!("the idle baseline: {}", atomos_error::said(&refused)),
            );
        }
    };
    // The motions.
    let node = match drive.attach(device) {
        Ok(node) => node,
        Err(error) => {
            let verdict = if error.absent() {
                Verdict::Unmet
            } else {
                Verdict::Invalid
            };
            return failed(
                verdict,
                format!(
                    "the virtual {} was not attached: {}",
                    device.word(),
                    atomos_error::said(&error)
                ),
            );
        }
    };
    let mut evidence = vec![format!(
        "the idle baseline latched {} new frames in {} s ({} flips); the virtual {} was taken by the compositor as {node}",
        idle.new_frames,
        BASELINE.as_secs(),
        idle.flips,
        device.word()
    )];
    if device == Device::Touchpad {
        evidence.push(TOUCHPAD_SCOPE.to_owned());
    }
    let motions = recorded(device, samples, phases, drive);
    let detached = drive.detach();
    match motions.and_then(|motions| detached.map(|()| motions).map_err(Unrecorded::from)) {
        Ok(motions) => judged(device, idle.new_frames, &motions, evidence),
        Err(unrecorded) => {
            evidence.push(match unrecorded {
                Unrecorded::Injection(error) => format!(
                    "the motions were not injected and recorded: {}",
                    atomos_error::said(&error)
                ),
                Unrecorded::Unread(error) => format!(
                    "the motions' trace does not read: {}",
                    atomos_error::said(&error)
                ),
                Unrecorded::Outputs(refused) => {
                    format!("the motions' trace: {}", atomos_error::said(&refused))
                }
            });
            record(device, Verdict::Invalid, Vec::new(), evidence)
        }
    }
}

/// Why the motions were not measured.
#[derive(Debug)]
enum Unrecorded {
    /// A step, a mark or a recording failed.
    Injection(injection::Error),
    /// A recording's trace does not read.
    Unread(trace::Error),
    /// A recording's trace holds more than one output flipping.
    Outputs(atomos_frametrace::frames::Refused),
}

impl From<injection::Error> for Unrecorded {
    fn from(error: injection::Error) -> Self {
        Self::Injection(error)
    }
}

/// The motions recorded and measured, [`BATCH`] a recording, until the
/// samples decide the budget or `samples` were injected. A touchpad's
/// warming moves come before the first recording, so that their frames
/// are no part of it; the steps go on counting from them, so that no step
/// goes where the one before it went.
fn recorded(
    device: Device,
    samples: u32,
    phases: &[Duration],
    drive: &mut (impl Pointing + Recording),
) -> Result<Motions, Unrecorded> {
    let first = if device == Device::Touchpad {
        for index in 0..injection::TOUCHPAD_WARMING {
            drive.pause(GAP);
            drive.step(index)?;
        }
        drive.pause(GAP);
        injection::TOUCHPAD_WARMING
    } else {
        0
    };
    let mut motions = Motions::new();
    loop {
        let taken = motions.injected;
        let count = BATCH.min(samples - taken);
        let start = phases.get(taken as usize..).unwrap_or_default();
        let text = inject(first + taken, count, start, drive)?;
        let read = trace::read(&text).map_err(Unrecorded::Unread)?;
        let measured = latency::measured(&read, Input::Motion).map_err(Unrecorded::Outputs)?;
        motions.take(count, &measured);
        if motions.injected >= samples || motions.done() {
            return Ok(motions);
        }
    }
}

/// `count` motions from the step `first` on, inside a recording: its
/// trace. The recording is stopped and taken away whatever failed after it
/// began.
fn inject(
    first: u32,
    count: u32,
    phases: &[Duration],
    drive: &mut (impl Pointing + Recording),
) -> Result<String, injection::Error> {
    drive.record(Blanks::Found)?;
    let marked = motions(first, count, phases, drive);
    let trace = drive.recorded();
    marked.and(trace)
}

/// `count` motions from the step `first` on, each after [`GAP`] and its
/// phase and marked just before it, and [`GAP`] after the last.
fn motions(
    first: u32,
    count: u32,
    phases: &[Duration],
    drive: &mut (impl Pointing + Recording),
) -> Result<(), injection::Error> {
    for (index, step) in (0..count).zip(first..) {
        drive.pause(GAP + phases.get(index as usize).copied().unwrap_or_default());
        drive.mark(&Marker::Input(Input::Motion))?;
        drive.step(step)?;
    }
    drive.pause(GAP);
    Ok(())
}

/// How many of `answered` answers, whose median latency is `median_ns`,
/// may be frames a desktop drew by itself at `idle_frames` in
/// [`BASELINE`]: its rate over the answers' window.
#[must_use]
pub fn contaminated(answered: usize, idle_frames: u32, median_ns: i64) -> i64 {
    i64::try_from(answered)
        .unwrap_or(i64::MAX)
        .saturating_mul(i64::from(idle_frames))
        .saturating_mul(median_ns)
        / i64::try_from(BASELINE.as_nanos()).unwrap_or(i64::MAX)
}

/// The measures of the answered motions' `sample`: its percentiles, the
/// 95th, `point`, among them, the bounds of its confidence sequence where
/// it has them, the count `judged` decided the budget at, where it did,
/// and either side's always-valid p-value, in thousandths rounded up, so
/// that none says more against its side than the evidence does.
fn percentiles(sample: &Sample, point: i64, judged: &BudgetSequence) -> Vec<Measure> {
    let mut measures = vec![
        Measure::new("latency-p50", sample.median_rounded(), Unit::Nanoseconds),
        Measure::new(
            "latency-p99",
            sample.quantile_rounded(Level::percent::<99>()),
            Unit::Nanoseconds,
        ),
        Measure::new("latency-max", sample.most_rounded(), Unit::Nanoseconds),
        Measure::new("latency-p95", point, Unit::Nanoseconds),
    ];
    let sequence = judged.sequence();
    for (name, bound) in [
        ("latency-p95-lower", sequence.lower_rounded()),
        ("latency-p95-upper", sequence.upper_rounded()),
    ] {
        if let Some(bound) = bound {
            measures.push(Measure::new(name, bound, Unit::Nanoseconds));
        }
    }
    if let Some(decided_at) = judged.decided_at() {
        measures.push(Measure::new(
            "decided-at",
            i64::try_from(decided_at).unwrap_or(i64::MAX),
            Unit::Count,
        ));
    }
    let (against_within, against_above) = judged.stopped().thousandths();
    measures.extend([
        Measure::new("p-within", judged.p_within_thousandths(), Unit::PerMille),
        Measure::new("p-above", judged.p_above_thousandths(), Unit::PerMille),
        Measure::new(EVIDENCE_AGAINST_WITHIN, against_within, Unit::PerMille),
        Measure::new(EVIDENCE_AGAINST_ABOVE, against_above, Unit::PerMille),
    ]);
    measures
}

/// The measure of the run's stopped e-value against the 95th percentile
/// being within the budget: its natural logarithm in thousandths, rounded
/// down, which `cargo xtask hardware` multiplies with the runs before it on
/// the machine and image (decision 0343).
pub const EVIDENCE_AGAINST_WITHIN: &str = "evidence-against-within";

/// The measure of its stopped e-value against the percentile being above
/// the budget, likewise.
pub const EVIDENCE_AGAINST_ABOVE: &str = "evidence-against-above";

/// The recordings `motions` dropped, said in `measures` and `evidence`:
/// whether more were than a run records again, which makes it invalid.
fn dropped(motions: &Motions, measures: &mut Vec<Measure>, evidence: &mut Vec<String>) -> bool {
    measures.push(Measure::new(
        "dropped-recordings",
        i64::try_from(motions.dropped.len()).unwrap_or(i64::MAX),
        Unit::Count,
    ));
    evidence.extend(motions.dropped.iter().cloned());
    if motions.invalid() {
        evidence.push(format!(
            "{} recordings were dropped as invalid, more than the {DROPPED_MOST} a run records again: the run says nothing of the latency",
            motions.dropped.len()
        ));
    }
    motions.invalid()
}

/// The `motions` judged against FL-8's budget, where the idle baseline
/// latched `idle_frames` new frames: a scene that was not idle has its
/// latencies said and is left unmet, not judged.
fn judged(
    device: Device,
    idle_frames: u32,
    motions: &Motions,
    mut evidence: Vec<String>,
) -> Record {
    let pooled = &motions.pooled;
    let answered = pooled.samples_ns().len();
    let mut measures = vec![
        Measure::new("motions", i64::from(motions.injected), Unit::Count),
        Measure::new(
            "answered",
            i64::try_from(answered).unwrap_or(i64::MAX),
            Unit::Count,
        ),
        Measure::new("unanswered", i64::from(pooled.unanswered()), Unit::Count),
    ];
    if let Some(p99) = pooled.handler_p99_ns() {
        measures.push(Measure::new("handler-lateness-p99", p99, Unit::Nanoseconds));
    }
    if dropped(motions, &mut measures, &mut evidence) {
        return record(device, Verdict::Invalid, measures, evidence);
    }
    let unmet = if idle_frames > 0 {
        vec![format!(
            "the desktop latched {idle_frames} new frames in {} s without input: a motion is judged in an idle scene alone (decision 0225), so its latencies are said and not judged",
            BASELINE.as_secs()
        )]
    } else {
        motions.busy.clone()
    };
    if idle_frames == 0 && motions.drawn > 0 {
        evidence.push(format!(
            "{} new frames were latched for {answered} answered motions and none in the idle baseline: the compositor draws the pointer into the frame, so each motion's frame is its own answer",
            motions.drawn
        ));
    }
    let (Some(refresh_ns), Some(budget), Some(judged)) =
        (pooled.refresh_ns(), pooled.budget_ns(), pooled.judged())
    else {
        evidence.push(if motions.dropped.is_empty() {
            "the trace holds too few blanks to know the refresh".to_owned()
        } else {
            "no recording of the motions that was kept knows the refresh".to_owned()
        });
        return record(device, Verdict::Invalid, measures, evidence);
    };
    measures.push(Measure::new("refresh", refresh_ns, Unit::Nanoseconds));
    measures.push(Measure::new("budget-p95", budget, Unit::Nanoseconds));
    let (Ok(sample), Some(standing), Some(point)) = (
        Sample::of_integers(pooled.samples_ns()),
        judged.standing(),
        pooled.point_ns(),
    ) else {
        evidence.push(format!(
            "no motion of {} reached the screen: none was answered by a commit",
            motions.injected
        ));
        evidence.extend(unmet.iter().cloned());
        let verdict = if unmet.is_empty() {
            Verdict::Failed
        } else {
            Verdict::Unmet
        };
        return record(device, verdict, measures, evidence);
    };
    measures.extend(percentiles(&sample, point, judged));
    evidence.push(format!(
        "the 95th percentile, {} us, against the budget of a refresh and a millisecond, {} us (FL-8): {}, at 95 % confidence{} (always-valid p-values: {:.4} that it is within, {:.4} that it is above)",
        point / 1_000,
        budget / 1_000,
        standing.word(),
        judged.decided_at().map_or_else(
            || format!(", undecided after {} motions", judged.sequence().count()),
            |count| format!(", decided after {count} motions")
        ),
        judged.p_within(),
        judged.p_above(),
    ));
    if pooled.unanswered() > 0 {
        evidence.push(format!(
            "{} of the motions were not answered within their recording: each counts as beyond the budget",
            pooled.unanswered()
        ));
    }
    if idle_frames > 0 {
        // The desktop's own frames answer a motion where one falls between
        // a mark and the motion's own commit.
        evidence.push(format!(
            "at the desktop's own rate, about {} of the {answered} answers may be its frames rather than the motions'",
            contaminated(answered, idle_frames, sample.median_rounded())
        ));
    }
    let verdict = if unmet.is_empty() {
        match standing {
            Standing::Within => Verdict::Held,
            Standing::Above => Verdict::Failed,
            // Read by its point, a run that did not decide would pass a
            // breach run again until a point fell within: it says it is
            // undecided, and its evidence is combined with the next run's
            // (decision 0343).
            Standing::WithinNarrowly | Standing::AboveNarrowly => Verdict::Undecided,
        }
    } else {
        evidence.extend(unmet);
        Verdict::Unmet
    };
    record(device, verdict, measures, evidence)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_frametrace::marker::Marker;
    use atomos_frametrace::scene::Scene;
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::proc_pid::Scheduled;
    use proptest::prelude::*;

    use super::{
        BASELINE, BATCH, Contended, GAP, Mode, PHASE_SPAN, REQUIREMENTS, SAMPLES,
        UNDER_LOAD_REQUIREMENTS, claim, contaminated, contended, measured, phases, randomised, run,
        under_load,
    };
    use crate::command::Settings;
    use crate::injection::{self, Blanks, Device, Drive, Pointing, Recording, TOUCHPAD_WARMING};
    use crate::load::{Load, Spun, Thread};
    use crate::machine::Machine;
    use crate::record::{Measure, Verdict};

    /// What a scripted drive answers, and what it was asked.
    #[derive(Debug, Default)]
    struct Scripted {
        traces: Vec<Result<String, ()>>,
        attach: Option<String>,
        unread: bool,
        refuse_step: bool,
        asked: Vec<String>,
    }

    impl Pointing for Scripted {
        fn attach(&mut self, device: Device) -> Result<String, injection::Error> {
            self.asked.push(format!("attach {}", device.word()));
            match (&self.attach, self.unread) {
                (Some(node), _) => Ok(node.clone()),
                (None, true) => Err(injection::Error::Unread {
                    node: "/dev/input/event21".to_owned(),
                    bound: injection::ATTACHING,
                }),
                (None, false) => Err(injection::Error::NoNode("input9".to_owned())),
            }
        }

        fn step(&mut self, index: u32) -> Result<(), injection::Error> {
            self.asked.push(format!("step {index}"));
            if self.refuse_step {
                return Err(injection::Error::Detached);
            }
            Ok(())
        }
    }

    impl Drive for Scripted {
        fn detach(&mut self) -> Result<(), injection::Error> {
            self.asked.push("detach".to_owned());
            Ok(())
        }

        fn pause(&mut self, duration: Duration) {
            self.asked.push(format!("pause {}", duration.as_micros()));
        }
    }

    impl Recording for Scripted {
        fn record(&mut self, blanks: Blanks) -> Result<(), injection::Error> {
            self.asked.push(format!("record {blanks:?}"));
            Ok(())
        }

        fn mark(&mut self, marker: &Marker) -> Result<(), injection::Error> {
            self.asked.push(marker.line());
            Ok(())
        }

        fn recorded(&mut self) -> Result<String, injection::Error> {
            self.asked.push("recorded".to_owned());
            if self.traces.is_empty() {
                return Err(injection::Error::Detached);
            }
            self.traces
                .remove(0)
                .map_err(|()| injection::Error::Detached)
        }
    }

    /// A trace of an idle display: the start, blanks, the stop.
    fn idle(new_frame: bool) -> String {
        let mut scene = Scene::new();
        scene.mark(Scene::blank_us(0) - 500, "frametrace start");
        for index in 0..8 {
            scene.blank(index, 30);
        }
        if new_frame {
            for index in 3..6 {
                scene.frame(Scene::blank_us(index) - 4_000);
                scene.flip(index, 40);
            }
        }
        scene.mark(Scene::blank_us(8), "frametrace stop");
        scene.text()
    }

    /// A trace of `motions` motions, each answered by a cursor commit
    /// `answer_us` after its mark, or by a new frame where `drawn`.
    fn motions(motions: u32, answer_us: i64, drawn: bool) -> String {
        motions_scene(motions, answer_us, drawn).text()
    }

    /// The scene of [`motions`], to be changed before it is written.
    fn motions_scene(motions: u32, answer_us: i64, drawn: bool) -> Scene {
        let mut scene = Scene::new();
        scene.mark(Scene::blank_us(0) - 500, "frametrace start");
        let blanks = 4 * motions + 4;
        for index in 0..blanks {
            scene.blank(index, 30);
        }
        for motion in 0..motions {
            let blank = 4 * motion + 2;
            let marked = Scene::blank_us(blank) - answer_us;
            scene.mark(marked, "frametrace input motion");
            if drawn {
                scene.frame(marked + 100);
            } else {
                scene.commit(
                    marked + 100,
                    0x201,
                    &[(atomos_frametrace::scene::CURSOR, 0xc0)],
                    Some(0),
                );
            }
            scene.flip(blank, 40);
        }
        scene.mark(Scene::blank_us(blanks), "frametrace stop");
        scene
    }

    fn scripted(traces: Vec<Result<String, ()>>) -> Scripted {
        Scripted {
            traces,
            attach: Some("/dev/input/event21".to_owned()),
            ..Scripted::default()
        }
    }

    fn last(record: &crate::record::Record) -> &str {
        record.evidence.last().map_or("", String::as_str)
    }

    fn value(record: &crate::record::Record, name: &str) -> Option<i64> {
        record
            .measures
            .iter()
            .find(|measure: &&Measure| measure.name == name)
            .map(|measure| measure.value)
    }

    /// Verifies: FL-8, REQ-CI-633, REQ-CI-661. Technique: scenario,
    /// boundary (sixty answers within, too few to decide). Oracle:
    /// specification -- a run its samples do not decide is undecided,
    /// though its point lies within the budget: read by the point, a breach
    /// run again would pass.
    #[test]
    fn motions_within_a_refresh_too_few_to_decide_are_undecided() {
        let mut drive = scripted(vec![
            Ok(idle(false)),
            Ok(motions(50, 8_000, false)),
            Ok(motions(10, 8_000, false)),
        ]);
        // Each motion's phase its own, so that a step taken from the wrong
        // place in the phases shows.
        let phases: Vec<Duration> = (0..60)
            .map(|index| Duration::from_micros(7 + index))
            .collect();
        let held = measured(Device::Pointer, 60, &phases, &mut drive);
        assert_eq!(held.verdict, Verdict::Undecided, "{held:?}");
        assert_eq!(held.claim, "pointer-latency");
        // The stopped e-values, kept for the runs after it, worked from the
        // mixture by hand: sixty within the budget of sixty, ln 2.0836
        // against above -- short of 95 %'s ln 40 -- and ln -1.5646
        // against within, each in thousandths rounded down.
        assert_eq!(value(&held, super::EVIDENCE_AGAINST_ABOVE), Some(2_083));
        assert_eq!(value(&held, super::EVIDENCE_AGAINST_WITHIN), Some(-1_565));
        assert_eq!(held.requirements, REQUIREMENTS.map(str::to_owned));
        assert_eq!(value(&held, "answered"), Some(60));
        assert_eq!(value(&held, "latency-p95"), Some(8_000_000));
        assert_eq!(value(&held, "refresh"), Some(16_667_000));
        assert_eq!(value(&held, "budget-p95"), Some(17_667_000));
        assert!(value(&held, "latency-p95-lower").is_some());
        assert!(held.evidence[0].contains("taken by the compositor as /dev/input/event21"));
        assert!(
            held.evidence
                .last()
                .expect("a sentence")
                .starts_with("the 95th percentile, 8000 us, against the budget")
                && held
                    .evidence
                    .last()
                    // Sixty answers have no upper end to the 95th
                    // percentile's sequence: within, but not decisively.
                    .is_some_and(|line| line.contains(
                        ": within, not decisively, at 95 % confidence, undecided after 60 motions"
                    )),
            "{:?}",
            held.evidence
        );
        // Recorded twice, the first time idle; each motion marked just
        // before its step, after the gap and its phase.
        let asked = &drive.asked;
        assert_eq!(
            asked[..3],
            [
                "record Found",
                &format!("pause {}", BASELINE.as_micros()),
                "recorded"
            ]
        );
        let gap = GAP.as_micros() + 7;
        let first = asked
            .iter()
            .position(|step| step == "frametrace input motion")
            .expect("a mark");
        assert_eq!(asked[first - 1], format!("pause {gap}"));
        assert_eq!(asked[first + 1], "step 0");
        // The second recording goes on from the 51st motion: its step, and
        // its own phase.
        let second = asked
            .iter()
            .rposition(|step| step == "record Found")
            .expect("a second recording");
        assert_eq!(asked[second + 1], format!("pause {}", gap + 50));
        assert_eq!(asked[second + 2], "frametrace input motion");
        assert_eq!(asked[second + 3], "step 50");
        assert_eq!(asked.last().map(String::as_str), Some("detach"));
        // Two recordings of motions, 50 and the 10 left, after the
        // baseline's.
        assert_eq!(
            asked.iter().filter(|step| *step == "record Found").count(),
            3
        );
        assert_eq!(value(&held, "motions"), Some(60));
        assert_eq!(value(&held, "decided-at"), None);
        // The pointer attached -- its wait for the compositor's word that
        // it took it among it -- before the motions' first recording
        // began: no measured interval holds that wait (decision 0263,
        // amendment of 2026-12-26).
        let recording = asked
            .iter()
            .enumerate()
            .filter(|(_, step)| *step == "record Found")
            .nth(1)
            .map(|(at, _)| at)
            .expect("the motions' first recording");
        assert_eq!(asked[recording - 1], "attach pointer");
    }

    /// Verifies: REQ-CI-633, REQ-CI-632. Technique: scenario, boundary
    /// (the recording in which the sequence first decides). Oracle: the
    /// sequence's worked counts -- every answer within the budget decides
    /// it within at the 98th, so in the second recording of 50; every
    /// answer beyond it decides above at the second, so in the first.
    #[test]
    fn a_run_stops_at_the_recording_whose_samples_decide_the_budget() {
        let mut drive = scripted(vec![
            Ok(idle(false)),
            Ok(motions(BATCH, 8_000, false)),
            Ok(motions(BATCH, 8_000, false)),
            Ok(motions(BATCH, 8_000, false)),
        ]);
        let held = measured(Device::Pointer, 1_000, &[], &mut drive);
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        assert_eq!(value(&held, "motions"), Some(100));
        assert_eq!(value(&held, "decided-at"), Some(98));
        assert_eq!(value(&held, "latency-p95-upper"), Some(8_000_000));
        // The always-valid p-values in thousandths, rounded up: nothing
        // against within, and above refuted at 95 %'s 0.025.
        assert_eq!(value(&held, "p-within"), Some(1_000));
        assert!(
            value(&held, "p-above").is_some_and(|p| (1..=25).contains(&p)),
            "{held:?}"
        );
        // The e-values it kept are those it decided at, the 98th motion,
        // not those of the 100th it stopped at: ln 3.7288 against above,
        // worked from the mixture by hand.
        assert_eq!(value(&held, super::EVIDENCE_AGAINST_ABOVE), Some(3_728));
        assert_eq!(value(&held, super::EVIDENCE_AGAINST_WITHIN), Some(-1_994));
        assert_eq!(
            drive.traces.len(),
            1,
            "the third recording was not asked for"
        );
        let said = held.evidence.last().expect("a sentence");
        assert!(
            said.contains("(FL-8): within, at 95 % confidence, decided after 98 motions"),
            "{said}"
        );
        let mut drive = scripted(vec![
            Ok(idle(false)),
            Ok(motions(BATCH, 30_000, false)),
            Ok(motions(BATCH, 30_000, false)),
        ]);
        let failed = measured(Device::Pointer, 1_000, &[], &mut drive);
        assert_eq!(failed.verdict, Verdict::Failed, "{failed:?}");
        assert_eq!(value(&failed, "motions"), Some(50));
        assert_eq!(value(&failed, "decided-at"), Some(2));
        assert_eq!(value(&failed, "latency-p95-lower"), Some(30_000_000));
        assert_eq!(drive.traces.len(), 1);
    }

    /// Verifies: FL-8, REQ-CI-633. Technique: scenario. Oracle:
    /// specification.
    #[test]
    fn motions_answered_too_late_fail_the_claim() {
        // Each answer 30 ms after its mark, against 17.7 ms.
        let mut drive = scripted(vec![Ok(idle(false)), Ok(motions(30, 30_000, false))]);
        let failed = measured(Device::Pointer, 30, &[], &mut drive);
        assert_eq!(failed.verdict, Verdict::Failed, "{failed:?}");
        assert_eq!(value(&failed, "latency-p95"), Some(30_000_000));
        assert!(
            failed
                .evidence
                .last()
                .expect("a sentence")
                .contains("(FL-8): above, at 95 % confidence, decided after 2 motions")
        );
    }

    /// Verifies: REQ-CI-633. Technique: scenario, boundary (one motion of
    /// 21 left unanswered). Oracle: specification -- an unanswered motion
    /// counts beyond the budget, so that the 95th percentile of 21, between
    /// the 20th and the 21st, lies above it.
    #[test]
    fn a_motion_left_unanswered_counts_beyond_the_budget() {
        let mut scene = Scene::new();
        scene.mark(Scene::blank_us(0) - 500, "frametrace start");
        for index in 0..86 {
            scene.blank(index, 30);
        }
        for motion in 0..20 {
            let blank = 4 * motion + 2;
            let marked = Scene::blank_us(blank) - 8_000;
            scene.mark(marked, "frametrace input motion").commit(
                marked + 100,
                0x201,
                &[(atomos_frametrace::scene::CURSOR, 0xc0)],
                Some(0),
            );
            scene.flip(blank, 40);
        }
        // The last motion's answer never comes.
        scene.mark(Scene::blank_us(84), "frametrace input motion");
        scene.mark(Scene::blank_us(86), "frametrace stop");
        let mut drive = scripted(vec![Ok(idle(false)), Ok(scene.text())]);
        let failed = measured(Device::Pointer, 21, &[], &mut drive);
        assert_eq!(failed.verdict, Verdict::Undecided, "{failed:?}");
        assert!(
            failed
                .evidence
                .iter()
                .any(|sentence| sentence.contains("(FL-8): above, not decisively")),
            "{failed:?}"
        );
        assert_eq!(value(&failed, "answered"), Some(20));
        assert_eq!(value(&failed, "unanswered"), Some(1));
        assert!(
            failed.evidence.iter().any(|sentence| sentence
                .starts_with("1 of the motions were not answered within their recording")),
            "{failed:?}"
        );
    }

    /// Verifies: REQ-CI-662, FL-22. Technique: scenario, boundary (one
    /// recording dropped, then [`DROPPED_MOST`] and one more). Oracle:
    /// specification -- an invalid recording is dropped whole, said, and
    /// its motions measured again; past the bound the run is invalid.
    #[test]
    fn an_invalid_recording_is_dropped_and_measured_again_within_a_bound() {
        let lossy = || {
            let mut scene = motions_scene(BATCH, 30_000, false);
            scene.account(1, 5);
            scene.text()
        };
        let mut drive = scripted(vec![
            Ok(idle(false)),
            Ok(lossy()),
            Ok(motions(BATCH, 8_000, false)),
            Ok(motions(BATCH, 8_000, false)),
        ]);
        let held = measured(Device::Pointer, 1_000, &[], &mut drive);
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        assert_eq!(value(&held, "dropped-recordings"), Some(1));
        assert_eq!(value(&held, "motions"), Some(150));
        // The dropped recording's late answers are no part of it.
        assert_eq!(value(&held, "answered"), Some(100));
        assert_eq!(value(&held, "decided-at"), Some(98));
        assert!(
            held.evidence.iter().any(|sentence| sentence.starts_with(
                "recording 1 of the motions was dropped and its motions measured again: the trace lost"
            )),
            "{held:?}"
        );
        let mut drive = scripted(
            std::iter::once(Ok(idle(false)))
                .chain((0..=super::DROPPED_MOST).map(|_| Ok(lossy())))
                .collect(),
        );
        let invalid = measured(Device::Pointer, 1_000, &[], &mut drive);
        assert_eq!(invalid.verdict, Verdict::Invalid, "{invalid:?}");
        assert_eq!(value(&invalid, "dropped-recordings"), Some(4));
        assert!(
            last(&invalid).starts_with("4 recordings were dropped as invalid, more than the 3"),
            "{invalid:?}"
        );
        assert_eq!(drive.traces.len(), 0);
    }

    #[test]
    fn a_pointer_drawn_into_the_frame_counts_where_the_baseline_was_idle() {
        let mut drive = scripted(vec![
            Ok(idle(false)),
            Ok(motions(50, 6_000, true)),
            Ok(motions(50, 6_000, true)),
        ]);
        let held = measured(Device::Pointer, 100, &[], &mut drive);
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        assert!(
            held.evidence
                .iter()
                .any(|sentence| sentence.contains("draws the pointer into the frame"))
        );
    }

    #[test]
    fn a_desktop_that_draws_by_itself_has_its_latencies_said_and_left_unmet() {
        let mut drive = scripted(vec![
            Ok(idle(true)),
            Ok(motions(50, 8_000, false)),
            Ok(motions(10, 8_000, false)),
        ]);
        let unmet = measured(Device::Pointer, 60, &[], &mut drive);
        assert_eq!(unmet.verdict, Verdict::Unmet, "{unmet:?}");
        assert_eq!(value(&unmet, "latency-p95"), Some(8_000_000));
        assert!(
            unmet.evidence[0].starts_with("the idle baseline latched "),
            "{unmet:?}"
        );
        assert!(!unmet.evidence[0].starts_with("the idle baseline latched 0 "));
        let said = unmet.evidence.join("\n");
        assert!(
            said.contains("about 0 of the 60 answers may be its frames"),
            "{said}"
        );
        // 3 frames in 2 s over 100 answers' windows of 15 ms: 2.25.
        assert_eq!(contaminated(100, 3, 15_000_000), 2);
        assert!(
            said.contains("so its latencies are said and not judged"),
            "{said}"
        );
        // Nothing answered in a scene that was not idle is unmet, not failed.
        let mut silent = Scene::new();
        silent.mark(Scene::blank_us(0) - 500, "frametrace start");
        for index in 0..6 {
            silent.blank(index, 30);
        }
        silent.mark(Scene::blank_us(3), "frametrace input motion");
        silent.mark(Scene::blank_us(6), "frametrace stop");
        let mut drive = scripted(vec![Ok(idle(true)), Ok(silent.text())]);
        let unmet = measured(Device::Pointer, 1, &[], &mut drive);
        assert_eq!(unmet.verdict, Verdict::Unmet, "{unmet:?}");
        // With pointer frames drawn into the scene, a busy recording is
        // said once, as the baseline's.
        let mut drive = scripted(vec![Ok(idle(true)), Ok(motions(20, 6_000, true))]);
        let unmet = measured(Device::Pointer, 20, &[], &mut drive);
        assert_eq!(unmet.verdict, Verdict::Unmet);
        assert!(
            !unmet
                .evidence
                .iter()
                .any(|sentence| sentence.contains("while the pointer moved"))
        );
    }

    #[test]
    fn more_new_frames_than_motions_are_a_busy_scene() {
        let mut busy = Scene::new();
        busy.mark(Scene::blank_us(0) - 500, "frametrace start");
        for index in 0..12 {
            busy.blank(index, 30);
        }
        busy.mark(Scene::blank_us(2) - 8_000, "frametrace input motion");
        for index in 2..10 {
            busy.frame(Scene::blank_us(index) - 4_000);
            busy.flip(index, 40);
        }
        busy.mark(Scene::blank_us(12), "frametrace stop");
        let mut drive = scripted(vec![Ok(idle(false)), Ok(busy.text())]);
        let unmet = measured(Device::Pointer, 1, &[], &mut drive);
        assert_eq!(unmet.verdict, Verdict::Unmet, "{unmet:?}");
        assert!(
            unmet
                .evidence
                .last()
                .expect("a sentence")
                .contains("new frames were latched while the pointer moved")
        );
    }

    #[test]
    fn a_touchpad_is_warmed_before_its_motions_and_its_limits_said() {
        let mut drive = scripted(vec![Ok(idle(false)), Ok(motions(10, 9_000, false))]);
        let held = measured(Device::Touchpad, 10, &[], &mut drive);
        assert_eq!(held.claim, "touchpad-latency");
        assert_eq!(held.verdict, Verdict::Undecided, "{held:?}");
        assert!(held.evidence[1].contains("I2C-HID"));
        // The warming moves come before the motions' recording, and the
        // measured steps go on from them: each a place of its own.
        let recording = drive
            .asked
            .iter()
            .rposition(|step| step == "record Found")
            .expect("the motions' recording");
        let warming = drive.asked[..recording]
            .iter()
            .filter(|step| step.starts_with("step"))
            .count();
        assert_eq!(warming, TOUCHPAD_WARMING as usize);
        let first_mark = drive
            .asked
            .iter()
            .position(|step| step == "frametrace input motion")
            .expect("a mark");
        assert_eq!(
            drive.asked[first_mark + 1],
            format!("step {TOUCHPAD_WARMING}")
        );
    }

    #[test]
    fn what_cannot_be_trusted_is_invalid_and_said_why() {
        // The baseline unrecorded, unread, refused.
        let unrecorded = measured(Device::Pointer, 5, &[], &mut scripted(vec![Err(())]));
        assert_eq!(unrecorded.verdict, Verdict::Invalid);
        assert!(unrecorded.evidence[0].starts_with("the idle baseline was not recorded"));
        let unread = measured(
            Device::Pointer,
            5,
            &[],
            &mut scripted(vec![Ok("garbage".to_owned())]),
        );
        assert_eq!(unread.verdict, Verdict::Invalid);
        assert!(unread.evidence[0].starts_with("the idle baseline's trace does not read"));
        let mut two = Scene::new();
        two.mark(Scene::blank_us(0) - 500, "frametrace start");
        two.blank_on(0, 0, 30)
            .blank_on(1, 0, 30)
            .blank_on(0, 1, 30)
            .blank_on(1, 1, 30);
        two.mark(Scene::blank_us(2), "frametrace stop");
        let refused = measured(Device::Pointer, 5, &[], &mut scripted(vec![Ok(two.text())]));
        assert_eq!(refused.verdict, Verdict::Invalid);
        assert!(refused.evidence[0].starts_with("the idle baseline: CRTCs"));
        // The device unattached, its steps refused, its trace unread.
        let mut unattached = scripted(vec![Ok(idle(false))]);
        unattached.attach = None;
        let record = measured(Device::Pointer, 5, &[], &mut unattached);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(record.evidence[0].starts_with("the virtual pointer was not attached"));
        // No compositor that reads the device: what the claim needs is not
        // there.
        let mut unread = scripted(vec![Ok(idle(false))]);
        unread.attach = None;
        unread.unread = true;
        let record = measured(Device::Touchpad, 5, &[], &mut unread);
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        let mut refusing = scripted(vec![Ok(idle(false))]);
        refusing.refuse_step = true;
        let record = measured(Device::Pointer, 5, &[], &mut refusing);
        assert!(last(&record).starts_with("the motions were not injected and recorded"));
        // The baseline's evidence is kept before why the motions were not
        // measured.
        assert!(record.evidence[0].starts_with("the idle baseline latched 0 new frames"));
        // The recording is stopped after the refused step, before the
        // device goes.
        let refused = refusing
            .asked
            .iter()
            .position(|step| step == "step 0")
            .expect("a step");
        assert_eq!(refusing.asked[refused + 1..], ["recorded", "detach"]);
        let record = measured(
            Device::Pointer,
            5,
            &[],
            &mut scripted(vec![Ok(idle(false)), Ok("x".to_owned())]),
        );
        assert!(last(&record).starts_with("the motions' trace does not read"));
        // A recording after the first refused: the run is invalid, and its
        // recordings before it count for nothing.
        let record = measured(
            Device::Pointer,
            60,
            &[],
            &mut scripted(vec![Ok(idle(false)), Ok(motions(50, 8_000, false))]),
        );
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(last(&record).starts_with("the motions were not injected and recorded"));
    }

    #[test]
    fn a_trace_that_lost_events_or_says_too_little_is_invalid_and_one_unanswered_fails() {
        // Events lost; two outputs flipped; too few blanks to know the
        // refresh; no motion answered.
        let mut lost = Scene::new();
        lost.mark(Scene::blank_us(0) - 500, "frametrace start");
        for index in 0..4 {
            lost.blank(index, 30);
        }
        lost.mark(Scene::blank_us(4), "frametrace stop")
            .account(5, 9);
        let record = measured(
            Device::Pointer,
            5,
            &[],
            &mut scripted(vec![Ok(idle(false)), Ok(lost.text())]),
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record
                .evidence
                .iter()
                .any(|sentence| sentence.contains("lost"))
        );
        let mut flipped_twice = Scene::new();
        flipped_twice.mark(Scene::blank_us(0) - 500, "frametrace start");
        flipped_twice
            .blank_on(0, 0, 30)
            .blank_on(1, 0, 30)
            .flip_on(0, 0, 40)
            .flip_on(1, 0, 40);
        flipped_twice.mark(Scene::blank_us(1), "frametrace stop");
        let record = measured(
            Device::Pointer,
            5,
            &[],
            &mut scripted(vec![Ok(idle(false)), Ok(flipped_twice.text())]),
        );
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            last(&record).starts_with("the motions' trace: CRTCs"),
            "{record:?}"
        );
        let mut blankless = Scene::new();
        blankless.mark(Scene::blank_us(0) - 500, "frametrace start");
        blankless.mark(Scene::blank_us(1), "frametrace stop");
        let record = measured(
            Device::Pointer,
            5,
            &[],
            &mut scripted(vec![Ok(idle(false)), Ok(blankless.text())]),
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record
                .evidence
                .last()
                .expect("a sentence")
                .contains("too few blanks")
        );
        let mut unanswered = Scene::new();
        unanswered.mark(Scene::blank_us(0) - 500, "frametrace start");
        for index in 0..6 {
            unanswered.blank(index, 30);
        }
        unanswered.mark(Scene::blank_us(3), "frametrace input motion");
        unanswered.mark(Scene::blank_us(6), "frametrace stop");
        let record = measured(
            Device::Pointer,
            1,
            &[],
            &mut scripted(vec![Ok(idle(false)), Ok(unanswered.text())]),
        );
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(value(&record, "unanswered"), Some(1));
        assert!(
            record
                .evidence
                .last()
                .expect("a sentence")
                .starts_with("no motion of 1 reached the screen")
        );
    }

    #[test]
    fn a_machine_without_tracefs_says_so_in_an_invalid_record() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let settings = Settings {
            samples: Some(2),
            ..Settings::default()
        };
        let record = run(Device::Touchpad, Mode::Idle, &machine, &settings);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record.evidence[0].contains("of tracefs could not be written"),
            "{record:?}"
        );
        assert_eq!(claim(Device::Pointer, Mode::Idle), "pointer-latency");
        assert_eq!((SAMPLES, BATCH), (1_000, 50));
        // Under the harness's own load, the same: the load said first.
        let record = run(Device::Touchpad, Mode::UnderLoad, &machine, &settings);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(record.claim, "touchpad-latency-under-load");
        assert!(
            record.evidence[0]
                .starts_with("the motions were measured under the harness's own load: ")
                || record.evidence[0]
                    .starts_with("the load the motions were to be measured under was not there: "),
            "{record:?}"
        );
        assert_eq!(
            record.evidence[1],
            "the compositor's threads were not read before and after the load: what it took from the compositor is not said"
        );
        assert!(
            record.evidence[2].contains("of tracefs could not be written"),
            "{record:?}"
        );
        assert_eq!(value(&record, "compositor-waited"), None);
        assert_eq!(
            value(&record, "load-threads"),
            i64::try_from(std::thread::available_parallelism().map_or(1, usize::from)).ok()
        );
    }

    /// A load of a test's own: what it says it held as it ends, and when
    /// it began and ended among what the claim did.
    struct Pretended {
        spun: Spun,
        log: Rc<RefCell<Vec<String>>>,
    }

    impl Load for Pretended {
        fn begin(&mut self) {
            self.log.borrow_mut().push("load begun".to_owned());
        }

        fn end(&mut self) -> Spun {
            self.log.borrow_mut().push("load ended".to_owned());
            self.spun.clone()
        }
    }

    /// The compositor's threads, each its id, its time on a processor and
    /// its time waiting for one, in nanoseconds.
    fn compositor(threads: &[(u32, u64, u64)]) -> BTreeMap<u32, Scheduled> {
        threads
            .iter()
            .map(|&(thread, ran, waited)| {
                (
                    thread,
                    Scheduled {
                        ran: Duration::from_nanos(ran),
                        waited: Duration::from_nanos(waited),
                    },
                )
            })
            .collect()
    }

    /// Verifies: FL-10, REQ-TEST-907. Technique: partition (a thread read
    /// at both ends, one before alone, one after alone, a count that fell).
    /// Oracle: specification -- only what a thread read at both ends was
    /// given meanwhile counts, and a count never runs back.
    #[test]
    fn what_the_compositor_was_given_counts_the_threads_read_at_both_ends() {
        assert_eq!(
            contended(
                &compositor(&[(1, 10, 20), (2, 5, 5), (4, 100, 100)]),
                &compositor(&[(1, 30, 70), (3, 9, 9), (4, 90, 150)])
            ),
            Some(Contended {
                threads: 2,
                ran_ns: 20,
                waited_ns: 100,
            })
        );
        assert_eq!(
            contended(&compositor(&[(1, 1, 1)]), &compositor(&[(2, 1, 1)])),
            None
        );
        assert_eq!(contended(&BTreeMap::new(), &BTreeMap::new()), None);
    }

    /// The pointer's motions that decide the budget within at the 98th,
    /// measured under a load that says it held `spun`, the compositor's
    /// threads read as `compositor` says, a read after another: the
    /// record, and the load's turns, the reads and the claim's among each
    /// other.
    fn measured_under(
        spun: Spun,
        compositor: Vec<BTreeMap<u32, Scheduled>>,
    ) -> (crate::record::Record, Vec<String>) {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut load = Pretended {
            spun,
            log: Rc::clone(&log),
        };
        let mut reads = compositor.into_iter();
        let read = || {
            log.borrow_mut().push("compositor read".to_owned());
            reads.next().unwrap_or_default()
        };
        let record = under_load(Device::Pointer, &mut load, read, || {
            log.borrow_mut().push("measured".to_owned());
            let mut drive = scripted(vec![
                Ok(idle(false)),
                Ok(motions(BATCH, 8_000, false)),
                Ok(motions(BATCH, 8_000, false)),
            ]);
            measured(Device::Pointer, 1_000, &[], &mut drive)
        });
        let log = log.borrow().clone();
        (record, log)
    }

    /// Verifies: FL-10, FL-8, REQ-TEST-427, REQ-TEST-907. Technique:
    /// scenario. Oracle: specification -- a motion under the harness's own
    /// load is judged against the budget at rest, the load begun before
    /// the claim measured and ended after, the load said first with each
    /// thread's share as its measures.
    #[test]
    fn a_motion_under_the_harness_s_load_is_judged_as_at_rest_with_the_load_said() {
        let (record, log) = measured_under(
            Spun {
                span_ns: 4_000_000_000,
                threads: vec![
                    Thread::Ran {
                        processor_ns: 3_960_000_000,
                    },
                    Thread::Ran {
                        processor_ns: 3_000_000_000,
                    },
                ],
            },
            vec![
                compositor(&[(314, 1_000_000, 50_000), (320, 0, 0)]),
                compositor(&[(314, 41_000_000, 2_050_000), (321, 9, 9)]),
            ],
        );
        assert_eq!(
            log,
            [
                "compositor read",
                "load begun",
                "measured",
                "load ended",
                "compositor read"
            ]
        );
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "pointer-latency-under-load");
        assert_eq!(
            record.requirements,
            REQUIREMENTS
                .iter()
                .chain(&UNDER_LOAD_REQUIREMENTS)
                .map(|requirement| (*requirement).to_owned())
                .collect::<Vec<_>>()
        );
        assert_eq!(value(&record, "decided-at"), Some(98));
        assert_eq!(value(&record, "load-threads"), Some(2));
        assert_eq!(value(&record, "load-held-least"), Some(750));
        assert_eq!(value(&record, "load-held-mean"), Some(870));
        assert_eq!(
            record.evidence[0],
            "the motions were measured under the harness's own load: 2 threads, as many as the processors the harness may run on, each spinning an integer count in the harness's unit at its priority for 4000 ms, held their processors 750 thousandths of that time at the least and 870 on average (each thread's processor time, the scheduler's count); the GPU carried no load of the harness's"
        );
        assert_eq!(
            record.evidence[1],
            "meanwhile the compositor's threads read before and after the load (1) ran 40000 us and waited 2000 us on a run queue for a processor (their schedstat, the scheduler's count)"
        );
        assert_eq!(value(&record, "compositor-ran"), Some(40_000_000));
        assert_eq!(value(&record, "compositor-waited"), Some(2_000_000));
        assert!(record.evidence[2].starts_with("the idle baseline latched 0 new frames"));
        assert_eq!(
            [
                claim(Device::Pointer, Mode::UnderLoad),
                claim(Device::Touchpad, Mode::UnderLoad),
                claim(Device::Touchpad, Mode::Idle),
            ],
            [
                "pointer-latency-under-load",
                "touchpad-latency-under-load",
                "touchpad-latency"
            ]
        );
    }

    /// Verifies: FL-10, REQ-TEST-907. Technique: breaker (the load left
    /// out; a thread starved). Oracle: specification -- a run under a load
    /// that was not there says nothing of the latency under load, whatever
    /// its motions measured: it is invalid, and says why.
    #[test]
    fn a_load_left_out_makes_the_run_under_load_invalid() {
        let (record, log) = measured_under(Spun::default(), Vec::new());
        assert_eq!(
            log,
            [
                "compositor read",
                "load begun",
                "measured",
                "load ended",
                "compositor read"
            ]
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(record.claim, "pointer-latency-under-load");
        assert_eq!(value(&record, "load-threads"), Some(0));
        assert_eq!(value(&record, "load-held-least"), None);
        assert_eq!(
            record.evidence[0],
            "the load the motions were to be measured under was not there: no thread of the load ran; the run says nothing of the latency under load"
        );
        // The motions were measured all the same, and keep their figures.
        assert_eq!(value(&record, "latency-p95"), Some(8_000_000));
        let (record, _) = measured_under(
            Spun {
                span_ns: 4_000_000_000,
                threads: vec![
                    Thread::Ran {
                        processor_ns: 4_000_000_000,
                    },
                    Thread::Ran {
                        processor_ns: 1_000_000_000,
                    },
                ],
            },
            Vec::new(),
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0].contains("thread 2 of the load held its processor 250 thousandths"),
            "{record:?}"
        );
    }

    #[test]
    fn randomness_refused_makes_every_phase_nought_and_is_said() {
        let refusing = |bytes: &mut [u8]| {
            bytes.fill(0xff);
            Err(Errno::NOSYS)
        };
        let (drawn, refused) = phases(3, refusing);
        assert_eq!(drawn, [Duration::ZERO; 3]);
        assert_eq!(refused, Some(Errno::NOSYS));
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let settings = Settings {
            samples: Some(2),
            ..Settings::default()
        };
        let record = randomised(Device::Pointer, &machine, &settings, refusing);
        assert!(
            record
                .evidence
                .last()
                .expect("a sentence")
                .starts_with("every motion's phase was nought, the kernel's randomness refused"),
            "{record:?}"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_phase_lies_within_a_refresh(samples in 0_u32..64) {
            let (drawn, refused) = phases(samples, atomos_syscall_process::random::fill);
            prop_assert_eq!(refused, None);
            prop_assert_eq!(drawn.len(), samples as usize);
            prop_assert!(drawn.iter().all(|phase| *phase < PHASE_SPAN));
        }
    }
}
