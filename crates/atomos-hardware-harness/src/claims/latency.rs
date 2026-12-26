// SPDX-License-Identifier: Apache-2.0

//! `pointer-latency` and `touchpad-latency`: an input reaches the screen
//! within a refresh and a millisecond at the 95th percentile
//! (desktop-quality FL-8, the rulebook's R22.28), measured in software from
//! the injected input to the blank its answer was latched at -- the
//! fluidity harness's measure (decision 0225), taken on the real display
//! (the owner's R-112 of 2026-12-20: no photodiode, the panel's own time
//! outside).
//!
//! A run is two recordings of the kernel's frame trace:
//!
//! 1. **The idle baseline**, [`BASELINE`] without input: a motion is
//!    measured in an idle scene (decision 0225), so a desktop that drew a
//!    new frame by itself -- an animation, a blinking caret -- leaves the
//!    claim unmet.
//! 2. **The motions**: a virtual device attached until the compositor said
//!    it took it (`crate::injection`), a wait no measured interval holds
//!    -- a touchpad's finger put down and moved a few times before the
//!    recording begins, so that its frames are no part of it -- then
//!    `samples` steps ([`SAMPLES`] by default), each to a place the one
//!    before it was not, each marked in the trace just before it is
//!    written, [`GAP`] and a random phase of up to
//!    [`PHASE_SPAN`] apart, so that the inputs fall at every phase of the
//!    refresh.
//!
//! The answers are found by `atomos_frametrace::latency`. Where the
//! compositor draws the pointer into the frame rather than on a cursor
//! plane, every motion latches a new frame, which the fluidity harness
//! reads as a busy scene; with an idle baseline and no more new frames
//! than answered motions, they are the motions' own and the run counts --
//! the evidence says so.
//!
//! The virtual touchpad goes through libinput's touchpad path, as the
//! laptop's ELAN07A4 touchpad's events do; the physical touchpad's own
//! sampling and its I2C-HID transport are outside what this measures.

use std::time::Duration;

use atomos_frametrace::latency::{self, budget_ns};
use atomos_frametrace::marker::{Input, Marker};
use atomos_frametrace::run;
use atomos_frametrace::statistics::{interval, quantile};
use atomos_frametrace::trace;
use atomos_syscall_process::Errno;

use crate::command::Settings;
use crate::injection::{self, Device, Hardware, Pointing, Recording};
use crate::input::Uinput;
use crate::machine::Machine;
use crate::pace::Wall;
use crate::record::{Measure, Record, Unit, Verdict};

/// The requirements the claims trace to.
pub const REQUIREMENTS: [&str; 7] = [
    "FL-8", "R22.28", "M22.102", "M22.33", "R-112", "0225", "0263",
];

/// The motions measured where the run names none: enough that the 95th
/// percentile is judged decisively. Its 95 % binomial interval reaches the
/// longest of 100 motions, so a claim of 100 that held within a refresh
/// was "not decisively" whenever one motion of them was late; at 300 the
/// interval ends well below the longest, and FL-8's p95, which on the test
/// laptop lies within a millisecond of its bound, is decided (the
/// inputlatency block, 2026-12-22, measurement 0200). 300 motions take
/// about twenty seconds.
pub const SAMPLES: u32 = 300;

/// The idle baseline's length.
pub const BASELINE: Duration = Duration::from_secs(2);

/// The least time between two motions: three refreshes at 60 Hz, so that
/// each answer is latched before the next motion.
pub const GAP: Duration = Duration::from_millis(50);

/// The span a motion's random phase is drawn from: a refresh at 60 Hz.
pub const PHASE_SPAN: Duration = Duration::from_micros(16_667);

/// The claim's word for `device`.
#[must_use]
pub const fn claim(device: Device) -> &'static str {
    match device {
        Device::Pointer => "pointer-latency",
        Device::Touchpad => "touchpad-latency",
    }
}

/// The claim asked of the machine.
#[must_use]
pub fn run(device: Device, machine: &Machine, settings: &Settings) -> Record {
    randomised(
        device,
        machine,
        settings,
        atomos_syscall_process::random::fill,
    )
}

/// The claim asked of the machine, its phases drawn from `fill`.
fn randomised(
    device: Device,
    machine: &Machine,
    settings: &Settings,
    fill: impl FnOnce(&mut [u8]) -> Result<(), Errno>,
) -> Record {
    let samples = settings.samples.unwrap_or(SAMPLES);
    let mut drive = Hardware::new(machine, Uinput::of(machine), Wall);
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
        claim: claim(device).to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

/// The claim for `device` measured through `drive`: `samples` motions, the
/// `index`th after a pause of [`GAP`] and `phases[index]`.
pub fn measured(
    device: Device,
    samples: u32,
    phases: &[Duration],
    drive: &mut (impl Pointing + Recording),
) -> Record {
    let failed = |verdict, why: String| record(device, verdict, Vec::new(), vec![why]);
    // The idle baseline.
    let baseline = drive
        .record()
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
    let injected = inject(device, samples, phases, drive);
    let detached = drive.detach();
    let text = match injected.and_then(|text| detached.map(|()| text)) {
        Ok(text) => text,
        Err(error) => {
            return failed(
                Verdict::Invalid,
                format!(
                    "the motions were not injected and recorded: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    };
    let read = match trace::read(&text) {
        Ok(read) => read,
        Err(error) => {
            return failed(
                Verdict::Invalid,
                format!(
                    "the motions' trace does not read: {}",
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
        evidence.push(
            "the virtual touchpad goes through libinput's touchpad path; the laptop's own touchpad's sampling and its I2C-HID transport are outside this measure".to_owned(),
        );
    }
    judged(device, samples, idle.new_frames, &read, evidence)
}

/// The motions injected, each after its pause and its mark, inside a
/// recording: its trace. A touchpad's warming moves come before the
/// recording, so that their frames are no part of it; the steps go on
/// counting from them, so that no step goes where the one before it went.
/// The recording is stopped and taken away whatever failed after it began.
fn inject(
    device: Device,
    samples: u32,
    phases: &[Duration],
    drive: &mut (impl Pointing + Recording),
) -> Result<String, injection::Error> {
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
    drive.record()?;
    let marked = motions(first, samples, phases, drive);
    let trace = drive.recorded();
    marked.and(trace)
}

/// `samples` motions from the step `first` on, each after [`GAP`] and its
/// phase and marked just before it, and [`GAP`] after the last.
fn motions(
    first: u32,
    samples: u32,
    phases: &[Duration],
    drive: &mut (impl Pointing + Recording),
) -> Result<(), injection::Error> {
    for (index, step) in (0..samples).zip(first..) {
        drive.pause(GAP + phases.get(index as usize).copied().unwrap_or_default());
        drive.mark(&Marker::Input(Input::Motion))?;
        drive.step(step)?;
    }
    drive.pause(GAP);
    Ok(())
}

/// Why the scene of a recording whose idle baseline latched `idle_frames`
/// new frames, and whose motions were measured as `latencies`, was unmet;
/// a pointer drawn into the frame, which is no reason, said in
/// `evidence`.
fn unmet_scene(
    idle_frames: u32,
    latencies: &latency::Latency,
    evidence: &mut Vec<String>,
) -> Vec<String> {
    let answered = latencies.samples_ns.len();
    if idle_frames > 0 {
        return vec![format!(
            "the desktop latched {idle_frames} new frames in {} s without input: a motion is judged in an idle scene alone (decision 0225), so its latencies are said and not judged",
            BASELINE.as_secs()
        )];
    }
    let mut unmet = Vec::new();
    for busy in &latencies.unmet {
        let latency::Unmet::Busy { new_frames } = busy;
        if *new_frames as usize > answered {
            unmet.push(busy.to_string());
        } else {
            evidence.push(format!(
                "{new_frames} new frames were latched for {answered} answered motions and none in the idle baseline: the compositor draws the pointer into the frame, so each motion's frame is its own answer"
            ));
        }
    }
    unmet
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

/// The latencies of `read`'s motions judged against FL-8's budget, where
/// the idle baseline latched `idle_frames` new frames: a scene that was not
/// idle has its latencies said and is left unmet, not judged.
fn judged(
    device: Device,
    samples: u32,
    idle_frames: u32,
    read: &trace::Trace,
    mut evidence: Vec<String>,
) -> Record {
    let latencies = match latency::measured(read, Input::Motion) {
        Ok(latencies) => latencies,
        Err(refused) => {
            evidence.push(refused.to_string());
            return record(device, Verdict::Invalid, Vec::new(), evidence);
        }
    };
    let answered = latencies.samples_ns.len();
    let mut measures = vec![
        Measure::new("motions", i64::from(samples), Unit::Count),
        Measure::new(
            "answered",
            i64::try_from(answered).unwrap_or(i64::MAX),
            Unit::Count,
        ),
        Measure::new("unanswered", i64::from(latencies.unanswered), Unit::Count),
    ];
    if let Some(p99) = latencies.handler_p99_ns {
        measures.push(Measure::new("handler-lateness-p99", p99, Unit::Nanoseconds));
    }
    if !latencies.invalid.is_empty() {
        evidence.extend(latencies.invalid.iter().map(ToString::to_string));
        return record(device, Verdict::Invalid, measures, evidence);
    }
    let unmet = unmet_scene(idle_frames, &latencies, &mut evidence);
    let Some(refresh_ns) = latencies.refresh_ns else {
        evidence.push("the trace holds too few blanks to know the refresh".to_owned());
        return record(device, Verdict::Invalid, measures, evidence);
    };
    measures.push(Measure::new("refresh", refresh_ns, Unit::Nanoseconds));
    let budget = budget_ns(Input::Motion, refresh_ns);
    measures.push(Measure::new("budget-p95", budget, Unit::Nanoseconds));
    let Some(estimate) = interval(&latencies.samples_ns, 950, 950) else {
        evidence.push(format!(
            "no motion of {samples} reached the screen: none was answered by a commit"
        ));
        evidence.extend(unmet.iter().cloned());
        let verdict = if unmet.is_empty() {
            Verdict::Failed
        } else {
            Verdict::Unmet
        };
        return record(device, verdict, measures, evidence);
    };
    // Every percentile of a sample that has a 95th has a value.
    measures.extend(
        [
            ("latency-p50", 500),
            ("latency-p99", 990),
            ("latency-max", 1000),
        ]
        .into_iter()
        .filter_map(|(name, per_mille)| {
            quantile(&latencies.samples_ns, per_mille)
                .map(|value| Measure::new(name, value, Unit::Nanoseconds))
        }),
    );
    measures.push(Measure::new(
        "latency-p95",
        estimate.point,
        Unit::Nanoseconds,
    ));
    for (name, bound) in [
        ("latency-p95-lower", estimate.lower),
        ("latency-p95-upper", estimate.upper),
    ] {
        if let Some(bound) = bound {
            measures.push(Measure::new(name, bound, Unit::Nanoseconds));
        }
    }
    let standing = estimate.against(budget);
    evidence.push(format!(
        "the 95th percentile, {} us, against the budget of a refresh and a millisecond, {} us (FL-8): {}, at 95 % confidence",
        estimate.point / 1_000,
        budget / 1_000,
        standing.word()
    ));
    if idle_frames > 0 {
        // The desktop's own frames answer a motion where one falls between
        // a mark and the motion's own commit.
        let median = quantile(&latencies.samples_ns, 500).unwrap_or(0);
        evidence.push(format!(
            "at the desktop's own rate, about {} of the {answered} answers may be its frames rather than the motions'",
            contaminated(answered, idle_frames, median)
        ));
    }
    let verdict = if !unmet.is_empty() {
        evidence.extend(unmet);
        Verdict::Unmet
    } else if standing.holds() {
        Verdict::Held
    } else {
        Verdict::Failed
    };
    record(device, verdict, measures, evidence)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_frametrace::marker::Marker;
    use atomos_frametrace::scene::Scene;
    use atomos_syscall_process::Errno;
    use proptest::prelude::*;

    use super::{
        BASELINE, GAP, PHASE_SPAN, REQUIREMENTS, SAMPLES, claim, contaminated, measured, phases,
        randomised, run,
    };
    use crate::command::Settings;
    use crate::injection::{self, Device, Drive, Pointing, Recording, TOUCHPAD_WARMING};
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
        fn record(&mut self) -> Result<(), injection::Error> {
            self.asked.push("record".to_owned());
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
        scene.text()
    }

    fn scripted(traces: Vec<Result<String, ()>>) -> Scripted {
        Scripted {
            traces,
            attach: Some("/dev/input/event21".to_owned()),
            ..Scripted::default()
        }
    }

    fn value(record: &crate::record::Record, name: &str) -> Option<i64> {
        record
            .measures
            .iter()
            .find(|measure: &&Measure| measure.name == name)
            .map(|measure| measure.value)
    }

    #[test]
    fn motions_answered_within_a_refresh_hold_the_claim() {
        let mut drive = scripted(vec![Ok(idle(false)), Ok(motions(60, 8_000, false))]);
        let held = measured(
            Device::Pointer,
            60,
            &[Duration::from_micros(7); 60],
            &mut drive,
        );
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        assert_eq!(held.claim, "pointer-latency");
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
                    // percentile's interval: within, but not decisively.
                    .is_some_and(
                        |line| line.ends_with(": within, not decisively, at 95 % confidence")
                    ),
            "{:?}",
            held.evidence
        );
        // Recorded twice, the first time idle; each motion marked just
        // before its step, after the gap and its phase.
        let asked = &drive.asked;
        assert_eq!(
            asked[..3],
            [
                "record",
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
        assert_eq!(asked.last().map(String::as_str), Some("detach"));
        // The pointer attached -- its wait for the compositor's word that
        // it took it among it -- before the motions' recording began: no
        // measured interval holds that wait (decision 0263, amendment of
        // 2026-12-26).
        let recording = asked
            .iter()
            .rposition(|step| step == "record")
            .expect("the motions' recording");
        assert_eq!(asked[recording - 1], "attach pointer");
    }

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
                .ends_with("(FL-8): above, at 95 % confidence")
        );
    }

    #[test]
    fn a_pointer_drawn_into_the_frame_counts_where_the_baseline_was_idle() {
        let mut drive = scripted(vec![Ok(idle(false)), Ok(motions(20, 6_000, true))]);
        let held = measured(Device::Pointer, 20, &[], &mut drive);
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        assert!(
            held.evidence
                .iter()
                .any(|sentence| sentence.contains("draws the pointer into the frame"))
        );
    }

    #[test]
    fn a_desktop_that_draws_by_itself_has_its_latencies_said_and_left_unmet() {
        let mut drive = scripted(vec![Ok(idle(true)), Ok(motions(60, 8_000, false))]);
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
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        assert!(held.evidence[1].contains("I2C-HID"));
        // The warming moves come before the motions' recording, and the
        // measured steps go on from them: each a place of its own.
        let recording = drive
            .asked
            .iter()
            .rposition(|step| step == "record")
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
        assert!(record.evidence[0].starts_with("the motions were not injected and recorded"));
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
        assert!(record.evidence[0].starts_with("the motions' trace does not read"));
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
        let record = run(Device::Touchpad, &machine, &settings);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record.evidence[0].contains("of tracefs could not be written"),
            "{record:?}"
        );
        assert_eq!(claim(Device::Pointer), "pointer-latency");
        assert_eq!(SAMPLES, 300);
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
