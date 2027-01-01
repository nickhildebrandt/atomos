// SPDX-License-Identifier: Apache-2.0

//! One run of a reference animation, judged from its trace ([`judged`]),
//! and a stretch of idle ([`idled`]).
//!
//! **The animation** runs from its trigger's mark for the duration the
//! test gives it: its frames are the new frames submitted at or after the
//! trigger and latched at a blank no later than the trigger and the
//! duration. **A dropped frame** is a blank of the animation on which no
//! new frame was latched: the blanks from its first frame's to the last
//! within the duration, both counted, less its frames (desktop-quality
//! FL-3). **Where it starts** is the compositor's rule ([`Start`]): at its
//! trigger, or -- a compositor whose passage starts at the presentation of
//! its first frame, which shows the start and changes nothing, as
//! atomos's does (Clutter's rule) -- at the blank before its first new
//! frame, a refresh before that frame's where an idle display's trace has
//! none, so that it ends at the first blank at or after the duration past
//! that: the passage's last changed frame, which a window from the trigger
//! leaves out when the first frame came a refresh or two after it. A stall
//! of any length counts, at the animation's end as in its middle; the
//! blanks between the trigger and the first frame do not -- they are the
//! first frame's time, which is gated on its own. **Slack** is
//! the time from a frame's commit to the blank it latched at, by the
//! blank's own time; **the first frame** is the time from the trigger to
//! the first frame's blank (FL-22: at most two refreshes at the 95th
//! percentile of a batch).
//!
//! A blank that came more than a tenth of a refresh off the blanks' period
//! after the blank before it -- a mode was set, or the output was turned
//! off and on; the flag that allows a mode set says nothing of whether one
//! was -- is excluded from the animation with the frame latched at it
//! (FL-22: the first commit after a mode set is excluded), and the rest is
//! judged.
//!
//! **A run is invalid** -- the host's or the harness's noise, not the
//! compositor's fault, and not counted (FL-22) -- where the trace lost an
//! event, its start or its stop is not in it, the vblank handlers' lateness
//! at the 99th percentile passed 500 microseconds, a blank inside the
//! animation is missing (the vblank interrupt was off:
//! `drm.vblankoffdelay=0` is the harness's precondition), an atomic
//! commit's return is missing, or -- the caller's own timing, which it
//! judges and says -- an input it timed by the blanks came off its phase
//! ([`Invalidity::InputOffPhase`]). **A run failed** -- the precondition of the
//! scene was unmet, which the test, not the compositor, must answer --
//! where the trace holds no output or several, the trigger was not marked
//! once, it produced no frame, the primary plane is unknown, the recording
//! stopped before the animation's end, the blanks do not keep the mode's
//! refresh to a microsecond (FL-20), or the animation's frames span fewer
//! blanks than eight tenths of its duration in refreshes (FL-21: animations
//! on under software rendering). FL-21 is read by the span of the frames,
//! not their count, so that a stall inside the animation is its dropped
//! frames rather than a scene's failure; frames that stopped before eight
//! tenths of the duration fail the scene -- animations off look so, and
//! the blanks without a frame are said with it.

use atomos_statistics::{Level, Sample};

use crate::frames::{self, Output, Refused, Vblank, blanks_between, is_before};
use crate::marker::Marker;
use crate::trace::{Kind, Trace};

/// The most the vblank handlers' lateness may be at the 99th percentile
/// for a run to count, in nanoseconds (FL-22).
pub const HANDLER_MOST_NS: i64 = 500_000;

/// How far the blanks' period may be from the mode's refresh, in
/// nanoseconds (FL-20).
pub const REFRESH_TOLERANCE_NS: i64 = 1_000;

/// The share of an animation's refreshes it must show at the least, in
/// thousandths (FL-21).
pub const LEAST_FRAMES_PER_MILLE: i64 = 800;

/// What a run is judged by, beyond its trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// How long the animation takes from its trigger, in nanoseconds.
    pub duration_ns: i64,
    /// The mode's refresh rate, in millihertz, where the test set it.
    pub refresh_millihertz: Option<u32>,
    /// Where the animation's duration is counted from.
    pub start: Start,
}

/// Where an animation's duration is counted from: its compositor's rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// Its trigger: its frames those latched no later than the trigger and
    /// the duration.
    Trigger,
    /// The presentation of its first frame, which shows the start and
    /// changes nothing: the blank before its first new frame, a refresh
    /// before that frame's where the trace holds none. Its frames
    /// are those latched up to the first blank at or after the duration
    /// past that blank, the last at which it changes; its first new frame
    /// still within the duration of the trigger.
    FirstFrame,
}

impl Settings {
    /// An animation of `duration_ns`, at no refresh the test set.
    #[must_use]
    pub const fn lasting(duration_ns: i64) -> Self {
        Self {
            duration_ns,
            refresh_millihertz: None,
            start: Start::Trigger,
        }
    }
}

/// How late the vblank handlers ran after their blanks, in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spread {
    /// The median.
    pub p50_ns: i64,
    /// The 99th percentile.
    pub p99_ns: i64,
    /// The latest.
    pub max_ns: i64,
}

/// One run, judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// The vblank handlers' lateness; none without a blank.
    pub handler: Option<Spread>,
    /// The blanks' period, in nanoseconds.
    pub refresh_ns: Option<i64>,
    /// What the run is.
    pub verdict: Verdict,
}

/// What a run is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// It counts: its animation, measured.
    Valid(Animation),
    /// It does not count: the noise named.
    Invalid(Vec<Invalidity>),
    /// Its scene's precondition was unmet: the test's fault, named.
    Failed(Vec<Unmet>),
}

/// An animation, measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Animation {
    /// The trigger's name.
    pub trigger: String,
    /// Its new frames, but one latched at a blank excluded.
    pub frames: u32,
    /// The blanks from its first frame's to the last within its duration,
    /// both counted, but those excluded.
    pub blanks: u32,
    /// The blanks from its first frame's to its last frame's, both
    /// counted.
    pub spanned: u32,
    /// The blanks among them on which no new frame was latched.
    pub dropped: u32,
    /// The blanks excluded, each off the blanks' period, with the frame
    /// latched at it (FL-22).
    pub excluded: u32,
    /// How many times each gap between two new frames, in blanks, came:
    /// one is a frame at every blank. The blanks after the last frame, up
    /// to the end of the duration, are no gap, and are dropped all the
    /// same.
    pub gaps: Vec<(u32, u32)>,
    /// From the trigger to the first frame's blank, in nanoseconds.
    pub first_frame_ns: i64,
    /// Each frame's slack, in nanoseconds, in the frames' order.
    pub slack_ns: Vec<i64>,
    /// Frames whose slack was below the handlers' lateness at the 99th
    /// percentile: latched by a virtual display that a real one might have
    /// missed.
    pub marginal: u32,
    /// From its first frame's blank to its last's, in nanoseconds.
    pub duration_ns: i64,
}

atomos_error::error! {
    /// Why a run does not count.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Invalidity {
        /// The trace lost events.
        #[error("the trace lost {0} events")]
        Lost(u64),
        /// The start mark is not in it: overwritten, or not the harness's
        /// recording.
        #[error("the recording's start is not in the trace: it was overwritten")]
        Unstarted,
        /// The stop mark is not in it.
        #[error("the recording's stop is not in the trace")]
        Unstopped,
        /// The vblank handlers ran too late.
        #[error(
            "the vblank handlers ran {p99_ns} ns late at the 99th percentile, above {HANDLER_MOST_NS} ns"
        )]
        HandlersLate {
            /// Their 99th percentile.
            p99_ns: i64,
        },
        /// Blanks inside the animation are missing.
        #[error("{0} blanks inside the animation are not in the trace: the vblank interrupt was off")]
        BlanksMissing(u32),
        /// Atomic commits' returns are missing.
        #[error("{0} atomic commits' returns are not in the trace")]
        Unreturned(u64),
        /// An input the harness timed by the blanks came off the phase it was
        /// timed for, by the blank before it: near a blank a client that lays
        /// out once a frame may take two inputs for one frame, or one too late
        /// for the next, which says nothing of it -- the harness's own timing,
        /// judged by its caller.
        #[error("input {step} came {phase_ns} ns after its blank, off the phase it was timed for")]
        InputOffPhase {
            /// The input, counted from one.
            step: u32,
            /// How long after the blank before it it came.
            phase_ns: i64,
        },
    }
}

atomos_error::error! {
    /// Why a run's scene failed.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unmet {
        /// The trace holds no output, or several.
        #[error("{0}")]
        Output(Refused),
        /// No trigger was marked.
        #[error("no trigger is marked in the trace")]
        Untriggered,
        /// More than one was.
        #[error("{0} triggers are marked in the trace, and a run has one")]
        Triggers(usize),
        /// The trigger produced no new frame within the duration.
        #[error("the trigger {0} produced no new frame within the animation's duration")]
        NoFrame(String),
        /// The recording stopped before the animation's end: no blank of the
        /// trace is as late.
        #[error(
            "the recording holds no blank at or after the animation's end, {end_ns} ns: it stopped too early"
        )]
        Unfinished {
            /// The end: the trigger's time and the duration.
            end_ns: i64,
        },
        /// The primary plane is unknown.
        #[error(
            "no plane changed its framebuffer more often than every other: which is primary is unknown"
        )]
        PrimaryUnknown,
        /// The blanks do not keep the mode's refresh.
        #[error(
            "the blanks come every {measured_ns} ns, and the mode's refresh is every {expected_ns} ns"
        )]
        Refresh {
            /// What the blanks keep.
            measured_ns: i64,
            /// What the mode is.
            expected_ns: i64,
        },
        /// The animation's frames span too few blanks for its duration:
        /// animations are off, or its frames stopped early.
        #[error(
            "the animation's frames spanned {spanned} blanks, and its duration asks at least {least}: \
             animations are off, or its frames stopped early, {dropped} of its blanks without one"
        )]
        Short {
            /// The blanks its frames spanned.
            spanned: u32,
            /// What eight tenths of its refreshes are.
            least: i64,
            /// Its blanks without a new frame.
            dropped: u32,
        },
    }
}

/// A stretch of idle: what was flipped between the start and the stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Idle {
    /// Every flip.
    pub flips: u32,
    /// The flips that latched a new frame.
    pub new_frames: u32,
    /// Events the trace lost: where any were, the count proves nothing.
    pub lost: u64,
}

/// Judge one run of a reference animation.
#[must_use]
pub fn judged(trace: &Trace, settings: &Settings) -> Run {
    let output = match frames::output(trace) {
        Ok(output) => output,
        Err(refused) => {
            return Run {
                handler: None,
                refresh_ns: None,
                verdict: Verdict::Failed(vec![Unmet::Output(refused)]),
            };
        }
    };
    let handler = spread(&output.handler_lateness_ns());
    let refresh_ns = output.refresh_ns();
    let mut invalid = invalidities(trace, &output);
    let animation = animated(trace, &output, settings, handler);
    let verdict = match animation {
        Ok((animation, missing)) => {
            if missing > 0 {
                invalid.push(Invalidity::BlanksMissing(missing));
            }
            let unmet = unmet(&animation, settings, refresh_ns);
            if !invalid.is_empty() {
                Verdict::Invalid(invalid)
            } else if !unmet.is_empty() {
                Verdict::Failed(unmet)
            } else {
                Verdict::Valid(animation)
            }
        }
        Err(_) if !invalid.is_empty() => Verdict::Invalid(invalid),
        Err(unmet) => Verdict::Failed(vec![unmet]),
    };
    Run {
        handler,
        refresh_ns,
        verdict,
    }
}

/// What makes a recording invalid whatever it measures: events lost, its
/// start or stop not in it, the vblank handlers late (the measurement's
/// clock error), or atomic commits' returns missing. A run of an animation
/// is also invalid where blanks inside it are missing.
#[must_use]
pub fn invalidities(trace: &Trace, output: &Output) -> Vec<Invalidity> {
    let mut invalid = Vec::new();
    let lost = trace.lost();
    if lost > 0 {
        invalid.push(Invalidity::Lost(lost));
    }
    if !marked(trace, &Marker::Start) {
        invalid.push(Invalidity::Unstarted);
    }
    if !marked(trace, &Marker::Stop) {
        invalid.push(Invalidity::Unstopped);
    }
    invalid.extend(handlers_late(&output.handler_lateness_ns()));
    if output.unreturned > 0 {
        invalid.push(Invalidity::Unreturned(output.unreturned));
    }
    invalid
}

/// What was flipped between the recording's start and its stop.
///
/// # Errors
///
/// [`Refused`] where several outputs flipped.
pub fn idled(trace: &Trace) -> Result<Idle, Refused> {
    let output = frames::output(trace)?;
    let count = |flips: usize| u32::try_from(flips).unwrap_or(u32::MAX);
    Ok(Idle {
        flips: count(output.flips.len()),
        new_frames: count(output.new_frames().count()),
        lost: trace.lost(),
    })
}

impl Animation {
    /// Its slack's quantile at `level`, in
    /// nanoseconds ([`Sample::quantile`]); none of no frame.
    #[must_use]
    pub fn slack(&self, level: Level) -> Option<i64> {
        Sample::of_integers(&self.slack_ns)
            .ok()
            .map(|sample| sample.quantile_rounded(level))
    }
}

/// Whether the trace holds `marker`.
fn marked(trace: &Trace, marker: &Marker) -> bool {
    trace
        .events
        .iter()
        .any(|event| matches!(&event.kind, Kind::Marker(said) if said == marker))
}

/// What makes the vblank handlers' `lateness` invalidate a recording:
/// late above [`HANDLER_MOST_NS`] at the 99th percentile.
#[must_use]
pub(crate) fn handlers_late(lateness: &[i64]) -> Option<Invalidity> {
    spread(lateness)
        .filter(|handler| handler.p99_ns > HANDLER_MOST_NS)
        .map(|handler| Invalidity::HandlersLate {
            p99_ns: handler.p99_ns,
        })
}

/// The handlers' lateness, said as its spread; none of nothing.
fn spread(lateness: &[i64]) -> Option<Spread> {
    let sample = Sample::of_integers(lateness).ok()?;
    Some(Spread {
        p50_ns: sample.median_rounded(),
        p99_ns: sample.quantile_rounded(Level::percent::<99>()),
        max_ns: sample.most_rounded(),
    })
}

/// The animation the one trigger started, and how many of its blanks the
/// trace lacks.
fn animated(
    trace: &Trace,
    output: &Output,
    settings: &Settings,
    handler: Option<Spread>,
) -> Result<(Animation, u32), Unmet> {
    let (triggered_ns, trigger) = triggered(trace)?;
    if output.primary.is_none() && !output.flips.is_empty() {
        return Err(Unmet::PrimaryUnknown);
    }
    let blank_of = |flip: &frames::Flip| {
        output
            .vblank(flip.sequence)
            .map_or(flip.delivered_ns, |vblank| vblank.time_ns)
    };
    let after_trigger: Vec<&frames::Flip> = output
        .new_frames()
        .filter(|flip| {
            flip.frame_submitted_ns
                .is_some_and(|submitted| submitted >= triggered_ns)
        })
        .collect();
    let end_ns = end_ns(
        output,
        settings,
        triggered_ns,
        after_trigger.first().copied(),
    );
    let shown: Vec<&frames::Flip> = after_trigger
        .into_iter()
        .filter(|flip| blank_of(flip) <= end_ns)
        .collect();
    let (Some(first), Some(last)) = (shown.first(), shown.last()) else {
        return Err(Unmet::NoFrame(trigger.to_owned()));
    };
    if output
        .vblanks
        .last()
        .is_none_or(|vblank| vblank.time_ns < end_ns)
    {
        return Err(Unmet::Unfinished { end_ns });
    }
    // The output's blanks come in order and span less than half the
    // counter (`frames::output`): those of the animation are one run of
    // them, from its first frame's to the last within its duration.
    let blanks: Vec<&Vblank> = output
        .vblanks
        .iter()
        .filter(|vblank| !is_before(vblank.sequence, first.sequence) && vblank.time_ns <= end_ns)
        .collect();
    let final_sequence = blanks
        .last()
        .map(|vblank| vblank.sequence)
        .filter(|sequence| !is_before(*sequence, last.sequence))
        .unwrap_or(last.sequence);
    let span = u64::from(blanks_between(first.sequence, final_sequence)) + 1;
    let mut seen: Vec<u32> = blanks.iter().map(|vblank| vblank.sequence).collect();
    seen.dedup();
    let missing = span.saturating_sub(u64::try_from(seen.len()).unwrap_or(u64::MAX));
    let excluded = retimed(output, &blanks);
    let counted: Vec<&frames::Flip> = shown
        .iter()
        .copied()
        .filter(|flip| !excluded.contains(&flip.sequence))
        .collect();
    let mut histogram: Vec<(u32, u32)> = Vec::new();
    for pair in counted.windows(2) {
        let gap = blanks_between(pair[0].sequence, pair[1].sequence);
        match histogram.iter_mut().find(|(said, _)| *said == gap) {
            Some((_, count)) => *count += 1,
            None => histogram.push((gap, 1)),
        }
    }
    histogram.sort_unstable();
    let count = |items: u64| u32::try_from(items).unwrap_or(u32::MAX);
    let frames = count(u64::try_from(counted.len()).unwrap_or(u64::MAX));
    let excluded_count = count(u64::try_from(excluded.len()).unwrap_or(u64::MAX));
    let blank_count = count(span).saturating_sub(excluded_count);
    let slack_ns: Vec<i64> = counted
        .iter()
        .filter_map(|flip| Some(output.vblank(flip.sequence)?.time_ns - flip.frame_submitted_ns?))
        .collect();
    let marginal = handler.map_or(0, |handler| {
        slack_ns
            .iter()
            .filter(|slack| **slack < handler.p99_ns)
            .count()
    });
    Ok((
        Animation {
            trigger: trigger.to_owned(),
            frames,
            blanks: blank_count,
            spanned: count(u64::from(blanks_between(first.sequence, last.sequence)) + 1),
            dropped: blank_count.saturating_sub(frames),
            excluded: excluded_count,
            gaps: histogram,
            first_frame_ns: blank_of(first) - triggered_ns,
            slack_ns,
            marginal: u32::try_from(marginal).unwrap_or(u32::MAX),
            duration_ns: blank_of(last) - blank_of(first),
        },
        count(missing),
    ))
}

/// When the trace's one trigger was marked, and its name.
fn triggered(trace: &Trace) -> Result<(i64, &str), Unmet> {
    let triggers: Vec<(i64, &str)> = trace
        .events
        .iter()
        .filter_map(|event| match &event.kind {
            Kind::Marker(Marker::Trigger(name)) => Some((event.time_ns, name.as_str())),
            _ => None,
        })
        .collect();
    match triggers[..] {
        [] => Err(Unmet::Untriggered),
        [one] => Ok(one),
        _ => Err(Unmet::Triggers(triggers.len())),
    }
}

/// When the animation of `output` triggered at `triggered_ns` ends, by
/// its compositor's rule ([`Start`]): its first new frame after the
/// trigger `first`, where there is one.
fn end_ns(
    output: &Output,
    settings: &Settings,
    triggered_ns: i64,
    first: Option<&frames::Flip>,
) -> i64 {
    let duration_ns = settings.duration_ns.max(0);
    let by_trigger_ns = triggered_ns.saturating_add(duration_ns);
    let blank_of = |flip: &frames::Flip| {
        output
            .vblank(flip.sequence)
            .map_or(flip.delivered_ns, |vblank| vblank.time_ns)
    };
    match (settings.start, first) {
        (Start::FirstFrame, Some(first)) if blank_of(first) <= by_trigger_ns => {
            // The blank before the first new frame's. From an idle display
            // the trace may hold none: on the test laptop the blanks began
            // with that frame's in 71 to 85 of 100 openings, the vblank
            // interrupt off at rest -- `drm.vblankoffdelay=0`, decision
            // 0225's precondition, was set by nothing, and the harness now
            // sets it only for an animation's recording, which does not
            // turn an interrupt already off on (M22.614). That blank came
            // a refresh before the first new frame's, as the blanks keep
            // the refresh to the microsecond (FL-20). Taken for the first
            // new frame's own, the window ended a refresh past the
            // passage and judged a blank after its last changed frame,
            // which shows nothing of it, a frame dropped: 179 of the 230
            // drops the overview claim counted in 399 openings on the
            // test laptop that the compositor's frame records hold whole
            // (2026-12-26, M22.614). Only a trace with no two blanks a
            // refresh apart, which says no refresh, has the first new
            // frame's own blank.
            let started_ns = output
                .vblank(first.sequence.wrapping_sub(1))
                .map(|vblank| vblank.time_ns)
                .or_else(|| {
                    output
                        .refresh_ns()
                        .map(|refresh_ns| blank_of(first).saturating_sub(refresh_ns))
                })
                .unwrap_or_else(|| blank_of(first));
            let due_ns = started_ns.saturating_add(duration_ns);
            output
                .vblanks
                .iter()
                .map(|vblank| vblank.time_ns)
                .find(|time_ns| *time_ns >= due_ns)
                .unwrap_or(due_ns)
        }
        _ => by_trigger_ns,
    }
}

/// What the scene of a measured animation left unmet.
fn unmet(animation: &Animation, settings: &Settings, refresh_ns: Option<i64>) -> Vec<Unmet> {
    let mut unmet = Vec::new();
    if let (Some(millihertz), Some(measured_ns)) = (settings.refresh_millihertz, refresh_ns) {
        let expected_ns = period_ns(millihertz);
        if (measured_ns - expected_ns).abs() > REFRESH_TOLERANCE_NS {
            unmet.push(Unmet::Refresh {
                measured_ns,
                expected_ns,
            });
        }
    }
    if let Some(refresh_ns) = refresh_ns {
        // In 128 bits: a duration and a refresh of any i64 scale without
        // overflow.
        let per = i128::from(refresh_ns.max(1)) * 1000;
        let asked = i128::from(settings.duration_ns.max(0)) * i128::from(LEAST_FRAMES_PER_MILLE);
        let least = i64::try_from((asked + per - 1) / per).unwrap_or(i64::MAX);
        if i64::from(animation.spanned) < least {
            unmet.push(Unmet::Short {
                spanned: animation.spanned,
                least,
                dropped: animation.dropped,
            });
        }
    }
    unmet
}

/// The sequences of an animation's `blanks` that came more than a tenth of
/// a refresh off the blanks' period after the blank before them.
fn retimed(output: &Output, blanks: &[&Vblank]) -> Vec<u32> {
    let Some(refresh_ns) = output.refresh_ns() else {
        return Vec::new();
    };
    blanks
        .windows(2)
        .filter(|pair| blanks_between(pair[0].sequence, pair[1].sequence) == 1)
        .filter(|pair| {
            let interval_ns = i128::from(pair[1].time_ns) - i128::from(pair[0].time_ns);
            (interval_ns - i128::from(refresh_ns)).abs() * 10 > i128::from(refresh_ns)
        })
        .map(|pair| pair[1].sequence)
        .collect()
}

/// The period of a refresh rate of `millihertz`, in nanoseconds, rounded.
#[must_use]
pub fn period_ns(millihertz: u32) -> i64 {
    let millihertz = i64::from(millihertz.max(1));
    (1_000_000_000_000 + millihertz / 2) / millihertz
}

#[cfg(test)]
mod tests {
    use super::{Animation, Settings, Unmet, unmet};

    /// An animation of `spanned` blanks, every one with a frame.
    fn spanning(spanned: u32) -> Animation {
        Animation {
            trigger: "t".to_owned(),
            frames: spanned,
            blanks: spanned,
            spanned,
            dropped: 0,
            excluded: 0,
            gaps: Vec::new(),
            first_frame_ns: 0,
            slack_ns: Vec::new(),
            marginal: 0,
            duration_ns: 0,
        }
    }

    #[test]
    fn the_frames_a_duration_asks_are_counted_without_overflow_at_any_scale() {
        let longest = Settings::lasting(i64::MAX);
        // A refresh beyond what saturates a thousand times over: the
        // division in 64 bits overflowed.
        assert_eq!(
            unmet(&spanning(0), &longest, Some(i64::MAX)),
            [Unmet::Short {
                spanned: 0,
                least: 1,
                dropped: 0,
            }]
        );
        assert_eq!(
            unmet(&spanning(1), &longest, Some(1)),
            [Unmet::Short {
                spanned: 1,
                least: 7_378_697_629_483_820_646,
                dropped: 0,
            }]
        );
        let none = Settings::lasting(0);
        assert_eq!(unmet(&spanning(0), &none, Some(-5)), []);
    }
}
