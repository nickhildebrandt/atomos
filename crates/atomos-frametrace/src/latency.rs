// SPDX-License-Identifier: Apache-2.0

//! Input to latch: from an injected input's mark to the blank at which its
//! answer was latched (desktop-quality FL-8 and FL-14).
//!
//! A pointer's motion is answered by the first commit submitted after it
//! -- the cursor plane's counts, which a compositor moves without drawing
//! a frame. A key is answered by the first new frame of the primary plane
//! submitted after it: the glyph.
//!
//! The answer is found by its time, not by what it carries: during an
//! animation, the first commit after a motion is most often a frame drawn
//! before the motion was read, and a caret's blink is a new frame no key
//! asked for -- either makes the latency look shorter than it is. Until
//! the recorder probes the cursor plane's position (`CRTC_X`, `CRTC_Y`)
//! and the key scenes turn the caret's blink off (roadmap M22.102), a
//! motion is measured in an idle scene alone: a recording of motions in
//! which a new frame was latched is a scene unmet ([`Unmet::Busy`]), and a
//! key scene keeps the caret still by its precondition. The latency is the answering flip's
//! blank's own time less the mark's; on real hardware the scanout's
//! position and the panel's response come on top (0 to 1 refresh, and the
//! panel's own time), which a photodiode measures (FL-14), not this.
//!
//! The injector writes its mark just before it writes the input, so the
//! mark is early by the injector's own write: microseconds. The phases of
//! the inputs against the refresh are random, so the latencies spread
//! over a refresh by design; a batch of them is said as percentiles, and
//! the gate reads the 95th percentile against its budget ([`Pooled`]): a
//! refresh and a millisecond for the pointer (FL-8), two refreshes and four
//! milliseconds for a key (FL-14). The percentile carries its confidence
//! sequence (decision 0343): it says whether the samples so far decide the
//! budget, at whatever count a run stops, so that a run may measure until
//! they do.
//!
//! Recordings of one kind of input are judged together ([`Pooled`]): the
//! samples of every valid one feed one sequence, against a budget fixed by
//! the first that knows the refresh. A recording is invalid by the rules a
//! run of an animation is (FL-22) -- its vblank handlers late among them --
//! and an invalid one is dropped whole: its samples prove nothing.

use atomos_statistics::{BudgetSequence, Level, Sample};

use crate::frames::{self, Refused};
use crate::marker::{Input, Marker};
use crate::run::{Invalidity, invalidities};
use crate::trace::{Kind, Trace};

/// The inputs of one kind in a trace, measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Latency {
    /// Each answered input's latency, in nanoseconds, in the inputs'
    /// order.
    pub samples_ns: Vec<i64>,
    /// Inputs no answer was found for, or whose answer's blank the trace
    /// does not hold.
    pub unanswered: u32,
    /// The blanks' period, in nanoseconds.
    pub refresh_ns: Option<i64>,
    /// How late each vblank handler ran, in nanoseconds, in the blanks'
    /// order.
    pub handler_lateness_ns: Vec<i64>,
    /// What makes the recording invalid, as it makes a run of an animation
    /// (FL-22, [`crate::run::invalidities`]): its samples prove nothing,
    /// and it is recorded again.
    pub invalid: Vec<Invalidity>,
    /// What its scene left unmet: the test's fault, not the compositor's.
    pub unmet: Vec<Unmet>,
}

atomos_error::error! {
    /// Why a recording of inputs is not measured: its scene.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unmet {
        /// New frames were latched while motions were measured: the first
        /// commit after a motion may then be a frame that does not carry it.
        #[error(
            "{new_frames} new frames were latched while the pointer moved: a motion is measured in an \
             idle scene until the recorder probes the cursor's position (roadmap M22.102)"
        )]
        Busy {
            /// The new frames.
            new_frames: u32,
        },
    }
}

/// The inputs of kind `input` marked in `trace`, each with its answer's
/// latency, what makes the recording invalid, and what its scene left
/// unmet.
///
/// # Errors
///
/// [`Refused`] where several outputs flipped.
pub fn measured(trace: &Trace, input: Input) -> Result<Latency, Refused> {
    let output = frames::output(trace)?;
    let marks = trace.events.iter().filter_map(|event| match &event.kind {
        Kind::Marker(Marker::Input(kind)) if *kind == input => Some(event.time_ns),
        _ => None,
    });
    let mut samples_ns = Vec::new();
    let mut unanswered = 0_u32;
    let handler_lateness_ns = output.handler_lateness_ns();
    for marked_ns in marks {
        let answer = output.flips.iter().find(|flip| match input {
            Input::Motion => flip.committed_ns.is_some_and(|at| at >= marked_ns),
            Input::Key => flip.frame_submitted_ns.is_some_and(|at| at >= marked_ns),
        });
        match answer.and_then(|flip| output.vblank(flip.sequence)) {
            Some(vblank) => samples_ns.push(vblank.time_ns - marked_ns),
            None => unanswered += 1,
        }
    }
    Ok(Latency {
        samples_ns,
        unanswered,
        refresh_ns: output.refresh_ns(),
        handler_lateness_ns,
        invalid: invalidities(trace, &output),
        unmet: match (input, output.new_frames().count()) {
            (Input::Motion, new_frames @ 1..) => vec![Unmet::Busy {
                new_frames: u32::try_from(new_frames).unwrap_or(u32::MAX),
            }],
            _ => Vec::new(),
        },
    })
}

/// The budget of an input's latency at the 95th percentile, in
/// nanoseconds, at a refresh of `refresh_ns`: a refresh and a millisecond
/// for the pointer (FL-8), two refreshes and four milliseconds for a key
/// (FL-14).
#[must_use]
pub const fn budget_ns(input: Input, refresh_ns: i64) -> i64 {
    match input {
        Input::Motion => refresh_ns + 1_000_000,
        Input::Key => 2 * refresh_ns + 4_000_000,
    }
}

/// The percentile of input to latch a budget holds, the 95th.
pub const LEVEL: Level = Level::percent::<95>();

/// The confidence its sequence is made at, 95 % (decision 0225).
pub const CONFIDENCE: Level = Level::percent::<95>();

/// Recordings of one kind of input judged as one: the samples of every
/// valid one, in the order they were measured, held against the budget at
/// the 95th percentile ([`LEVEL`], [`CONFIDENCE`]) -- decided the first
/// time the percentile's confidence sequence lies wholly on one side
/// (decision 0225, decision 0343).
///
/// - **An invalid recording is dropped** whole, and said by its caller:
///   FL-22 holds for each recording, as for each run of an animation. Which
///   recordings are dropped depends on the trace's own health -- events
///   lost, the handlers late -- never on the latencies, so the samples kept
///   are judged as if the dropped ones had never been taken.
/// - **The budget is fixed** by the first valid recording that knows the
///   refresh, before any look at the samples against it, so that every
///   look tests the one hypothesis the sequence's guarantee is for.
/// - **An input no answer was found for** counts in the sequence as
///   beyond any budget: an answer the trace does not hold came later than
///   every one it does, if at all, and a run that stops once it decides
///   would otherwise be judged on its answered inputs alone.
#[derive(Debug, Clone, PartialEq)]
pub struct Pooled {
    input: Input,
    samples_ns: Vec<i64>,
    unanswered: u32,
    handler_lateness_ns: Vec<i64>,
    refresh_ns: Option<i64>,
    judged: Option<BudgetSequence>,
}

impl Pooled {
    /// No recording of `input` yet.
    #[must_use]
    pub const fn new(input: Input) -> Self {
        Self {
            input,
            samples_ns: Vec::new(),
            unanswered: 0,
            handler_lateness_ns: Vec::new(),
            refresh_ns: None,
            judged: None,
        }
    }

    /// The pool with `measured`, the next recording, taken in where it is
    /// valid; what makes it invalid ([`invalidities`]), where anything
    /// does, and then nothing of it is taken.
    pub fn take(&mut self, measured: &Latency) -> Vec<Invalidity> {
        if !measured.invalid.is_empty() {
            return measured.invalid.clone();
        }
        self.handler_lateness_ns
            .extend_from_slice(&measured.handler_lateness_ns);
        self.samples_ns.extend_from_slice(&measured.samples_ns);
        self.unanswered += measured.unanswered;
        if let Some(judged) = &mut self.judged {
            fed(judged, &measured.samples_ns, measured.unanswered);
        } else if let Some(refresh_ns) = measured.refresh_ns {
            let mut judged =
                BudgetSequence::of_integer(LEVEL, budget_ns(self.input, refresh_ns), CONFIDENCE);
            fed(&mut judged, &self.samples_ns, self.unanswered);
            self.refresh_ns = Some(refresh_ns);
            self.judged = Some(judged);
        }
        Vec::new()
    }

    /// Each answered input's latency of the valid recordings, in
    /// nanoseconds, in their order.
    #[must_use]
    pub fn samples_ns(&self) -> &[i64] {
        &self.samples_ns
    }

    /// The inputs of the valid recordings no answer was found for.
    #[must_use]
    pub const fn unanswered(&self) -> u32 {
        self.unanswered
    }

    /// The refresh the budget was fixed by: the first valid recording's
    /// that knew it.
    #[must_use]
    pub const fn refresh_ns(&self) -> Option<i64> {
        self.refresh_ns
    }

    /// The budget at the 95th percentile, where the refresh is known.
    #[must_use]
    pub fn budget_ns(&self) -> Option<i64> {
        self.refresh_ns
            .map(|refresh_ns| budget_ns(self.input, refresh_ns))
    }

    /// The samples judged against the budget, where the refresh is known.
    #[must_use]
    pub const fn judged(&self) -> Option<&BudgetSequence> {
        self.judged.as_ref()
    }

    /// The 95th percentile of the samples, answered or not, by the
    /// sequence's own point: none before the refresh is known and a sample
    /// taken.
    #[must_use]
    pub fn point_ns(&self) -> Option<i64> {
        self.judged
            .as_ref()
            .and_then(|judged| judged.sequence().point_rounded())
    }

    /// How late the vblank handlers of the valid recordings ran at the
    /// 99th percentile, in nanoseconds: the measurement's clock error,
    /// within FL-22's bound in each.
    #[must_use]
    pub fn handler_p99_ns(&self) -> Option<i64> {
        Sample::of_integers(&self.handler_lateness_ns)
            .ok()
            .map(|sample| sample.quantile_rounded(Level::percent::<99>()))
    }
}

/// `judged` after `samples_ns` and `unanswered` inputs counted beyond any
/// budget.
fn fed(judged: &mut BudgetSequence, samples_ns: &[i64], unanswered: u32) {
    for sample in samples_ns {
        judged.observe_integer(*sample);
    }
    for _ in 0..unanswered {
        judged.observe_integer(i64::MAX);
    }
}

#[cfg(test)]
mod tests {
    use super::{Latency, Pooled, budget_ns};
    use crate::marker::Input;
    use crate::run::{HANDLER_MOST_NS, Invalidity};

    /// A recording's measure of `samples_ns`, `unanswered` inputs, a
    /// refresh of `refresh_ns` where it knew one, and its handlers'
    /// `lateness_ns`, judged as [`super::measured`] judges one recording.
    fn recording(
        samples_ns: &[i64],
        unanswered: u32,
        refresh_ns: Option<i64>,
        lateness_ns: Vec<i64>,
    ) -> Latency {
        let invalid = crate::run::handlers_late(&lateness_ns)
            .into_iter()
            .collect();
        Latency {
            samples_ns: samples_ns.to_vec(),
            unanswered,
            refresh_ns,
            handler_lateness_ns: lateness_ns,
            invalid,
            unmet: Vec::new(),
        }
    }

    /// Verifies: REQ-CI-633, REQ-CI-632. Technique: scenario, boundary
    /// (no refresh in the first recording, another refresh in the third).
    /// Oracle: specification -- the budget fixed by the first recording
    /// that knows the refresh, the samples before it judged too, every
    /// unanswered input counted beyond the budget.
    #[test]
    fn recordings_pooled_judge_one_sequence_against_one_budget() {
        let mut pooled = Pooled::new(Input::Motion);
        assert_eq!(pooled.judged(), None);
        assert_eq!(
            pooled.take(&recording(&[1_000, 2_000], 1, None, Vec::new())),
            []
        );
        assert_eq!((pooled.refresh_ns(), pooled.budget_ns()), (None, None));
        assert_eq!(pooled.point_ns(), None);
        pooled.take(&recording(&[3_000], 0, Some(16_666_667), Vec::new()));
        pooled.take(&recording(&[4_000], 0, Some(20_000_000), Vec::new()));
        assert_eq!(pooled.refresh_ns(), Some(16_666_667));
        assert_eq!(pooled.budget_ns(), Some(17_666_667));
        assert_eq!(pooled.samples_ns(), [1_000, 2_000, 3_000, 4_000]);
        assert_eq!(pooled.unanswered(), 1);
        let judged = pooled.judged().expect("a judgement");
        assert_eq!(judged.budget(), 17_666_667.0);
        // Four answers and the unanswered input, beyond any budget: the
        // 95th percentile of five is their most.
        assert_eq!(judged.sequence().count(), 5);
        assert_eq!(pooled.point_ns(), Some(i64::MAX));
        // Inputs never answered decide the budget above, as late ones do.
        let mut silent = Pooled::new(Input::Key);
        silent.take(&recording(&[], 2, Some(8_000_000), Vec::new()));
        let judged = silent.judged().expect("a judgement");
        assert_eq!(judged.decided_at(), Some(2));
        assert_eq!(silent.budget_ns(), Some(20_000_000));
    }

    /// Verifies: REQ-CI-662, FL-22. Technique: scenario, boundary (a
    /// recording whose own handlers are late at its 99th percentile, one
    /// that lost events, before a valid one). Oracle: the eighth definition
    /// worked by hand -- the 99th percentile of 100 blanks lies between the
    /// 99th and 100th, of which two late ones make it late -- and
    /// specification: an invalid recording is dropped whole, its refresh
    /// and its samples among it.
    #[test]
    fn an_invalid_recording_is_dropped_whole() {
        let late = HANDLER_MOST_NS + 100_000;
        let mut first = vec![30_000; 98];
        first.extend([late, late]);
        let mut pooled = Pooled::new(Input::Motion);
        let own = recording(&[5_000_000], 0, Some(20_000_000), first);
        assert_eq!(own.invalid, [Invalidity::HandlersLate { p99_ns: late }]);
        assert_eq!(
            pooled.take(&own),
            [Invalidity::HandlersLate { p99_ns: late }]
        );
        let mut lost = recording(&[7_000_000], 1, Some(20_000_000), vec![30_000; 10]);
        lost.invalid.push(Invalidity::Lost(3));
        assert_eq!(pooled.take(&lost), [Invalidity::Lost(3)]);
        assert_eq!((pooled.samples_ns(), pooled.unanswered()), (&[][..], 0));
        assert_eq!((pooled.judged(), pooled.handler_p99_ns()), (None, None));
        assert_eq!(
            pooled.take(&recording(
                &[6_000_000],
                0,
                Some(16_666_667),
                vec![40_000; 300],
            )),
            []
        );
        assert_eq!(pooled.samples_ns(), [6_000_000]);
        assert_eq!(pooled.budget_ns(), Some(17_666_667));
        assert_eq!(pooled.handler_p99_ns(), Some(40_000));
    }

    #[test]
    fn a_budget_is_the_refreshes_and_margin_the_rules_name() {
        assert_eq!(budget_ns(Input::Motion, 16_666_667), 17_666_667);
        assert_eq!(budget_ns(Input::Key, 8_330_000), 20_660_000);
    }
}
