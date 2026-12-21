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
//! over a refresh by design; a batch of them is said as percentiles with
//! the binomial interval of [`crate::statistics`], and the gate reads the
//! 95th percentile against its budget: a refresh and a millisecond for the
//! pointer (FL-8), two refreshes and four milliseconds for a key (FL-14).

use crate::frames::{self, Refused};
use crate::marker::{Input, Marker};
use crate::run::{Invalidity, invalidities};
use crate::statistics::quantile;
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
    /// How late the vblank handlers ran at the 99th percentile, in
    /// nanoseconds: the measurement's clock error.
    pub handler_p99_ns: Option<i64>,
    /// What makes the recording invalid, as it makes a run of an animation
    /// (FL-22, [`crate::run::invalidities`]): its samples prove nothing,
    /// and it is recorded again.
    pub invalid: Vec<Invalidity>,
    /// What its scene left unmet: the test's fault, not the compositor's.
    pub unmet: Vec<Unmet>,
}

/// Why a recording of inputs is not measured: its scene.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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
        handler_p99_ns: quantile(&output.handler_lateness_ns(), 990),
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

#[cfg(test)]
mod tests {
    use super::budget_ns;
    use crate::marker::Input;

    #[test]
    fn a_budget_is_the_refreshes_and_margin_the_rules_name() {
        assert_eq!(budget_ns(Input::Motion, 16_666_667), 17_666_667);
        assert_eq!(budget_ns(Input::Key, 8_330_000), 20_660_000);
    }
}
