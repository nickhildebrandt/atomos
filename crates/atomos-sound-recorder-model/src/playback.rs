// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/recordingListWidget.ts`, `src/row.ts`; ported to Rust, both seeks
//! seeking and landing within the recording.
//!
//! Where a seek lands (upstream's `seek-backward` and `seek-forward`
//! handlers, `src/recordingListWidget.ts`), in `GStreamer`'s nanoseconds.
//!
//! Upstream's handler of `recording.seek-backward` did nothing -- its body
//! was the bare expression `RowState;` (`src/row.ts`) -- and a seek forward
//! past the end jumped back to the start. Here both seek, by [`STEP`], and
//! land within the recording: at its start, or at its end, where playback
//! ends.

use crate::clock::SECOND;

/// How far the seek buttons and keys move: ten seconds, as their tooltips
/// say.
pub const STEP: u64 = 10 * SECOND;

/// How far an arrow key on the waveform moves: five seconds, as most
/// players' do.
pub const NUDGE: u64 = 5 * SECOND;

/// Which way a seek goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    /// Towards the start.
    Backward,
    /// Towards the end.
    Forward,
}

/// Where a seek by `step` in `direction` from `position` lands in a
/// recording `duration` long: within 0 and the duration. A duration of 0 is
/// one not known yet, which bounds nothing: the player ends at the end.
#[must_use]
pub const fn sought(position: u64, duration: u64, direction: Direction, step: u64) -> u64 {
    let landed = match direction {
        Direction::Backward => position.saturating_sub(step),
        Direction::Forward => position.saturating_add(step),
    };
    if duration > 0 && landed > duration {
        duration
    } else {
        landed
    }
}
