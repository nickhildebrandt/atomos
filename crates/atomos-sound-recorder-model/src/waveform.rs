// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/waveform.ts`; ported to Rust, the first visible bar computed rather
//! than every peak walked.
//!
//! Where the waveform draws each bar (upstream's `WaveForm.drawFunc`,
//! `src/waveform.ts`, which Meg Ford and Kavan Mevada based on Pitivi's).
//!
//! A bar is a peak, two pixels wide, [`GUTTER`] pixels from the next, and
//! reaches from the middle up and down by its peak times the height,
//! clipped to the widget. A line marks the middle of the width.
//!
//! - **The recorder** shows the newest peak at the middle and the older
//!   ones to its left, as many as the half width holds ([`Live`]).
//! - **The player** shows the whole recording from the middle rightwards,
//!   moved left by the played part: the [`offset`], a length in pixels from
//!   0 (the start at the middle) to minus the waveform's length (the end at
//!   the middle). A bar left of the middle is played; one right of it is
//!   not yet. Dragging moves the offset with the pointer and seeks where it
//!   ends.
//!
//! Upstream walked every peak to find the visible ones; here the first
//! visible bar is computed, and drawing costs the bars the width shows.
//! Upstream's drag also did nothing at the very start of a recording -- it
//! moved only `if (this.lastX)`, and the start is 0 -- which here it does.

use std::collections::VecDeque;

/// The pixels from one bar to the next.
pub const GUTTER: f64 = 4.0;

/// The width of a bar in pixels.
pub const BAR_WIDTH: f64 = 2.0;

/// Which waveform a widget draws.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// The recorder's, newest at the middle.
    Recorder,
    /// The player's, the recording passing the middle as it plays.
    Player,
}

/// One bar to draw.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Default)]
pub struct Bar {
    /// Its middle, from the widget's left edge.
    pub x: f64,
    /// Its top, from the widget's top edge.
    pub top: f64,
    /// Its height.
    pub height: f64,
    /// Whether it is played already: the player's bars left of the middle.
    pub played: bool,
}

/// The length in pixels of a waveform of `count` peaks.
#[must_use]
pub fn length(count: usize) -> f64 {
    // Peaks are at most a cache's 2^20, far within an f64's exact integers.
    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of peaks is far below 2^52"
    )]
    let count = count as f64;
    count * GUTTER
}

/// `offset` held within the waveform: from minus its length to 0.
#[must_use]
pub fn clamped(offset: f64, count: usize) -> f64 {
    if offset.is_nan() {
        return 0.0;
    }
    offset.clamp(-length(count), 0.0)
}

/// The offset of the played fraction `position`, 0 to 1.
#[must_use]
pub fn offset(position: f64, count: usize) -> f64 {
    clamped(-position * length(count), count)
}

/// The played fraction, 0 to 1, of `offset`; 0 where there are no peaks.
#[must_use]
pub fn position(offset: f64, count: usize) -> f64 {
    let length = length(count);
    if length == 0.0 {
        return 0.0;
    }
    -clamped(offset, count) / length
}

/// The bars of `peaks` a widget `width` by `height` pixels shows: the
/// recorder's from the middle leftwards, the player's from the middle plus
/// `offset` rightwards.
#[must_use]
pub fn bars(kind: Kind, peaks: &[f32], width: f64, height: f64, offset: f64) -> Vec<Bar> {
    let middle = (width / 2.0).floor();
    let bar = |index: usize, x: f64| {
        let reach = f64::from(peaks[index].clamp(0.0, 1.0)) * height;
        let middle_height = height / 2.0;
        let top = (middle_height - reach).max(0.0);
        let bottom = (middle_height + reach).min(height);
        Bar {
            x,
            top,
            height: bottom - top,
            played: kind == Kind::Recorder || x <= middle,
        }
    };
    let mut drawn = Vec::new();
    match kind {
        Kind::Recorder => {
            // Newest first, leftwards, while a bar is right of the left edge.
            for (index, step) in (0..peaks.len()).zip(0_u32..) {
                let x = middle - f64::from(step) * GUTTER;
                if x <= 0.0 {
                    break;
                }
                drawn.push(bar(index, x));
            }
        }
        Kind::Player => {
            let start = middle + clamped(offset, peaks.len());
            // The first bar right of the left edge: bars before it are
            // scrolled out.
            let skipped = if start > 0.0 {
                0.0
            } else {
                (-start / GUTTER).floor() + 1.0
            };
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a whole, non-negative number of bars below the count of peaks"
            )]
            let first = skipped as usize;
            for index in first..peaks.len() {
                // The index is below 2^20, exact in an f64.
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "an index of a peak is far below 2^52"
                )]
                let x = start + index as f64 * GUTTER;
                if x > width {
                    break;
                }
                drawn.push(bar(index, x));
            }
        }
    }
    drawn
}

/// The recorder's peaks, newest first, as many as its widget shows.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Live {
    /// The peaks.
    peaks: VecDeque<f32>,
}

impl Live {
    /// No peaks.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The peaks, newest first.
    #[must_use]
    pub fn peaks(&self) -> Vec<f32> {
        self.peaks.iter().copied().collect()
    }

    /// Adds the newest `peak`, and lets go of the oldest beyond what a
    /// widget `width` pixels wide shows: one a [`GUTTER`] across its left
    /// half, and one more.
    pub fn push(&mut self, peak: f32, width: f64) {
        self.peaks.push_front(peak);
        self.peaks.truncate(capacity(width));
    }

    /// Lets go of every peak.
    pub fn clear(&mut self) {
        self.peaks.clear();
    }
}

/// How many peaks the recorder keeps for a widget `width` pixels wide.
#[must_use]
pub fn capacity(width: f64) -> usize {
    let bars = (width.max(0.0) / (2.0 * GUTTER)).floor();
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a whole, non-negative number of bars a widget's width holds"
    )]
    let bars = bars as usize;
    bars + 1
}
