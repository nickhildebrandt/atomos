// SPDX-License-Identifier: GPL-3.0-or-later

//! The frame statistics of a session (rules R22.31): how many frames were
//! drawn, how many changed nothing and were not, how many were shown later
//! than the vertical blank the frame clock aimed them at, how many were
//! checked against them drawn whole and differed ([`crate::compose`]), how
//! much of the outputs they were drawn on their damage covered and how many
//! pixels they drew, how many were shown with the time their buffer's
//! fences said their drawing ended and how many of those had ended by
//! their commit -- so that frames timed by their commits alone, where a
//! GPU's buffers carry no fence of its drawing, are seen -- and how long a
//! frame took to draw, as percentiles of a histogram -- counted in place,
//! so that a frame allocates nothing for them. The histogram's buckets are
//! log-linear, as `HdrHistogram`'s are: each power of two of microseconds
//! is cut into 32 buckets of equal width, so that a percentile is said to
//! within 1/32 of itself (about 3 %) or a microsecond, whichever is more,
//! up to 16.7 seconds, in 641 counters. The session says them when
//! it stops; the debug interface that asks them while it runs comes with
//! the shell's (roadmap M22.6).

/// The bits of a time below its highest that choose its bucket: 32
/// buckets to each power of two.
const PRECISION_BITS: u32 = 5;

/// The powers of two of microseconds the histogram tells apart: times
/// below 2^24 us (16.7 s); longer ones share the last bucket.
const POWERS: u32 = 24;

/// The buckets: one for each microsecond below 64, 32 for each power of
/// two above, and the last for the times past them.
const BUCKETS: usize = (1 << PRECISION_BITS) * (POWERS as usize - PRECISION_BITS as usize + 1) + 1;

/// The bucket of a drawing time of `render_us`: the time itself below 64
/// us; above, 32 to each power of two, by the time's five bits below its
/// highest; past 2^24 us, the last.
fn bucket_of(render_us: i64) -> usize {
    let us = u64::try_from(render_us).unwrap_or(0);
    if us >= 1 << POWERS {
        return BUCKETS - 1;
    }
    let highest = u64::BITS - 1 - (us | 1).leading_zeros();
    let shift = highest.saturating_sub(PRECISION_BITS);
    let index = (u64::from(shift) << PRECISION_BITS) + (us >> shift);
    usize::try_from(index).unwrap_or(BUCKETS - 1)
}

/// The upper edge of the bucket `bucket`, in microseconds: the shortest
/// time past it. `None` for the last, which has none.
fn edge_of(bucket: usize) -> Option<i64> {
    if bucket >= BUCKETS - 1 {
        return None;
    }
    let index = u64::try_from(bucket).ok()?;
    let shift = (index >> PRECISION_BITS).saturating_sub(1);
    let width = 1 << PRECISION_BITS;
    let below = if shift == 0 {
        index
    } else {
        (index & (width - 1)) + width
    };
    i64::try_from((below + 1) << shift).ok()
}

/// A session's frame statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statistics {
    drawn: u64,
    unchanged: u64,
    presented: u64,
    late: u64,
    checked: u64,
    differing: u64,
    output_pixels: u64,
    damaged_pixels: u64,
    drawn_pixels: u64,
    fenced: u64,
    fenced_by_commit: u64,
    times: Box<[u64; BUCKETS]>,
    longest_us: i64,
}

impl Statistics {
    /// No frame yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            drawn: 0,
            unchanged: 0,
            presented: 0,
            late: 0,
            checked: 0,
            differing: 0,
            output_pixels: 0,
            damaged_pixels: 0,
            drawn_pixels: 0,
            fenced: 0,
            fenced_by_commit: 0,
            times: Box::new([0; BUCKETS]),
            longest_us: 0,
        }
    }

    /// A frame drawn in `render_us` on an output of `output` pixels,
    /// repainting `damaged` of them by drawing `drawn`.
    pub fn record_drawn(&mut self, render_us: i64, output: u64, damaged: u64, drawn: u64) {
        self.drawn += 1;
        self.output_pixels = self.output_pixels.saturating_add(output);
        self.damaged_pixels = self.damaged_pixels.saturating_add(damaged);
        self.drawn_pixels = self.drawn_pixels.saturating_add(drawn);
        let slot = &mut self.times[bucket_of(render_us)];
        *slot = slot.saturating_add(1);
        self.longest_us = self.longest_us.max(render_us);
    }

    /// A frame that changed nothing, and so was not drawn.
    pub fn record_unchanged(&mut self) {
        self.unchanged += 1;
    }

    /// A drawn frame shown: `late` where it missed the vertical blank it
    /// was aimed at ([`is_late`]).
    pub fn record_presented(&mut self, late: bool) {
        self.presented += 1;
        self.late += u64::from(late);
    }

    /// A drawn frame shown with the time its buffer's fences said its
    /// drawing ended ([`crate::session::Drawing::Finished`]): `by_commit`
    /// where that was no later than its commit, so that the commit's time,
    /// not the drawing's, timed it -- every frame the processor drew, whose
    /// buffer carries the kernel's signalled stub fence, and a GPU's frame
    /// only where its buffer carries no fence of the GPU's work.
    pub fn record_fenced(&mut self, by_commit: bool) {
        self.fenced += 1;
        self.fenced_by_commit += u64::from(by_commit);
    }

    /// A drawn frame checked against it drawn whole ([`crate::compose`]):
    /// `differing` where the two differ.
    pub fn record_checked(&mut self, differing: bool) {
        self.checked += 1;
        self.differing += u64::from(differing);
    }

    /// The drawn frames checked against them drawn whole.
    #[must_use]
    pub const fn checked(&self) -> u64 {
        self.checked
    }

    /// The checked frames that differed from them drawn whole.
    #[must_use]
    pub const fn differing(&self) -> u64 {
        self.differing
    }

    /// The frames drawn.
    #[must_use]
    pub const fn drawn(&self) -> u64 {
        self.drawn
    }

    /// The frames that changed nothing.
    #[must_use]
    pub const fn unchanged(&self) -> u64 {
        self.unchanged
    }

    /// The drawn frames shown with the time their drawing ended.
    #[must_use]
    pub const fn fenced(&self) -> u64 {
        self.fenced
    }

    /// Of [`Statistics::fenced`], those whose drawing had ended by their
    /// commit.
    #[must_use]
    pub const fn fenced_by_commit(&self) -> u64 {
        self.fenced_by_commit
    }

    /// The drawn frames shown.
    #[must_use]
    pub const fn presented(&self) -> u64 {
        self.presented
    }

    /// The drawn frames shown after the blank they were aimed at
    /// ([`is_late`]).
    #[must_use]
    pub const fn late(&self) -> u64 {
        self.late
    }

    /// The pixels repainted, all frames together.
    #[must_use]
    pub const fn damaged_pixels(&self) -> u64 {
        self.damaged_pixels
    }

    /// The pixels drawn, each layer's counted, all frames together.
    #[must_use]
    pub const fn drawn_pixels(&self) -> u64 {
        self.drawn_pixels
    }

    /// The drawing time at least `per_mille` thousandths of the drawn
    /// frames took less than, in microseconds: the upper edge of the
    /// bucket that count reaches, above the times in it by at most 1/32 of
    /// them or a microsecond, whichever is more; or the longest frame where
    /// that bucket is the last, past 2^24 us. `None` before a frame was
    /// drawn.
    #[must_use]
    pub fn render_percentile_us(&self, per_mille: u64) -> Option<i64> {
        if self.drawn == 0 {
            return None;
        }
        let wanted = (self.drawn * per_mille.min(1000)).div_ceil(1000).max(1);
        // Every drawn frame is in a bucket, so the count reaches `wanted`.
        let bucket = self
            .times
            .iter()
            .scan(0_u64, |seen, count| {
                *seen += *count;
                Some(*seen)
            })
            .position(|seen| seen >= wanted)
            .unwrap_or(BUCKETS - 1);
        Some(edge_of(bucket).unwrap_or(self.longest_us))
    }

    /// The statistics as the journal's line.
    #[must_use]
    pub fn said(&self) -> String {
        let percentile = |per_mille| {
            self.render_percentile_us(per_mille).map_or_else(
                || String::from("none"),
                |us| {
                    // Rounded up to ten microseconds, so that what is said
                    // is never below the time.
                    let tens = u64::try_from(us).unwrap_or(0).div_ceil(10);
                    format!("{}.{:02} ms", tens / 100, tens % 100)
                },
            )
        };
        let output = self.output_pixels.max(1);
        format!(
            "frames: {} drawn, {} unchanged and not drawn, {} shown, {} late; \
             {} checked against them drawn whole, {} differing; \
             drawing p50 {}, p99 {}; damage {:.2} % of the output, {:.2} % drawn; \
             {} timed by their buffers' fences, {} of them drawn by their commit",
            self.drawn,
            self.unchanged,
            self.presented,
            self.late,
            self.checked,
            self.differing,
            percentile(500),
            percentile(990),
            ratio(self.damaged_pixels, output),
            ratio(self.drawn_pixels, output),
            self.fenced,
            self.fenced_by_commit,
        )
    }
}

impl Default for Statistics {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether a frame shown at `shown_us` missed the vertical blank at
/// `target_us` it was aimed at, on an output refreshing every
/// `interval_us`: shown half a refresh or more after it, so that a
/// presentation time a little off the blank still counts as on it.
#[must_use]
pub fn is_late(target_us: i64, shown_us: i64, interval_us: i64) -> bool {
    shown_us.saturating_sub(target_us) >= interval_us / 2
}

/// `part` of `whole`, in per cent.
#[expect(
    clippy::cast_precision_loss,
    reason = "a percentage said to two places; pixels counted past 2^52 lose nothing it shows"
)]
fn ratio(part: u64, whole: u64) -> f64 {
    part as f64 * 100.0 / whole as f64
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, proptest};

    use super::{BUCKETS, Statistics, bucket_of, edge_of, is_late};

    #[test]
    fn no_frame_has_no_percentile_and_says_so() {
        let statistics = Statistics::new();
        assert_eq!(statistics, Statistics::default());
        assert_eq!(statistics.render_percentile_us(500), None);
        assert_eq!(
            statistics.said(),
            "frames: 0 drawn, 0 unchanged and not drawn, 0 shown, 0 late; \
             0 checked against them drawn whole, 0 differing; \
             drawing p50 none, p99 none; damage 0.00 % of the output, 0.00 % drawn; \
             0 timed by their buffers' fences, 0 of them drawn by their commit"
        );
    }

    #[test]
    fn frames_are_counted_by_what_became_of_them() {
        let mut statistics = Statistics::new();
        statistics.record_drawn(120, 1000, 10, 25);
        statistics.record_drawn(4_999, 1000, 1000, 1000);
        statistics.record_unchanged();
        statistics.record_presented(false);
        statistics.record_presented(true);
        statistics.record_checked(false);
        statistics.record_checked(true);
        // Of two frames timed by their fences, one had been drawn by its
        // commit.
        statistics.record_fenced(true);
        statistics.record_fenced(false);
        assert_eq!(statistics.fenced(), 2);
        assert_eq!(statistics.fenced_by_commit(), 1);
        assert_eq!(statistics.checked(), 2);
        assert_eq!(statistics.differing(), 1);
        assert_eq!(statistics.drawn(), 2);
        assert_eq!(statistics.unchanged(), 1);
        assert_eq!(statistics.presented(), 2);
        assert_eq!(statistics.late(), 1);
        assert_eq!(statistics.damaged_pixels(), 1010);
        assert_eq!(statistics.drawn_pixels(), 1025);
        // 120 us is in the bucket of 120 and 121; 4999 us in the one of
        // 4992 to 5119.
        assert_eq!(statistics.render_percentile_us(500), Some(122));
        assert_eq!(statistics.render_percentile_us(990), Some(5_120));
        assert_eq!(
            statistics.said(),
            "frames: 2 drawn, 1 unchanged and not drawn, 2 shown, 1 late; \
             2 checked against them drawn whole, 1 differing; \
             drawing p50 0.13 ms, p99 5.12 ms; damage 50.50 % of the output, 51.25 % drawn; \
             2 timed by their buffers' fences, 1 of them drawn by their commit"
        );
    }

    #[test]
    fn the_damage_is_said_of_the_outputs_each_frame_was_drawn_on() {
        // A frame on a monitor of 3000 pixels, one on another of 1000.
        let mut statistics = Statistics::new();
        statistics.record_drawn(100, 3000, 1000, 2000);
        statistics.record_drawn(100, 1000, 1000, 1000);
        assert!(
            statistics
                .said()
                .contains("damage 50.00 % of the output, 75.00 % drawn;"),
            "{}",
            statistics.said()
        );
    }

    #[test]
    fn a_frame_past_the_histogram_counts_in_its_last_bucket() {
        let mut statistics = Statistics::new();
        statistics.record_drawn(-5, 1, 0, 0);
        statistics.record_drawn(100_000_000, 1, 0, 0);
        // A time below zero is counted as none.
        assert_eq!(statistics.render_percentile_us(0), Some(1));
        // Past the histogram, the longest frame itself.
        assert_eq!(statistics.render_percentile_us(1000), Some(100_000_000));
        assert_eq!(statistics.render_percentile_us(2000), Some(100_000_000));
    }

    #[test]
    fn frames_of_a_tenth_of_a_second_and_more_are_told_apart() {
        // A software renderer's frames: the median is the median, not the
        // longest frame.
        let mut statistics = Statistics::new();
        for render_us in [150_000, 200_000, 250_000, 300_000, 900_000] {
            statistics.record_drawn(render_us, 1, 0, 0);
        }
        assert_eq!(statistics.render_percentile_us(500), Some(253_952));
        assert_eq!(statistics.render_percentile_us(990), Some(901_120));
    }

    #[test]
    fn a_percentile_is_said_rounded_up_never_below_the_time() {
        // 64 and 65 us share the bucket whose edge is 66 us: said as
        // 0.07 ms, not 0.06 ms.
        let mut statistics = Statistics::new();
        statistics.record_drawn(65, 1, 0, 0);
        assert_eq!(statistics.render_percentile_us(500), Some(66));
        assert!(
            statistics
                .said()
                .contains("drawing p50 0.07 ms, p99 0.07 ms;"),
            "{}",
            statistics.said()
        );
    }

    #[test]
    fn the_buckets_reach_from_a_microsecond_to_their_last() {
        assert_eq!(bucket_of(0), 0);
        assert_eq!(bucket_of(63), 63);
        assert_eq!(bucket_of(64), 64);
        assert_eq!(bucket_of((1 << 24) - 1), BUCKETS - 2);
        assert_eq!(bucket_of(1 << 24), BUCKETS - 1);
        assert_eq!(bucket_of(i64::MAX), BUCKETS - 1);
        assert_eq!(edge_of(0), Some(1));
        assert_eq!(edge_of(63), Some(64));
        assert_eq!(edge_of(64), Some(66));
        assert_eq!(edge_of(BUCKETS - 2), Some(1 << 24));
        assert_eq!(edge_of(BUCKETS - 1), None);
    }

    #[test]
    fn a_frame_is_late_from_half_a_refresh_after_its_blank() {
        let interval = 16_667;
        assert!(!is_late(1_000_000, 990_000, interval), "before its blank");
        assert!(!is_late(1_000_000, 1_000_000, interval), "at its blank");
        assert!(!is_late(1_000_000, 1_008_332, interval), "a little off it");
        assert!(is_late(1_000_000, 1_008_333, interval), "half a refresh on");
        assert!(is_late(1_000_000, 1_016_667, interval), "the next blank");
        assert!(!is_late(i64::MAX, i64::MIN, interval), "no overflow");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_time_s_bucket_holds_it_within_a_thirty_second_of_itself(render_us in 0_i64..(1 << 24)) {
            let bucket = bucket_of(render_us);
            let edge = edge_of(bucket).unwrap_or(i64::MAX);
            prop_assert!(edge > render_us, "{} us below its edge {}", render_us, edge);
            prop_assert!(edge <= render_us + (render_us / 32).max(1), "{} us, edge {}", render_us, edge);
            let below = bucket.checked_sub(1).and_then(edge_of).unwrap_or(0);
            prop_assert!(below <= render_us, "{} us past the bucket below's edge {}", render_us, below);
        }
    }
}
