// SPDX-License-Identifier: Apache-2.0

//! The size estimator measurement 0211 designed, as arithmetic: where its
//! sample windows lie, what they extrapolate to, and how far that lands
//! from the truth -- the figures the converting model's estimator (row
//! M22.215) takes its error bands from, measured here with GStreamer's
//! own elements on the machine under test (row M22.224).
//!
//! A clip of `D` seconds is cut into `k` equal strata, and one window of
//! `s` seconds sits at the middle of each. Each window is encoded from
//! [`WARM_UP`] seconds before it, so that its rate control is warm and its
//! first frame no forced keyframe, and only the packets presented inside
//! the window count (0211, part 2). The plain estimate is the windows' mean
//! rate over the clip; the ratio estimate scales the windows' bytes by the
//! source's own -- known for the whole clip from demuxing alone -- which
//! halves the error where windows are few (0211, part 3).

/// How long each window is encoded before it counts, in nanoseconds: two
/// seconds (measurement 0211's warm-up).
pub const WARM_UP: u64 = 2_000_000_000;

/// How long a window is, in nanoseconds: two seconds.
pub const WINDOW: u64 = 2_000_000_000;

/// The quick first figure's windows: four, by the ratio estimator.
pub const QUICK: u32 = 4;

/// The range's windows: twelve, by the plain mean.
pub const FULL: u32 = 12;

/// One window: where its encode starts, where it starts to count, and
/// where it ends, in nanoseconds of the clip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// Where the encode starts: [`WARM_UP`] before the window, or the
    /// clip's start.
    pub from: u64,
    /// Where the window starts.
    pub start: u64,
    /// Where it ends.
    pub end: u64,
}

/// The `k` windows of [`WINDOW`] over a clip `duration` nanoseconds long,
/// one at the middle of each of `k` equal strata; none where the clip is
/// shorter than `k` windows.
#[must_use]
pub fn windows(duration: u64, k: u32) -> Vec<Window> {
    let strata = u64::from(k);
    if k == 0 || duration < strata * WINDOW {
        return Vec::new();
    }
    (0..strata)
        .map(|i| {
            // The stratum's middle, less half a window.
            let middle = (2 * i + 1) * duration / (2 * strata);
            let start = middle.saturating_sub(WINDOW / 2);
            Window {
                from: start.saturating_sub(WARM_UP),
                start,
                end: start + WINDOW,
            }
        })
        .collect()
}

/// The plain estimate of the clip's bytes from its windows' bytes: their
/// mean rate over the whole duration.
#[must_use]
pub fn mean(window_bytes: &[u64], duration: u64) -> Option<u64> {
    let counted = u128::try_from(window_bytes.len()).ok()? * u128::from(WINDOW);
    (counted > 0).then(|| {
        let bytes: u128 = window_bytes.iter().map(|&b| u128::from(b)).sum();
        u64::try_from(bytes * u128::from(duration) / counted).unwrap_or(u64::MAX)
    })
}

/// The ratio estimate: the windows' bytes scaled by the source's bytes in
/// the whole clip against the source's bytes in the windows.
#[must_use]
pub fn ratio(window_bytes: &[u64], source_in_windows: u64, source_total: u64) -> Option<u64> {
    (source_in_windows > 0).then(|| {
        let bytes: u128 = window_bytes.iter().map(|&b| u128::from(b)).sum();
        u64::try_from(bytes * u128::from(source_total) / u128::from(source_in_windows))
            .unwrap_or(u64::MAX)
    })
}

/// An estimate's signed error against the truth, in thousandths:
/// `estimate / truth - 1`.
#[must_use]
pub fn error(estimate: u64, truth: u64) -> Option<i64> {
    (truth > 0).then(|| {
        let scaled = i128::from(estimate) * 1000 / i128::from(truth) - 1000;
        i64::try_from(scaled).unwrap_or(i64::MAX)
    })
}

/// How a set of signed errors spreads, in thousandths: the median, the
/// 90th percentile and the largest of their magnitudes, and their mean
/// (the bias).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spread {
    /// The median magnitude.
    pub median: i64,
    /// The 90th percentile of the magnitudes, by nearest rank.
    pub p90: i64,
    /// The largest magnitude.
    pub max: i64,
    /// The mean of the signed errors.
    pub bias: i64,
}

/// The spread of `errors`; none of none.
#[must_use]
pub fn spread(errors: &[i64]) -> Option<Spread> {
    let mut magnitudes: Vec<i64> = errors.iter().map(|error| error.saturating_abs()).collect();
    magnitudes.sort_unstable();
    let count = i64::try_from(errors.len()).ok()?;
    Some(Spread {
        median: median(&magnitudes)?,
        p90: rank(&magnitudes, 900)?,
        max: *magnitudes.last()?,
        bias: errors.iter().sum::<i64>() / count,
    })
}

/// The median of `values`, the lower of the middle two for an even count;
/// none of none.
#[must_use]
pub fn median(values: &[i64]) -> Option<i64> {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted.get(sorted.len().checked_sub(1)? / 2).copied()
}

/// The `per_mille` quantile of sorted `values` by nearest rank.
fn rank(sorted: &[i64], per_mille: usize) -> Option<i64> {
    let index = (sorted.len() * per_mille).div_ceil(1000).checked_sub(1)?;
    sorted.get(index).copied()
}

/// A measure `y` of two encodes at `bytes_a` and `bytes_b` read at
/// `bytes`, linear in the logarithm of the size -- the rate-distortion
/// model the Bjontegaard delta interpolates in -- extrapolated where
/// `bytes` lies outside them; none where the two sizes are equal.
#[must_use]
pub fn at_size(bytes: u64, (bytes_a, y_a): (u64, f64), (bytes_b, y_b): (u64, f64)) -> Option<f64> {
    if bytes_a == bytes_b || bytes_a == 0 || bytes_b == 0 || bytes == 0 {
        return None;
    }
    #[expect(
        clippy::cast_precision_loss,
        reason = "a file's size is far below 2^52 bytes"
    )]
    let log = |b: u64| (b as f64).ln();
    let (x, x_a, x_b) = (log(bytes), log(bytes_a), log(bytes_b));
    Some(y_a + (y_b - y_a) * (x - x_a) / (x_b - x_a))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        FULL, QUICK, WARM_UP, Window, at_size, error, mean, median, ratio, spread, windows,
    };

    const SECOND: u64 = 1_000_000_000;

    /// Measurement 0211's placement: twelve windows over 180 s, the first
    /// at 6.5 s (the middle of 0 to 15 s, less a second), warmed from
    /// 4.5 s; four windows, the first at 21.5 s.
    #[test]
    fn windows_sit_at_the_middles_of_equal_strata_warmed_before() {
        let twelve = windows(180 * SECOND, FULL);
        assert_eq!(twelve.len(), 12);
        assert_eq!(
            twelve[0],
            Window {
                from: 4_500_000_000,
                start: 6_500_000_000,
                end: 8_500_000_000
            }
        );
        assert_eq!(twelve[11].start, 171_500_000_000);
        let four = windows(180 * SECOND, QUICK);
        assert_eq!(four[0].start, 21_500_000_000);
        assert_eq!(four[3].end, 158_500_000_000);
    }

    /// A window near the clip's start is warmed from the start alone; a
    /// clip too short for its windows has none (boundaries).
    #[test]
    fn the_clip_s_bounds_hold_the_windows() {
        let short = windows(8 * SECOND, QUICK);
        assert_eq!(short[0].from, 0, "{short:?}");
        assert_eq!(short[0].start, 0);
        assert_eq!(windows(8 * SECOND - 1, QUICK), Vec::new());
        assert_eq!(windows(180 * SECOND, 0), Vec::new());
        assert!(short.iter().all(|w| w.start - w.from <= WARM_UP));
    }

    #[test]
    fn the_mean_extrapolates_the_windows_rate_and_the_ratio_the_source_s_share() {
        // Twelve windows of 2 s of 500 kB each: 250 kB/s over 180 s.
        assert_eq!(mean(&[500_000; 12], 180 * SECOND), Some(45_000_000));
        assert_eq!(mean(&[], 180 * SECOND), None);
        // The windows held a tenth of the source's bytes.
        assert_eq!(ratio(&[1_000, 2_000], 30_000, 300_000), Some(30_000));
        assert_eq!(ratio(&[1_000], 0, 300_000), None);
    }

    #[test]
    fn errors_are_thousandths_of_the_truth_and_spread_by_their_magnitudes() {
        assert_eq!(error(1_100, 1_000), Some(100));
        assert_eq!(error(900, 1_000), Some(-100));
        assert_eq!(error(5, 0), None);
        let spread = spread(&[-100, 20, 50, -10, 300]).expect("five");
        assert_eq!(
            (spread.median, spread.p90, spread.max, spread.bias),
            (50, 300, 300, 52)
        );
        assert_eq!(super::spread(&[]), None);
        assert_eq!(median(&[4, 1, 3, 2]), Some(2));
        assert_eq!(median(&[]), None);
    }

    #[test]
    fn a_measure_at_equal_size_is_read_on_the_logarithm_of_the_size() {
        // 40 dB at 1 MB and 46 dB at 4 MB: 43 dB at 2 MB, the middle of
        // the logarithms.
        let at = at_size(2_000_000, (1_000_000, 40.0), (4_000_000, 46.0)).expect("two sizes");
        assert!((at - 43.0).abs() < 1e-9, "{at}");
        assert_eq!(at_size(2, (1, 40.0), (1, 46.0)), None);
        assert_eq!(at_size(0, (1, 40.0), (2, 46.0)), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Windows of a mean that equal each other estimate the clip's
        /// bytes at their rate, whatever their count (the estimator is
        /// exact on a constant rate).
        #[test]
        fn a_constant_rate_is_estimated_exactly(k in 1_u32..24, per_window in 1_u64..10_000_000) {
            let duration = u64::from(k) * 30 * SECOND;
            let bytes = vec![per_window; usize::try_from(k).expect("small")];
            prop_assert_eq!(mean(&bytes, duration), Some(per_window * 15 * u64::from(k)));
            prop_assert!(windows(duration, k).iter().all(|w| w.end <= duration && w.from <= w.start));
        }

        /// The median and the 90th percentile lie between the least and the
        /// largest magnitude (order statistics).
        #[test]
        fn the_spread_is_ordered(errors in proptest::collection::vec(-2_000_i64..2_000, 1..40)) {
            let s = spread(&errors).expect("some");
            let least = errors.iter().map(|error| error.abs()).min().expect("some");
            prop_assert!(least <= s.median && s.median <= s.p90 && s.p90 <= s.max);
        }
    }
}
