// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Adopted from ntp-proto 1.9.0's `src/algorithm/kalman/config.rs`, which it
//! follows no longer: Statime replaced that algorithm by statime-algo's
//! (decision 0153 item 12); what atomos changed from it is in the crate's
//! `ATTRIBUTION.md`.
//!
//! The constants the Kalman filter, the selection and the clock's control
//! are tuned by: upstream's, but for the step threshold, which atomos has
//! none of -- a clock not set since the boot is stepped by any offset past
//! its uncertainty, once, and a set one never (decision 0207) -- and the
//! share of an offset a slew leaves, half a deviation (decision 0153, item
//! 15).

use crate::time::SignedDuration;

/// The filter's, the selection's and the control's constants.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AlgorithmConfiguration {
    /// Below this probability a measurement counts towards a smaller
    /// wander estimate.
    pub precision_low_probability: f64,
    /// Above this one it counts towards a larger.
    pub precision_high_probability: f64,
    /// How many measurements in a row change the wander estimate.
    pub precision_hysteresis: i32,
    /// The least weight a measurement needs to count towards a smaller
    /// wander estimate.
    pub precision_minimum_weight: f64,
    /// Below this weight a measurement counts towards a longer poll
    /// interval.
    pub poll_interval_low_weight: f64,
    /// Above this one towards a shorter.
    pub poll_interval_high_weight: f64,
    /// How many measurements in a row change the poll interval.
    pub poll_interval_hysteresis: i32,
    /// Below this probability a measurement drops the poll interval to
    /// its shortest at once.
    pub poll_interval_step_threshold: f64,
    /// How many standard deviations above the mean a round trip is an
    /// outlier, and the measurement passed over.
    pub delay_outlier_threshold: f64,
    /// The wander a new source's filter starts with.
    pub initial_wander: f64,
    /// The frequency uncertainty a new source's filter starts with.
    pub initial_frequency_uncertainty: f64,
    /// A source less certain than this, in seconds, takes no part in the
    /// selection.
    pub maximum_source_uncertainty: f64,
    /// How many standard deviations a source's interval spans.
    pub range_statistical_weight: f64,
    /// How much of its round trip a source's interval spans besides.
    pub range_delay_weight: f64,
    /// How many standard deviations around its offset an operator vouches
    /// for a time others give, its own centre outside the span they agree
    /// in; none, RFC 5905's select alone (decision 0207, amended
    /// 2026-12-31).
    pub vouching_statistical_weight: f64,
    /// An offset more than this many standard deviations away is steered.
    pub steer_offset_threshold: f64,
    /// How many standard deviations of an offset are left unsteered.
    pub steer_offset_leftover: f64,
    /// A frequency more than this many standard deviations away is
    /// steered.
    pub steer_frequency_threshold: f64,
    /// How many standard deviations of a frequency are left unsteered.
    pub steer_frequency_leftover: f64,
    /// The fastest a slew runs, in seconds per second.
    pub slew_maximum_frequency_offset: f64,
    /// The shortest a slew lasts, in seconds.
    pub slew_minimum_duration: f64,
    /// The largest frequency the clock is steered to, in seconds per
    /// second: under the kernel's 500 ppm.
    pub maximum_frequency_steer: f64,
    /// Whether the servers' own dispersion is left out of their weight.
    pub ignore_server_dispersion: bool,
    /// A gap between the realtime and the monotonic clock's progress
    /// larger than this means something else moved the clock, and the
    /// source's filter starts again.
    pub meddling_threshold: SignedDuration,
}

impl Default for AlgorithmConfiguration {
    /// Upstream's, but with no step threshold, where upstream's is 10 ms:
    /// a clock not set since the boot is stepped by any offset past its
    /// uncertainty, and a set one never (decision 0207); and a slew leaves
    /// half a deviation of the offset, where upstream's leaves one: with
    /// each measurement weighed by its round trip's excess over the path's
    /// floor, the offset estimate no longer carries the held-up answers'
    /// lean, and the deviation left is the clock's error for as long as
    /// the estimate stands (decision 0153, item 15; measurement 0414).
    fn default() -> Self {
        Self {
            precision_low_probability: 1. / 3.,
            precision_high_probability: 2. / 3.,
            precision_hysteresis: 16,
            precision_minimum_weight: 0.1,
            poll_interval_low_weight: 0.4,
            poll_interval_high_weight: 0.6,
            poll_interval_hysteresis: 16,
            poll_interval_step_threshold: 1e-6,
            delay_outlier_threshold: 5.,
            initial_wander: 1e-8,
            initial_frequency_uncertainty: 100e-6,
            maximum_source_uncertainty: 0.250,
            range_statistical_weight: 2.,
            range_delay_weight: 0.25,
            vouching_statistical_weight: 1.,
            steer_offset_threshold: 2.0,
            steer_offset_leftover: 0.5,
            steer_frequency_threshold: 0.0,
            steer_frequency_leftover: 0.0,
            slew_maximum_frequency_offset: 200e-6,
            slew_minimum_duration: 8.0,
            maximum_frequency_steer: 495e-6,
            ignore_server_dispersion: false,
            meddling_threshold: SignedDuration::from_exponent(2) + SignedDuration::from_exponent(0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AlgorithmConfiguration;

    /// Verifies: REQ-TIME-181, REQ-TIME-221. Technique: boundary. Oracle: specification.
    #[test]
    fn the_defaults_steer_under_the_kernel_s_bound() {
        let configuration = AlgorithmConfiguration::default();
        assert!(configuration.maximum_frequency_steer < 500e-6);
        assert!((configuration.meddling_threshold.to_seconds() - 5.0).abs() < 1e-9);
    }
}
