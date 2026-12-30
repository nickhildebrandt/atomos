// SPDX-License-Identifier: Apache-2.0
//
// Follows ntp-proto 1.9.0's src/algorithm/mod.rs and src/clock.rs by the
// ntpd-rs contributors (Trifecta Tech Foundation, Tweede Golf), under
// Apache-2.0 OR MIT (ATTRIBUTION.md).

//! How the clock is kept: the Kalman filter of each source, the selection
//! of the sources that agree, and the control of the clock from them
//! ([`kalman`]); what a source's filter knows, for the status record; and
//! what the control tells the caller to do.
//!
//! Upstream reaches its controller through traits a daemon of separate
//! tasks plugs together; atomos has one controller and one process that
//! drives it, so the types are the controller's own and the traits are
//! gone.

pub mod kalman;

use std::time::Duration;

use self::kalman::KalmanControllerMessage;
use crate::configuration::SourceId;
use crate::packet::NtpLeapIndicator;
use crate::system::TimeSnapshot;
use crate::time::{NtpDuration, NtpTimestamp};

/// What a source's filter knows of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ObservableSourceTimedata {
    /// Its offset.
    pub offset: NtpDuration,
    /// The offset's uncertainty.
    pub uncertainty: NtpDuration,
    /// The round trip.
    pub delay: NtpDuration,
    /// The server's round trip to its reference.
    pub remote_delay: NtpDuration,
    /// The server's own uncertainty.
    pub remote_uncertainty: NtpDuration,
    /// When it was last measured.
    pub last_update: NtpTimestamp,
}

/// What the caller is to do to the clock, in this order (decision 0207):
/// the process with the network hands each to the steerer, which alone may
/// set the clock and holds each to its bounds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ClockAction {
    /// Step the clock by this much.
    Step(NtpDuration),
    /// Run the clock at this frequency offset, in seconds per second.
    Frequency(f64),
    /// The clock's error estimates, `adjtimex(2)`'s `esterror` and
    /// `maxerror`'s ground: it is synchronised to within them.
    ErrorEstimates {
        /// The uncertainty of its time.
        dispersion: NtpDuration,
        /// The round trip to the reference it follows.
        delay: NtpDuration,
        /// How far off the clock still is, by the estimate: what a slew has
        /// yet to take away, or what a step left. Never below nought.
        offset: NtpDuration,
    },
    /// The leap second announced.
    Leap(NtpLeapIndicator),
}

/// What the controller made of a snapshot or a timer.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct StateUpdate {
    /// Its word to every source's filter.
    pub source_message: Option<KalmanControllerMessage>,
    /// What the clock is known to be now.
    pub time_snapshot: Option<TimeSnapshot>,
    /// The sources the time follows, the most certain first.
    pub used_sources: Option<Vec<SourceId>>,
    /// The sources left out of a selection that set nothing before the
    /// clock's first step for their distance from the time -- a
    /// correctness interval's half over the largest uncertainty a source
    /// may have (decision 0207, amended 2026-12-30) -- each with its
    /// server's root distance; none left out where the selection agreed
    /// or the clock is set. Told with every selection.
    pub distant_sources: Option<Vec<(SourceId, NtpDuration)>>,
    /// When to call it again without a measurement: a slew's end.
    pub next_update: Option<Duration>,
    /// What to do to the clock.
    pub clock: Vec<ClockAction>,
}
