// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Adopted from ntp-proto 1.9.0's `src/algorithm/mod.rs` and `src/clock.rs`,
//! which it follows no longer: Statime replaced that algorithm by
//! statime-algo's (decision 0153 item 12); what atomos changed from it is in
//! the crate's `ATTRIBUTION.md`.
//!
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

use self::kalman::ControllerMessage;
use crate::configuration::SourceId;
use crate::packet::LeapIndicator;
use crate::system::TimeSnapshot;
use crate::time::{SignedDuration, Timestamp};

/// What a source's filter knows of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ObservableSourceTimedata {
    /// Its offset.
    pub offset: SignedDuration,
    /// The offset's uncertainty.
    pub uncertainty: SignedDuration,
    /// The round trip.
    pub delay: SignedDuration,
    /// The server's round trip to its reference.
    pub remote_delay: SignedDuration,
    /// The server's own uncertainty.
    pub remote_uncertainty: SignedDuration,
    /// When it was last measured.
    pub last_update: Timestamp,
}

/// What the caller is to do to the clock, in this order (decision 0207):
/// the process with the network hands each to the steerer, which alone may
/// set the clock and holds each to its bounds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ClockAction {
    /// Step the clock by this much.
    Step(SignedDuration),
    /// Run the clock at this frequency offset, in seconds per second.
    Frequency(f64),
    /// The clock's error estimates, `adjtimex(2)`'s `esterror` and
    /// `maxerror`'s ground: it is synchronised to within them.
    ErrorEstimates {
        /// The uncertainty of its time.
        dispersion: SignedDuration,
        /// The round trip to the reference it follows.
        delay: SignedDuration,
        /// How far off the clock still is, by the estimate: what a slew has
        /// yet to take away, or what a step left. Never below nought.
        offset: SignedDuration,
    },
    /// The leap second announced.
    Leap(LeapIndicator),
}

/// What the controller made of a snapshot or a timer.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct StateUpdate {
    /// Its word to every source's filter.
    pub(crate) source_message: Option<ControllerMessage>,
    /// What the clock is known to be now.
    pub(crate) time_snapshot: Option<TimeSnapshot>,
    /// The sources the time follows, the most certain first.
    pub(crate) used_sources: Option<Vec<SourceId>>,
    /// When to call it again without a measurement: a slew's end.
    pub(crate) next_update: Option<Duration>,
    /// What to do to the clock.
    pub(crate) clock: Vec<ClockAction>,
}
