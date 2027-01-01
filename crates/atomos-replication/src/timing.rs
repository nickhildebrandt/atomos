// SPDX-License-Identifier: Apache-2.0

//! The times a volume's Lease is held by, and why they are safe.
//!
//! The holder renews the Lease every [`Timing::renewal`], each renewal a
//! compare-and-swap on the record it last saw. From the moment `s` it *sent*
//! a renewal that succeeded, by its own boot clock, it believes it holds the
//! volume until
//!
//! ```text
//! s + L·(1 − d) − m_stop
//! ```
//!
//! -- [`Timing::belief_end`] -- where `L` is the Lease's duration, `d` the
//! drift a clock's rate may have against real time, and `m_stop` the time
//! its workload may take to stop. When the belief ends without a newer
//! renewal it fences itself, and is stopped by `s + L·(1 − d)` on its own
//! clock: at most `L` of real time after it sent the renewal, however slow
//! its clock runs within the drift.
//!
//! A successor takes over only after it has itself seen the record
//! unchanged for
//!
//! ```text
//! L·(1 + d) + m_take
//! ```
//!
//! -- [`Timing::takeover_wait`] -- on its own boot clock: at least
//! `L + m_take/(1 + d)` of real time after it first saw the record, and so
//! after the holder sent the renewal that wrote it, however fast its clock
//! runs. Between the holder's stop and the successor's start there is
//! therefore always `m_take/(1 + d)` of real time, more where the clocks
//! keep better time than the bound: two holders never overlap, provided
//! the clocks keep the drift and a stop keeps its margin. The first is the
//! hardware's (a quartz drifts 10⁻⁵ to 10⁻⁴; the standard allows 10⁻³); the
//! second the node agent makes true, by resetting a machine whose workload
//! is not confirmed stopped.
//!
//! **The watchdog, and the fence before it.** A hung agent renews nothing
//! and fences nothing. Its unit's `WatchdogSec=` is [`Timing::watchdog`],
//! and systemd kills it, and with it the workload, when it has not been
//! pinged for that long. A holder therefore holds, and pings, only while
//! its belief lasts the watchdog's time more ([`Timing::holds`]): a hang is
//! caught by the watchdog no later than the belief ends. And it fences
//! itself the moment it may hold no more -- a watchdog's time before the
//! belief ends, not at its end -- so that its workload is stopped, and it
//! pings again, before the watchdog's deadline: a healthy agent is never
//! killed, and it quiesces its volume (a final snapshot of whatever was
//! written) itself. For that the stop may take at most half the watchdog's
//! time, the other half the agent's own lateness: the node agent ticks the
//! decision at least twice a watchdog's interval, and on a timer at the
//! moment it may hold no more. (The review's "`w < m_stop`" asked for a
//! watchdog shorter than a second against its own standard of three; this
//! reasoning asks `2 m_stop <= w` instead.)
//!
//! [`Timing::new`], the one way a caller makes a timing, refuses timings
//! this reasoning does not hold for; the one timing the module makes
//! itself, the standard, is held to the same check by its test.
//! [`Timing::STANDARD`] is the review's but for the watchdog: a Lease of
//! 15 s renewed every 5 s, margins of a second, a watchdog of 2 s and a
//! drift of 10⁻³, which tolerates a renewal outage of almost 7 s -- above
//! the 1.6 s an election of a site's etcd was measured to take at most,
//! plus two request timeouts.

use std::time::Duration;

use crate::clock::Moment;

/// How far a clock's rate may be from real time, in parts per million: the
/// `d` of the module's reasoning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Drift(u32);

/// A million: parts per million make a whole.
const MILLION: u32 = 1_000_000;

impl Drift {
    /// The standard drift, 10⁻³: ten times what a quartz drifts, and the
    /// bound the cluster-secrets research set for the site's standing.
    pub const STANDARD: Drift = Drift(1_000);

    /// A drift of `parts_per_million`; `None` from a million on, where a
    /// clock might stand still.
    #[must_use]
    pub const fn parts_per_million(parts_per_million: u32) -> Option<Drift> {
        if parts_per_million >= MILLION {
            None
        } else {
            Some(Drift(parts_per_million))
        }
    }

    /// The drift, in parts per million.
    #[must_use]
    pub const fn parts(self) -> u32 {
        self.0
    }

    /// `span · (1 − d)`, rounded down: the least a span of real time can
    /// read on a slow clock.
    #[must_use]
    pub fn slowed(self, span: Duration) -> Duration {
        scaled(span, MILLION - self.0, false)
    }

    /// `span · (1 + d)`, rounded up: the most a span of real time can read
    /// on a fast clock.
    #[must_use]
    pub fn hastened(self, span: Duration) -> Duration {
        scaled(span, MILLION + self.0, true)
    }

    /// `span / (1 − d)`, rounded up: the most real time a span read on a
    /// slow clock can be.
    #[must_use]
    pub fn stretched(self, span: Duration) -> Duration {
        let product = span.as_nanos() * u128::from(MILLION);
        let whole = product.div_ceil(u128::from(MILLION - self.0));
        u64::try_from(whole).map_or(Duration::MAX, Duration::from_nanos)
    }
}

/// `span · millionths / 1 000 000`, to the nanosecond, rounded as asked;
/// the clock's end where it would count further.
fn scaled(span: Duration, millionths: u32, up: bool) -> Duration {
    let product = span.as_nanos() * u128::from(millionths);
    let whole = product / u128::from(MILLION);
    let rounded = if up && !product.is_multiple_of(u128::from(MILLION)) {
        whole + 1
    } else {
        whole
    };
    u64::try_from(rounded).map_or(Duration::MAX, Duration::from_nanos)
}

/// The times a Lease is held by: a timing the module's reasoning holds for,
/// and no other -- [`Timing::new`] is the one way a caller makes one, and
/// it refuses what is unsound; [`Timing::STANDARD`], the one the module
/// makes itself, is held to the same check by its test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timing {
    duration: Duration,
    renewal: Duration,
    holder_margin: Duration,
    successor_margin: Duration,
    watchdog: Duration,
    drift: Drift,
}

/// The spans a [`Timing`] is made of, before they are checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Spans {
    /// `L`: the Lease's duration, its `leaseDurationSeconds`.
    pub duration: Duration,
    /// `r`: how often the holder renews.
    pub renewal: Duration,
    /// `m_stop`: the most a workload's stop may take, its cgroup killed and
    /// the kill confirmed -- or the machine reset where it is not.
    pub holder_margin: Duration,
    /// `m_take`: what a successor waits beyond the Lease's duration.
    pub successor_margin: Duration,
    /// `w`: the agent's unit's `WatchdogSec=`.
    pub watchdog: Duration,
    /// `d`: how far a clock's rate may be from real time.
    pub drift: Drift,
}

atomos_error::error! {
    /// Why a timing is not one a Lease can safely be held by.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unsound {
        /// Nothing renews, stops, waits or watches in no time: a span is
        /// nought.
        #[error("the {what} of a Lease's timing is nought")]
        Nought {
            /// Which span.
            what: &'static str,
        },
        /// The belief a renewal buys ends before the next renewal is due, so a
        /// holder would fence itself between two renewals that both succeed.
        #[error(
            "a renewal buys a belief of {belief:?}, no longer than the {renewal:?} until the next one"
        )]
        BeliefTooShort {
            /// What a renewal buys: `L·(1 − d) − m_stop`, nought where the
            /// margin exceeds it.
            belief: Duration,
            /// The renewal's period.
            renewal: Duration,
        },
        /// The holder may hold no more a renewal's period or longer before the
        /// belief ends, so it would fence itself between two renewals that both
        /// succeed.
        #[error(
            "the watchdog's {watchdog:?} is not shorter than the {outage:?} between a renewal and the belief's end"
        )]
        WatchdogTooLong {
            /// The watchdog.
            watchdog: Duration,
            /// The belief less the renewal's period.
            outage: Duration,
        },
        /// A stop may take more than half the watchdog's time, so the watchdog
        /// could kill a healthy agent fencing itself.
        #[error("the {stop:?} a stop may take is more than half the watchdog's {watchdog:?}")]
        StopTooLong {
            /// The holder's margin, the most a stop may take.
            stop: Duration,
            /// The watchdog.
            watchdog: Duration,
        },
    }
}

impl Timing {
    /// The review's timing (§2.4.2): a Lease of 15 s, renewed every 5 s,
    /// a second for a stop and a second more for a successor, and a drift of
    /// 10⁻³; with a watchdog of 2 s, twice the stop, where the review had
    /// 3 s. Sound, as [`Timing::new`] would find it: its test holds it so.
    pub const STANDARD: Timing = Timing {
        duration: Duration::from_secs(15),
        renewal: Duration::from_secs(5),
        holder_margin: Duration::from_secs(1),
        successor_margin: Duration::from_secs(1),
        watchdog: Duration::from_secs(2),
        drift: Drift::STANDARD,
    };

    /// What a renewal that succeeded buys, from the moment it was sent:
    /// `L·(1 − d) − m_stop`; nought where the margin exceeds it.
    #[must_use]
    pub fn belief(&self) -> Duration {
        self.drift
            .slowed(self.duration)
            .saturating_sub(self.holder_margin)
    }

    /// Until when a holder believes it holds, from the moment `sent` it
    /// sent a renewal that succeeded.
    #[must_use]
    pub fn belief_end(&self, sent: Moment) -> Moment {
        sent.later_by(self.belief())
    }

    /// How long a successor must itself have seen a record unchanged
    /// before it may take over: `L·(1 + d) + m_take`.
    #[must_use]
    pub fn takeover_wait(&self) -> Duration {
        self.drift
            .hastened(self.duration)
            .saturating_add(self.successor_margin)
    }

    /// How long an answer to a takeover's question binds the machine that
    /// gave it, on its own clock: `w / (1 − d) · (1 + d)`. The successor
    /// weighs answers heard within `w` of its question by its clock, and
    /// promotes on its compare-and-swap only where that answer, too, is
    /// heard within `w` -- at most `w / (1 − d)` of real time after the
    /// question, and so after every answer to it; this span lasts that
    /// long in real time however fast the answering machine's clock runs.
    #[must_use]
    pub fn promise(&self) -> Duration {
        self.drift.hastened(self.drift.stretched(self.watchdog))
    }

    /// How long renewals may fail in a row, after one succeeded, before
    /// the holder fences itself: the belief less the renewal's period and
    /// the watchdog's.
    #[must_use]
    pub fn tolerated_outage(&self) -> Duration {
        self.belief()
            .saturating_sub(self.renewal)
            .saturating_sub(self.watchdog)
    }

    /// Whether a holder whose belief ends at `belief_end` still holds, and
    /// pings its watchdog, at `now`: only while the belief lasts the
    /// watchdog's time more, so that a hang is caught by the watchdog
    /// before the belief ends, and a healthy holder fences itself before
    /// the watchdog's deadline.
    #[must_use]
    pub fn holds(&self, belief_end: Moment, now: Moment) -> bool {
        belief_end.since(now) >= self.watchdog
    }

    /// The timing of `spans`, held to the module's reasoning: the one way a
    /// caller makes a [`Timing`].
    ///
    /// # Errors
    ///
    /// [`Unsound`] where a span is nought, a renewal buys no more than the
    /// time to the next, the holder would fence itself between renewals, or
    /// the watchdog could kill a healthy agent fencing itself.
    pub fn new(spans: Spans) -> Result<Timing, Unsound> {
        let timing = Timing {
            duration: spans.duration,
            renewal: spans.renewal,
            holder_margin: spans.holder_margin,
            successor_margin: spans.successor_margin,
            watchdog: spans.watchdog,
            drift: spans.drift,
        };
        timing.check()?;
        Ok(timing)
    }

    /// `L`: the Lease's duration, its `leaseDurationSeconds`.
    #[must_use]
    pub fn duration(&self) -> Duration {
        self.duration
    }

    /// `r`: how often the holder renews.
    #[must_use]
    pub fn renewal(&self) -> Duration {
        self.renewal
    }

    /// `m_stop`: the most a workload's stop may take.
    #[must_use]
    pub fn holder_margin(&self) -> Duration {
        self.holder_margin
    }

    /// `m_take`: what a successor waits beyond the Lease's duration.
    #[must_use]
    pub fn successor_margin(&self) -> Duration {
        self.successor_margin
    }

    /// `w`: the agent's unit's `WatchdogSec=`.
    #[must_use]
    pub fn watchdog(&self) -> Duration {
        self.watchdog
    }

    /// `d`: how far a clock's rate may be from real time.
    #[must_use]
    pub fn drift(&self) -> Drift {
        self.drift
    }

    /// Holds the timing to the module's reasoning, for [`Timing::new`].
    fn check(&self) -> Result<(), Unsound> {
        for (what, span) in [
            ("duration", self.duration),
            ("renewal", self.renewal),
            ("holder's margin", self.holder_margin),
            ("successor's margin", self.successor_margin),
            ("watchdog", self.watchdog),
        ] {
            if span.is_zero() {
                return Err(Unsound::Nought { what });
            }
        }
        if self.belief() <= self.renewal {
            return Err(Unsound::BeliefTooShort {
                belief: self.belief(),
                renewal: self.renewal,
            });
        }
        let outage = self.belief().saturating_sub(self.renewal);
        if self.watchdog >= outage {
            return Err(Unsound::WatchdogTooLong {
                watchdog: self.watchdog,
                outage,
            });
        }
        if self.holder_margin.saturating_mul(2) > self.watchdog {
            return Err(Unsound::StopTooLong {
                stop: self.holder_margin,
                watchdog: self.watchdog,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::{prop_assert, proptest};

    use super::{Drift, Spans, Timing, Unsound};
    use crate::clock::Moment;

    /// The standard's spans, as [`Timing::STANDARD`] holds them.
    const STANDARD: Spans = Spans {
        duration: Duration::from_secs(15),
        renewal: Duration::from_secs(5),
        holder_margin: Duration::from_secs(1),
        successor_margin: Duration::from_secs(1),
        watchdog: Duration::from_secs(2),
        drift: Drift::STANDARD,
    };

    /// Verifies: REQ-REPLICATION-10. Technique: boundary. Oracle: specification.
    #[test]
    fn the_standard_timing_is_sound_and_tolerates_almost_seven_seconds() {
        let standard = Timing::STANDARD;
        assert_eq!(Timing::new(STANDARD), Ok(standard));
        assert_eq!(standard.duration(), Duration::from_secs(15));
        assert_eq!(standard.renewal(), Duration::from_secs(5));
        assert_eq!(standard.holder_margin(), Duration::from_secs(1));
        assert_eq!(standard.successor_margin(), Duration::from_secs(1));
        assert_eq!(standard.watchdog(), Duration::from_secs(2));
        assert_eq!(standard.drift(), Drift::STANDARD);
        assert_eq!(standard.belief(), Duration::from_millis(13_985));
        assert_eq!(standard.tolerated_outage(), Duration::from_millis(6_985));
        assert_eq!(standard.takeover_wait(), Duration::from_millis(16_015));
    }

    /// Verifies: REQ-REPLICATION-10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_belief_ends_its_span_after_the_renewal_was_sent() {
        let sent = Moment::since_boot(Duration::from_secs(100));
        assert_eq!(
            Timing::STANDARD.belief_end(sent),
            Moment::since_boot(Duration::from_millis(113_985))
        );
    }

    /// Verifies: REQ-REPLICATION-10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_holder_holds_and_pings_only_while_the_belief_outlasts_the_watchdog() {
        let standard = Timing::STANDARD;
        let end = Moment::since_boot(Duration::from_secs(100));
        assert!(standard.holds(end, Moment::since_boot(Duration::from_secs(98))));
        assert!(!standard.holds(end, Moment::since_boot(Duration::from_millis(98_001))));
        assert!(!standard.holds(end, Moment::since_boot(Duration::from_secs(101))));
    }

    /// Verifies: REQ-REPLICATION-10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_drift_slows_down_and_hastens_up_to_the_nanosecond() {
        let drift = Drift::parts_per_million(3).expect("below a million");
        assert_eq!(drift.parts(), 3);
        assert_eq!(
            drift.slowed(Duration::from_nanos(1_000_001)),
            Duration::from_nanos(999_997)
        );
        assert_eq!(
            drift.hastened(Duration::from_nanos(1_000_001)),
            Duration::from_nanos(1_000_005)
        );
        assert_eq!(
            drift.hastened(Duration::from_secs(1)),
            Duration::from_micros(1_000_003)
        );
        assert_eq!(Drift::STANDARD.hastened(Duration::MAX), Duration::MAX);
        assert_eq!(
            drift.stretched(Duration::from_nanos(1_000_001)),
            Duration::from_nanos(1_000_005)
        );
        assert_eq!(Drift::STANDARD.stretched(Duration::MAX), Duration::MAX);
    }

    /// Verifies: REQ-REPLICATION-10. Technique: boundary. Oracle: specification.
    ///
    /// The promise outlasts, in real time, the most the successor's window
    /// can be: a watchdog's interval on a clock as slow as the drift lets
    /// it run (2 s / 0.999 = 2.002002003 s, rounded up), read on a clock as
    /// fast (times 1.001, rounded up); and without a drift it is the
    /// watchdog's interval itself.
    #[test]
    fn an_answer_binds_its_machine_for_the_successor_s_whole_window_on_any_two_clocks() {
        let standard = Timing::STANDARD;
        let slowest = Drift::STANDARD.stretched(standard.watchdog());
        assert_eq!(slowest, Duration::from_nanos(2_002_002_003));
        assert_eq!(standard.promise(), Duration::from_nanos(2_004_004_006));
        let exact = Timing::new(Spans {
            drift: Drift::parts_per_million(0).expect("nought"),
            ..STANDARD
        })
        .expect("sound");
        assert_eq!(exact.promise(), exact.watchdog());
    }

    /// Verifies: REQ-REPLICATION-10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_drift_of_a_million_parts_is_no_drift_a_clock_can_have() {
        assert_eq!(Drift::parts_per_million(1_000_000), None);
        assert!(Drift::parts_per_million(999_999).is_some());
    }

    /// Verifies: REQ-REPLICATION-10. Technique: partition. Oracle: specification.
    #[test]
    fn a_timing_with_a_nought_span_is_refused_naming_it() {
        for (what, spans) in [
            (
                "duration",
                Spans {
                    duration: Duration::ZERO,
                    ..STANDARD
                },
            ),
            (
                "renewal",
                Spans {
                    renewal: Duration::ZERO,
                    ..STANDARD
                },
            ),
            (
                "holder's margin",
                Spans {
                    holder_margin: Duration::ZERO,
                    ..STANDARD
                },
            ),
            (
                "successor's margin",
                Spans {
                    successor_margin: Duration::ZERO,
                    ..STANDARD
                },
            ),
            (
                "watchdog",
                Spans {
                    watchdog: Duration::ZERO,
                    ..STANDARD
                },
            ),
        ] {
            assert_eq!(Timing::new(spans), Err(Unsound::Nought { what }));
        }
        let error = Timing::new(Spans {
            watchdog: Duration::ZERO,
            ..STANDARD
        })
        .expect_err("refused");
        assert_eq!(
            error.to_string(),
            "the watchdog of a Lease's timing is nought"
        );
    }

    /// Verifies: REQ-REPLICATION-10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_renewal_that_buys_no_more_than_the_next_is_refused() {
        assert_eq!(
            Timing::new(Spans {
                renewal: Duration::from_millis(13_985),
                ..STANDARD
            }),
            Err(Unsound::BeliefTooShort {
                belief: Duration::from_millis(13_985),
                renewal: Duration::from_millis(13_985)
            })
        );
        let error = Timing::new(Spans {
            holder_margin: Duration::from_secs(20),
            ..STANDARD
        })
        .expect_err("refused");
        assert_eq!(
            error.to_string(),
            "a renewal buys a belief of 0ns, no longer than the 5s until the next one"
        );
    }

    /// Verifies: REQ-REPLICATION-10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_watchdog_as_long_as_the_belief_beyond_a_renewal_is_refused() {
        let error = Timing::new(Spans {
            watchdog: Duration::from_millis(8_985),
            ..STANDARD
        })
        .expect_err("refused");
        assert_eq!(
            error,
            Unsound::WatchdogTooLong {
                watchdog: Duration::from_millis(8_985),
                outage: Duration::from_millis(8_985)
            }
        );
        assert_eq!(
            error.to_string(),
            "the watchdog's 8.985s is not shorter than the 8.985s between a renewal and the belief's end"
        );
        assert!(
            Timing::new(Spans {
                watchdog: Duration::from_millis(8_984),
                ..STANDARD
            })
            .is_ok()
        );
    }

    /// Verifies: REQ-REPLICATION-10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_stop_longer_than_half_the_watchdog_is_refused() {
        let error = Timing::new(Spans {
            watchdog: Duration::from_millis(1_999),
            ..STANDARD
        })
        .expect_err("refused");
        assert_eq!(
            error,
            Unsound::StopTooLong {
                stop: Duration::from_secs(1),
                watchdog: Duration::from_millis(1_999)
            }
        );
        assert_eq!(
            error.to_string(),
            "the 1s a stop may take is more than half the watchdog's 1.999s"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-REPLICATION-10. Technique: property. Oracle: invariant.
        #[test]
        fn a_slowed_span_never_reads_more_and_a_hastened_never_less(
            nanos in 0u64..=u64::MAX / 2,
            parts in 0u32..1_000_000,
        ) {
            let drift = Drift::parts_per_million(parts).expect("below a million");
            let span = Duration::from_nanos(nanos);
            prop_assert!(drift.slowed(span) <= span);
            prop_assert!(drift.hastened(span) >= span);
        }

        /// Verifies: REQ-REPLICATION-10, REQ-REPLICATION-1. Technique: property. Oracle: invariant.
        #[test]
        fn a_sound_timing_leaves_real_time_between_a_holder_and_its_successor(
            duration in 1u64..120_000,
            renewal in 1u64..60_000,
            holder in 1u64..10_000,
            successor in 1u64..10_000,
            watchdog in 1u64..30_000,
            parts in 0u32..100_000,
        ) {
            let made = Timing::new(Spans {
                duration: Duration::from_millis(duration),
                renewal: Duration::from_millis(renewal),
                holder_margin: Duration::from_millis(holder),
                successor_margin: Duration::from_millis(successor),
                watchdog: Duration::from_millis(watchdog),
                drift: Drift::parts_per_million(parts).expect("below a million"),
            });
            if let Ok(timing) = made {
                // The holder's clock at its slowest and the successor's at its
                // fastest, in real nanoseconds: the holder is stopped by
                // L·(1 − d) of its clock, the successor starts after
                // L·(1 + d) + m_take of its own.
                let million = 1_000_000u128;
                let stopped = (timing.belief() + timing.holder_margin()).as_nanos() * million
                    / (million - u128::from(parts));
                let started = timing.takeover_wait().as_nanos() * million
                    / (million + u128::from(parts));
                prop_assert!(stopped < started);
                prop_assert!(!timing.tolerated_outage().is_zero());
                prop_assert!(timing.holder_margin() * 2 <= timing.watchdog());
            }
        }
    }
}
