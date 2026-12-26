// SPDX-License-Identifier: Apache-2.0

//! When the node agent next ticks an agent (decision 0127 rule 4): at least
//! twice a watchdog's interval -- every [`period`], a quarter of it, so that
//! the time since the last ping and a fence's stop, half the interval at
//! most, stay within the interval with room for the program's own lateness
//! -- and, sooner where it comes sooner, at a holder's next renewal and at
//! the moment it may hold no more. Each moment is one of `CLOCK_BOOTTIME`,
//! which the program's timer counts by.

use std::time::Duration;

use atomos_replication::clock::Moment;
use atomos_replication::lease::{Agent, State};
use atomos_replication::timing::Timing;

/// How often the node agent ticks at the least: a quarter of the watchdog's
/// interval.
#[must_use]
pub fn period(timing: &Timing) -> Duration {
    timing.watchdog / 4
}

/// When `agent`, ticked at `now`, is to be ticked next.
#[must_use]
pub fn next(agent: &Agent, timing: &Timing, now: Moment) -> Moment {
    let mut next = now.later_by(period(timing));
    if let State::Holding(held) = agent.state() {
        let renewal = held.last_sent.later_by(timing.renewal);
        // The first moment `Timing::holds` is false: a nanosecond past the
        // belief's end less the watchdog's interval.
        let held_no_more = Moment::since_boot(
            held.belief_end
                .uptime()
                .saturating_sub(timing.watchdog)
                .saturating_add(Duration::from_nanos(1)),
        );
        for moment in [renewal, held_no_more] {
            if moment > now && moment < next {
                next = moment;
            }
        }
    }
    next
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_replication::clock::Moment;
    use atomos_replication::lease::{Agent, Answer, Record, State, View};
    use atomos_replication::timing::{Drift, Timing};
    use proptest::prelude::{prop_assert, prop_assume, proptest};

    use super::{next, period};

    /// An agent of `machine` that holds by `timing`, having confirmed at
    /// `sent`.
    fn holding(timing: Timing, sent: Moment) -> Agent {
        let mut agent = Agent::new("node1", 0, timing).expect("a sound timing");
        agent.tick(Moment::default());
        agent.sealed();
        let record = Record {
            holder: Some("node1".to_owned()),
            transitions: 1,
            version: "1".to_owned(),
        };
        let view = View {
            record: record.clone(),
            holder_lost: false,
            copies: Vec::new(),
        };
        agent.observed(&view, sent);
        let written = Record {
            version: "2".to_owned(),
            ..record
        };
        agent.answered(sent, &Answer::Written(written), sent);
        assert!(
            matches!(agent.state(), State::Holding(_)),
            "{:?}",
            agent.state()
        );
        agent
    }

    /// Verifies: REQ-REPLICATION-16. Technique: boundary. Oracle: specification.
    #[test]
    fn a_holder_is_ticked_at_its_renewal_and_when_it_may_hold_no_more() {
        let timing = Timing::STANDARD;
        assert_eq!(period(&timing), Duration::from_millis(500));
        let start = Moment::since_boot(Duration::from_secs(100));
        let agent = holding(timing, start);
        // Between: every quarter of the watchdog's interval.
        assert_eq!(
            next(&agent, &timing, start),
            start.later_by(Duration::from_millis(500))
        );
        // Just before the renewal is due: at the renewal.
        let before = start.later_by(Duration::from_millis(4_800));
        assert_eq!(
            next(&agent, &timing, before),
            start.later_by(timing.renewal)
        );
        // Past it, the renewal not written (its answer lost): at the moment
        // it may hold no more.
        let belief_end = timing.belief_end(start);
        let last = Moment::since_boot(
            belief_end
                .uptime()
                .checked_sub(timing.watchdog)
                .expect("after the boot"),
        );
        let late = Moment::since_boot(
            last.uptime()
                .checked_sub(Duration::from_millis(200))
                .expect("after the boot"),
        );
        let due = next(&agent, &timing, late);
        assert_eq!(due, last.later_by(Duration::from_nanos(1)));
        assert!(timing.holds(belief_end, last) && !timing.holds(belief_end, due));
    }

    /// Verifies: REQ-REPLICATION-16. Technique: partition. Oracle: specification.
    #[test]
    fn an_agent_that_holds_nothing_is_ticked_every_quarter_of_the_watchdog() {
        let timing = Timing::STANDARD;
        let agent = Agent::new("node1", 0, timing).expect("a sound timing");
        let now = Moment::since_boot(Duration::from_secs(7));
        assert_eq!(next(&agent, &timing, now), now.later_by(period(&timing)));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-REPLICATION-16. Technique: property. Oracle: specification.
        #[test]
        fn every_sound_timing_ticks_twice_a_watchdog_at_each_renewal_and_at_the_belief_s_end(
            duration in 2_000_u64..120_000,
            renewal in 100_u64..60_000,
            holder_margin in 1_u64..5_000,
            successor_margin in 1_u64..5_000,
            watchdog in 2_u64..20_000,
            drift in 0_u32..100_000,
            elapsed in 0_u64..120_000,
        ) {
            let timing = Timing {
                duration: Duration::from_millis(duration),
                renewal: Duration::from_millis(renewal),
                holder_margin: Duration::from_millis(holder_margin),
                successor_margin: Duration::from_millis(successor_margin),
                watchdog: Duration::from_millis(watchdog),
                drift: Drift::parts_per_million(drift).expect("below a million"),
            };
            prop_assume!(timing.check().is_ok());
            let start = Moment::since_boot(Duration::from_secs(1_000));
            let agent = holding(timing, start);
            let now = start.later_by(Duration::from_millis(elapsed));
            let due = next(&agent, &timing, now);
            prop_assert!(due > now);
            // At least twice a watchdog's interval.
            prop_assert!(due.since(now) <= timing.watchdog / 2);
            // Never past the renewal still to come, nor past the moment it
            // may hold no more, and that moment is one it does not hold.
            let renewal = start.later_by(timing.renewal);
            if renewal > now {
                prop_assert!(due <= renewal);
            }
            let belief_end = timing.belief_end(start);
            if timing.holds(belief_end, now) {
                let fenced = belief_end.uptime().checked_sub(timing.watchdog).expect("after the boot");
                prop_assert!(due.uptime() <= fenced + Duration::from_nanos(1));
                let first = Moment::since_boot(fenced + Duration::from_nanos(1));
                prop_assert!(!timing.holds(belief_end, first));
            }
        }
    }
}
