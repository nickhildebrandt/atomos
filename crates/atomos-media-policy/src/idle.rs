// SPDX-License-Identifier: Apache-2.0

//! Which nodes are put to sleep, and when: a sink or a source that has
//! stood idle -- linked to nothing that plays, its device still open -- for
//! the session's timeout is sent `Suspend`, which closes its device, so
//! that the card's codec and the processor's sound engine can sleep
//! (Q-340: no power wasted). It is WirePlumber's `node/suspend-node.lua`:
//! the timeout is its `session.suspend-timeout-seconds`, five seconds, the
//! one GNOME's sessions run with, and a node that says a timeout of its own
//! in that property is held to it, `0` keeping it awake.
//!
//! The policy is told each node's state as the daemon says it, and asks
//! [`Idle::next`] when to wake; nothing is polled.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// How long a node stands idle before it is suspended: WirePlumber's
/// `session.suspend-timeout-seconds`, which GNOME's sessions keep.
pub const TIMEOUT: Duration = Duration::from_secs(5);

/// A node's state, as far as its sleep is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// `idle`: its device open, nothing playing through it.
    Idle,
    /// `running`, or any state but idle: not put to sleep.
    Busy,
}

/// The nodes standing idle, each with when it is to be suspended.
#[derive(Debug, Default)]
pub struct Idle {
    /// Each idle node's moment to be suspended.
    due: BTreeMap<u32, Instant>,
}

impl Idle {
    /// The node `node` said to be in `state` at `now`, its own timeout
    /// `timeout` where its properties say one (`Some(ZERO)`, or one beyond
    /// the clock's reach, keeping it awake), else [`TIMEOUT`]. A node that was idle already keeps the
    /// moment it was given.
    pub fn told(&mut self, node: u32, state: State, timeout: Option<Duration>, now: Instant) {
        let timeout = timeout.unwrap_or(TIMEOUT);
        // A timeout beyond the clock's reach -- a node may say any number
        // of seconds -- keeps it awake, as `0` does.
        match (state, now.checked_add(timeout)) {
            (State::Idle, Some(at)) if !timeout.is_zero() => {
                self.due.entry(node).or_insert(at);
            }
            _ => {
                self.due.remove(&node);
            }
        }
    }

    /// The node `node` gone.
    pub fn gone(&mut self, node: u32) {
        self.due.remove(&node);
    }

    /// When the next node is to be suspended.
    #[must_use]
    pub fn next(&self) -> Option<Instant> {
        self.due.values().min().copied()
    }

    /// The nodes to be suspended by `now`, taken off the list: each is sent
    /// `Suspend` once, and is listed again only once it is idle anew.
    pub fn due(&mut self, now: Instant) -> Vec<u32> {
        let due: Vec<u32> = self
            .due
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|(node, _)| *node)
            .collect();
        for node in &due {
            self.due.remove(node);
        }
        due
    }
}

/// A node's own timeout, from its `session.suspend-timeout-seconds`: none
/// where it says none or nothing a number of seconds is.
#[must_use]
pub fn timeout_of(seconds: Option<&str>) -> Option<Duration> {
    let seconds: f64 = seconds?.trim().parse().ok()?;
    Duration::try_from_secs_f64(seconds).ok()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    use proptest::prelude::*;

    use super::{Idle, State, TIMEOUT, timeout_of};

    /// Verifies: REQ-MEDIAPOLICY-7. Technique: boundary, the moment before the
    /// timeout and the timeout. Oracle: specification.
    #[test]
    fn an_idle_node_is_suspended_once_after_the_timeout() {
        let start = Instant::now();
        let mut idle = Idle::default();
        idle.told(40, State::Idle, None, start);
        assert_eq!(idle.next(), Some(start + TIMEOUT));
        assert_eq!(
            idle.due(start + Duration::from_millis(4999)),
            Vec::<u32>::new()
        );
        assert_eq!(idle.due(start + TIMEOUT), vec![40]);
        assert_eq!(
            idle.due(start + TIMEOUT * 2),
            Vec::<u32>::new(),
            "sent once"
        );
        assert_eq!(idle.next(), None);
    }

    /// Verifies: REQ-MEDIAPOLICY-7. Technique: state transition, idle then
    /// running. Oracle: specification.
    #[test]
    fn a_node_that_plays_again_is_not_suspended() {
        let start = Instant::now();
        let mut idle = Idle::default();
        idle.told(40, State::Idle, None, start);
        idle.told(40, State::Busy, None, start + Duration::from_secs(1));
        assert_eq!(idle.due(start + TIMEOUT), Vec::<u32>::new());
        idle.told(41, State::Idle, None, start);
        idle.gone(41);
        assert_eq!(idle.next(), None);
    }

    /// Verifies: REQ-MEDIAPOLICY-7. Technique: state transition, idle told
    /// twice. Oracle: specification.
    #[test]
    fn idle_told_again_keeps_its_first_moment() {
        let start = Instant::now();
        let mut idle = Idle::default();
        idle.told(40, State::Idle, None, start);
        idle.told(40, State::Idle, None, start + Duration::from_secs(3));
        assert_eq!(idle.next(), Some(start + TIMEOUT));
    }

    /// Verifies: REQ-MEDIAPOLICY-7. Technique: boundary, a timeout of its own,
    /// `0` and a value that is no number. Oracle: specification.
    #[test]
    fn a_node_s_own_timeout_holds_and_zero_keeps_it_awake() {
        let start = Instant::now();
        let mut idle = Idle::default();
        idle.told(40, State::Idle, Some(Duration::from_secs(1)), start);
        idle.told(41, State::Idle, Some(Duration::ZERO), start);
        assert_eq!(idle.due(start + Duration::from_secs(1)), vec![40]);
        assert_eq!(idle.next(), None);
        assert_eq!(timeout_of(Some(" 2.5 ")), Some(Duration::from_millis(2500)));
        assert_eq!(timeout_of(Some("0")), Some(Duration::ZERO));
        assert_eq!(timeout_of(Some("-1")), None);
        assert_eq!(timeout_of(Some("soon")), None);
        assert_eq!(timeout_of(None), None);
    }

    /// Verifies: REQ-MEDIAPOLICY-7. Technique: boundary, a node's own
    /// timeout beyond the clock's reach. Oracle: specification, no panic and
    /// the node kept awake.
    #[test]
    fn a_timeout_beyond_the_clock_keeps_the_node_awake() {
        let mut idle = Idle::default();
        let start = Instant::now();
        let endless = timeout_of(Some("1e19"));
        assert!(endless.is_some(), "a number of seconds is read");
        idle.told(40, State::Idle, endless, start);
        assert_eq!(idle.next(), None);
        assert_eq!(idle.due(start), Vec::<u32>::new());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-MEDIAPOLICY-7. Technique: property, any course of
        /// states. Oracle: specification, a model of the requirement.
        /// Against a model: a node is due exactly when its last run of
        /// idle states began a timeout ago and it was not suspended since.
        #[test]
        fn the_list_follows_a_model(steps in proptest::collection::vec((0..4_u32, any::<bool>(), 0..3_u64), 0..40)) {
            let start = Instant::now();
            let mut idle = Idle::default();
            let mut model: BTreeMap<u32, Instant> = BTreeMap::new();
            let mut now = start;
            for (node, is_idle, wait) in steps {
                now += Duration::from_secs(wait);
                let mut due = idle.due(now);
                due.sort_unstable();
                let wanted: Vec<u32> = model.iter().filter(|(_, at)| **at + TIMEOUT <= now).map(|(n, _)| *n).collect();
                model.retain(|_, at| *at + TIMEOUT > now);
                prop_assert_eq!(due, wanted);
                if is_idle {
                    idle.told(node, State::Idle, None, now);
                    model.entry(node).or_insert(now);
                } else {
                    idle.told(node, State::Busy, None, now);
                    model.remove(&node);
                }
            }
        }
    }
}
