// SPDX-License-Identifier: Apache-2.0

//! The connection's state machine held to a model (RFC 9000 section 10):
//! sequences of what can befall a link -- time passing, the path cut and
//! healed, either end closing -- drawn at random, run on the two ends of
//! the link's transport, and every end's events and fate held to what the
//! model of the states says they must be.

mod common;

use std::time::Duration;

use atomos_quic::{Event, Lost, VarInt};
use bytes::Bytes;
use proptest::prelude::*;

use common::{Faults, World, wide};

/// What can befall the link.
#[derive(Debug, Clone, Copy)]
enum Step {
    /// Time passes, so many milliseconds.
    Run(u64),
    /// The path loses everything from now on.
    Cut,
    /// The path loses nothing from now on.
    Heal,
    /// End 0 or 1 closes its connection with an application's code.
    Close(usize, u32),
}

/// A step drawn: mostly time, sometimes a cut, a heal or a close.
fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => (0..3_000_u64).prop_map(Step::Run),
        1 => Just(Step::Cut),
        1 => Just(Step::Heal),
        1 => (0..2_usize, 0..1_000_u32).prop_map(|(end, code)| Step::Close(end, code)),
    ]
}

/// The model's word on a link once it has settled: who closed, with what
/// code, and whether the path carried the close.
#[derive(Debug, Clone, Copy, Default)]
struct Model {
    /// The end that closed first, its code, and whether the path was whole
    /// when the close was sent -- at the world's next run, `None` until
    /// then.
    closed: Option<(usize, u32, Option<bool>)>,
    /// Whether the path is cut now.
    cut: bool,
}

/// Whether `end`'s events so far keep the order RFC 9000 section 10
/// allows: `Connected` at most once and before any loss, one
/// `ConnectionLost` at most, and nothing of the connection after it.
fn ordered(events: &[&Event]) -> bool {
    let connected: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, event)| matches!(event, Event::Connected))
        .map(|(at, _)| at)
        .collect();
    let lost: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, event)| matches!(event, Event::ConnectionLost { .. }))
        .map(|(at, _)| at)
        .collect();
    connected.len() <= 1
        && lost.len() <= 1
        && lost.first().is_none_or(|lost| *lost == events.len() - 1)
        && connected
            .first()
            .is_none_or(|connected| lost.first().is_none_or(|lost| connected < lost))
}

/// The reason end `at` lost its connection with, if it did.
fn reason(world: &World, at: usize) -> Option<Lost> {
    world.ends[at]
        .events
        .iter()
        .find_map(|(_, event)| match event {
            Event::ConnectionLost { reason } => Some(reason.clone()),
            _ => None,
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-QUIC-5. Technique: property, state-transition. Oracle: specification.
    #[test]
    fn every_sequence_of_time_cuts_and_closes_ends_as_the_model_of_states_says(
        steps in proptest::collection::vec(step(), 1..12),
        seed in any::<u64>(),
    ) {
        let mut world = World::new(7, 7, wide(), Faults::default(), seed);
        world.connect();
        world.run(Duration::from_secs(2), |world| world.connected(0) && world.connected(1));
        // The model starts from two connected ends: without them every
        // later step would be checked against no connection at all.
        prop_assert!(world.connected(0) && world.connected(1), "both ends connected");
        let mut model = Model::default();
        for step in steps {
            match step {
                Step::Run(millis) => {
                    if let Some((_, _, carried @ None)) = &mut model.closed {
                        *carried = Some(!model.cut);
                    }
                    world.run(Duration::from_millis(millis), |_| false);
                }
                Step::Cut => {
                    world.lose(1_000);
                    model.cut = true;
                }
                Step::Heal => {
                    world.lose(0);
                    model.cut = false;
                }
                Step::Close(at, code) => {
                    // Only the first close, of an end whose connection is
                    // established and not lost, is a close of the model.
                    let live = world.connected(at) && reason(&world, at).is_none();
                    if model.closed.is_none() && live {
                        let now = world.now;
                        for connection in world.ends[at].connections.values_mut() {
                            connection.close(now, VarInt::from_u32(code), Bytes::new());
                        }
                        model.closed = Some((at, code, None));
                    }
                }
            }
            for end in &world.ends {
                let events: Vec<&Event> = end.events.iter().map(|(_, event)| event).collect();
                prop_assert!(ordered(&events), "events out of order: {:?}", events);
            }
        }
        // Settled: the path whole, and longer than the idle timeout (30 s)
        // and every drain passed.
        world.lose(0);
        if let Some((_, _, carried @ None)) = &mut model.closed {
            *carried = Some(true);
        }
        world.run(Duration::from_secs(45), |_| false);
        for end in &world.ends {
            prop_assert!(end.connections.is_empty(), "a connection not drained");
        }
        match model.closed {
            Some((closer, code, whole)) => {
                let peer = 1 - closer;
                prop_assert_eq!(reason(&world, closer), None, "a local close says no loss");
                let told = matches!(
                    reason(&world, peer),
                    Some(Lost::ApplicationClosed(ref close))
                        if close.error_code == VarInt::from_u32(code)
                );
                let timed_out = reason(&world, peer) == Some(Lost::TimedOut);
                if whole == Some(true) {
                    prop_assert!(told, "the peer was told: {:?}", reason(&world, peer));
                } else {
                    prop_assert!(told || timed_out, "told or timed out: {:?}", reason(&world, peer));
                }
            }
            None => {
                for at in 0..2 {
                    if world.connected(at) {
                        prop_assert_eq!(reason(&world, at), Some(Lost::TimedOut));
                    }
                }
            }
        }
    }
}
