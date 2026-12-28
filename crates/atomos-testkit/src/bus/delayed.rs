// SPDX-License-Identifier: Apache-2.0

//! A test's bus whose connections are let in late: each connection's
//! verdict -- who it is, judged as the launcher judges it the moment it is
//! accepted (`atomos_bus::identity::judged`) -- handed to the broker only
//! after a delay drawn from a seed, so that its `Hello` is answered, and
//! what it sent after, handled, that much later. Two connections made one
//! after the other may so be let in in the other order: a service's name
//! is owned after a client's first call, a client's call reaches a service
//! after a second client's, as a loaded machine orders them now and then.
//!
//! The flakes stage gives a test program's buses the seed under a row of
//! its own (`atomos_ci::flakes::conditions`, the variable [`DELAYS`]); the
//! seed names the round and the program, so that the stage's rerun of a
//! failure draws the same delays again. A connection's delay is drawn
//! from the seed and the connection's number on its bus, counted from
//! zero in the order the bus accepts them: FNV-1a of `<seed>/<number>`,
//! the workspace's one ([`atomos_checksum::fnv`]), seeds the workspace's one
//! seeded generator ([`atomos_syscall_process::random::Seeded`]), whose
//! first draw of `0..=50` is the delay in milliseconds. FNV-1a alone would
//! not do: its last multiplication moves the hash's high half by about
//! 256 a step of the number's last digit, so one connection's delay would
//! lie a millisecond from the one before. The delay is at most
//! [`LONGEST`], far below what a test waits for an answer
//! ([`crate::timeout::Timeout::Answer`]): a test that waits for what it
//! needs passes however the delays fall, and one that takes an order of
//! connections for granted does not (strand D of the study qualityconcept:
//! seven faults of a D-Bus call's order, each found after it landed).
//!
//! It holds the protocol's every guarantee: a connection's own messages
//! keep their order, none is lost, and a verdict is the one the launcher
//! would give -- only when it is given moves, as the launcher's own
//! supervisor may give it late (`atomos_bus::event_loop::Supervisor`).

use std::ops::ControlFlow;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_bus::broker::{Broker, Ending, PeerId, Unadmitted};
use atomos_bus::event_loop::{Departure, Local, Supervisor};
use atomos_bus::identity::{Identity, Unidentified};
use atomos_journal::Said;

/// The variable that names the seed a test program's buses draw their
/// delays from; none set, no delay.
pub const DELAYS: &str = "ATOMOS_TESTKIT_BUS_DELAYS";

/// The longest a connection is let in late.
pub const LONGEST: Duration = Duration::from_millis(50);

/// How late the connection numbered `number` on a bus is let in, drawn
/// from `seed`: at most [`LONGEST`], to the millisecond.
#[must_use]
pub fn delay(seed: &str, number: u64) -> Duration {
    let hash = atomos_checksum::fnv::hash(
        format!("{seed}/{number}").as_bytes(),
        atomos_checksum::fnv::START,
    );
    let longest = u64::try_from(LONGEST.as_millis()).unwrap_or(u64::MAX);
    Duration::from_millis(atomos_syscall_process::random::Seeded::new(hash).up_to(longest))
}

/// The seed a program's buses draw from, as [`DELAYS`] names it in
/// `variable`: none where it is not set or empty.
#[must_use]
pub(super) fn seed(variable: Option<std::ffi::OsString>) -> Option<String> {
    variable
        .map(|seed| seed.to_string_lossy().into_owned())
        .filter(|seed| !seed.is_empty())
}

/// [`Local`], each connection's verdict held for its drawn delay.
pub(super) struct Delayed<'a> {
    local: Local<'a>,
    seed: String,
    /// How many connections the bus accepted.
    accepted: u64,
    /// The verdicts held, each with when it is given.
    held: Vec<(Instant, PeerId, Result<Identity, Unidentified>)>,
}

impl<'a> Delayed<'a> {
    /// `local`, its connections let in late by the delays `seed` draws.
    pub(super) fn new(local: Local<'a>, seed: String) -> Self {
        Self {
            local,
            seed,
            accepted: 0,
            held: Vec::new(),
        }
    }
}

impl Supervisor for Delayed<'_> {
    fn descriptor(&self) -> Rc<OwnedFd> {
        self.local.descriptor()
    }

    fn pending(&self) -> bool {
        self.local.pending()
    }

    fn readable(&mut self, broker: &mut Broker) -> ControlFlow<()> {
        self.local.readable(broker)
    }

    fn connected(&mut self, broker: &mut Broker, peer: PeerId) {
        // Judged now, as the launcher judges it, while its process is
        // there to be read; given late.
        let verdict = broker
            .credentials_of(peer)
            .map_or(Err(Unidentified::Unnamed), |credentials| {
                atomos_bus::identity::judged(credentials, Path::new("/proc"))
            });
        let due = Instant::now() + delay(&self.seed, self.accepted);
        self.accepted += 1;
        self.held.push((due, peer, verdict));
    }

    fn refused(&mut self, peer: PeerId, why: &str) {
        self.local.refused(peer, why);
    }

    fn ended(&mut self, peer: PeerId, why: &Ending) {
        self.local.ended(peer, why);
    }

    fn left(&mut self, peer: PeerId, how: &Departure) {
        self.local.left(peer, how);
    }

    fn unadmitted(&mut self, why: &Unadmitted) {
        self.local.unadmitted(why);
    }

    fn accepting(&mut self, said: &Said) {
        self.local.accepting(said);
    }

    fn handled(&mut self, broker: &mut Broker, now: Instant) -> ControlFlow<(), Option<Duration>> {
        // Each verdict due given, in the order the connections came in; a
        // verdict on a connection gone since is passed over by the broker.
        let (due, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.held)
            .into_iter()
            .partition(|(at, _, _)| *at <= now);
        self.held = waiting;
        for (_, peer, verdict) in due {
            broker.identify(peer, verdict);
        }
        let next = self
            .held
            .iter()
            .map(|(at, _, _)| at.saturating_duration_since(now))
            .min();
        // Asked again at the latest when the test's own supervisor asks,
        // or the next verdict is due, the sooner.
        self.local
            .handled(broker, now)
            .map_continue(|asked| asked.into_iter().chain(next).min())
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd as _, OwnedFd};
    use std::time::Duration;

    use atomos_bus::broker::{Ending, PeerId, Unadmitted};
    use atomos_bus::event_loop::{Departure, Local, Supervisor as _};

    use super::{Delayed, LONGEST, delay, seed};

    /// Verifies: REQ-CI-655. Technique: decision table over what the loop
    /// tells the supervisor. Oracle: specification -- a bus whose verdicts
    /// are delayed tells the test's own supervisor all else it is told, as
    /// a bus without delays does: an ending reaches the test, a refusal, a
    /// connection unadmitted and one gone are the test's to see in its
    /// answers, and its descriptor is the test's stop.
    #[test]
    fn what_the_loop_tells_a_delayed_bus_reaches_the_test_s_own_supervisor() {
        let (stop, _held) = std::os::unix::net::UnixStream::pair().expect("a pair of sockets");
        let raw = stop.as_raw_fd();
        let mut endings = Vec::new();
        let mut ended = |peer: PeerId, why: &Ending| endings.push((peer, why.to_string()));
        {
            let mut delayed =
                Delayed::new(Local::new(OwnedFd::from(stop), &mut ended), "s".to_owned());
            delayed.refused(PeerId::new(1), "refused");
            delayed.unadmitted(&Unadmitted::Connections {
                user: 1_000,
                connections: 64,
            });
            delayed.left(PeerId::new(2), &Departure::HungUp);
            delayed.ended(PeerId::new(3), &Ending::Unread);
            assert!(!delayed.pending());
            assert_eq!(delayed.descriptor().as_raw_fd(), raw);
        }
        assert_eq!(endings, [(PeerId::new(3), Ending::Unread.to_string())]);
    }

    /// Verifies: REQ-CI-655. Technique: property over many seeds and
    /// numbers. Oracle: specification -- every delay at most the longest,
    /// the same seed and number the same delay, and the delays of one seed
    /// spread over the span, one connection's far from the one's before as
    /// often as not: not one value, nor a line falling a millisecond a
    /// connection.
    #[test]
    fn a_connection_s_delay_is_drawn_from_its_seed_within_the_longest() {
        let drawn: Vec<Duration> = (0..200)
            .map(|number| delay("s/11.1/a test/b", number))
            .collect();
        assert!(drawn.iter().all(|each| *each <= LONGEST));
        assert_eq!(
            drawn,
            (0..200)
                .map(|number| delay("s/11.1/a test/b", number))
                .collect::<Vec<_>>()
        );
        let distinct: std::collections::BTreeSet<Duration> = drawn.iter().copied().collect();
        assert!(distinct.len() > 25, "{distinct:?}");
        // Neighbours a few milliseconds apart at most would be one in
        // eight of uniform draws over 51 values; more than one in three is
        // a line.
        let near = drawn
            .windows(2)
            .filter(|pair| pair[0].as_millis().abs_diff(pair[1].as_millis()) <= 3)
            .count();
        assert!(near < 66, "{near} of 199 neighbours near: {drawn:?}");
        assert_ne!(
            (0..20).map(|number| delay("a", number)).collect::<Vec<_>>(),
            (0..20).map(|number| delay("b", number)).collect::<Vec<_>>()
        );
        assert_eq!(seed(None), None);
        assert_eq!(seed(Some("".into())), None);
        assert_eq!(seed(Some("s".into())).as_deref(), Some("s"));
    }
}
