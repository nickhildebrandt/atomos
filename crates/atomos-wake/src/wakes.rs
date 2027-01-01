// SPDX-License-Identifier: Apache-2.0

//! The wakes the broker holds, and its bounds (decision 0138): a pure
//! table the serving loop asks and whose [`Effect`]s it carries out on the
//! kernel's timers and the connections. Every moment here is one of the
//! boot clock, which no setting of the time moves.
//!
//! - **One wake per person**, held by the person's one connection: a second
//!   connection of the same person replaces the first, which ends, and its
//!   wake with it. A wake lasts as long as its connection: a service that
//!   ends, a person who logs out and a broker that restarts leave none
//!   behind.
//! - **A horizon**: a wake at most [`HORIZON`] ahead, and not in the past. A
//!   weekly alarm across a change of daylight saving time is seven days and
//!   an hour ahead, a timer at most 99:59:59.
//! - **Rate limits**, counted per person and per connection, so that no one
//!   client meets a limit for anybody else (CONTRIBUTING §12): at most
//!   [`REQUESTS_A_MINUTE`] requests on a connection, past which it ends; at
//!   most [`CONNECTIONS_A_MINUTE`] connections of a person, past which one
//!   is refused before it is judged; at most [`CONNECTIONS`] at once.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use atomos_wake_interface::protocol::{self, Answer, Request};

/// How far ahead a wake may be: eight days.
pub const HORIZON: Duration = Duration::from_hours(8 * 24);

/// How many requests a connection may make in a minute. The service asks
/// when its next wake changes: an alarm set, rung or snoozed, a timer
/// started, the clock set -- a few an hour.
pub const REQUESTS_A_MINUTE: usize = 60;

/// How many connections a person may make in a minute. The service makes
/// one when it needs a wake and none while it holds one.
pub const CONNECTIONS_A_MINUTE: usize = 60;

/// How many connections the broker holds at once: one per person logged in,
/// far fewer on any machine.
pub const CONNECTIONS: usize = 256;

/// The window the rate limits count in.
const MINUTE: Duration = Duration::from_mins(1);

/// A connection, as the serving loop numbers them.
pub type Connection = u64;

/// What the serving loop does for the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Set the person's timer to wake the machine at the moment.
    Arm {
        /// The person's user.
        uid: u32,
        /// The moment of the boot clock.
        at: Duration,
    },
    /// Disarm the person's timer.
    Disarm {
        /// The person's user.
        uid: u32,
    },
    /// End the connection.
    Close(Connection),
}

atomos_error::error! {
    /// Why a connection is not taken.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Crowded {
        /// The person connected too often this minute.
        #[error("user {uid} connected more than {CONNECTIONS_A_MINUTE} times in a minute")]
        TooOften {
            /// The person's user.
            uid: u32,
        },
        /// The broker holds as many connections as it holds.
        #[error("the broker holds {CONNECTIONS} connections already")]
        Full,
    }
}

/// A connection taken.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Client {
    /// The person's user.
    uid: u32,
    /// When its last requests came, the oldest first, a minute's at most.
    asked: VecDeque<Duration>,
}

/// The table.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Table {
    /// The connections taken, by their number.
    clients: BTreeMap<Connection, Client>,
    /// Each person's connection, and the wake it holds.
    holders: BTreeMap<u32, (Connection, Option<Duration>)>,
    /// When each person last connected, the oldest first, a minute's at
    /// most.
    connected: BTreeMap<u32, VecDeque<Duration>>,
}

impl Table {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a person may connect at `now`, before the connection is
    /// judged: counted whether it is then taken or not.
    ///
    /// # Errors
    ///
    /// [`Crowded`] where the person connected too often this minute, or the
    /// broker is full.
    pub fn may_connect(&mut self, uid: u32, now: Duration) -> Result<(), Crowded> {
        if self.clients.len() >= CONNECTIONS && !self.holders.contains_key(&uid) {
            return Err(Crowded::Full);
        }
        let times = self.connected.entry(uid).or_default();
        if counted(times, now) >= CONNECTIONS_A_MINUTE {
            return Err(Crowded::TooOften { uid });
        }
        times.push_back(now);
        Ok(())
    }

    /// A connection judged and taken for a person: an earlier one of the
    /// same person ends, and its wake with it.
    pub fn take(&mut self, uid: u32, connection: Connection) -> Vec<Effect> {
        let mut effects = Vec::new();
        if let Some((earlier, held)) = self.holders.insert(uid, (connection, None)) {
            self.clients.remove(&earlier);
            if held.is_some() {
                effects.push(Effect::Disarm { uid });
            }
            effects.push(Effect::Close(earlier));
        }
        self.clients.insert(
            connection,
            Client {
                uid,
                asked: VecDeque::new(),
            },
        );
        effects
    }

    /// A record that came on a connection at `now`: the answer to send, and
    /// what to do. A connection the table does not hold is answered as
    /// malformed and ended.
    pub fn ask(
        &mut self,
        connection: Connection,
        record: &[u8],
        now: Duration,
    ) -> (Answer, Vec<Effect>) {
        let Some(client) = self.clients.get_mut(&connection) else {
            return (Answer::Malformed, vec![Effect::Close(connection)]);
        };
        let uid = client.uid;
        if counted(&mut client.asked, now) >= REQUESTS_A_MINUTE {
            return (Answer::TooOften, self.ended(connection));
        }
        client.asked.push_back(now);
        let Ok(request) = protocol::read(record) else {
            return (Answer::Malformed, self.ended(connection));
        };
        let wanted = match request {
            Request::Nothing => None,
            Request::Wake(at) if at <= now => return (Answer::Past, Vec::new()),
            Request::Wake(at) if at.saturating_sub(now) > HORIZON => {
                return (Answer::BeyondHorizon, Vec::new());
            }
            Request::Wake(at) => Some(at),
        };
        let effect = match wanted {
            Some(at) => Effect::Arm { uid, at },
            None => Effect::Disarm { uid },
        };
        self.holders.insert(uid, (connection, wanted));
        (Answer::Held, vec![effect])
    }

    /// A connection that ended, from its end or the broker's: its wake
    /// with it.
    pub fn closed(&mut self, connection: Connection) -> Vec<Effect> {
        let mut effects = self.ended(connection);
        effects.retain(|effect| *effect != Effect::Close(connection));
        effects
    }

    /// A person's wake is spent: its timer expired -- the machine was
    /// woken, or was awake, at its moment -- or the kernel would not set it.
    /// The person's connection stays.
    pub fn spent(&mut self, uid: u32) {
        if let Some((_, held)) = self.holders.get_mut(&uid) {
            *held = None;
        }
    }

    /// The wake a person holds.
    #[must_use]
    pub fn held(&self, uid: u32) -> Option<Duration> {
        self.holders.get(&uid).and_then(|(_, held)| *held)
    }

    /// How many connections the table holds.
    #[must_use]
    pub fn connections(&self) -> usize {
        self.clients.len()
    }

    /// A connection's end: it is forgotten, its person's wake disarmed if
    /// it held one, and the connection closed.
    fn ended(&mut self, connection: Connection) -> Vec<Effect> {
        let mut effects = Vec::new();
        if let Some(client) = self.clients.remove(&connection) {
            if let Some((_, held)) = self.holders.remove(&client.uid)
                && held.is_some()
            {
                effects.push(Effect::Disarm { uid: client.uid });
            }
            effects.push(Effect::Close(connection));
        }
        effects
    }
}

/// How many of `times` fall in the minute before `now`, those before it
/// forgotten.
fn counted(times: &mut VecDeque<Duration>, now: Duration) -> usize {
    while times
        .front()
        .is_some_and(|first| now.saturating_sub(*first) >= MINUTE)
    {
        times.pop_front();
    }
    times.len()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_wake_interface::protocol::{Answer, Request};

    use super::{
        CONNECTIONS, CONNECTIONS_A_MINUTE, Crowded, Effect, HORIZON, REQUESTS_A_MINUTE, Table,
    };

    /// A moment of the boot clock, in seconds.
    fn at(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    /// The record of a wake at `seconds`.
    fn wake(seconds: u64) -> [u8; 8] {
        Request::Wake(at(seconds)).encoded()
    }

    #[test]
    fn a_wake_asked_is_held_until_given_up() {
        let mut table = Table::new();
        assert_eq!(table.may_connect(1000, at(10)), Ok(()));
        assert_eq!(table.take(1000, 1), []);
        assert_eq!(
            table.ask(1, &wake(70), at(10)),
            (
                Answer::Held,
                vec![Effect::Arm {
                    uid: 1000,
                    at: at(70)
                }]
            )
        );
        assert_eq!(table.held(1000), Some(at(70)));
        assert_eq!(
            table.ask(1, &Request::Nothing.encoded(), at(11)),
            (Answer::Held, vec![Effect::Disarm { uid: 1000 }])
        );
        assert_eq!(table.held(1000), None);
        assert_eq!(table.connections(), 1);
    }

    #[test]
    fn a_wake_in_the_past_or_beyond_the_horizon_is_refused_and_changes_nothing() {
        let mut table = Table::new();
        table.take(1000, 1);
        table.ask(1, &wake(500), at(100));
        assert_eq!(table.ask(1, &wake(100), at(100)), (Answer::Past, vec![]));
        assert_eq!(table.ask(1, &wake(50), at(100)), (Answer::Past, vec![]));
        let horizon = HORIZON.as_secs();
        assert_eq!(
            table.ask(1, &wake(100 + horizon + 1), at(100)),
            (Answer::BeyondHorizon, vec![])
        );
        assert_eq!(table.held(1000), Some(at(500)));
        assert_eq!(
            table.ask(1, &wake(100 + horizon), at(100)),
            (
                Answer::Held,
                vec![Effect::Arm {
                    uid: 1000,
                    at: at(100 + horizon)
                }]
            )
        );
    }

    #[test]
    fn a_wake_ends_with_its_connection_and_once_it_rang() {
        let mut table = Table::new();
        table.take(1000, 1);
        table.ask(1, &wake(70), at(10));
        assert_eq!(table.closed(1), [Effect::Disarm { uid: 1000 }]);
        assert_eq!(table.held(1000), None);
        assert_eq!(table.connections(), 0);
        assert_eq!(table.closed(1), [], "a connection ends once");
        table.take(1000, 2);
        assert_eq!(
            table.closed(2),
            [],
            "a connection that held nothing disarms nothing"
        );
        table.take(1000, 3);
        table.ask(3, &wake(70), at(10));
        table.spent(1000);
        assert_eq!(table.held(1000), None);
        assert_eq!(table.closed(3), [], "a wake that rang is spent");
        table.spent(1001);
        assert_eq!(table.held(1001), None);
    }

    #[test]
    fn a_second_connection_of_a_person_ends_the_first_and_its_wake() {
        let mut table = Table::new();
        table.take(1000, 1);
        table.ask(1, &wake(70), at(10));
        table.take(1001, 2);
        table.ask(2, &wake(80), at(10));
        assert_eq!(
            table.take(1000, 3),
            [Effect::Disarm { uid: 1000 }, Effect::Close(1)]
        );
        assert_eq!(table.held(1000), None);
        assert_eq!(
            table.held(1001),
            Some(at(80)),
            "another person's wake stays"
        );
        assert_eq!(
            table.take(1000, 4),
            [Effect::Close(3)],
            "the third held none"
        );
        assert_eq!(
            table.ask(3, &wake(70), at(10)),
            (Answer::Malformed, vec![Effect::Close(3)]),
            "an ended connection is answered no more"
        );
    }

    #[test]
    fn a_record_that_is_no_request_ends_its_connection_and_wake() {
        let mut table = Table::new();
        table.take(1000, 1);
        table.ask(1, &wake(70), at(10));
        assert_eq!(
            table.ask(1, &[0; 9], at(10)),
            (
                Answer::Malformed,
                vec![Effect::Disarm { uid: 1000 }, Effect::Close(1)]
            )
        );
        assert_eq!(table.held(1000), None);
        assert_eq!(table.connections(), 0);
    }

    #[test]
    fn a_connection_that_asks_too_often_ends() {
        let mut table = Table::new();
        table.take(1000, 1);
        for request in 0..REQUESTS_A_MINUTE {
            let now = at(10) + Duration::from_millis(u64::try_from(request).unwrap_or(0));
            assert_eq!(table.ask(1, &wake(100), now).0, Answer::Held);
        }
        assert_eq!(
            table.ask(1, &wake(100), at(11)),
            (
                Answer::TooOften,
                vec![Effect::Disarm { uid: 1000 }, Effect::Close(1)]
            )
        );
        // A minute later the next connection asks again.
        table.take(1000, 2);
        assert_eq!(table.ask(2, &wake(100), at(71)).0, Answer::Held);
    }

    #[test]
    fn requests_a_minute_apart_are_never_too_many() {
        let mut table = Table::new();
        table.take(1000, 1);
        for minute in 0..(2 * REQUESTS_A_MINUTE as u64) {
            let now = at(60 * minute);
            assert_eq!(table.ask(1, &wake(60 * minute + 30), now).0, Answer::Held);
        }
    }

    #[test]
    fn a_person_who_connects_too_often_is_refused_and_nobody_else() {
        let mut table = Table::new();
        for count in 0..CONNECTIONS_A_MINUTE {
            assert_eq!(table.may_connect(1000, at(10)), Ok(()), "{count}");
        }
        assert_eq!(
            table.may_connect(1000, at(20)),
            Err(Crowded::TooOften { uid: 1000 })
        );
        assert_eq!(table.may_connect(1001, at(20)), Ok(()));
        assert_eq!(table.may_connect(1000, at(70)), Ok(()), "a minute later");
        assert_eq!(
            Crowded::TooOften { uid: 1000 }.to_string(),
            "user 1000 connected more than 60 times in a minute"
        );
    }

    #[test]
    fn a_full_broker_refuses_a_new_person_and_takes_a_known_one_again() {
        let mut table = Table::new();
        for connection in 0..CONNECTIONS {
            let uid = 2000 + u32::try_from(connection).unwrap_or(0);
            table.take(uid, connection as u64);
        }
        assert_eq!(table.may_connect(9999, at(0)), Err(Crowded::Full));
        assert_eq!(table.may_connect(2000, at(0)), Ok(()));
        assert_eq!(
            Crowded::Full.to_string(),
            "the broker holds 256 connections already"
        );
    }

    mod model {
        use std::collections::BTreeMap;
        use std::time::Duration;

        use atomos_wake_interface::protocol::Answer;
        use proptest::prelude::*;

        use super::super::{Effect, HORIZON, Table};

        /// What a client does.
        #[derive(Debug, Clone)]
        enum Step {
            /// A person connects anew.
            Take(u32),
            /// A connection sends a record, a little later.
            Ask(u64, Vec<u8>, u64),
            /// A connection ends.
            Close(u64),
            /// A person's timer expires.
            Rang(u32),
        }

        /// Any step, among three persons and eight connections.
        fn step() -> impl Strategy<Value = Step> {
            prop_oneof![
                (1000_u32..1003).prop_map(Step::Take),
                (
                    0_u64..8,
                    prop_oneof![
                        (0_u64..2 * HORIZON.as_secs())
                            .prop_map(|seconds| (seconds * 1_000_000_000).to_le_bytes().to_vec()),
                        proptest::collection::vec(any::<u8>(), 0..12),
                    ],
                    0_u64..5_000,
                )
                    .prop_map(|(connection, record, later)| Step::Ask(connection, record, later)),
                (0_u64..8).prop_map(Step::Close),
                (1000_u32..1003).prop_map(Step::Rang),
            ]
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn the_timers_are_always_what_the_table_holds(
                steps in proptest::collection::vec(step(), 0..80)
            ) {
                let mut table = Table::new();
                // The timers as the effects set them.
                let mut timers: BTreeMap<u32, Duration> = BTreeMap::new();
                let mut now = Duration::from_secs(1);
                let mut next = 0_u64;
                for step in steps {
                    let effects = match step {
                        Step::Take(uid) => {
                            let connection = next % 8;
                            next += 1;
                            table.closed(connection)
                                .into_iter()
                                .chain(table.take(uid, connection))
                                .collect()
                        }
                        Step::Ask(connection, record, later) => {
                            now += Duration::from_millis(later);
                            let (answer, effects) = table.ask(connection, &record, now);
                            if let [Effect::Arm { at, .. }] = effects.as_slice() {
                                prop_assert_eq!(answer, Answer::Held);
                                prop_assert!(*at > now && at.saturating_sub(now) <= HORIZON);
                            }
                            effects
                        }
                        Step::Close(connection) => table.closed(connection),
                        Step::Rang(uid) => {
                            table.spent(uid);
                            timers.remove(&uid);
                            Vec::new()
                        }
                    };
                    for effect in effects {
                        match effect {
                            Effect::Arm { uid, at } => {
                                timers.insert(uid, at);
                            }
                            Effect::Disarm { uid } => {
                                timers.remove(&uid);
                            }
                            Effect::Close(_) => {}
                        }
                    }
                    for uid in 1000..1003 {
                        prop_assert_eq!(table.held(uid), timers.get(&uid).copied());
                    }
                }
            }
        }
    }
}
