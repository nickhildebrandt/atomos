// SPDX-License-Identifier: Apache-2.0

//! A server connection as the engine keeps it: what it holds, whom it is
//! lent to, and the answers it still owes, each with whom it belongs to.
//!
//! Every message the pooler sends a server is answered in order, so the
//! engine keeps one [`Expected`] per message that is answered, in the order
//! they were sent. An answer belongs to the first of them: the client's is
//! forwarded, the pooler's own is read and swallowed. After an error in an
//! extended-query cycle the server skips every message up to the next
//! `Sync`, and so the engine drops what it expected of them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use atomos_pgwire::backend::Status;

use super::session::{Key, Prepared};
use super::{PoolKey, SessionId};
use crate::carry::State;

/// Whom an answer belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owner {
    /// The client of this session, lent the connection: forwarded to it.
    Client(SessionId),
    /// The pooler itself: read and swallowed.
    Pooler(Purpose),
}

impl Owner {
    /// The session an answer is for: the client's own, or the pooler's
    /// made for one; none for the pooler's work for the connection or the
    /// database.
    pub(crate) fn session(self) -> Option<SessionId> {
        match self {
            Owner::Client(id)
            | Owner::Pooler(Purpose::Replay(id) | Purpose::Snapshot(id) | Purpose::Prepare(id)) => {
                Some(id)
            }
            Owner::Pooler(Purpose::Catalogue(_) | Purpose::Evict) => None,
        }
    }
}

/// What the pooler sent a message of its own for, and for whom: the
/// session it works for, or the database's generation it reads. Each of
/// `Replay`, `Snapshot` and `Catalogue` is a simple query, whose answer
/// ends at its `ReadyForQuery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// To make this session's state on the connection it is lent.
    Replay(SessionId),
    /// To read this session's state back.
    Snapshot(SessionId),
    /// To read the database's catalogue, in this generation of it.
    Catalogue(u64),
    /// To prepare a statement this session prepared elsewhere, or to clear
    /// the connection's unnamed statement for it.
    Prepare(SessionId),
    /// To close statements the connection's cache lets go.
    Evict,
}

/// What a message sent is answered with, which ends what it expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Expect {
    /// A simple query or a fast-path call: everything up to `ReadyForQuery`.
    Query,
    /// `ParseComplete`.
    Parse,
    /// `BindComplete`.
    Bind,
    /// `RowDescription` or `NoData`, a `ParameterDescription` before it.
    Describe,
    /// Rows, copied data, then `CommandComplete`, `EmptyQueryResponse` or
    /// `PortalSuspended`.
    Execute,
    /// `CloseComplete`.
    Close,
    /// `ReadyForQuery`.
    Sync,
    /// Nothing from the server: an answer the pooler gives the client
    /// itself, in its place in the order.
    Synthetic(Vec<u8>),
}

impl Expect {
    /// Whether this is one of the extended-query cycle's messages, after
    /// whose error the server skips to the next `Sync`.
    pub(crate) fn is_extended(&self) -> bool {
        matches!(
            self,
            Expect::Parse
                | Expect::Bind
                | Expect::Describe
                | Expect::Execute
                | Expect::Close
                | Expect::Synthetic(_)
        )
    }
}

/// Where a connection is in an extended-query cycle. A cycle ended by
/// `Flush` rather than `Sync` leaves the server in its implicit transaction,
/// its portals open, and one whose error came with nothing more expected
/// leaves it skipping every message to the next `Sync`: neither connection
/// can be given back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cycle {
    /// None is open: every one sent ended with its `Sync`.
    Closed,
    /// One of its messages was sent, and the `Sync` that ends it not yet.
    Open,
    /// It failed, and the server skips everything to the next `Sync`.
    Skipping,
}

impl Cycle {
    /// The cycle after a message answered as `expect` says is sent to the
    /// server (PostgreSQL's protocol, "Extended Query"): a `Sync` ends it,
    /// whatever it was; any other message of the extended protocol opens
    /// it, or leaves it skipping; a simple query or a fast-path call leaves
    /// it as it is; and an answer the pooler gives itself is no message the
    /// server sees.
    pub(crate) fn sent(self, expect: &Expect) -> Cycle {
        match (self, expect) {
            (_, Expect::Sync) => Cycle::Closed,
            (Cycle::Skipping, _) | (_, Expect::Query | Expect::Synthetic(_)) => self,
            (
                _,
                Expect::Parse | Expect::Bind | Expect::Describe | Expect::Execute | Expect::Close,
            ) => Cycle::Open,
        }
    }

    /// The cycle after an error in it: the server skips everything to the
    /// next `Sync`, and so where `synced` -- a `Sync` was sent after the
    /// message that failed -- that `Sync` ends it as it would have, and
    /// where none was, it skips what comes until one does.
    pub(crate) fn failed(self, synced: bool) -> Cycle {
        if synced { self } else { Cycle::Skipping }
    }
}

/// What to undo when a `Parse` or `Close` the server never completed is
/// dropped: the server skips it after an error earlier in its cycle, and
/// with it what the pooler had already taken it to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Undo {
    /// Nothing.
    Nothing,
    /// The session does not hold its name for a statement the pooler
    /// answered the `Parse` of, the connection holding its text already.
    Named {
        /// The session's name for it.
        name: Vec<u8>,
        /// The key of the statement under that name.
        key: Key,
    },
    /// The session holds again a statement the pooler answered the `Close`
    /// of.
    Closed {
        /// The session's name for it.
        name: Vec<u8>,
        /// The statement.
        prepared: Arc<Prepared>,
    },
    /// The connection does not hold the statement under this key, and the
    /// session, where named, does not hold its own name for it.
    Statement {
        /// The key the connection cached it by.
        key: Key,
        /// The session's name for it, where the session made it now.
        name: Option<Vec<u8>>,
    },
    /// The connection's unnamed statement, which the pooler made the
    /// session's: not known where the server skipped or refused it.
    Connection,
    /// The session's unnamed statement as it was before: a `Parse` of the
    /// unnamed statement, a `Close` of it or a query, dropped. PostgreSQL
    /// drops the old one before it runs the message -- so where the message
    /// itself failed the session has none -- and keeps it where the message
    /// was skipped. Undone only where nothing the session sent later, and
    /// kept, changed it again.
    Unnamed {
        /// The session's unnamed statement before the message.
        before: Option<Arc<Prepared>>,
        /// The version of the unnamed statement before the message.
        before_version: u64,
        /// The version the message made.
        version: u64,
    },
}

/// One answer expected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Expected {
    /// Whom it belongs to.
    pub(crate) owner: Owner,
    /// What ends it.
    pub(crate) expect: Expect,
    /// Whether the client's messages wait for it.
    pub(crate) holds: bool,
    /// What to undo if it is dropped.
    pub(crate) undo: Undo,
}

/// One server connection.
#[derive(Debug)]
pub(crate) struct Server {
    /// The pool it belongs to.
    pub(crate) pool: PoolKey,
    /// The session it is lent to.
    pub(crate) lent: Option<SessionId>,
    /// The session it was lent to last.
    pub(crate) last_session: Option<SessionId>,
    /// Bytes read that do not yet make a whole message.
    pub(crate) inbound: Vec<u8>,
    /// The answers it owes, in order.
    pub(crate) flight: VecDeque<Expected>,
    /// The session state it holds.
    pub(crate) state: State,
    /// Its prepared statements, by their key: the name they have on it and
    /// when they were used last.
    pub(crate) statements: BTreeMap<Key, (Vec<u8>, u64)>,
    /// The number the next statement's name is made from.
    pub(crate) next_statement: u64,
    /// A clock of uses, for the cache to let the least used go.
    pub(crate) uses: u64,
    /// The reported settings, as its `ParameterStatus` said them.
    pub(crate) reported: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Its transaction status at its last `ReadyForQuery`.
    pub(crate) status: Status,
    /// How many of the pooler's queries must end before the client's
    /// messages go on.
    pub(crate) hold: usize,
    /// Whether the pooler's work at the end of a lending was sent.
    pub(crate) finishing: bool,
    /// Whether its unnamed statement is the session's: none where the
    /// session has none.
    pub(crate) unnamed_parsed: bool,
    /// The portals bound to a statement the client's next messages wait
    /// for (`Engine::unsettles`): their `Execute`'s answer.
    pub(crate) holding: BTreeSet<Vec<u8>>,
    /// Where it is in an extended-query cycle.
    pub(crate) cycle: Cycle,
    /// Whether it takes the client's copy data: a `COPY ... FROM STDIN`
    /// or a copy both ways, from its response to the `ReadyForQuery`
    /// after it.
    pub(crate) copying: bool,
    /// The rows of the pooler's query being answered.
    pub(crate) rows: Vec<Vec<Option<Vec<u8>>>>,
    /// The error of the pooler's query being answered, where it failed.
    pub(crate) failure: Option<String>,
}

impl Server {
    /// A connection just opened, saying these reported settings.
    pub(crate) fn new(pool: PoolKey, reported: BTreeMap<Vec<u8>, Vec<u8>>) -> Server {
        Server {
            pool,
            lent: None,
            last_session: None,
            inbound: Vec::new(),
            flight: VecDeque::new(),
            state: State::default(),
            statements: BTreeMap::new(),
            next_statement: 1,
            uses: 0,
            reported,
            status: Status::Idle,
            hold: 0,
            finishing: false,
            unnamed_parsed: false,
            holding: BTreeSet::new(),
            cycle: Cycle::Closed,
            copying: false,
            rows: Vec::new(),
            failure: None,
        }
    }

    /// The name a statement has on this connection, where it has it, its
    /// use counted.
    pub(crate) fn cached(&mut self, key: &Key) -> Option<Vec<u8>> {
        self.uses += 1;
        let uses = self.uses;
        self.statements.get_mut(key).map(|(name, used)| {
            *used = uses;
            name.clone()
        })
    }

    /// A name for a statement new on this connection, cached under `key`.
    pub(crate) fn cache(&mut self, key: Key) -> Vec<u8> {
        let name = format!("atomos/{}", self.next_statement).into_bytes();
        self.next_statement += 1;
        self.uses += 1;
        self.statements.insert(key, (name.clone(), self.uses));
        name
    }

    /// The names of the least used statements beyond `keep`, taken out of
    /// the cache.
    pub(crate) fn evicted(&mut self, keep: usize) -> Vec<Vec<u8>> {
        let mut by_use: Vec<(u64, Key)> = self
            .statements
            .iter()
            .map(|(key, (_, used))| (*used, key.clone()))
            .collect();
        by_use.sort_unstable();
        let excess = self.statements.len().saturating_sub(keep);
        by_use
            .into_iter()
            .take(excess)
            .filter_map(|(_, key)| self.statements.remove(&key).map(|(name, _)| name))
            .collect()
    }

    /// Whether the client's message goes on now: nothing holds the
    /// client's messages, or the server takes copy data and this is some.
    pub(crate) fn passes(&self, message: &[u8]) -> bool {
        self.hold == 0 || (self.copying && matches!(message.first(), Some(b'd' | b'c' | b'f')))
    }

    /// Undoes what a `Parse` dropped or failed had cached.
    pub(crate) fn undo(&mut self, undo: &Undo) {
        if let Undo::Statement { key, .. } = undo {
            self.statements.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    /// Whom an answer is for (oracle: what each purpose is sent for, as
    /// [`super::Purpose`] states it).
    mod owners {
        use super::super::{Owner, Purpose};
        use crate::engine::SessionId;

        /// Verifies: REQ-CI-6162. Technique: partition, every owner.
        /// Oracle: specification.
        #[test]
        fn an_answer_names_the_session_it_is_for_where_it_is_for_one() {
            let id = SessionId(4);
            let owners = [
                (Owner::Client(id), Some(id)),
                (Owner::Pooler(Purpose::Replay(id)), Some(id)),
                (Owner::Pooler(Purpose::Snapshot(id)), Some(id)),
                (Owner::Pooler(Purpose::Prepare(id)), Some(id)),
                (Owner::Pooler(Purpose::Catalogue(2)), None),
                (Owner::Pooler(Purpose::Evict), None),
            ];
            for (owner, session) in owners {
                assert_eq!(owner.session(), session, "{owner:?}");
            }
        }
    }

    /// A connection's extended-query cycle, every state against every
    /// message the engine sends and every error (oracle: PostgreSQL's
    /// protocol, "Extended Query": a `Sync` ends a cycle; every other
    /// message of the extended protocol belongs to the open one; after an
    /// error the server skips everything to the next `Sync`; a simple
    /// query is no part of a cycle; and the pooler's own answer is no
    /// message the server sees).
    mod cycles {
        use super::super::{Cycle, Expect};

        /// Verifies: REQ-CI-6162, REQ-DATABASE-3. Technique:
        /// state-transition, every state and every message. Oracle:
        /// specification.
        #[test]
        fn a_message_sent_moves_the_cycle_as_the_protocol_says() {
            use Cycle::{Closed, Open, Skipping};
            let messages = [
                Expect::Query,
                Expect::Parse,
                Expect::Bind,
                Expect::Describe,
                Expect::Execute,
                Expect::Close,
                Expect::Sync,
                Expect::Synthetic(Vec::new()),
            ];
            // Each row a state, each column a message in the order above.
            let table = [
                (
                    Closed,
                    [Closed, Open, Open, Open, Open, Open, Closed, Closed],
                ),
                (Open, [Open, Open, Open, Open, Open, Open, Closed, Open]),
                (
                    Skipping,
                    [
                        Skipping, Skipping, Skipping, Skipping, Skipping, Skipping, Closed,
                        Skipping,
                    ],
                ),
            ];
            for (state, row) in table {
                for (message, next) in messages.iter().zip(row) {
                    assert_eq!(state.sent(message), next, "{state:?} {message:?}");
                }
            }
        }

        /// Verifies: REQ-CI-6162, REQ-DATABASE-3. Technique:
        /// state-transition, every state with and without a `Sync` sent
        /// after the message that failed. Oracle: specification.
        #[test]
        fn an_error_skips_to_a_sync_or_waits_for_one() {
            for state in [Cycle::Closed, Cycle::Open, Cycle::Skipping] {
                assert_eq!(state.failed(true), state, "{state:?}");
                assert_eq!(state.failed(false), Cycle::Skipping, "{state:?}");
            }
        }
    }
}
