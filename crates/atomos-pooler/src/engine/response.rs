// SPDX-License-Identifier: Apache-2.0

//! What the engine does with a server's message: matches it to the first
//! answer the connection owes, forwards the client's, reads the pooler's
//! own, and drops what the server skips after an error.

use std::sync::Arc;

use atomos_pgwire::backend::{self, Message};
use atomos_pgwire::classifier::{self, Pin};
use atomos_pgwire::frame;

use super::server::{Cycle, Expect, Expected, Owner, Purpose, Undo};
use super::session::Phase;
use super::{Action, ENDED, Engine, ServerId, foreign_encoding};
use crate::carry;
use crate::catalogue::{Catalogue, Row};

impl Engine {
    /// A whole message from a server connection.
    pub(super) fn server_message(&mut self, server_id: ServerId, bytes: &[u8]) -> Option<()> {
        let message = match backend::read(bytes[0], &bytes[frame::HEADER..]) {
            Ok(message) => message,
            Err(error) => {
                let why = format!(
                    "the server's message does not read: {}",
                    atomos_journal::said(&error)
                );
                self.server_broke(server_id, &why);
                return None;
            }
        };
        match message {
            Message::ParameterStatus { name, value } => {
                return self.reported(server_id, name, value, bytes);
            }
            Message::NoticeResponse(_) => return self.aside(server_id, bytes, false),
            Message::NotificationResponse { .. } => return self.aside(server_id, bytes, true),
            _ => {}
        }
        let Some(head) = self.servers.get(&server_id)?.flight.front() else {
            self.server_broke(server_id, "the server sent a message nobody asked for");
            return None;
        };
        let (owner, extended) = (head.owner, head.expect.is_extended());
        let ends = match (&head.expect, &message) {
            // The pooler closes only statements it prepared, outside any
            // transaction: a refusal is a server it does not understand.
            (_, Message::ErrorResponse(_)) if owner == Owner::Pooler(Purpose::Evict) => {
                self.server_broke(server_id, "the server refused to close a statement the pooler prepared");
                return None;
            }
            (_, Message::ErrorResponse(_)) if extended => {
                return self.failed(server_id, bytes);
            }
            (Expect::Query, Message::ReadyForQuery { .. })
            | (Expect::Parse, Message::ParseComplete)
            | (Expect::Bind, Message::BindComplete)
            | (Expect::Describe, Message::RowDescription { .. } | Message::NoData)
            | (Expect::Execute, Message::CommandComplete { .. } | Message::EmptyQueryResponse | Message::PortalSuspended)
            | (Expect::Close, Message::CloseComplete)
            | (Expect::Sync, Message::ReadyForQuery { .. }) => true,
            (
                Expect::Query,
                Message::RowDescription { .. }
                | Message::DataRow { .. }
                | Message::CommandComplete { .. }
                | Message::EmptyQueryResponse
                | Message::ErrorResponse(_)
                | Message::CopyInResponse
                | Message::CopyOutResponse
                | Message::CopyBothResponse
                | Message::CopyData
                | Message::CopyDone
                | Message::FunctionCallResponse { .. },
            )
            // An implicit transaction commits at its Sync, and its error
            // comes before the ReadyForQuery.
            | (Expect::Sync, Message::ErrorResponse(_))
            | (Expect::Describe, Message::ParameterDescription { .. })
            | (
                Expect::Execute,
                Message::DataRow { .. }
                | Message::CopyInResponse
                | Message::CopyOutResponse
                | Message::CopyBothResponse
                | Message::CopyData
                | Message::CopyDone,
            ) => false,
            _ => {
                self.server_broke(server_id, "the server answered out of the protocol's order");
                return None;
            }
        };
        if let Message::ReadyForQuery { status } = message {
            let server = self.servers.get_mut(&server_id)?;
            server.status = status;
            server.copying = false;
        }
        match owner {
            Owner::Client => self.forward(server_id, &message, bytes)?,
            Owner::Pooler(_) => self.read_own(server_id, &message)?,
        }
        if owner == Owner::Client
            && matches!(message, Message::CopyInResponse | Message::CopyBothResponse)
        {
            // The client's copy data goes on, though what it sent after
            // the copy waits for the query's end.
            let server = self.servers.get_mut(&server_id)?;
            server.copying = true;
            let id = server.lent?;
            self.flush(id, server_id)?;
        }
        if ends {
            return self.ended(server_id);
        }
        Some(())
    }

    /// A reported setting: kept for the connection, and told the client
    /// where it is lent one, is logged in and has not been told this value.
    /// A client encoding read otherwise than UTF-8 ends the session lent the
    /// connection, and the connection with it: the encoding changed where
    /// the pooler could not see it -- a block, a function, a setting named
    /// at run time -- and nothing the session sent after it is read. In the
    /// simple protocol and a fast-path call those messages wait for this
    /// answer; in an extended-query cycle the server reports at its `Sync`
    /// alone, and what the cycle ran meanwhile stays with the pin the
    /// change came with.
    fn reported(
        &mut self,
        server_id: ServerId,
        name: &[u8],
        value: &[u8],
        bytes: &[u8],
    ) -> Option<()> {
        let server = self.servers.get_mut(&server_id)?;
        server.reported.insert(name.to_vec(), value.to_vec());
        if name == b"client_encoding" && !classifier::reads_as_utf8(value) {
            match server.lent {
                Some(id) => self.end(id, "0A000", &foreign_encoding(value)),
                None => self.drop_server(server_id),
            }
            return None;
        }
        let id = server.lent?;
        let session = self
            .sessions
            .get_mut(&id)
            .filter(|session| session.phase == Phase::Ready)?;
        if session
            .reported
            .get(name)
            .is_some_and(|told| told.as_slice() == value)
        {
            return Some(());
        }
        session.reported.insert(name.to_vec(), value.to_vec());
        self.actions.push_back(Action::ToClient(id, bytes.to_vec()));
        Some(())
    }

    /// A notice or a notification, given the session the connection is
    /// lent to: a notification whoever's answer it comes among -- the
    /// server delivers what is pending before any query's `ReadyForQuery`,
    /// the pooler's own too -- and a notice where the answer is not the
    /// pooler's.
    fn aside(&mut self, server_id: ServerId, bytes: &[u8], notification: bool) -> Option<()> {
        let server = self.servers.get(&server_id)?;
        let own = server
            .flight
            .front()
            .is_some_and(|head| matches!(head.owner, Owner::Pooler(_)));
        let id = server.lent.filter(|_| notification || !own)?;
        self.actions.push_back(Action::ToClient(id, bytes.to_vec()));
        Some(())
    }

    /// An error in an extended-query cycle: what failed undone, and every
    /// answer expected of the messages the server skips to the next `Sync`
    /// dropped with what they would have made. The error is the client's --
    /// where a statement the pooler prepared for it failed, in its place.
    fn failed(&mut self, server_id: ServerId, bytes: &[u8]) -> Option<()> {
        let server = self.servers.get_mut(&server_id)?;
        let mut dropped: Vec<Expected> = server.flight.pop_front().into_iter().collect();
        while server
            .flight
            .front()
            .is_some_and(|next| next.expect != Expect::Sync)
        {
            dropped.extend(server.flight.pop_front());
        }
        if server.flight.is_empty() {
            server.cycle = Cycle::Skipping;
        }
        // Which unnamed statement the connection holds is not known where
        // the server skipped a message that would have changed it, or
        // refused the pooler's own -- unless a message sent after the
        // cycle changes it again: it is made again before it is used.
        let touched = dropped.iter().enumerate().any(|(at, expected)| {
            matches!(expected.undo, Undo::Connection)
                || (at > 0 && matches!(expected.undo, Undo::Unnamed { .. }))
        });
        let later = server
            .flight
            .iter()
            .any(|expected| matches!(expected.undo, Undo::Connection | Undo::Unnamed { .. }));
        if touched && !later {
            server.unnamed_parsed = false;
        }
        for expected in &dropped {
            server.undo(&expected.undo);
            if expected.holds {
                server.hold -= 1;
            }
        }
        let id = server.lent?;
        let session = self.sessions.get_mut(&id)?;
        // Undone last first: a name closed and prepared again in the cycle
        // is the earlier statement's once both are undone. The first is the
        // message that failed; the rest the server skipped.
        for (at, expected) in dropped.iter().enumerate().rev() {
            match &expected.undo {
                // The name may have been closed and prepared again since,
                // and then it is the later statement's.
                Undo::Statement {
                    name: Some(name),
                    key,
                }
                | Undo::Named { name, key } => {
                    if session
                        .statements
                        .get(name)
                        .is_some_and(|prepared| prepared.key == *key)
                    {
                        session.statements.remove(name);
                    }
                }
                Undo::Closed { name, prepared } => {
                    session
                        .statements
                        .entry(name.clone())
                        .or_insert_with(|| Arc::clone(prepared));
                }
                Undo::Unnamed {
                    before,
                    before_version,
                    version,
                } if session.unnamed_version == *version => {
                    if at == 0 {
                        session.unnamed = None;
                        session.unnamed_version = session.fresh_version();
                    } else {
                        session.unnamed.clone_from(before);
                        session.unnamed_version = *before_version;
                    }
                }
                // Changed again by what the session sent later, and kept.
                Undo::Unnamed { .. }
                | Undo::Connection
                | Undo::Statement { name: None, .. }
                | Undo::Nothing => {}
            }
        }
        self.actions.push_back(Action::ToClient(id, bytes.to_vec()));
        self.answer_synthetics(server_id)?;
        self.settle(server_id)
    }

    /// A message of the client's answer, forwarded; what it says of the
    /// session's state taken in.
    fn forward(&mut self, server_id: ServerId, message: &Message<'_>, bytes: &[u8]) -> Option<()> {
        let server = self.servers.get_mut(&server_id)?;
        let id = server.lent?;
        self.actions.push_back(Action::ToClient(id, bytes.to_vec()));
        let Message::CommandComplete { tag } = message else {
            return Some(());
        };
        let everything = *tag == b"DISCARD ALL";
        if !everything && *tag != b"DEALLOCATE ALL" {
            return Some(());
        }
        // Every prepared statement is gone, the pooler's on the connection
        // among them; with DISCARD ALL, every setting, lock, listen,
        // temporary object and holdable cursor too. What it does not undo
        // -- a library loaded, the random seed, a dblink connection, what a
        // block, a function, SQL nobody could read or SQL read in another
        // encoding did -- still pins.
        server.statements.clear();
        server.unnamed_parsed = false;
        let session = self.sessions.get_mut(&id)?;
        session.statements.clear();
        session.snapshot = true;
        if everything {
            session.pins.retain(|pin| !DISCARDED.contains(pin));
            session.replace_unnamed(None);
        }
        Some(())
    }

    /// A message of the pooler's own answer, read.
    fn read_own(&mut self, server_id: ServerId, message: &Message<'_>) -> Option<()> {
        let server = self.servers.get_mut(&server_id)?;
        match message {
            Message::DataRow { values } => server.rows.push(
                values
                    .iter()
                    .map(|value| value.map(<[u8]>::to_vec))
                    .collect(),
            ),
            Message::ErrorResponse(fields) => {
                let said = fields.get(b'M').unwrap_or_default();
                server.failure = Some(String::from_utf8_lossy(said).into_owned());
            }
            _ => {}
        }
        Some(())
    }

    /// The first answer owed, ended: the pooler's own read to its end, the
    /// pooler's next answers given, and what follows settled.
    fn ended(&mut self, server_id: ServerId) -> Option<()> {
        let server = self.servers.get_mut(&server_id)?;
        let ended = server.flight.pop_front()?;
        if ended.holds {
            server.hold -= 1;
        }
        let rows = std::mem::take(&mut server.rows);
        let failure = server.failure.take();
        let id = server.lent?;
        let completed = matches!(ended.expect, Expect::Query | Expect::Sync);
        match ended.owner {
            Owner::Pooler(Purpose::Replay) if completed => {
                if let Some(failure) = failure {
                    let message = format!(
                        "the atomos pooler could not make the session's state on another connection: {failure}"
                    );
                    self.end(id, ENDED, &message);
                    return None;
                }
            }
            Owner::Pooler(Purpose::Snapshot) if completed => {
                let Some(read) = carry::read(&rows).filter(|_| failure.is_none()) else {
                    let message = format!(
                        "the atomos pooler could not read the session's state back: {}",
                        failure
                            .as_deref()
                            .unwrap_or("the server's answer did not read")
                    );
                    self.end(id, ENDED, &message);
                    return None;
                };
                server.state = read.state.clone();
                let session = self.sessions.get_mut(&id)?;
                session.state = read.state;
                if read.undivided {
                    session.pins.insert(Pin::UndividedStatement);
                }
            }
            Owner::Pooler(Purpose::Catalogue(generation)) if completed => {
                let read: Option<Vec<Row>> =
                    rows.iter().map(|row| Row::read(&borrowed(row))).collect();
                let name = server.pool.database.clone();
                let database = self.databases.get_mut(&name)?;
                let read = read.filter(|_| failure.is_none());
                let succeeded = read.is_some();
                match read {
                    // A read of an earlier generation than the one held,
                    // ending after it, is dropped.
                    Some(rows) => {
                        if generation > database.read {
                            database.catalogue = Catalogue::of(&rows);
                            database.read = generation;
                        }
                    }
                    // Asked again when the next transaction ends, not at
                    // once: a read that fails each time is not sent in a
                    // loop.
                    None => database.lost(generation),
                }
                if database.current() {
                    self.judge_again(server_id)?;
                } else if succeeded && database.unasked() {
                    // Changed again while it was read: read once more, here
                    // or on another connection at rest, once this one is
                    // settled.
                    self.answer_synthetics(server_id)?;
                    self.settle(server_id);
                    return self.reread(&name);
                }
            }
            _ => {}
        }
        self.answer_synthetics(server_id)?;
        self.settle(server_id)
    }
}

/// The pins `DISCARD ALL` clears: it closes every cursor, unlistens every
/// channel, releases every advisory lock, drops every temporary object and
/// deallocates every prepared statement. It resets every setting too, but
/// a setting named at run time may have been the client encoding, under
/// which SQL the pooler read otherwise ran: what that did is not known, as
/// with an anonymous block, and still pins.
const DISCARDED: [Pin; 5] = [
    Pin::Listen,
    Pin::AdvisoryLock,
    Pin::TemporaryObject,
    Pin::HoldableCursor,
    Pin::UndividedStatement,
];

/// A row's values, borrowed.
fn borrowed(row: &[Option<Vec<u8>>]) -> Vec<Option<&[u8]>> {
    row.iter().map(Option::as_deref).collect()
}
