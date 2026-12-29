// SPDX-License-Identifier: Apache-2.0

//! What the engine does with a server's message: matches it to the first
//! answer the connection owes, forwards the client's, reads the pooler's
//! own, and drops what the server skips after an error.

use std::ops::ControlFlow::{Break, Continue};
use std::sync::Arc;

use atomos_pgwire::backend::{self, Message};
use atomos_pgwire::classifier::{self, Pin};
use atomos_pgwire::frame;

use super::server::{Expect, Expected, Owner, Purpose, Undo};
use super::session::Phase;
use super::{Action, ENDED, Engine, ServerId, SessionId, Step, Stop, foreign_encoding, known};
use crate::carry;
use crate::catalogue::{Catalogue, Row};

impl Engine {
    /// A whole message from a server connection. It stops as
    /// [`Stop::Ended`] where it closed the connection: broken, or with the
    /// session lent it.
    pub(super) fn server_message(&mut self, server_id: ServerId, bytes: &[u8]) -> Step {
        let message = match backend::read(bytes[0], &bytes[frame::HEADER..]) {
            Ok(message) => message,
            Err(error) => {
                let why = format!(
                    "the server's message does not read: {}",
                    atomos_error::said(&error)
                );
                self.server_broke(server_id, &why);
                return Break(Stop::Ended);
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
        // The answer owed first, read where it stands: taken off only where
        // it is used -- by the failed cycle, or at the end it reaches once
        // what the message says is done --, so that a step that stops on
        // the way leaves it owed, and a connection that breaks forgets it
        // with the rest -- a read of the catalogue among it asked again
        // elsewhere.
        let Some(head) = known(self.servers.get(&server_id))?.flight.front() else {
            self.server_broke(server_id, "the server sent a message nobody asked for");
            return Break(Stop::Ended);
        };
        let (owner, extended) = (head.owner, head.expect.is_extended());
        let ends = match (&head.expect, &message) {
            // An error in an extended-query cycle is the session's whose
            // message failed: the client's own, or the pooler's prepared for
            // it. The one cycle no session owns is the pooler's eviction,
            // which closes only statements it prepared, outside any
            // transaction: a refusal there is a server it does not
            // understand.
            (_, Message::ErrorResponse(_)) if extended || owner == Owner::Pooler(Purpose::Evict) => {
                if let Some(id) = owner.session() {
                    let head = known(known(self.servers.get_mut(&server_id))?.flight.pop_front())?;
                    return self.failed(server_id, id, head, bytes);
                }
                self.server_broke(server_id, "the server refused to close a statement the pooler prepared");
                return Break(Stop::Ended);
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
                return Break(Stop::Ended);
            }
        };
        if let Message::ReadyForQuery { status } = message {
            let server = known(self.servers.get_mut(&server_id))?;
            server.status = status;
            server.copying = false;
        }
        match owner {
            Owner::Client(id) => self.forward(server_id, id, &message, bytes)?,
            Owner::Pooler(_) => self.read_own(server_id, &message)?,
        }
        if let Owner::Client(id) = owner
            && matches!(message, Message::CopyInResponse | Message::CopyBothResponse)
        {
            // The client's copy data goes on, though what it sent after
            // the copy waits for the query's end.
            known(self.servers.get_mut(&server_id))?.copying = true;
            self.flush(id, server_id)?;
        }
        if !ends {
            return Continue(());
        }
        let ended = known(known(self.servers.get_mut(&server_id))?.flight.pop_front())?;
        self.ended(server_id, &ended)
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
    /// change came with. A connection lent to nobody keeps it for the
    /// session it is lent next, which is told every setting as it logs in.
    fn reported(&mut self, server_id: ServerId, name: &[u8], value: &[u8], bytes: &[u8]) -> Step {
        let server = known(self.servers.get_mut(&server_id))?;
        server.reported.insert(name.to_vec(), value.to_vec());
        if name == b"client_encoding" && !classifier::reads_as_utf8(value) {
            match server.lent {
                Some(id) => self.end(id, "0A000", &foreign_encoding(value)),
                None => self.drop_server(server_id),
            }
            return Break(Stop::Ended);
        }
        if let Some(id) = server.lent {
            let session = known(self.sessions.get_mut(&id))?;
            let told = session
                .reported
                .get(name)
                .is_some_and(|told| told.as_slice() == value);
            if session.phase == Phase::Ready && !told {
                session.reported.insert(name.to_vec(), value.to_vec());
                self.actions.push_back(Action::ToClient(id, bytes.to_vec()));
            }
        }
        Continue(())
    }

    /// A notice or a notification, given the session the connection is
    /// lent to: a notification whoever's answer it comes among -- the
    /// server delivers what is pending before any query's `ReadyForQuery`,
    /// the pooler's own too -- and a notice where the answer is not the
    /// pooler's.
    /// Where the connection is lent to nobody, or a notice comes among the
    /// pooler's own answers, it is told nobody.
    fn aside(&mut self, server_id: ServerId, bytes: &[u8], notification: bool) -> Step {
        let server = known(self.servers.get(&server_id))?;
        let own = server
            .flight
            .front()
            .is_some_and(|head| matches!(head.owner, Owner::Pooler(_)));
        if let Some(id) = server.lent.filter(|_| notification || !own) {
            self.actions.push_back(Action::ToClient(id, bytes.to_vec()));
        }
        Continue(())
    }

    /// An error in an extended-query cycle: what failed undone, and every
    /// answer expected of the messages the server skips to the next `Sync`
    /// dropped with what they would have made. The error is the client's --
    /// where a statement the pooler prepared for it failed, in its place.
    /// `head` is the answer the error ends, taken off the connection, and
    /// `id` the session it is for.
    fn failed(&mut self, server_id: ServerId, id: SessionId, head: Expected, bytes: &[u8]) -> Step {
        let server = known(self.servers.get_mut(&server_id))?;
        let mut dropped = vec![head];
        while server
            .flight
            .front()
            .is_some_and(|next| next.expect != Expect::Sync)
        {
            dropped.extend(server.flight.pop_front());
        }
        server.cycle = server.cycle.failed(!server.flight.is_empty());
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
        self.undo_failed(id, &dropped, bytes)?;
        self.answer_synthetics(server_id)?;
        self.settle(server_id)
    }

    /// What a failed cycle had the session hold, undone, and the error
    /// told it.
    fn undo_failed(&mut self, id: SessionId, dropped: &[Expected], bytes: &[u8]) -> Step {
        let session = known(self.sessions.get_mut(&id))?;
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
        Continue(())
    }

    /// A message of the client's answer, forwarded to the session `id` it
    /// belongs to; what it says of the session's state taken in.
    fn forward(
        &mut self,
        server_id: ServerId,
        id: SessionId,
        message: &Message<'_>,
        bytes: &[u8],
    ) -> Step {
        self.actions.push_back(Action::ToClient(id, bytes.to_vec()));
        let Message::CommandComplete { tag } = message else {
            return Continue(());
        };
        let everything = *tag == b"DISCARD ALL";
        if !everything && *tag != b"DEALLOCATE ALL" {
            return Continue(());
        }
        let server = known(self.servers.get_mut(&server_id))?;
        // Every prepared statement is gone, the pooler's on the connection
        // among them; with DISCARD ALL, every setting, lock, listen,
        // temporary object and holdable cursor too. What it does not undo
        // -- a library loaded, the random seed, a dblink connection, what a
        // block, a function, SQL nobody could read or SQL read in another
        // encoding did -- still pins.
        server.statements.clear();
        server.unnamed_parsed = false;
        let session = known(self.sessions.get_mut(&id))?;
        session.statements.clear();
        session.snapshot = true;
        if everything {
            session.pins.retain(|pin| !DISCARDED.contains(pin));
            session.replace_unnamed(None);
        }
        Continue(())
    }

    /// A message of the pooler's own answer, read.
    fn read_own(&mut self, server_id: ServerId, message: &Message<'_>) -> Step {
        let server = known(self.servers.get_mut(&server_id))?;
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
        Continue(())
    }

    /// The answer owed first, `ended` and taken off the connection: the
    /// pooler's own read to its end by what it was for, the pooler's next
    /// answers given, and what follows settled. The client's answer, and
    /// the pooler's for a statement it prepared or let go, need nothing
    /// more.
    fn ended(&mut self, server_id: ServerId, ended: &Expected) -> Step {
        let server = known(self.servers.get_mut(&server_id))?;
        if ended.holds {
            server.hold -= 1;
        }
        let rows = std::mem::take(&mut server.rows);
        let failure = server.failure.take();
        match ended.owner {
            Owner::Pooler(Purpose::Replay(id)) => self.replayed(id, failure)?,
            Owner::Pooler(Purpose::Snapshot(id)) => {
                self.read_back(server_id, id, &rows, failure.as_deref())?;
            }
            Owner::Pooler(Purpose::Catalogue(generation)) => {
                return self.catalogue_read(server_id, generation, &rows, failure.as_deref());
            }
            Owner::Client(_) | Owner::Pooler(Purpose::Prepare(_) | Purpose::Evict) => {}
        }
        self.answer_synthetics(server_id)?;
        self.settle(server_id)
    }

    /// The session's state made on the connection it is lent: the session
    /// ended where the server refused to make it.
    fn replayed(&mut self, id: SessionId, failure: Option<String>) -> Step {
        let Some(failure) = failure else {
            return Continue(());
        };
        let message = format!(
            "the atomos pooler could not make the session's state on another connection: {failure}"
        );
        self.end(id, ENDED, &message);
        Break(Stop::Ended)
    }

    /// The session's state read back from the connection it is lent: what
    /// the connection and the session hold now, and a pin where a statement
    /// of it could not be divided -- the session ended where the state
    /// could not be read.
    fn read_back(
        &mut self,
        server_id: ServerId,
        id: SessionId,
        rows: &[Vec<Option<Vec<u8>>>],
        failure: Option<&str>,
    ) -> Step {
        let Some(read) = carry::read(rows).filter(|_| failure.is_none()) else {
            let message = format!(
                "the atomos pooler could not read the session's state back: {}",
                failure.unwrap_or("the server's answer did not read")
            );
            self.end(id, ENDED, &message);
            return Break(Stop::Ended);
        };
        known(self.servers.get_mut(&server_id))?.state = read.state.clone();
        let session = known(self.sessions.get_mut(&id))?;
        session.state = read.state;
        if read.undivided {
            session.pins.insert(Pin::UndividedStatement);
        }
        Continue(())
    }

    /// The database's catalogue read in `generation`, on whichever
    /// connection, lent or not: taken where it is later than the one held,
    /// and asked again when the next transaction ends where it failed; the
    /// sessions kept for it judged again once it is current, and read once
    /// more where it changed again while it was read -- here or on another
    /// connection at rest, once this one is settled.
    fn catalogue_read(
        &mut self,
        server_id: ServerId,
        generation: u64,
        rows: &[Vec<Option<Vec<u8>>>],
        failure: Option<&str>,
    ) -> Step {
        let read: Option<Vec<Row>> = rows.iter().map(|row| Row::read(&borrowed(row))).collect();
        let name = known(self.servers.get(&server_id))?.pool.database.clone();
        let database = known(self.databases.get_mut(&name))?;
        let read = read.filter(|_| failure.is_none());
        let succeeded = read.is_some();
        match read {
            // A read of an earlier generation than the one held, ending
            // after it, is dropped.
            Some(rows) => {
                if generation > database.read {
                    database.catalogue = Catalogue::of(&rows);
                    database.read = generation;
                }
            }
            // Asked again when the next transaction ends, not at once: a
            // read that fails each time is not sent in a loop.
            None => database.lost(generation),
        }
        // Changed again while it was read: a read that failed is not sent
        // again at once.
        let again = succeeded && !database.current() && database.unasked();
        if database.current() {
            self.judge_again(server_id, &name);
        }
        self.answer_synthetics(server_id)?;
        let settled = self.settle(server_id);
        if again {
            self.reread(&name);
        }
        settled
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
