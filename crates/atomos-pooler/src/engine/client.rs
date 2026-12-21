// SPDX-License-Identifier: Apache-2.0

//! What the engine does with a client's message: holds it until the
//! session has a connection that takes it, then forwards it -- statement
//! names put in the pooler's own, statements the connection lacks prepared
//! before it -- and keeps what the server's answers will be matched
//! against.

use std::sync::Arc;

use atomos_pgwire::backend::{self, Status};
use atomos_pgwire::classifier::{self, Clear, Effects, Pin};
use atomos_pgwire::frame;
use atomos_pgwire::frontend::{self, Message, Target};
use atomos_pgwire::lexer::{self, Kind, Token};

use super::server::{Cycle, Expect, Expected, Owner, Purpose, Undo};
use super::session::{Key, Phase, Prepared};
use super::{Action, Engine, ServerId, SessionId};

/// The prefix of a name no statement on a connection has: the pooler's
/// own are `atomos/<n>`.
const UNKNOWN: &[u8] = b"atomos/-";

/// The prefix of the names of the pooler's own statements, which a
/// client's SQL may not name: a session that dropped one and prepared
/// another under its name would have other sessions run its statement.
const RESERVED: &[u8] = b"atomos/";

/// The name of the statement the pooler prepares for a client's
/// `DEALLOCATE` of a statement prepared through the protocol to drop: the
/// server answers it as it answers the client's, and no connection holds
/// the client's statement under the client's name.
const DEALLOCATED: &[u8] = b"atomos/deallocate";

/// The SQLSTATE of a session ended for naming the pooler's own
/// statements: `reserved_name`.
const RESERVED_NAME: &str = "42939";

/// The SQLSTATE of a session ended for sending more than the pooler holds
/// while it waits: `configuration_limit_exceeded`.
const TOO_MUCH_WAITING: &str = "53400";

impl Engine {
    /// A whole message from a client: handled now where its connection
    /// takes it, held otherwise and a connection asked for.
    pub(super) fn client_message(&mut self, id: SessionId, message: Vec<u8>) -> Option<()> {
        if message.first() == Some(&b'X') {
            // PostgreSQL runs every message it read before a Terminate: the
            // session ends once those it sent are answered.
            let session = self.sessions.get_mut(&id)?;
            let answering = session
                .server
                .and_then(|server| self.servers.get(&server))
                .is_some_and(|server| !server.flight.is_empty());
            if session.pending.is_empty() && !answering {
                self.client_closed(id);
            } else {
                session.wait(message);
            }
            return Some(());
        }
        let session = self.sessions.get(&id)?;
        let lent = session.server;
        let takes = session.phase == Phase::Ready
            && session.pending.is_empty()
            && lent
                .and_then(|server| self.servers.get(&server))
                .is_some_and(|server| server.passes(&message) && !server.finishing);
        match lent {
            // A message the pooler answers itself, or one that is answered
            // by nothing, may leave the connection at rest.
            Some(server) if takes => {
                self.handle(id, server, &message);
                self.settle(server)
            }
            _ if !session.pending.is_empty()
                && session.waiting + message.len() > self.limits.pending =>
            {
                let message = format!(
                    "the client sent more than the {} bytes the atomos pooler holds for a session while it waits",
                    self.limits.pending
                );
                self.end(id, TOO_MUCH_WAITING, &message);
                None
            }
            _ => {
                self.sessions.get_mut(&id)?.wait(message);
                // A session being logged in is lent its connection or
                // waits in the queue already.
                self.check_out(id)
            }
        }
    }

    /// A client's message forwarded on its connection.
    pub(super) fn handle(
        &mut self,
        id: SessionId,
        server_id: ServerId,
        bytes: &[u8],
    ) -> Option<()> {
        let message = match frontend::read(bytes[0], &bytes[frame::HEADER..]) {
            Ok(message) => message,
            Err(error) => {
                let message = format!(
                    "the client's message does not read: {}",
                    atomos_journal::said(&error)
                );
                self.end(id, "08P01", &message);
                return None;
            }
        };
        let skipping = self.servers.get(&server_id)?.cycle == Cycle::Skipping;
        match message {
            // A Terminate is taken before a message is held, and so it is
            // an authentication message that comes here.
            Message::Authentication { .. } | Message::Terminate => {
                self.end(
                    id,
                    "08P01",
                    "the client sent a message that begins or ends a session, in the middle of one",
                );
                return None;
            }
            // The server skips everything to the next Sync after an error,
            // and so nothing of it is kept.
            _ if skipping && message != Message::Sync => {
                self.actions
                    .push_back(Action::ToServer(server_id, bytes.to_vec()));
                return Some(());
            }
            _ => {}
        }
        if let Some(key) = self.relies_on(id, &message)
            && self.stalls(id, server_id, &key, bytes)?
        {
            return Some(());
        }
        match message {
            Message::Query { sql } => self.query(id, server_id, sql, bytes),
            Message::Parse {
                statement,
                sql,
                types,
            } => self.parse(id, server_id, bytes, statement, &(sql.to_vec(), types)),
            Message::Bind {
                portal,
                statement,
                rest,
            } => self.bind(id, server_id, portal, statement, rest),
            Message::Describe {
                target: Target::Statement,
                name,
            } => self.describe_statement(id, server_id, name),
            Message::Close {
                target: Target::Statement,
                name,
            } => self.close_statement(id, server_id, name, bytes),
            Message::Describe { .. } => {
                self.send(server_id, bytes.to_vec(), client(Expect::Describe))
            }
            Message::Execute { portal, .. } => self.execute(server_id, portal, bytes),
            Message::Close { .. } => self.send(server_id, bytes.to_vec(), client(Expect::Close)),
            Message::Sync => self.send(server_id, bytes.to_vec(), client(Expect::Sync)),
            // A function called by its number may change the client
            // encoding unseen: what the session sends next waits for its
            // answer, whose reported settings are read first.
            Message::FunctionCall { .. } => {
                self.sessions.get_mut(&id)?.pins.insert(Pin::FunctionCall);
                self.hold(server_id, true)?;
                let expected = Expected {
                    holds: true,
                    ..client(Expect::Query)
                };
                self.send(server_id, bytes.to_vec(), expected)
            }
            // Flush and the data of a copy: forwarded as they are, answered
            // by nothing of their own.
            _ => {
                self.actions
                    .push_back(Action::ToServer(server_id, bytes.to_vec()));
                Some(())
            }
        }
    }

    /// A `Describe` of a statement forwarded under the connection's name
    /// for it.
    fn describe_statement(
        &mut self,
        id: SessionId,
        server_id: ServerId,
        name: &[u8],
    ) -> Option<()> {
        let name = self.statement(id, server_id, name, false)?;
        self.send(
            server_id,
            frontend::write_describe(Target::Statement, &name),
            client(Expect::Describe),
        )
    }

    /// A `Close` of a statement: the unnamed one forwarded; a named one
    /// answered by the pooler, since the connection keeps the statement
    /// for every session that prepares it.
    fn close_statement(
        &mut self,
        id: SessionId,
        server_id: ServerId,
        name: &[u8],
        bytes: &[u8],
    ) -> Option<()> {
        if name.is_empty() {
            let expected = Expected {
                undo: self.unnamed_gone(id, server_id)?,
                ..client(Expect::Close)
            };
            return self.send(server_id, bytes.to_vec(), expected);
        }
        let session = self.sessions.get_mut(&id)?;
        let undo = match session.statements.remove(name) {
            Some(prepared) => Undo::Closed {
                name: name.to_vec(),
                prepared,
            },
            // A name the session's SQL may have prepared, which the
            // connection holds under it: closed there, and the session's
            // state read back.
            None if !name.starts_with(RESERVED) => {
                session.snapshot = true;
                return self.send(server_id, bytes.to_vec(), client(Expect::Close));
            }
            None => Undo::Nothing,
        };
        self.synthetic(server_id, backend::write_close_complete(), undo)
    }

    /// A simple query forwarded, what it leaves behind taken in.
    fn query(
        &mut self,
        id: SessionId,
        server_id: ServerId,
        sql: &[u8],
        bytes: &[u8],
    ) -> Option<()> {
        let effects = classifier::effects_of(sql);
        if let Some((code, message)) = refusal(sql, &effects) {
            self.end(id, code, &message);
            return None;
        }
        let bytes = match self.named_in_sql(id, server_id, sql, bytes)? {
            Rewrite::Waits => return Some(()),
            Rewrite::Unchanged => bytes.to_vec(),
            Rewrite::Query(query) => query,
        };
        self.absorb(id, &effects)?;
        let undo = self.unnamed_gone(id, server_id)?;
        let holds = self.unsettles(id, &effects);
        self.hold(server_id, holds)?;
        let expected = Expected {
            holds,
            undo,
            ..client(Expect::Query)
        };
        self.send(server_id, bytes, expected)
    }

    /// SQL that deallocates or executes a statement the session prepared
    /// through the protocol, which no connection holds under the session's
    /// name: rewritten to name the one the server holds -- the pooler's
    /// name for the statement, made first where the connection lacks it,
    /// or, for a `DEALLOCATE`, one the pooler makes to be dropped, since the
    /// connection keeps the statement for every session that prepared it.
    /// It waits until everything sent before it is answered, so that the
    /// connection's transaction is known: in a failed one, and in an
    /// extended-query cycle the client has not ended, it is forwarded as
    /// written, and PostgreSQL refuses it as it would.
    fn named_in_sql(
        &mut self,
        id: SessionId,
        server_id: ServerId,
        sql: &[u8],
        bytes: &[u8],
    ) -> Option<Rewrite> {
        let Some((what, token)) = names_statement(sql) else {
            return Some(Rewrite::Unchanged);
        };
        let prepared = lexer::name(sql, &token)
            .and_then(|name| self.sessions.get(&id)?.statements.get(&name).cloned());
        let Some(prepared) = prepared else {
            return Some(Rewrite::Unchanged);
        };
        let server = self.servers.get_mut(&server_id)?;
        if let Some(last) = server
            .flight
            .iter_mut()
            .rev()
            .find(|expected| !matches!(expected.expect, Expect::Synthetic(_)))
        {
            // A message is handled only when nothing holds the connection,
            // and so the last answer holds nothing yet.
            last.holds = true;
            let extended = last.expect.is_extended();
            server.hold += 1;
            self.sessions.get_mut(&id)?.wait_first(bytes.to_vec());
            if extended {
                self.flush_server(server_id);
            }
            return Some(Rewrite::Waits);
        }
        if server.status == Status::Failed || server.cycle != Cycle::Closed {
            return Some(Rewrite::Unchanged);
        }
        let target = match what {
            InSql::Deallocate => {
                let name = lexer::name(sql, &token)?;
                self.sessions.get_mut(&id)?.statements.remove(&name);
                self.send(
                    server_id,
                    frontend::write_parse(DEALLOCATED, b"SELECT", &[]),
                    own(Purpose::Prepare, Expect::Parse),
                )?;
                DEALLOCATED.to_vec()
            }
            InSql::Execute => {
                self.absorb(id, &prepared.effects)?;
                self.ensure(server_id, &prepared.key)?
            }
        };
        // The statement made in a cycle of the pooler's own, ended before
        // the query.
        if !self.servers.get(&server_id)?.flight.is_empty() {
            self.send(
                server_id,
                frontend::write_sync(),
                own(Purpose::Prepare, Expect::Sync),
            )?;
        }
        let mut rewritten = sql[..token.start].to_vec();
        rewritten.push(b'"');
        rewritten.extend(target);
        rewritten.push(b'"');
        rewritten.extend_from_slice(&sql[token.end..]);
        Some(Rewrite::Query(frontend::write_query(&rewritten)))
    }

    /// A `Bind` forwarded under the connection's name for the statement,
    /// the portal marked where running it may drop every statement.
    fn bind(
        &mut self,
        id: SessionId,
        server_id: ServerId,
        portal: &[u8],
        statement: &[u8],
        rest: &[u8],
    ) -> Option<()> {
        let name = self.statement(id, server_id, statement, true)?;
        let holds = self
            .session_statement(id, statement)
            .is_some_and(|prepared| self.unsettles(id, &prepared.effects));
        let server = self.servers.get_mut(&server_id)?;
        if holds {
            server.holding.insert(portal.to_vec());
        } else {
            server.holding.remove(portal);
        }
        self.send(
            server_id,
            frontend::write_bind(portal, &name, rest),
            client(Expect::Bind),
        )
    }

    /// An `Execute` forwarded; the client's next messages held until it is
    /// answered where its portal may drop every statement.
    fn execute(&mut self, server_id: ServerId, portal: &[u8], bytes: &[u8]) -> Option<()> {
        let holds = self.servers.get(&server_id)?.holding.contains(portal);
        self.hold(server_id, holds)?;
        let expected = Expected {
            holds,
            ..client(Expect::Execute)
        };
        self.send(server_id, bytes.to_vec(), expected)?;
        if holds {
            self.flush_server(server_id);
        }
        Some(())
    }

    /// A `Flush` of the pooler's own, after an extended-query message whose
    /// answer the session's next messages wait for: the server keeps such
    /// an answer until a `Sync` or a `Flush`, and the client's `Sync` is
    /// among what waits. It is answered by nothing, and leaves the cycle
    /// as it is.
    fn flush_server(&mut self, server_id: ServerId) {
        self.actions
            .push_back(Action::ToServer(server_id, frontend::write_flush()));
    }

    /// The key of the statement on the connection a message's answer turns
    /// on: the statement a `Parse` names or makes, or the one a `Bind` or
    /// a `Describe` names. The unnamed statement is forwarded as it is and
    /// turns on nothing the pooler caches.
    fn relies_on(&self, id: SessionId, message: &Message<'_>) -> Option<Key> {
        let (name, made) = match message {
            Message::Parse {
                statement,
                sql,
                types,
            } => (*statement, Some((sql.to_vec(), types.clone()))),
            Message::Bind { statement, .. } => (*statement, None),
            Message::Describe {
                target: Target::Statement,
                name,
            } => (*name, None),
            _ => return None,
        };
        if name.is_empty() {
            return None;
        }
        self.sessions
            .get(&id)?
            .statements
            .get(name)
            .map(|prepared| prepared.key.clone())
            .or(made)
    }

    /// Whether a message waits, held back, for the answer to a `Parse` of
    /// `key` sent in an earlier extended-query cycle: the pooler answers a
    /// statement the connection holds for the server, and whether it holds
    /// it is not known until that `Parse` is answered. A `Parse` in the
    /// same cycle needs no wait, since the server skips what follows its
    /// error to the `Sync`, and the pooler drops its answers with it. A
    /// message is handled only when nothing holds the connection, and so
    /// the `Parse` holds nothing yet.
    fn stalls(
        &mut self,
        id: SessionId,
        server_id: ServerId,
        key: &Key,
        bytes: &[u8],
    ) -> Option<bool> {
        let server = self.servers.get_mut(&server_id)?;
        let Some(at) = server
            .flight
            .iter()
            .position(|expected| matches!(&expected.undo, Undo::Statement { key: parsed, .. } if parsed == key))
        else {
            return Some(false);
        };
        if !server
            .flight
            .iter()
            .skip(at)
            .any(|expected| expected.expect == Expect::Sync)
        {
            return Some(false);
        }
        server.flight[at].holds = true;
        server.hold += 1;
        self.sessions.get_mut(&id)?.wait_first(bytes.to_vec());
        Some(true)
    }

    /// A message sent, and what it is answered with expected.
    pub(super) fn send(
        &mut self,
        server_id: ServerId,
        bytes: Vec<u8>,
        expected: Expected,
    ) -> Option<()> {
        let server = self.servers.get_mut(&server_id)?;
        if expected.expect == Expect::Sync {
            server.cycle = Cycle::Closed;
        } else if expected.expect.is_extended() {
            server.cycle = Cycle::Open;
        }
        server.flight.push_back(expected);
        self.actions.push_back(Action::ToServer(server_id, bytes));
        Some(())
    }

    /// An answer the pooler gives the client itself, in its place among
    /// the server's, and what to undo if an error before it drops it.
    fn synthetic(&mut self, server_id: ServerId, answer: Vec<u8>, undo: Undo) -> Option<()> {
        let expected = Expected {
            undo,
            ..client(Expect::Synthetic(answer))
        };
        self.servers.get_mut(&server_id)?.flight.push_back(expected);
        self.answer_synthetics(server_id)
    }

    /// The pooler's own answers that are next in order, given.
    pub(super) fn answer_synthetics(&mut self, server_id: ServerId) -> Option<()> {
        let server = self.servers.get_mut(&server_id)?;
        let id = server.lent?;
        while let Some(answer) = server
            .flight
            .front_mut()
            .and_then(|next| match &mut next.expect {
                Expect::Synthetic(answer) => Some(std::mem::take(answer)),
                _ => None,
            })
        {
            server.flight.pop_front();
            self.actions.push_back(Action::ToClient(id, answer));
        }
        Some(())
    }

    /// Whether the session's next messages wait for the answer to SQL with
    /// these effects: SQL that may drop every prepared statement, the
    /// pooler's own among them, whose cache is not known until it is
    /// answered -- `DEALLOCATE ALL`, `DISCARD`, an anonymous block, SQL that
    /// does not lex, or a function of the catalogue's that leaves state,
    /// any SQL while the catalogue is not current, which does not know a
    /// function or a view made since -- and SQL that may change the client
    /// encoding where the pooler cannot see it: those, a setting named at
    /// run time and a library loaded. The server reports the encoding
    /// before a query's `ReadyForQuery`, and the pooler reads it before the
    /// next message; in an extended-query cycle it reports at the `Sync`
    /// alone, and the pin the change came with keeps what ran meanwhile
    /// with the session.
    fn unsettles(&self, id: SessionId, effects: &Effects) -> bool {
        let sensitive = self.sessions.get(&id).is_some_and(|session| {
            self.databases
                .get(&session.pool.database)
                .is_some_and(|database| {
                    !database.current()
                        || database.catalogue.opaque.is_some()
                        || effects
                            .calls
                            .iter()
                            .any(|call| database.catalogue.sensitive.contains(call))
                })
        });
        sensitive
            || [Clear::PreparedStatements, Clear::Everything]
                .into_iter()
                .any(|kind| effects.clears(kind))
            || [
                Pin::Unclassified,
                Pin::AnonymousBlock,
                Pin::DynamicSetting,
                Pin::Load,
            ]
            .iter()
            .any(|pin| effects.pins.contains(pin))
    }

    /// The session's statement `name`, where it has one of that name.
    fn session_statement(&self, id: SessionId, name: &[u8]) -> Option<Arc<Prepared>> {
        let session = self.sessions.get(&id)?;
        if name.is_empty() {
            session.unnamed.clone()
        } else {
            session.statements.get(name).cloned()
        }
    }

    /// The client's messages held until the answer about to be expected,
    /// where it `holds`.
    fn hold(&mut self, server_id: ServerId, holds: bool) -> Option<()> {
        if holds {
            self.servers.get_mut(&server_id)?.hold += 1;
        }
        Some(())
    }

    /// What a statement leaves behind, taken into the session; its
    /// database's catalogue read again where it may have changed it -- by
    /// DDL, by an anonymous block or SQL that does not lex, or by a call of
    /// a routine that may.
    fn absorb(&mut self, id: SessionId, effects: &Effects) -> Option<()> {
        let session = self.sessions.get_mut(&id)?;
        session.take(effects);
        let database = self.databases.get(&session.pool.database)?;
        session.changed |= effects.catalogue
            || effects.pins.contains(&Pin::AnonymousBlock)
            || effects.pins.contains(&Pin::Unclassified)
            || effects
                .calls
                .iter()
                .any(|call| database.catalogue.changing.contains(call));
        Some(())
    }

    /// A simple query or a close of the unnamed statement: PostgreSQL drops
    /// the unnamed statement, for the session as on the connection. What
    /// undoes it, where the server skips the message.
    fn unnamed_gone(&mut self, id: SessionId, server_id: ServerId) -> Option<Undo> {
        let undo = self.sessions.get_mut(&id)?.replace_unnamed(None);
        self.servers.get_mut(&server_id)?.unnamed_parsed = true;
        Some(undo)
    }

    /// A `Parse`: the unnamed statement forwarded as it is; a named one
    /// prepared on the connection under the pooler's name -- or answered by
    /// the pooler where the connection holds its text already -- and kept
    /// under the session's.
    fn parse(
        &mut self,
        id: SessionId,
        server_id: ServerId,
        bytes: &[u8],
        statement: &[u8],
        key: &Key,
    ) -> Option<()> {
        let prepared = Arc::new(Prepared {
            effects: classifier::effects_of(&key.0),
            key: key.clone(),
        });
        if let Some((code, message)) = refusal(&key.0, &prepared.effects) {
            self.end(id, code, &message);
            return None;
        }
        let session = self.sessions.get_mut(&id)?;
        if statement.is_empty() {
            let undo = session.replace_unnamed(Some(prepared));
            self.servers.get_mut(&server_id)?.unnamed_parsed = true;
            let expected = Expected {
                undo,
                ..client(Expect::Parse)
            };
            return self.send(server_id, bytes.to_vec(), expected);
        }
        if let Some(existing) = session.statements.get(statement).cloned() {
            // PostgreSQL refuses a second statement of one name: so does
            // the connection, asked to prepare the first one's name again.
            let name = self.ensure(server_id, &existing.key)?;
            return self.send(
                server_id,
                frontend::write_parse(&name, &key.0, &key.1),
                client(Expect::Parse),
            );
        }
        session.statements.insert(statement.to_vec(), prepared);
        let server = self.servers.get_mut(&server_id)?;
        if server.cached(key).is_some() {
            let undo = Undo::Named {
                name: statement.to_vec(),
                key: key.clone(),
            };
            return self.synthetic(server_id, backend::write_parse_complete(), undo);
        }
        let name = server.cache(key.clone());
        let expected = Expected {
            undo: Undo::Statement {
                name: Some(statement.to_vec()),
                key: key.clone(),
            },
            ..client(Expect::Parse)
        };
        self.send(
            server_id,
            frontend::write_parse(&name, &key.0, &key.1),
            expected,
        )
    }

    /// The name on the connection of the session's statement `name`,
    /// prepared there first where the connection lacks it, its effects
    /// taken into the session where it is bound. Where the session
    /// prepared no statement of that name through the protocol, the name as
    /// it is -- one its SQL may have prepared, which the connection holds
    /// under it, and otherwise none, which the server refuses as it would
    /// -- but for one under the pooler's prefix, which is no session's.
    fn statement(
        &mut self,
        id: SessionId,
        server_id: ServerId,
        name: &[u8],
        bound: bool,
    ) -> Option<Vec<u8>> {
        let session = self.sessions.get(&id)?;
        if name.is_empty() {
            let unnamed = session.unnamed.clone();
            if !self.servers.get(&server_id)?.unnamed_parsed {
                let (message, expect) = match &unnamed {
                    Some(prepared) => (
                        frontend::write_parse(b"", &prepared.key.0, &prepared.key.1),
                        Expect::Parse,
                    ),
                    None => (frontend::write_close(Target::Statement, b""), Expect::Close),
                };
                let expected = Expected {
                    undo: Undo::Connection,
                    ..own(Purpose::Prepare, expect)
                };
                self.send(server_id, message, expected)?;
                self.servers.get_mut(&server_id)?.unnamed_parsed = true;
            }
            if let Some(prepared) = unnamed.filter(|_| bound) {
                self.absorb(id, &prepared.effects)?;
            }
            return Some(Vec::new());
        }
        let Some(prepared) = session.statements.get(name).cloned() else {
            if !name.starts_with(RESERVED) {
                return Some(name.to_vec());
            }
            let mut unknown = UNKNOWN.to_vec();
            unknown.extend_from_slice(name);
            return Some(unknown);
        };
        if bound {
            self.absorb(id, &prepared.effects)?;
        }
        self.ensure(server_id, &prepared.key)
    }

    /// The name of a statement on the connection, prepared there first
    /// where the connection lacks it.
    fn ensure(&mut self, server_id: ServerId, key: &Key) -> Option<Vec<u8>> {
        let server = self.servers.get_mut(&server_id)?;
        if let Some(name) = server.cached(key) {
            return Some(name);
        }
        let name = server.cache(key.clone());
        let expected = Expected {
            owner: Owner::Pooler(Purpose::Prepare),
            expect: Expect::Parse,
            holds: false,
            undo: Undo::Statement {
                key: key.clone(),
                name: None,
            },
        };
        self.send(
            server_id,
            frontend::write_parse(&name, &key.0, &key.1),
            expected,
        )?;
        Some(name)
    }
}

/// What SQL does with a prepared statement it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InSql {
    /// `DEALLOCATE [PREPARE] name`.
    Deallocate,
    /// `EXECUTE name [(arguments)]`.
    Execute,
}

/// A simple query as the pooler sends it.
enum Rewrite {
    /// As the client wrote it.
    Unchanged,
    /// Not yet: it waits for the answers before it.
    Waits,
    /// Rewritten: the message.
    Query(Vec<u8>),
}

/// Whether SQL is one statement that deallocates or executes a prepared
/// statement, and the token that names it -- read alike either way a
/// backslash may be read. `DEALLOCATE ALL` names none.
fn names_statement(sql: &[u8]) -> Option<(InSql, Token)> {
    let read = |standard: bool| -> Option<(InSql, Token)> {
        let mut tokens = lexer::lex(sql, standard).ok()?;
        while tokens
            .last()
            .is_some_and(|token| token.is_operator(sql, ";"))
        {
            tokens.pop();
        }
        if tokens.iter().any(|token| token.is_operator(sql, ";")) {
            return None;
        }
        let first = tokens.first()?;
        if first.is(sql, "deallocate") {
            let at = if tokens.get(1)?.is(sql, "prepare") {
                2
            } else {
                1
            };
            let name = *tokens.get(at)?;
            (tokens.len() == at + 1 && !name.is(sql, "all")).then_some((InSql::Deallocate, name))
        } else if first.is(sql, "execute") {
            Some((InSql::Execute, *tokens.get(1)?))
        } else {
            None
        }
    };
    let once = read(true)?;
    (read(false).as_ref() == Some(&once)).then_some(once)
}

/// Why a client's SQL -- a query, or the text of a `Parse` -- is refused
/// before it runs, where it is: it may set a client encoding other than
/// UTF-8, or it names the pooler's own statements, wherever it names them
/// -- `PREPARE`, `DEALLOCATE`, `EXECUTE`, `EXPLAIN EXECUTE`.
fn refusal(sql: &[u8], effects: &Effects) -> Option<(&'static str, String)> {
    if effects.foreign_encoding {
        let message = "the atomos pooler reads SQL as UTF-8, which a client sends in UTF8 or SQL_ASCII, and the client's SQL may set another encoding";
        return Some(("0A000", message.to_owned()));
    }
    reserved(sql).then(|| (RESERVED_NAME, reserved_name()))
}

/// Whether SQL names a statement under the pooler's reserved prefix -- a
/// quoted name, since an unquoted one cannot hold a slash -- read either
/// way a backslash may be read (`classifier::effects_of`).
fn reserved(sql: &[u8]) -> bool {
    [true, false].into_iter().any(|standard| {
        lexer::lex(sql, standard).is_ok_and(|tokens| {
            tokens
                .iter()
                .filter(|token| token.kind == Kind::QuotedName)
                .any(|token| lexer::name(sql, token).is_some_and(|name| name.starts_with(RESERVED)))
        })
    })
}

/// Why a session that names the pooler's own statements is ended.
fn reserved_name() -> String {
    format!(
        "the atomos pooler names its own prepared statements {}<n>, and a session's SQL may not name them",
        String::from_utf8_lossy(RESERVED)
    )
}

/// An answer the client's message is to have.
fn client(expect: Expect) -> Expected {
    Expected {
        owner: Owner::Client,
        expect,
        holds: false,
        undo: Undo::Nothing,
    }
}

/// An answer the pooler's own message is to have, which the client's
/// messages do not wait for.
fn own(purpose: Purpose, expect: Expect) -> Expected {
    Expected {
        owner: Owner::Pooler(purpose),
        expect,
        holds: false,
        undo: Undo::Nothing,
    }
}
