// SPDX-License-Identifier: Apache-2.0

//! The pooler's sessions and connections, without any input or output
//! (decision 0158): bytes from clients and servers in, [`Action`]s out.
//!
//! **One mode, automatic.** There are no transaction, session or statement
//! modes to choose. A session is lent a server connection when it sends a
//! message and gives it back at the end of every transaction -- when the
//! server is idle (`ReadyForQuery` with `I`), every answer it owed has come
//! and the client has sent nothing more -- unless it holds state that
//! cannot be carried, a [`Pin`], and then it keeps the connection.
//!
//! **State carried.** Before a connection goes back to its pool, the
//! session's settings and statements prepared by SQL are read back where
//! its SQL may have changed them ([`crate::carry`]); when it is lent a
//! connection that holds other state, that state is made first, and the
//! session's messages wait for it. Statements prepared through the protocol
//! are kept by the engine under the session's names and prepared on a
//! connection under the pooler's own (`atomos/<n>`), the first time a
//! session there binds or describes them; the connection keeps them for
//! every session that prepares the same text and types, and lets the least
//! used go beyond [`Limits::statements`].
//!
//! **The catalogue judged.** The engine reads a database's catalogue before
//! it lends the database's first connection, and again when a transaction
//! that may have changed it ends -- in any pool of the database -- or the
//! event trigger tells of a change ([`crate::catalogue`]); a session that
//! called a sensitive function, or any session of an opaque database, keeps
//! its connection, and every session judged while the catalogue is read
//! again keeps it until the read ends.
//!
//! **One namespace of statements.** PostgreSQL keeps statements prepared by
//! SQL and through the protocol under one set of names: SQL's `EXECUTE` and
//! `DEALLOCATE` of a statement the session prepared through the protocol
//! are rewritten to the name the connection holds it under, and the
//! protocol's `Bind`, `Describe` and `Close` of a name the session did not
//! prepare through it reach the statement its SQL prepared.
//!
//! **What the engine does not do yet** (roadmap M5.139 and on): cancel
//! requests, deadlines, the reactor that reads and writes the sockets, and
//! the connections' authentication, which the caller does before it hands a
//! connection in ([`Engine::server_opened`]).

mod client;
mod response;
mod server;
mod session;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::ControlFlow::{self, Break, Continue};

use atomos_pgwire::backend::{self, Severity, Status};
use atomos_pgwire::classifier::{self, Pin};
use atomos_pgwire::frame::{self, Next};
use atomos_pgwire::frontend::{self, Target};
use atomos_pgwire::startup::{CancelKey, Startup, Version};

use self::server::{Cycle, Expect, Expected, Owner, Purpose, Server, Undo};
use self::session::{Phase, Session};
use crate::carry;
use crate::catalogue::{self, Catalogue};

/// A client's session, as the caller numbers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(pub u64);

/// A server connection, as the caller numbers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerId(pub u64);

/// What a pool is for: one role in one database. Sessions are never
/// multiplexed across roles, since any session may `RESET ROLE`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PoolKey {
    /// The role its connections log in as.
    pub role: String,
    /// The database.
    pub database: String,
}

impl PoolKey {
    /// The startup a connection of the pool opens with: protocol 3.0, its
    /// role, its database, and the client encoding UTF-8, the one the
    /// lexer reads SQL in. A startup's setting goes over a default of the
    /// role's or the database's -- `ALTER ROLE … SET client_encoding`,
    /// which a role may run on itself -- and is what `RESET` and `DEFAULT`
    /// return to. [`Engine::server_opened`] closes a connection that
    /// reports another.
    #[must_use]
    pub fn startup(&self) -> Startup {
        Startup {
            version: Version::V3_0,
            parameters: vec![
                ("user".to_owned(), self.role.clone()),
                ("database".to_owned(), self.database.clone()),
                ("client_encoding".to_owned(), "UTF8".to_owned()),
            ],
        }
    }
}

/// The engine's bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most connections one pool opens.
    pub connections: usize,
    /// The longest message body taken from a client, which the engine
    /// holds whole while it arrives (a server's messages are held to
    /// PostgreSQL's own bound, [`frame::LONGEST`]: they answer what a
    /// client asked).
    pub message: usize,
    /// The most statements prepared through the protocol that one
    /// connection keeps between lendings.
    pub statements: usize,
    /// The most bytes of a session's messages held while it waits for a
    /// connection or for an answer it depends on; one message is always
    /// held, however long. A session that sends more is ended.
    pub pending: usize,
}

impl Limits {
    /// The engine's bounds by default: 20 connections a pool, a client's
    /// message of [`HELD`], 1,024 statements a connection, [`HELD`] held
    /// for a session while it waits.
    pub const DEFAULT: Limits = Limits {
        connections: 20,
        message: HELD,
        statements: 1024,
        pending: HELD,
    };
}

/// What one session may have the engine hold by default: 64 MiB, for one
/// client's message while it arrives and for the messages held while the
/// session waits alike -- one bound, so that no message is taken that is
/// longer than all a waiting session may have held. PostgreSQL takes a
/// message of up to a gibibyte, which every session of a pool could send
/// at once. A message is held while it arrives, in room that grows with
/// the bytes that came and never with what its header claims, and again
/// as it is forwarded: at its peak COPY data costs the pooler twice its
/// size and a query three times, and nothing is kept after it
/// (measurement 0332).
pub const HELD: usize = 64 << 20;

/// What the engine asks its caller to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Write these bytes to the client.
    ToClient(SessionId, Vec<u8>),
    /// Write these bytes to the server connection.
    ToServer(ServerId, Vec<u8>),
    /// Open a connection for this pool with [`PoolKey::startup`], and hand
    /// it in with [`Engine::server_opened`] or report
    /// [`Engine::server_failed`].
    Open(PoolKey),
    /// Close this server connection; the engine has forgotten it.
    CloseServer(ServerId),
    /// Close this client's connection, once what was written to it is sent;
    /// the engine has forgotten it.
    CloseClient(SessionId),
}

/// A database, shared by the pools of every role that connects to it.
///
/// Its catalogue is numbered by generation: each change that may have
/// been made -- a transaction that may have changed it ended, a session
/// that may have changed it gone, the event trigger's notification --
/// starts a new one, and a read is of the generation it was sent in. The
/// catalogue is current where the read it holds is of the latest
/// generation; a read of an earlier one, ending after a later one, is
/// dropped.
#[derive(Debug)]
struct Database {
    /// What its catalogue says, as the latest read of it that ended said.
    catalogue: Catalogue,
    /// The latest generation.
    generation: u64,
    /// The generation of the read [`Database::catalogue`] holds; 0 before
    /// the first.
    read: u64,
    /// The latest generation a read was sent in, which may still be
    /// answered.
    asked: u64,
}

impl Default for Database {
    /// A database whose catalogue is still to be read.
    fn default() -> Database {
        Database {
            catalogue: Catalogue::unread(),
            generation: 1,
            read: 0,
            asked: 0,
        }
    }
}

impl Database {
    /// Whether the catalogue held is of the latest generation.
    fn current(&self) -> bool {
        self.read == self.generation
    }

    /// Whether a read is to be sent: none of the latest generation has
    /// been, or none has ever ended.
    fn unasked(&self) -> bool {
        self.asked < self.generation
    }

    /// A read of the latest generation, sent: its purpose.
    fn ask(&mut self) -> Purpose {
        self.asked = self.generation;
        Purpose::Catalogue(self.generation)
    }

    /// A read of `generation` that will not be answered: asked again where
    /// no later one was sent.
    fn lost(&mut self, generation: u64) {
        if self.asked == generation {
            self.asked = generation - 1;
        }
    }
}

/// A pool: one role's connections to one database.
#[derive(Debug, Default)]
struct Pool {
    /// The idle connections, the most recently idle last.
    idle: Vec<ServerId>,
    /// The sessions waiting for a connection, the first first.
    waiting: VecDeque<SessionId>,
    /// How many connections it has, those being opened included.
    connections: usize,
}

/// Why a step of the engine's work stopped before its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// The step ended what it served, and both are forgotten: the session
    /// -- told why, or closed by its client -- and the connection it was
    /// lent, closed with it since what that holds is not known; or a
    /// connection that broke, and the session lent it.
    Ended,
    /// What the step was asked about -- a session, a connection or a
    /// database -- is not known to the engine.
    Unknown,
}

/// What a step of the engine's work came to: on, with what it gives, or
/// stopped, and why -- never an absence whose senses a reader must tell
/// apart (CONTRIBUTING §7a rule 17). What follows a stopped step is not
/// done, and the stop is handed up to the step that asked for it, which
/// says what it means for its own work.
type Step<T = ()> = ControlFlow<Stop, T>;

/// A session, a connection or a database looked up: the step goes on with
/// it where the engine knows it, and stops as one asked about what it does
/// not know otherwise.
fn known<T>(entry: Option<T>) -> Step<T> {
    entry.map_or(Break(Stop::Unknown), Continue)
}

/// The SQLSTATE of a session the pooler ends because it cannot carry or
/// keep its state: `admin_shutdown`, which drivers take as a lost
/// connection.
const ENDED: &str = "57P01";

/// The pooler's sessions and connections.
#[derive(Debug)]
pub struct Engine {
    limits: Limits,
    sessions: BTreeMap<SessionId, Session>,
    servers: BTreeMap<ServerId, Server>,
    pools: BTreeMap<PoolKey, Pool>,
    databases: BTreeMap<String, Database>,
    actions: VecDeque<Action>,
}

impl Engine {
    /// An engine with no sessions and no connections.
    #[must_use]
    pub fn new(limits: Limits) -> Engine {
        Engine {
            limits,
            sessions: BTreeMap::new(),
            servers: BTreeMap::new(),
            pools: BTreeMap::new(),
            databases: BTreeMap::new(),
            actions: VecDeque::new(),
        }
    }

    /// The next thing to do, in the order the engine decided them.
    pub fn next_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    /// What keeps a session on its connection.
    #[must_use]
    pub fn pins(&self, session: SessionId) -> Option<&BTreeSet<Pin>> {
        self.sessions.get(&session).map(|session| &session.pins)
    }

    /// What a database's catalogue says, as the pooler last read it.
    #[must_use]
    pub fn catalogue(&self, database: &str) -> Option<&Catalogue> {
        self.databases
            .get(database)
            .map(|database| &database.catalogue)
    }

    /// A database's catalogue changed, as its event trigger notified
    /// ([`catalogue::EVENT_TRIGGER`]): it is read again before any session
    /// of the database is judged, and every session judged meanwhile keeps
    /// its connection until it is.
    pub fn catalogue_changed(&mut self, database: &str) {
        if let Some(entry) = self.databases.get_mut(database) {
            entry.generation += 1;
            self.reread(database);
        }
    }

    /// A client's startup message, read; the client is served from `pool`,
    /// the pool its socket's identity names, and told `process` and `key`
    /// for its cancel requests -- the first four bytes of the key in
    /// protocol 3.0.
    pub fn client_started(
        &mut self,
        id: SessionId,
        pool: PoolKey,
        startup: &Startup,
        process: u32,
        key: &CancelKey,
    ) {
        let Some(version) = startup.version.negotiated() else {
            self.refuse(
                id,
                "0A000",
                &format!(
                    "the atomos pooler speaks protocols 3.0 and 3.2, and the client asked for {}",
                    startup.version
                ),
            );
            return;
        };
        let mut settings = BTreeMap::new();
        let mut unknown = Vec::new();
        for (name, value) in &startup.parameters {
            let refusal = match name.as_str() {
                "user" if *value != pool.role => Some((
                    "28000",
                    format!(
                        "this socket serves the role {}, and the client asked for {value:?}",
                        pool.role
                    ),
                )),
                "database" if *value != pool.database => Some((
                    "3D000",
                    format!(
                        "this socket serves the database {}, and the client asked for {value:?}",
                        pool.database
                    ),
                )),
                "user" | "database" => None,
                "replication" => Some((
                    "0A000",
                    "the atomos pooler serves no replication connections".to_owned(),
                )),
                "options" => match options(value) {
                    Ok(given) => {
                        // PostgreSQL sets the options first, and a setting
                        // the startup names itself over them.
                        for (name, value) in given {
                            settings.entry(name).or_insert(value);
                        }
                        None
                    }
                    Err(why) => Some(("0A000", atomos_error::said(&why))),
                },
                _ if name.starts_with("_pq_.") => {
                    unknown.push(name.as_str());
                    None
                }
                _ => {
                    settings.insert(name.to_ascii_lowercase(), value.as_bytes().to_vec());
                    None
                }
            };
            if let Some((code, message)) = refusal {
                self.refuse(id, code, &message);
                return;
            }
        }
        // The encoding the session starts in, as its startup or its options
        // ask for it.
        if let Some(encoding) = settings.get("client_encoding")
            && !classifier::reads_as_utf8(encoding)
        {
            self.refuse(id, "0A000", &foreign_encoding(encoding));
            return;
        }
        if version < startup.version || !unknown.is_empty() {
            self.actions.push_back(Action::ToClient(
                id,
                backend::write_negotiate_protocol_version(version, &unknown),
            ));
        }
        let key = if version == Version::V3_0 {
            atomos_secret::bytes(&key.bytes()[..CancelKey::SHORTEST])
        } else {
            atomos_secret::bytes(key.bytes())
        };
        let session = Session::new(pool.clone(), process, key, settings);
        self.sessions.insert(id, session);
        self.databases.entry(pool.database.clone()).or_default();
        self.pools.entry(pool).or_default();
        // Lent a connection or queued for one, or ended where its first
        // lending could not make its state: nothing follows either way.
        let _ = self.check_out(id);
    }

    /// Bytes a client sent.
    pub fn client_bytes(&mut self, id: SessionId, bytes: &[u8]) {
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };
        session.inbound.extend_from_slice(bytes);
        // A message that does not stop leaves the session known.
        while let Some(session) = self.sessions.get_mut(&id) {
            // PostgreSQL's bound by the message's type: a message that
            // carries no data is short.
            let limit = session.inbound.first().map_or(self.limits.message, |&tag| {
                frontend::longest(tag, self.limits.message)
            });
            let size = match frame::next(&session.inbound, limit) {
                Ok(Next::Whole(frame)) => frame.size(),
                Ok(Next::Arriving { size }) => {
                    make_room(&mut session.inbound, size);
                    return;
                }
                Ok(Next::Headerless) => return,
                Err(error) => {
                    let message = format!(
                        "the client's message does not read: {}",
                        atomos_error::said(&error)
                    );
                    self.end(id, "08P01", &message);
                    return;
                }
            };
            let message = cut(&mut session.inbound, size);
            // A session ended by its message has nothing more read.
            if self.client_message(id, message).is_break() {
                return;
            }
        }
    }

    /// The client's connection closed, or it sent `Terminate`.
    pub fn client_closed(&mut self, id: SessionId) {
        // A session lent a connection is in the middle of a transaction,
        // is owed answers or is pinned -- it is given the connection back
        // at every other time -- and so what the connection holds is not
        // known: it goes with the session.
        self.forget(id);
    }

    /// A connection for `pool`, opened and authenticated, saying these
    /// reported settings. One to a database whose encoding is not UTF-8,
    /// or whose client encoding is not -- opened otherwise than
    /// [`PoolKey::startup`] says -- would have SQL read otherwise than the
    /// lexer reads it, and is closed as one that could not be opened. A
    /// UTF-8 database is also what makes a client's `SQL_ASCII` read as
    /// UTF-8.
    pub fn server_opened(
        &mut self,
        id: ServerId,
        pool: &PoolKey,
        reported: Vec<(Vec<u8>, Vec<u8>)>,
    ) {
        let reported: BTreeMap<Vec<u8>, Vec<u8>> = reported.into_iter().collect();
        let said = |name: &[u8]| {
            String::from_utf8_lossy(reported.get(name).map_or(&[][..], Vec::as_slice)).into_owned()
        };
        let (database, client) = (said(b"server_encoding"), said(b"client_encoding"));
        let refusal = if !classifier::names_utf8(database.as_bytes()) {
            Some(format!(
                "the atomos pooler serves UTF-8 databases alone, and this one is in {database:?}"
            ))
        } else if !classifier::names_utf8(client.as_bytes()) {
            Some(format!(
                "the atomos pooler's connection to the database reads SQL in {client:?}, not in UTF-8"
            ))
        } else {
            None
        };
        if let Some(message) = refusal {
            self.actions.push_back(Action::CloseServer(id));
            self.unopened(pool, &message);
            return;
        }
        let server = Server::new(pool.clone(), reported);
        self.servers.insert(id, server);
        // In the pool, or lent to the first session waiting: nothing
        // follows either way.
        let _ = self.release(id);
    }

    /// A connection for `pool` could not be opened: the sessions waiting
    /// for one are ended where the pool has no other connection, open or
    /// being opened, that could serve them.
    pub fn server_failed(&mut self, pool: &PoolKey) {
        self.unopened(pool, "the atomos pooler could not connect to the database");
    }

    /// A connection for `pool` not opened, for this reason.
    fn unopened(&mut self, pool: &PoolKey, message: &str) {
        let Some(entry) = self.pools.get_mut(pool) else {
            return;
        };
        entry.connections = entry.connections.saturating_sub(1);
        if entry.connections > 0 {
            return;
        }
        let waiting: Vec<SessionId> = entry.waiting.drain(..).collect();
        for session in waiting {
            self.end(session, "08006", message);
        }
    }

    /// Bytes a server connection sent.
    pub fn server_bytes(&mut self, id: ServerId, bytes: &[u8]) {
        let Some(server) = self.servers.get_mut(&id) else {
            return;
        };
        server.inbound.extend_from_slice(bytes);
        // A message that does not stop leaves the connection known.
        while let Some(server) = self.servers.get_mut(&id) {
            let size = match frame::next(&server.inbound, frame::LONGEST) {
                Ok(Next::Whole(frame)) => frame.size(),
                Ok(Next::Arriving { size }) => {
                    make_room(&mut server.inbound, size);
                    return;
                }
                Ok(Next::Headerless) => return,
                Err(error) => {
                    let why = format!(
                        "the server's message does not read: {}",
                        atomos_error::said(&error)
                    );
                    self.server_broke(id, &why);
                    return;
                }
            };
            let message = cut(&mut server.inbound, size);
            // A stop is the message's own: a connection it closed --
            // broken, or closed with the session lent it -- is gone, and
            // the loop ends with it; one it left known has the messages
            // after it read now, not when more bytes arrive.
            let _ = self.server_message(id, &message);
        }
    }

    /// A server connection closed.
    pub fn server_closed(&mut self, id: ServerId) {
        self.server_broke(id, "the connection to the database was lost");
    }

    /// A connection that broke: forgotten, and the session it was lent
    /// ended.
    fn server_broke(&mut self, id: ServerId, why: &str) {
        let lent = self.servers.get(&id).and_then(|server| server.lent);
        self.drop_server(id);
        if let Some(session) = lent {
            self.end(session, "08006", why);
        }
    }

    /// A session that asks for a connection: lent its last one where that
    /// is idle, the most recently idle one otherwise, or queued -- and a
    /// connection opened where the pool may open another.
    fn check_out(&mut self, id: SessionId) -> Step {
        let session = known(self.sessions.get_mut(&id))?;
        if session.server.is_some() || session.queued {
            return Continue(());
        }
        let last = session.last_server;
        let pool_key = session.pool.clone();
        let pool = self.pools.entry(pool_key.clone()).or_default();
        let taken = match last.and_then(|last| pool.idle.iter().position(|idle| *idle == last)) {
            Some(at) => Some(pool.idle.remove(at)),
            None => pool.idle.pop(),
        };
        if taken.is_none() {
            pool.waiting.push_back(id);
            session.queued = true;
            if pool.connections < self.limits.connections {
                pool.connections += 1;
                self.actions.push_back(Action::Open(pool_key));
            }
        }
        match taken {
            Some(server) => self.lend(id, server),
            None => Continue(()),
        }
    }

    /// A connection lent to a session: what it must hold made first.
    fn lend(&mut self, id: SessionId, server_id: ServerId) -> Step {
        let session = known(self.sessions.get_mut(&id))?;
        let server = known(self.servers.get_mut(&server_id))?;
        session.server = Some(server_id);
        session.queued = false;
        server.lent = Some(id);
        server.unnamed_parsed = false;
        let switched = server.last_session.is_some_and(|last| last != id);
        let queries = carry::replay(&server.state, &session.state, switched);
        let waits = queries.len() > 1
            || queries
                .first()
                .is_some_and(|query| query.as_slice() != b"DISCARD SEQUENCES;");
        server.state = session.state.clone();
        for query in queries {
            self.actions
                .push_back(Action::ToServer(server_id, frontend::write_query(&query)));
            server
                .flight
                .push_back(pooler(Purpose::Replay(id), Expect::Query, waits));
            if waits {
                server.hold += 1;
            }
        }
        // Before the first read ends, every connection lent reads it, and
        // the session's messages wait for it.
        let database = self
            .databases
            .entry(server.pool.database.clone())
            .or_default();
        if database.read == 0 || database.unasked() {
            let purpose = database.ask();
            self.actions.push_back(Action::ToServer(
                server_id,
                frontend::write_query(catalogue::QUERY.as_bytes()),
            ));
            server
                .flight
                .push_back(pooler(purpose, Expect::Query, true));
            server.hold += 1;
        }
        self.settle(server_id)
    }

    /// What follows from a connection's answers: the session's waiting
    /// messages sent once the pooler's work before them is done; and at the
    /// end of a transaction, the session told it is logged in, its state
    /// read back, and the connection given back -- or kept, where the
    /// session is pinned.
    /// A connection lent to nobody has nothing to settle.
    fn settle(&mut self, server_id: ServerId) -> Step {
        let server = known(self.servers.get_mut(&server_id))?;
        let Some(id) = server.lent else {
            return Continue(());
        };
        let session = known(self.sessions.get(&id))?;
        let pending = !session.pending.is_empty();
        let at_rest = server.flight.is_empty()
            && server.status == Status::Idle
            && server.cycle == Cycle::Closed;
        if server.hold > 0 || (server.finishing && !at_rest) {
            return Continue(());
        }
        if pending && session.phase == Phase::Ready {
            // The pooler's work at the end of the lending is done, where
            // there was any, and the client sent more: the lending goes on.
            server.finishing = false;
            return self.flush(id, server_id);
        }
        if !at_rest {
            return Continue(());
        }
        if session.phase == Phase::Login {
            // What the client sent with its startup is answered after it is
            // told it is logged in.
            self.logged_in(id, server_id)?;
            if pending {
                known(self.servers.get_mut(&server_id))?.finishing = false;
                return self.flush(id, server_id);
            }
        }
        let server = known(self.servers.get_mut(&server_id))?;
        if !server.finishing && self.finish(id, server_id)? {
            return Continue(());
        }
        known(self.servers.get_mut(&server_id))?.finishing = false;
        if self.judge(id)? {
            return Continue(());
        }
        self.release(server_id)
    }

    /// The session's waiting messages, handled now that its connection
    /// takes them. A message that ends the session forgets it, and the
    /// connection with it; so does a `Terminate`, once everything sent
    /// before it is answered.
    fn flush(&mut self, id: SessionId, server_id: ServerId) -> Step {
        loop {
            let server = known(self.servers.get(&server_id))?;
            let session = known(self.sessions.get_mut(&id))?;
            // The last handled may have left the connection at rest: a
            // message the pooler answered itself, or one answered by
            // nothing.
            let Some(message) = session.next_waiting() else {
                return self.settle(server_id);
            };
            let terminates = message.first() == Some(&b'X');
            if terminates && server.flight.is_empty() {
                self.client_closed(id);
                return Break(Stop::Ended);
            }
            if terminates || !server.passes(&message) {
                session.wait_first(message);
                return Continue(());
            }
            self.handle(id, server_id, &message)?;
        }
    }

    /// The pooler's work at the end of a transaction, sent: the catalogue
    /// read where it may have changed and no read of its latest generation
    /// was sent, the session's state read back where its SQL may have
    /// changed it, and the statements beyond the cache's bound closed.
    /// Whether there was any.
    fn finish(&mut self, id: SessionId, server_id: ServerId) -> Step<bool> {
        let session = known(self.sessions.get_mut(&id))?;
        let server = known(self.servers.get_mut(&server_id))?;
        let database = self
            .databases
            .entry(server.pool.database.clone())
            .or_default();
        if std::mem::take(&mut session.changed) {
            database.generation += 1;
        }
        let mut sent = false;
        if database.unasked() {
            let purpose = database.ask();
            self.actions.push_back(Action::ToServer(
                server_id,
                frontend::write_query(catalogue::QUERY.as_bytes()),
            ));
            server
                .flight
                .push_back(pooler(purpose, Expect::Query, false));
            server.unnamed_parsed = false;
            sent = true;
        }
        if session.snapshot {
            session.snapshot = false;
            self.actions.push_back(Action::ToServer(
                server_id,
                frontend::write_query(&carry::snapshot(&session.names)),
            ));
            server
                .flight
                .push_back(pooler(Purpose::Snapshot(id), Expect::Query, false));
            server.unnamed_parsed = false;
            sent = true;
        }
        let evicted = server.evicted(self.limits.statements);
        if !evicted.is_empty() {
            for name in &evicted {
                self.actions.push_back(Action::ToServer(
                    server_id,
                    frontend::write_close(Target::Statement, name),
                ));
                server
                    .flight
                    .push_back(pooler(Purpose::Evict, Expect::Close, false));
            }
            self.actions
                .push_back(Action::ToServer(server_id, frontend::write_sync()));
            server
                .flight
                .push_back(pooler(Purpose::Evict, Expect::Sync, false));
            sent = true;
        }
        server.finishing = sent;
        Continue(sent)
    }

    /// The session held to its database's catalogue: pinned where it
    /// called a sensitive function or where the database is opaque.
    /// Whether it keeps its connection -- as it does, unpinned, while the
    /// catalogue is not current, to be judged again once it is.
    fn judge(&mut self, id: SessionId) -> Step<bool> {
        let session = known(self.sessions.get_mut(&id))?;
        let database = known(self.databases.get(&session.pool.database))?;
        if !database.current() {
            return Continue(true);
        }
        let catalogue = &database.catalogue;
        let calls = std::mem::take(&mut session.calls);
        if catalogue.opaque.is_some() || calls.iter().any(|call| catalogue.sensitive.contains(call))
        {
            session.pins.insert(Pin::Opaque);
        }
        Continue(!session.pins.is_empty())
    }

    /// The catalogue of `database` read again at once where it is not
    /// current and no read of its latest generation was sent -- on a
    /// connection lent and at rest, whose session may be kept for it --
    /// so that the sessions kept are judged without waiting for another
    /// transaction to end. Where no connection is at rest, the next
    /// transaction to end, or the next connection lent, reads it.
    fn reread(&mut self, database: &str) {
        let Some(entry) = self
            .databases
            .get_mut(database)
            .filter(|entry| !entry.current() && entry.unasked())
        else {
            return;
        };
        let at_rest = self.servers.iter_mut().find(|(_, server)| {
            server.pool.database == database
                && server.flight.is_empty()
                && server.status == Status::Idle
                && server.cycle == Cycle::Closed
                && server.hold == 0
                && !server.finishing
                && server.lent.is_some_and(|id| {
                    self.sessions.get(&id).is_some_and(|session| {
                        session.pending.is_empty() && session.phase == Phase::Ready
                    })
                })
        });
        if let Some((server_id, server)) = at_rest {
            let purpose = entry.ask();
            self.actions.push_back(Action::ToServer(
                *server_id,
                frontend::write_query(catalogue::QUERY.as_bytes()),
            ));
            server
                .flight
                .push_back(pooler(purpose, Expect::Query, false));
            server.unnamed_parsed = false;
            server.finishing = true;
        }
    }

    /// The sessions of `database`, kept on their connections while its
    /// catalogue was not read, judged again now that `reader` read it:
    /// every other connection of the database settled.
    fn judge_again(&mut self, reader: ServerId, database: &str) {
        let others: Vec<ServerId> = self
            .servers
            .iter()
            .filter(|(id, server)| {
                **id != reader && server.lent.is_some() && server.pool.database == database
            })
            .map(|(id, _)| *id)
            .collect();
        for other in others {
            // Each lending is its own: one that ends there ends nothing of
            // the reader's.
            let _ = self.settle(other);
        }
    }

    /// The session told it is logged in: authenticated, the reported
    /// settings its connection holds now, its cancel key, ready.
    fn logged_in(&mut self, id: SessionId, server_id: ServerId) -> Step {
        let session = known(self.sessions.get_mut(&id))?;
        let server = known(self.servers.get(&server_id))?;
        session.phase = Phase::Ready;
        session.reported = server.reported.clone();
        let mut told = backend::write_authentication_ok();
        for (name, value) in &session.reported {
            told.extend(backend::write_parameter_status(name, value));
        }
        told.extend(backend::write_backend_key_data(
            session.process,
            session.key.expose_secret(),
        ));
        told.extend(backend::write_ready_for_query(Status::Idle));
        self.actions.push_back(Action::ToClient(id, told));
        Continue(())
    }

    /// A connection given back to its pool, and lent to the first session
    /// waiting. The lending given back is over whatever comes of the next:
    /// that is the next session's own, and goes on without the step that
    /// gave the connection back.
    fn release(&mut self, server_id: ServerId) -> Step {
        let server = known(self.servers.get_mut(&server_id))?;
        let lent = server.lent.take();
        server.last_session = lent.or(server.last_session);
        if let Some(session) = lent.and_then(|id| self.sessions.get_mut(&id)) {
            session.server = None;
            session.last_server = Some(server_id);
        }
        let pool = self.pools.entry(server.pool.clone()).or_default();
        match pool.waiting.pop_front() {
            Some(next) => {
                let _ = self.lend(next, server_id);
            }
            None => pool.idle.push(server_id),
        }
        Continue(())
    }

    /// A connection closed and forgotten.
    fn drop_server(&mut self, server_id: ServerId) {
        let Some(server) = self.servers.remove(&server_id) else {
            return;
        };
        self.actions.push_back(Action::CloseServer(server_id));
        // A read of the catalogue it owed is read elsewhere.
        let database = self
            .databases
            .entry(server.pool.database.clone())
            .or_default();
        for expected in &server.flight {
            if let Owner::Pooler(Purpose::Catalogue(generation)) = expected.owner {
                database.lost(generation);
            }
        }
        let pool = self.pools.entry(server.pool.clone()).or_default();
        pool.idle.retain(|idle| *idle != server_id);
        pool.connections = pool.connections.saturating_sub(1);
        // A session waiting for a connection is given another in its place.
        if !pool.waiting.is_empty() && pool.connections < self.limits.connections {
            pool.connections += 1;
            self.actions.push_back(Action::Open(server.pool.clone()));
        }
        if let Some(session) = server.lent.and_then(|id| self.sessions.get_mut(&id)) {
            session.server = None;
        }
        self.reread(&server.pool.database);
    }

    /// A session refused before it began: told why, and closed.
    fn refuse(&mut self, id: SessionId, code: &str, message: &str) {
        self.actions.push_back(Action::ToClient(
            id,
            backend::write_error(Severity::Fatal, code, message),
        ));
        self.actions.push_back(Action::CloseClient(id));
    }

    /// A session ended: told why, closed, and its connection closed with
    /// it, since what that holds is not known.
    fn end(&mut self, id: SessionId, code: &str, message: &str) {
        self.forget(id);
        self.refuse(id, code, message);
    }

    /// A session forgotten, out of its pool's queue, and its connection
    /// closed where it was lent one.
    fn forget(&mut self, id: SessionId) {
        let Some(session) = self.sessions.remove(&id) else {
            return;
        };
        // What its transaction may have changed may have been committed:
        // a session that ends right after its change, as a migration does,
        // leaves it to be read.
        if session.changed {
            self.databases
                .entry(session.pool.database.clone())
                .or_default()
                .generation += 1;
        }
        let pool = self.pools.entry(session.pool.clone()).or_default();
        pool.waiting.retain(|waiting| *waiting != id);
        if let Some(server) = session.server {
            self.drop_server(server);
        }
        self.reread(&session.pool.database);
    }
}

atomos_error::error! {
    /// Why a startup message's `options` is refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Error {
        /// `-c` ends the options, naming no setting.
        #[error("the startup option -c names no setting")]
        Unnamed,
        /// A word that sets no setting: `-d 5`, `-B 128`.
        #[error("the atomos pooler takes settings alone as startup options, and {0:?} is none")]
        NoSetting(String),
        /// A setting without `=` and its value.
        #[error("the startup option {0:?} gives no value")]
        NoValue(String),
    }
}

/// An answer the pooler expects of its own message; the client's messages
/// wait for it where it `holds`.
fn pooler(purpose: Purpose, expect: Expect, holds: bool) -> Expected {
    Expected {
        owner: Owner::Pooler(purpose),
        expect,
        holds,
        undo: Undo::Nothing,
    }
}

/// The refusal of a client encoding a UTF-8 database reads otherwise
/// than the classifier reads SQL, as UTF-8: in another, what it reads as a
/// string the server may read as SQL.
pub(super) fn foreign_encoding(encoding: &[u8]) -> String {
    format!(
        "the atomos pooler reads SQL as UTF-8, which a client sends in UTF8 or SQL_ASCII, and the client's is {:?}",
        String::from_utf8_lossy(encoding)
    )
}

/// The settings a startup message's `options` gives: `-c name=value` and
/// `--name=value`, spaces escaped by a backslash.
fn options(text: &str) -> Result<BTreeMap<String, Vec<u8>>, Error> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        match character {
            '\\' => word.extend(characters.next()),
            ' ' | '\t' | '\n' | '\r' => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            _ => word.push(character),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    let mut settings = BTreeMap::new();
    let mut words = words.into_iter();
    while let Some(word) = words.next() {
        let setting = if word == "-c" {
            words.next().ok_or(Error::Unnamed)?
        } else if let Some(setting) = word.strip_prefix("--") {
            setting.to_owned()
        } else if let Some(setting) = word.strip_prefix("-c") {
            setting.to_owned()
        } else {
            return Err(Error::NoSetting(word));
        };
        let Some((name, value)) = setting.split_once('=') else {
            return Err(Error::NoValue(setting));
        };
        settings.insert(
            name.replace('-', "_").to_ascii_lowercase(),
            value.as_bytes().to_vec(),
        );
    }
    Ok(settings)
}

/// The least a message's buffer grows by while the message arrives: a
/// read's worth, so that a short message takes one step.
const STEP: usize = 64 << 10;

/// Room made in `inbound` for more of its first message, which takes
/// `size` bytes: as much again as has arrived, at least [`STEP`], never
/// past the message. The room follows the bytes that came, never the
/// size a header claims -- a header alone is given [`STEP`] -- and a long
/// message is held in a buffer of its own size at the end, never one
/// doubled past it.
fn make_room(inbound: &mut Vec<u8>, size: usize) {
    let arrived = inbound.len();
    inbound.reserve_exact((size - arrived).min(arrived.max(STEP)));
}

/// The first message of `inbound`, `size` bytes long and all there, taken
/// off it: in the very buffer it arrived in where it is all there is, or
/// where it is longer than what follows it, which alone is copied out --
/// so that no session keeps a buffer as large as the longest message it
/// ever sent.
fn cut(inbound: &mut Vec<u8>, size: usize) -> Vec<u8> {
    let rest = inbound.len() - size;
    if rest == 0 {
        std::mem::take(inbound)
    } else if size >= rest {
        let rest = inbound.split_off(size);
        std::mem::replace(inbound, rest)
    } else {
        inbound.drain(..size).collect()
    }
}

#[cfg(test)]
mod tests {
    use atomos_pgwire::frame::HEADER;
    use proptest::prelude::{any, proptest};

    use super::{HELD, STEP, cut, make_room};

    /// What a step of the engine's work comes to, one test for each
    /// outcome, held to what the engine does with its sessions and
    /// connections (oracle: the engine's protocol as its modules state it,
    /// and decision 0158).
    mod outcomes {
        use std::collections::BTreeMap;
        use std::ops::ControlFlow::{Break, Continue};

        use atomos_pgwire::backend::{self, Status};
        use atomos_pgwire::{frame, frontend};

        use super::super::server::{Expect, Expected, Owner, Purpose, Server, Undo};
        use super::super::session::{Phase, Session};
        use super::super::{
            Action, Engine, Limits, PoolKey, ServerId, SessionId, Stop, known, pooler,
        };
        use crate::catalogue::Catalogue;

        fn pool() -> PoolKey {
            PoolKey {
                role: "app".to_owned(),
                database: "orders".to_owned(),
            }
        }

        /// An engine holding the connection 1 of [`pool`], in UTF-8 and
        /// lent to `lent`, and the database's entry.
        fn with_a_connection(lent: Option<SessionId>) -> Engine {
            let mut engine = Engine::new(Limits::DEFAULT);
            let reported = BTreeMap::from([(b"client_encoding".to_vec(), b"UTF8".to_vec())]);
            let mut server = Server::new(pool(), reported);
            server.lent = lent;
            engine.servers.insert(ServerId(1), server);
            engine.databases.entry(pool().database).or_default();
            engine.pools.entry(pool()).or_default().connections = 1;
            engine
        }

        /// [`with_a_connection`], the connection lent to session 7, logged
        /// in and at rest.
        fn with_a_lending() -> Engine {
            let mut engine = with_a_connection(Some(SessionId(7)));
            let mut session = Session::new(
                pool(),
                7,
                atomos_secret::bytes(&[1, 2, 3, 4]),
                BTreeMap::new(),
            );
            session.phase = Phase::Ready;
            session.server = Some(ServerId(1));
            engine.sessions.insert(SessionId(7), session);
            engine
        }

        fn actions(engine: &mut Engine) -> Vec<Action> {
            std::iter::from_fn(|| engine.next_action()).collect()
        }

        /// Verifies: REQ-CI-6162. Technique: partition (a known and an
        /// unknown session, connection and database). Oracle:
        /// specification.
        #[test]
        fn a_step_asked_about_what_the_engine_does_not_know_stops_as_unknown() {
            let mut engine = with_a_lending();
            let setting = backend::write_parameter_status(b"TimeZone", b"UTC");
            assert_eq!(
                engine.server_message(ServerId(2), &setting),
                Break(Stop::Unknown)
            );
            let query = frontend::write_query(b"SELECT 1");
            assert_eq!(
                engine.client_message(SessionId(8), query),
                Break(Stop::Unknown)
            );
            assert_eq!(known(None::<u8>), Break(Stop::Unknown));
            assert_eq!(known(Some(3_u8)), Continue(3));
            assert_eq!(actions(&mut engine), []);
            assert!(engine.sessions.contains_key(&SessionId(7)));
            assert!(engine.servers.contains_key(&ServerId(1)));
        }

        /// Verifies: REQ-CI-6162, REQ-DATABASE-32. Technique: partition (a
        /// setting reported to a lending at rest, told the session once,
        /// and to a connection lent to nobody, kept for the session lent it
        /// next). Oracle: specification.
        #[test]
        fn a_message_that_ends_nothing_goes_on() {
            let mut engine = with_a_lending();
            let setting = backend::write_parameter_status(b"TimeZone", b"UTC");
            assert_eq!(engine.server_message(ServerId(1), &setting), Continue(()));
            assert_eq!(
                actions(&mut engine),
                [Action::ToClient(SessionId(7), setting.clone())]
            );
            assert_eq!(engine.server_message(ServerId(1), &setting), Continue(()));
            assert_eq!(actions(&mut engine), []);
            assert!(engine.sessions.contains_key(&SessionId(7)));
            assert!(engine.servers.contains_key(&ServerId(1)));

            let mut engine = with_a_connection(None);
            assert_eq!(engine.server_message(ServerId(1), &setting), Continue(()));
            assert_eq!(actions(&mut engine), []);
            let reported = &engine.servers[&ServerId(1)].reported;
            assert_eq!(reported.get(&b"TimeZone"[..]), Some(&b"UTC".to_vec()));
        }

        /// An answer a step stopped on stays owed: a connection lent to a
        /// session the engine no longer knows answers its `DISCARD ALL`,
        /// whose forwarding stops as unknown before the answer's end is
        /// taken in, so the connection still owes it and holds the client's
        /// messages back as it did.
        ///
        /// Verifies: REQ-CI-6162. Technique: partition (an answer ended,
        /// its step stopped before its end). Oracle: specification.
        #[test]
        fn an_answer_whose_step_stops_stays_owed() {
            let mut engine = with_a_connection(Some(SessionId(9)));
            let owed = Expected {
                owner: Owner::Client(SessionId(9)),
                expect: Expect::Execute,
                holds: true,
                undo: Undo::Nothing,
            };
            let server = engine
                .servers
                .get_mut(&ServerId(1))
                .expect("the connection");
            server.flight.push_back(owed.clone());
            server.hold = 1;
            let discarded = frame::write(b'C', b"DISCARD ALL\0");
            assert_eq!(
                engine.server_message(ServerId(1), &discarded),
                Break(Stop::Unknown)
            );
            let server = &engine.servers[&ServerId(1)];
            assert_eq!(server.flight.iter().collect::<Vec<_>>(), [&owed]);
            assert_eq!(server.hold, 1);
            assert_eq!(
                actions(&mut engine),
                [Action::ToClient(SessionId(9), discarded)]
            );
        }

        /// Verifies: REQ-CI-6162. Technique: partition (a step that stops
        /// and leaves its connection known). Oracle: specification.
        #[test]
        fn a_connection_s_messages_are_read_past_a_step_that_stops() {
            let mut engine = with_a_connection(Some(SessionId(9)));
            let owed = Expected {
                owner: Owner::Client(SessionId(9)),
                expect: Expect::Execute,
                holds: true,
                undo: Undo::Nothing,
            };
            let server = engine
                .servers
                .get_mut(&ServerId(1))
                .expect("the connection");
            server.flight.push_back(owed.clone());
            server.hold = 1;
            let discarded = frame::write(b'C', b"DISCARD ALL\0");
            engine.server_bytes(
                ServerId(1),
                &[discarded.clone(), discarded.clone()].concat(),
            );
            let server = &engine.servers[&ServerId(1)];
            assert!(server.inbound.is_empty(), "{:?}", server.inbound);
            assert_eq!(server.flight.iter().collect::<Vec<_>>(), [&owed]);
            assert_eq!(
                actions(&mut engine),
                [
                    Action::ToClient(SessionId(9), discarded.clone()),
                    Action::ToClient(SessionId(9), discarded)
                ]
            );
        }

        /// Verifies: REQ-CI-6162, REQ-DATABASE-32, REQ-DATABASE-177.
        /// Technique: partition (a connection lent, and lent to nobody).
        /// Oracle: specification.
        #[test]
        fn a_message_that_closes_its_connection_stops_as_ended() {
            let foreign = backend::write_parameter_status(b"client_encoding", b"LATIN1");
            let mut engine = with_a_lending();
            assert_eq!(
                engine.server_message(ServerId(1), &foreign),
                Break(Stop::Ended)
            );
            let done = actions(&mut engine);
            assert_eq!(done.len(), 3, "{done:?}");
            assert_eq!(done[0], Action::CloseServer(ServerId(1)));
            assert!(matches!(&done[1], Action::ToClient(SessionId(7), _)));
            assert_eq!(done[2], Action::CloseClient(SessionId(7)));
            assert!(engine.sessions.is_empty());
            assert!(engine.servers.is_empty());

            let mut engine = with_a_connection(None);
            assert_eq!(
                engine.server_message(ServerId(1), &foreign),
                Break(Stop::Ended)
            );
            assert_eq!(actions(&mut engine), [Action::CloseServer(ServerId(1))]);
            assert!(engine.servers.is_empty());
        }

        /// Verifies: REQ-CI-6162, REQ-DATABASE-42, REQ-DATABASE-177.
        /// Technique: state-transition (a session at rest sends
        /// `Terminate`). Oracle: specification.
        #[test]
        fn a_terminate_with_nothing_owed_stops_as_ended() {
            let mut engine = with_a_lending();
            assert_eq!(
                engine.client_message(SessionId(7), frontend::write_terminate()),
                Break(Stop::Ended)
            );
            assert_eq!(actions(&mut engine), [Action::CloseServer(ServerId(1))]);
            assert!(engine.sessions.is_empty());
            assert!(engine.servers.is_empty());
        }

        /// The catalogue's read ends on a connection lent to nobody: taken
        /// in, and the connection kept -- the path the engine's former
        /// `server.lent?` skipped, the read left unread (decision 0158's
        /// generations: a read of the latest generation makes the
        /// catalogue current).
        ///
        /// Verifies: REQ-CI-6162, REQ-DATABASE-16, REQ-DATABASE-24.
        /// Technique: state-transition. Oracle: specification.
        #[test]
        fn a_catalogue_read_on_a_connection_lent_to_nobody_is_taken_in() {
            let mut engine = with_a_connection(None);
            let purpose = engine
                .databases
                .get_mut("orders")
                .map(super::super::Database::ask);
            assert_eq!(purpose, Some(Purpose::Catalogue(1)));
            engine.servers.entry(ServerId(1)).and_modify(|server| {
                server
                    .flight
                    .push_back(pooler(Purpose::Catalogue(1), Expect::Query, false));
            });
            let ready = backend::write_ready_for_query(Status::Idle);
            assert_eq!(engine.server_message(ServerId(1), &ready), Continue(()));
            let database = &engine.databases["orders"];
            assert!(database.current());
            assert_eq!(database.read, 1);
            assert_eq!(engine.catalogue("orders"), Some(&Catalogue::of(&[])));
            assert_eq!(actions(&mut engine), []);
            assert!(engine.servers[&ServerId(1)].flight.is_empty());
        }

        /// A connection that answers its catalogue read out of order is
        /// closed, and the read it owed is asked again.
        ///
        /// Verifies: REQ-CI-6162, REQ-DATABASE-24, REQ-DATABASE-179.
        /// Technique: fault-injection. Oracle: specification.
        #[test]
        fn a_catalogue_read_lost_with_its_connection_is_asked_again() {
            let mut engine = with_a_connection(None);
            let purpose = engine
                .databases
                .get_mut("orders")
                .map(super::super::Database::ask);
            assert_eq!(purpose, Some(Purpose::Catalogue(1)));
            assert!(!engine.databases["orders"].unasked());
            engine.servers.entry(ServerId(1)).and_modify(|server| {
                server
                    .flight
                    .push_back(pooler(Purpose::Catalogue(1), Expect::Query, false));
            });
            let parsed = backend::write_parse_complete();
            assert_eq!(
                engine.server_message(ServerId(1), &parsed),
                Break(Stop::Ended)
            );
            assert_eq!(actions(&mut engine), [Action::CloseServer(ServerId(1))]);
            assert!(engine.servers.is_empty());
            assert!(engine.databases["orders"].unasked());
        }
    }

    /// Boundary: a header alone that claims a body of [`HELD`] bytes is
    /// given room for a step, never for its claim (oracle: the room
    /// follows the bytes that came).
    #[test]
    fn a_header_alone_is_given_a_step_not_its_claim() {
        let mut inbound = vec![b'Q', 4, 0, 0, 4];
        make_room(&mut inbound, HEADER + HELD);
        assert!(inbound.capacity() <= STEP + HEADER);
        assert!(inbound.capacity() > HEADER);
    }

    /// Room grows by as much as has arrived, and at the message's end it is
    /// the message's own size, never past it (boundary values: halfway and
    /// a little short of the end).
    #[test]
    fn room_grows_by_what_has_arrived_and_ends_at_the_message() {
        let mut inbound = vec![0; 100_000];
        make_room(&mut inbound, 10 << 20);
        assert!((100_000..=200_000).contains(&inbound.capacity()));
        let mut inbound = vec![0; 900_000];
        make_room(&mut inbound, 1_000_000);
        assert_eq!(inbound.capacity(), 1_000_000);
    }

    /// A message that is all there is leaves in the buffer it came in,
    /// which the session no longer keeps (partition of [`cut`]'s cases, its
    /// oracle the stream itself).
    #[test]
    fn a_message_alone_takes_its_buffer_with_it() {
        let mut inbound = Vec::with_capacity(4096);
        inbound.extend_from_slice(&[7; 4096]);
        let message = cut(&mut inbound, 4096);
        assert_eq!(message, [7; 4096]);
        assert_eq!(message.capacity(), 4096);
        assert_eq!(inbound.capacity(), 0);
    }

    /// A long message before a shorter remainder takes the buffer, and only
    /// the remainder is copied out and kept.
    #[test]
    fn a_long_message_leaves_only_the_shorter_rest_behind() {
        let mut inbound = vec![1; 4096];
        inbound.extend_from_slice(b"next");
        let message = cut(&mut inbound, 4096);
        assert_eq!(message, [1; 4096]);
        assert_eq!(inbound, b"next");
        assert!(inbound.capacity() < 4096);
    }

    /// A short message before a longer remainder is copied out of it.
    #[test]
    fn a_short_message_is_copied_out_of_a_longer_rest() {
        let mut inbound = b"one".to_vec();
        inbound.extend_from_slice(&[2; 100]);
        assert_eq!(cut(&mut inbound, 3), b"one");
        assert_eq!(inbound, [2; 100]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Property: whatever the stream and wherever its first message
        /// ends, the message and what is left are the stream, in order.
        #[test]
        fn what_is_cut_and_what_is_left_are_the_stream(
            stream in proptest::collection::vec(any::<u8>(), 0..256),
            size in 0_usize..256,
        ) {
            let size = size.min(stream.len());
            let mut inbound = stream.clone();
            let mut message = cut(&mut inbound, size);
            proptest::prop_assert_eq!(message.len(), size);
            message.extend_from_slice(&inbound);
            proptest::prop_assert_eq!(message, stream);
        }

        /// Property: a message arriving in reads of at most a step, room
        /// made after each as the engine makes it, is never held in more
        /// than twice what has arrived and a step, nor past its own size
        /// once its first read is in.
        #[test]
        fn room_follows_what_has_arrived(
            size in HEADER..300_000_usize,
            reads in proptest::collection::vec(1..=STEP, 1..64),
        ) {
            let mut inbound: Vec<u8> = Vec::new();
            let mut first = None;
            for read in reads.iter().cycle() {
                let read = (*read).min(size - inbound.len());
                inbound.extend(std::iter::repeat_n(0, read));
                let first = *first.get_or_insert(inbound.capacity());
                proptest::prop_assert!(inbound.capacity() <= 2 * inbound.len() + STEP);
                proptest::prop_assert!(inbound.capacity() <= size.max(first));
                if inbound.len() == size {
                    break;
                }
                make_room(&mut inbound, size);
            }
        }
    }
}
