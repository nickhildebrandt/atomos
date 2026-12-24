// SPDX-License-Identifier: Apache-2.0

//! What the pooler's integration tests share: the world the engine runs in
//! -- clients that send messages and read what they are told, and server
//! connections that answer as PostgreSQL does ([`fake`]) or are
//! PostgreSQL's own ([`oracle`]) -- and the messages read back.

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod fake;
pub(crate) mod oracle;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use atomos_pgwire::backend::{self, Status};
use atomos_pgwire::frame;
use atomos_pgwire::startup::{CancelKey, Startup, Version};
use atomos_pooler::engine::{Action, Engine, Limits, PoolKey, ServerId, SessionId};

/// The pool every test serves from.
pub(crate) fn pool() -> PoolKey {
    PoolKey {
        role: "app_runtime".to_owned(),
        database: "app".to_owned(),
    }
}

/// A startup message of protocol 3.2 with these parameters.
pub(crate) fn startup(parameters: &[(&str, &str)]) -> Startup {
    Startup {
        version: Version::V3_2,
        parameters: parameters
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
    }
}

/// One message, its type byte and its body.
pub(crate) type Said = (u8, Vec<u8>);

/// The messages in `bytes`.
pub(crate) fn messages(bytes: &[u8]) -> Vec<Said> {
    let mut rest = bytes;
    let mut said = Vec::new();
    while let frame::Next::Whole(frame) = frame::next(rest, frame::LONGEST).unwrap() {
        said.push((frame.tag, frame.body.to_vec()));
        rest = &rest[frame.size()..];
    }
    assert!(rest.is_empty(), "every message written is whole");
    said
}

/// The type bytes of `said`, as text: `"1 2 T D C Z"`.
pub(crate) fn tags(said: &[Said]) -> String {
    said.iter()
        .map(|(tag, _)| char::from(*tag).to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The first column of each row in `said`, as text.
pub(crate) fn values(said: &[Said]) -> Vec<String> {
    said.iter()
        .filter(|(tag, _)| *tag == b'D')
        .map(|(tag, body)| match backend::read(*tag, body).unwrap() {
            backend::Message::DataRow { values } => values[0].map_or_else(
                || "NULL".to_owned(),
                |value| String::from_utf8_lossy(value).into_owned(),
            ),
            _ => unreachable!("a data row reads as one"),
        })
        .collect()
}

/// The SQLSTATE of each error in `said`.
pub(crate) fn codes(said: &[Said]) -> Vec<String> {
    said.iter()
        .filter(|(tag, _)| *tag == b'E')
        .map(|(tag, body)| match backend::read(*tag, body).unwrap() {
            backend::Message::ErrorResponse(fields) => {
                String::from_utf8_lossy(fields.code().unwrap()).into_owned()
            }
            _ => unreachable!("an error reads as one"),
        })
        .collect()
}

/// The engine between its clients and its server connections, each
/// connection one of [`fake::Server`].
#[derive(Debug)]
pub(crate) struct World {
    /// The engine.
    pub(crate) engine: Engine,
    /// The connections, as the engine numbers them.
    pub(crate) servers: BTreeMap<ServerId, fake::Server>,
    /// What each client was told and has not read yet.
    pub(crate) told: BTreeMap<SessionId, Vec<u8>>,
    /// The clients the engine closed.
    pub(crate) closed: BTreeSet<SessionId>,
    /// The connections the engine closed.
    pub(crate) dropped: Vec<ServerId>,
    /// How many connections the engine asked for.
    pub(crate) opened: usize,
    /// Whether connections fail to open.
    pub(crate) unreachable: bool,
    /// Whether the connections' answers wait for [`World::answer`].
    pub(crate) holding: bool,
    /// The answers held, in order.
    pub(crate) held: VecDeque<(ServerId, Vec<u8>)>,
    /// What a new connection's catalogue reads as.
    pub(crate) catalogue: Option<Vec<Vec<Option<Vec<u8>>>>>,
    /// How many times the engine sent the catalogue query, on any
    /// connection, closed ones included.
    pub(crate) reads: usize,
    /// Every message the engine sent a connection, closed ones included.
    pub(crate) sent: Vec<Said>,
    /// What a new connection reports otherwise than the fake's opening, by
    /// name: a client encoding a role's or a database's default sets, a
    /// database's own encoding.
    pub(crate) reports: Vec<(&'static str, &'static str)>,
}

impl World {
    /// A world with these limits and no catalogue rows: a database with no
    /// functions of its own.
    pub(crate) fn new(limits: Limits) -> World {
        World {
            engine: Engine::new(limits),
            servers: BTreeMap::new(),
            told: BTreeMap::new(),
            closed: BTreeSet::new(),
            dropped: Vec::new(),
            opened: 0,
            unreachable: false,
            holding: false,
            held: VecDeque::new(),
            catalogue: Some(Vec::new()),
            reads: 0,
            sent: Vec::new(),
            reports: Vec::new(),
        }
    }

    /// A world whose pools open one connection each.
    pub(crate) fn single() -> World {
        World::new(Limits {
            connections: 1,
            ..Limits::DEFAULT
        })
    }

    /// A client started with these parameters, and logged in; what it was
    /// told on the way.
    pub(crate) fn start(&mut self, id: u64, parameters: &[(&str, &str)]) -> Vec<Said> {
        self.start_in(id, pool(), parameters)
    }

    /// A client of `pool` started with these parameters, and logged in;
    /// what it was told on the way.
    pub(crate) fn start_in(
        &mut self,
        id: u64,
        pool: PoolKey,
        parameters: &[(&str, &str)],
    ) -> Vec<Said> {
        let key = CancelKey::new(&[u8::try_from(id).unwrap(); 32]).unwrap();
        self.engine.client_started(
            SessionId(id),
            pool,
            &startup(parameters),
            u32::try_from(id).unwrap(),
            &key,
        );
        self.run();
        self.read(id)
    }

    /// Bytes a client sends, and everything that follows from them.
    pub(crate) fn send(&mut self, id: u64, bytes: &[u8]) {
        self.engine.client_bytes(SessionId(id), bytes);
        self.run();
    }

    /// A client's request sent, and what it was told back.
    pub(crate) fn ask(&mut self, id: u64, bytes: &[u8]) -> Vec<Said> {
        self.send(id, bytes);
        self.read(id)
    }

    /// What a client was told since it last read.
    pub(crate) fn read(&mut self, id: u64) -> Vec<Said> {
        messages(&self.told.remove(&SessionId(id)).unwrap_or_default())
    }

    /// The held answers delivered, the first `count` of them.
    pub(crate) fn answer(&mut self, count: usize) {
        for _ in 0..count {
            let Some((server, bytes)) = self.held.pop_front() else {
                return;
            };
            self.engine.server_bytes(server, &bytes);
            self.run();
        }
    }

    /// The held answers of one connection delivered, all of them, and
    /// those it is held to give meanwhile.
    pub(crate) fn answer_on(&mut self, server: ServerId) {
        while let Some(at) = self.held.iter().position(|(from, _)| *from == server) {
            let (_, bytes) = self.held.remove(at).unwrap();
            self.engine.server_bytes(server, &bytes);
            self.run();
        }
    }

    /// The engine's actions done until it asks for nothing more.
    pub(crate) fn run(&mut self) {
        while let Some(action) = self.engine.next_action() {
            match action {
                Action::ToClient(id, bytes) => self.told.entry(id).or_default().extend(bytes),
                Action::ToServer(id, bytes) => {
                    let sent = messages(&bytes);
                    self.reads += sent
                        .iter()
                        .filter(|(tag, body)| {
                            *tag == b'Q'
                                && body.starts_with(atomos_pooler::catalogue::QUERY.as_bytes())
                        })
                        .count();
                    self.sent.extend(sent);
                    let answer = self
                        .servers
                        .get_mut(&id)
                        .map_or_default(|server| server.receive(&bytes));
                    if answer.is_empty() {
                        continue;
                    }
                    if self.holding {
                        self.held.push_back((id, answer));
                    } else {
                        self.engine.server_bytes(id, &answer);
                    }
                }
                Action::Open(pool) => {
                    self.opened += 1;
                    if self.unreachable {
                        self.engine.server_failed(&pool);
                        continue;
                    }
                    let id = ServerId(self.opened as u64);
                    self.servers
                        .insert(id, fake::Server::new(self.catalogue.clone()));
                    let mut reported = fake::Server::opening();
                    for (name, value) in &self.reports {
                        reported.retain(|(said, _)| said != name.as_bytes());
                        reported.push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
                    }
                    self.engine.server_opened(id, &pool, reported);
                }
                Action::CloseServer(id) => {
                    self.servers.remove(&id);
                    self.dropped.push(id);
                }
                Action::CloseClient(id) => {
                    self.closed.insert(id);
                }
            }
        }
    }

    /// The connection a test watches: the only one.
    pub(crate) fn server(&self) -> &fake::Server {
        self.servers.values().next().unwrap()
    }
}

/// The login a client is told: authenticated, the reported settings, its
/// key, ready.
pub(crate) fn logged_in(said: &[Said]) -> bool {
    tags(said).starts_with('R')
        && tags(said).ends_with("K Z")
        && said
            .last()
            .is_some_and(|(_, body)| body == &[Status::Idle.byte()])
}
