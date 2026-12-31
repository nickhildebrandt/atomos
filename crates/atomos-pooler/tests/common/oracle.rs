// SPDX-License-Identifier: Apache-2.0

//! The engine run against a real PostgreSQL over its socket -- the
//! harness's, PostgreSQL 17 as Debian packages it (decision 0077,
//! `atomos_testkit_oracles::postgres`): what the oracle tests hold the pooler's
//! queries, its replay and its reading back to.

use std::collections::{BTreeMap, BTreeSet};

use atomos_pgwire::frontend;
use atomos_pgwire::startup::{CancelKey, Startup, Version};
use atomos_pooler::engine::{Action, Engine, Limits, PoolKey, ServerId, SessionId};
use atomos_testkit_oracles::postgres::{Connection, Postgres, SUPERUSER};

use super::{Said, messages, pool};

/// The engine between its clients and connections to a real server: one
/// connection, so that every session shares it.
#[derive(Debug)]
pub(crate) struct Pooled<'a> {
    /// The engine.
    pub(crate) engine: Engine,
    /// The server.
    server: &'a Postgres,
    /// The connections, as the engine numbers them.
    servers: BTreeMap<ServerId, Connection>,
    /// What each client was told and has not read yet.
    told: BTreeMap<SessionId, Vec<u8>>,
    /// The clients the engine closed.
    pub(crate) closed: BTreeSet<SessionId>,
    /// How many connections the engine asked for.
    opened: u64,
}

impl<'a> Pooled<'a> {
    /// The engine in front of `server`, its pool of one connection.
    pub(crate) fn new(server: &'a Postgres) -> Pooled<'a> {
        Pooled {
            engine: Engine::new(Limits {
                connections: 1,
                ..Limits::DEFAULT
            }),
            server,
            servers: BTreeMap::new(),
            told: BTreeMap::new(),
            closed: BTreeSet::new(),
            opened: 0,
        }
    }

    /// A client started and logged in; what it was told.
    pub(crate) fn start(&mut self, id: u64) -> Vec<Said> {
        self.start_with(id, &[])
    }

    /// A client started with these parameters; what it was told.
    pub(crate) fn start_with(&mut self, id: u64, parameters: &[(&str, &str)]) -> Vec<Said> {
        let key = CancelKey::new(&[7; 32]).unwrap();
        let startup = Startup {
            version: Version::V3_2,
            parameters: parameters
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        };
        self.engine.client_started(
            SessionId(id),
            pool(),
            &startup,
            u32::try_from(id).unwrap(),
            &key,
        );
        self.until(id, 1)
    }

    /// A client's request sent, and what it was told back, up to as many
    /// `ReadyForQuery` as the request has queries and `Sync`s.
    pub(crate) fn ask(&mut self, id: u64, bytes: &[u8]) -> Vec<Said> {
        let ends = messages(bytes)
            .iter()
            .filter(|(tag, _)| matches!(tag, b'Q' | b'S'))
            .count();
        self.engine.client_bytes(SessionId(id), bytes);
        self.until(id, ends)
    }

    /// A simple query asked.
    pub(crate) fn query(&mut self, id: u64, sql: &str) -> Vec<Said> {
        self.ask(id, &frontend::write_query(sql.as_bytes()))
    }

    /// The engine's actions done, and the connection's answers given it,
    /// until client `id` was told `ends` `ReadyForQuery` or was closed.
    fn until(&mut self, id: u64, ends: usize) -> Vec<Said> {
        let session = SessionId(id);
        loop {
            self.run();
            let told = messages(self.told.get(&session).map_or(&[][..], Vec::as_slice));
            let ready = told.iter().filter(|(tag, _)| *tag == b'Z').count();
            if ready >= ends || self.closed.contains(&session) {
                self.told.remove(&session);
                return told;
            }
            let (server, connection) = self
                .servers
                .iter_mut()
                .next()
                .unwrap_or_else(|| panic!("session {id} waits, and no connection is open"));
            let bytes = connection.receive();
            let server = *server;
            self.engine.server_bytes(server, &bytes);
        }
    }

    /// The engine's actions done until it asks for nothing more.
    fn run(&mut self) {
        while let Some(action) = self.engine.next_action() {
            match action {
                Action::ToClient(id, bytes) => self.told.entry(id).or_default().extend(bytes),
                Action::ToServer(id, bytes) => {
                    if let Some(connection) = self.servers.get_mut(&id) {
                        connection.send(&bytes);
                    }
                }
                Action::Open(key) => {
                    self.opened += 1;
                    let (connection, reported) = self.server.log_in(&key.startup());
                    let id = ServerId(self.opened);
                    self.servers.insert(id, connection);
                    self.engine.server_opened(id, &key, reported);
                }
                Action::CloseServer(id) => {
                    if let Some(mut connection) = self.servers.remove(&id) {
                        connection.send(&frontend::write_terminate());
                    }
                }
                Action::CloseClient(id) => {
                    self.closed.insert(id);
                }
            }
        }
    }
}

/// The pool's role and database made, and a role it may become, as the
/// superuser.
pub(crate) fn prepared(server: &Postgres) {
    let PoolKey { role, database } = pool();
    let (mut superuser, _) = server.connect(SUPERUSER, "postgres");
    for sql in [
        format!("CREATE ROLE {role} LOGIN"),
        "CREATE ROLE reader".to_owned(),
        format!("GRANT reader TO {role}"),
        format!("CREATE DATABASE {database} OWNER {role}"),
    ] {
        let said = superuser.query(&sql);
        assert!(said.iter().all(|(tag, _)| *tag != b'E'), "{sql}: {said:?}");
    }
}
