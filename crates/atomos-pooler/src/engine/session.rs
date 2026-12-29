// SPDX-License-Identifier: Apache-2.0

//! A client's session as the engine keeps it: what it carries, what pins
//! it, what it has been told, and what waits for a connection.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use atomos_pgwire::classifier::{Effects, Pin};
use atomos_secret::Bytes;

use super::server::Undo;
use super::{PoolKey, ServerId};
use crate::carry::State;

/// A statement the session prepared through the protocol: its text, its
/// parameters' types, and what running it leaves behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Prepared {
    /// The text and types, the key a connection caches it by.
    pub(crate) key: Key,
    /// What its text leaves behind, read once when it was prepared.
    pub(crate) effects: Effects,
}

/// A prepared statement's identity on a connection: its text and the
/// types of its parameters, compared whole.
pub(crate) type Key = (Vec<u8>, Vec<u32>);

/// Where a session is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    /// Its startup has been read; its settings are being made on its first
    /// connection, and it has not yet been told it is authenticated.
    Login,
    /// It sends queries.
    Ready,
}

/// One client's session.
#[derive(Debug)]
pub(crate) struct Session {
    /// The pool it is served from.
    pub(crate) pool: PoolKey,
    /// Where it is in its life.
    pub(crate) phase: Phase,
    /// The process number and key its `BackendKeyData` says.
    pub(crate) process: u32,
    /// The cancel key's bytes: a credential, wiped when the session goes
    /// and never printed with it.
    pub(crate) key: Bytes,
    /// Bytes read that do not yet make a whole message.
    pub(crate) inbound: Vec<u8>,
    /// Whole messages waiting for a connection, or for the connection's
    /// pooler work to end.
    pub(crate) pending: VecDeque<Vec<u8>>,
    /// How many bytes those are.
    pub(crate) waiting: usize,
    /// The connection it is lent, where it is.
    pub(crate) server: Option<ServerId>,
    /// The connection it was lent last, which it is lent again where it can
    /// be, so that nothing is replayed.
    pub(crate) last_server: Option<ServerId>,
    /// Whether it waits in its pool's queue for a connection.
    pub(crate) queued: bool,
    /// Its settings and statements prepared by SQL.
    pub(crate) state: State,
    /// The settings its SQL named, read back by name.
    pub(crate) names: BTreeSet<String>,
    /// Whether its state is to be read back before its connection goes.
    pub(crate) snapshot: bool,
    /// Its statements prepared through the protocol, by its names.
    pub(crate) statements: BTreeMap<Vec<u8>, Arc<Prepared>>,
    /// Its unnamed statement, where it has one.
    pub(crate) unnamed: Option<Arc<Prepared>>,
    /// Which change of the unnamed statement it holds: each change takes a
    /// number not taken before.
    pub(crate) unnamed_version: u64,
    /// The numbers taken.
    versions: u64,
    /// What keeps it on its connection.
    pub(crate) pins: BTreeSet<Pin>,
    /// The functions it called while lent its connection, held to the
    /// catalogue before the connection goes.
    pub(crate) calls: BTreeSet<String>,
    /// Whether a statement of its transaction may have changed the
    /// catalogue: counted as a change when the transaction ends.
    pub(crate) changed: bool,
    /// The reported settings it has been told, as `ParameterStatus` said
    /// them.
    pub(crate) reported: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Session {
    /// A session just started, its startup's settings to be made.
    pub(crate) fn new(
        pool: PoolKey,
        process: u32,
        key: Bytes,
        settings: BTreeMap<String, Vec<u8>>,
    ) -> Session {
        Session {
            pool,
            phase: Phase::Login,
            process,
            key,
            inbound: Vec::new(),
            pending: VecDeque::new(),
            waiting: 0,
            server: None,
            last_server: None,
            queued: false,
            state: State {
                settings,
                prepared: BTreeMap::new(),
            },
            names: BTreeSet::new(),
            snapshot: true,
            statements: BTreeMap::new(),
            unnamed: None,
            unnamed_version: 0,
            versions: 0,
            pins: BTreeSet::new(),
            calls: BTreeSet::new(),
            changed: false,
            reported: BTreeMap::new(),
        }
    }

    /// The unnamed statement made `new`; what undoes it.
    pub(crate) fn replace_unnamed(&mut self, new: Option<Arc<Prepared>>) -> Undo {
        let before = std::mem::replace(&mut self.unnamed, new);
        let before_version = self.unnamed_version;
        self.unnamed_version = self.fresh_version();
        Undo::Unnamed {
            before,
            before_version,
            version: self.unnamed_version,
        }
    }

    /// A number for a change of the unnamed statement, not taken before.
    pub(crate) fn fresh_version(&mut self) -> u64 {
        self.versions += 1;
        self.versions
    }

    /// Its statement `name` -- the unnamed one where `name` is empty --
    /// where it has one of that name.
    pub(crate) fn statement(&self, name: &[u8]) -> Option<Arc<Prepared>> {
        if name.is_empty() {
            self.unnamed.clone()
        } else {
            self.statements.get(name).cloned()
        }
    }

    /// A message that waits behind those waiting already.
    pub(crate) fn wait(&mut self, message: Vec<u8>) {
        self.waiting += message.len();
        self.pending.push_back(message);
    }

    /// A message that waits before those waiting already.
    pub(crate) fn wait_first(&mut self, message: Vec<u8>) {
        self.waiting += message.len();
        self.pending.push_front(message);
    }

    /// The first message waiting, taken.
    pub(crate) fn next_waiting(&mut self) -> Option<Vec<u8>> {
        let message = self.pending.pop_front()?;
        self.waiting -= message.len();
        Some(message)
    }

    /// What a statement it sends leaves behind, taken into its state: what
    /// pins it, the settings to read back, the calls to judge.
    pub(crate) fn take(&mut self, effects: &Effects) {
        self.pins.extend(effects.pins.iter().copied());
        if !effects.settings.is_empty() || !effects.clears.is_empty() || effects.prepared {
            self.snapshot = true;
        }
        self.names.extend(effects.settings.iter().cloned());
        self.calls.extend(effects.calls.iter().cloned());
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::Session;
    use crate::engine::PoolKey;

    #[test]
    fn a_session_is_never_printed_with_its_cancel_key() {
        // Requirement: a cancel key is a credential, never printed
        // (decision 0156). Technique: error guessing on the derived Debug;
        // oracle: the key's bytes appear in neither printing.
        let pool = PoolKey {
            role: "app".to_owned(),
            database: "orders".to_owned(),
        };
        let key = [0xde, 0xad, 0xbe, 0xef];
        let session = Session::new(pool, 7, atomos_secret::bytes(&key), BTreeMap::new());
        assert_eq!(session.key.expose_secret(), key);
        for printed in [format!("{session:?}"), format!("{session:#?}")] {
            assert!(!printed.contains("222"), "{printed}");
            assert!(!printed.contains("239"), "{printed}");
            assert!(printed.contains("withheld"), "{printed}");
        }
    }
}
