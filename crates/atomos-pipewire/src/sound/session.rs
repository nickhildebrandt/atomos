// SPDX-License-Identifier: Apache-2.0

//! The person's sound read and changed on a connection that never waits
//! ([`crate::connection::Connection::start`]): what the daemon sends taken
//! into the [`Graph`], each object it asks for bound, each parameter that
//! changed enumerated and ended by a sync, and a person's change written
//! -- all posted, so that the program's own loop, which waits on the
//! connection's descriptor beside its others, is never held by a daemon
//! that hangs or is slow.
//!
//! **Idle means silent.** Once everything asked is answered nothing is
//! posted and nothing waited for: the daemon says each change, and the
//! program's wait on the descriptor has no bound of this module's. The
//! program waits for writing too while [`Connection::wants_write`] says
//! so, and [`Connection::flush`]es.

use std::collections::BTreeMap;
use std::time::Duration;

use super::{Ask, Change, Graph, JSON, Refusal, Sound, Write, write};
use crate::connection::{self, Connection, Proxy};
use crate::pod::Text;
use crate::protocol::{self, Event, Refusal as Refused};

/// The most events [`Session::serve`] takes in one call.
pub const MOST_EVENTS: usize = 256;

atomos_error::error! {
    /// Why a change was not written, or the session failed.
    #[derive(Debug)]
    pub enum Error {
        /// What the change names is not there.
        #[error(transparent)]
        Refused(#[from] Refusal),
        /// The connection failed.
        #[error(transparent)]
        Connection(#[from] connection::Error),
        /// A write, a reading or a release names an object of the graph's that
        /// was not bound: a session's own fault, as the graph names only what
        /// it bound.
        #[error("global {0} was not bound")]
        Unbound(u32),
        /// A key or type of the program's own holds a nought, which no text
        /// of the protocol's may.
        #[error("a key of the program's own is no text")]
        Text(#[from] crate::pod::Error),
    }
}

/// The person's sound on a connection.
#[derive(Debug)]
pub struct Session {
    /// What was read.
    graph: Graph,
    /// The sequence of the sync posted as the connection started, whose
    /// `Done` says that the registry was read whole.
    registry: i32,
    /// The proxies of the objects bound, by their globals.
    proxies: BTreeMap<u32, Proxy>,
    /// The changes written and not yet done, by the sync posted after
    /// them: the sequences of their messages, which a refusal names.
    written: BTreeMap<i32, Vec<i32>>,
    /// How many of the session's syncs were done: the registry's, the
    /// graph's and the changes'.
    answers: u64,
}

impl Session {
    /// A session on a connection [`Connection::start`] started, its sync's
    /// sequence `registry`.
    #[must_use]
    pub fn new(registry: i32) -> Self {
        Self {
            graph: Graph::new(),
            registry,
            proxies: BTreeMap::new(),
            written: BTreeMap::new(),
            answers: 0,
        }
    }

    /// The person's sound, once everything asked is answered; none before
    /// it was read whole the first time and while a change of it is read.
    #[must_use]
    pub fn sound(&self) -> Option<Sound> {
        self.graph.settled().then(|| self.graph.sound())
    }

    /// Whether everything posted is answered: the registry read, every
    /// object bound said, every enumeration and every change done. A
    /// program judges by how long this stays false whether the daemon
    /// hangs.
    #[must_use]
    pub fn answered(&self) -> bool {
        self.graph.settled() && self.written.is_empty()
    }

    /// How many of the session's syncs the daemon has answered so far. A
    /// program that judges a daemon hung by how long [`Session::answered`]
    /// stays false counts from the last answer, not from the first thing
    /// asked: a change, an event and the reading anew it asks for each
    /// add to what is waited for, and a daemon that answers is no hung
    /// one.
    #[must_use]
    pub const fn answers(&self) -> u64 {
        self.answers
    }

    /// What the connection has read and answered, waiting for nothing --
    /// [`MOST_EVENTS`] of the daemon's events at most, so that a daemon
    /// that never stops sending holds the program's other work back no
    /// longer than that; [`Connection::pending`] then says more waits, and
    /// the program serves again before it waits: the refusals of the
    /// changes written, each as the daemon said it.
    ///
    /// # Errors
    ///
    /// [`Error::Connection`] where the connection failed, and
    /// [`Error::Unbound`] where the graph asked of an object the session
    /// never bound: the connection is used no more.
    pub fn serve(&mut self, connection: &mut Connection) -> Result<Vec<Refused>, Error> {
        let mut refused = Vec::new();
        let mut taken = 0;
        while taken < MOST_EVENTS
            && let Some(event) = connection.receive(Duration::ZERO)?
        {
            taken += 1;
            match &event {
                Event::Done {
                    id: protocol::CORE,
                    sequence,
                } => {
                    let ours = if *sequence == self.registry {
                        self.graph.registered();
                        true
                    } else {
                        self.graph.synced(*sequence) || self.written.remove(sequence).is_some()
                    };
                    self.answers += u64::from(ours);
                }
                Event::Error(refusal)
                    if self
                        .written
                        .values()
                        .any(|sent| sent.contains(&refusal.sequence)) =>
                {
                    refused.push(refusal.clone());
                }
                _ => {
                    for ask in self.graph.take(&event) {
                        self.ask(connection, ask)?;
                    }
                }
            }
        }
        if self.graph.wants_sync() {
            let sequence = connection.post_sync()?;
            self.graph.syncing(sequence);
        }
        Ok(refused)
    }

    /// `ask` posted.
    fn ask(&mut self, connection: &mut Connection, ask: Ask) -> Result<(), Error> {
        match ask {
            // The connection's registry holds every global the graph saw:
            // it takes a global as it reads it, before the graph does.
            Ask::Bind(global) => {
                let proxy = connection.post_bind(global)?;
                self.proxies.insert(global, proxy);
            }
            // The graph asks only of what was bound.
            Ask::Enumerate { object, id } => {
                let proxy = self.proxies.get(&object).ok_or(Error::Unbound(object))?;
                let sequence = connection.post_enum_params(proxy, id)?;
                self.graph.enumerating(sequence, object, id);
            }
            Ask::Release(global) => {
                let proxy = self.proxies.remove(&global).ok_or(Error::Unbound(global))?;
                connection.post_release(proxy)?;
            }
        }
        Ok(())
    }

    /// `change` written, as [`write()`](super::write) writes it of the
    /// sound read, and a sync posted after it, so that a refusal of it is
    /// told by [`Session::serve`].
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where what it names is not there -- nothing is
    /// written --, and [`Error::Connection`] where the connection failed.
    pub fn change(&mut self, connection: &mut Connection, change: &Change) -> Result<(), Error> {
        let writes = write(&self.graph.sound(), self.graph.metadata(), change)?;
        let mut sent = Vec::new();
        for written in writes {
            match written {
                Write::Param { object, id, value } => {
                    let proxy = self.proxies.get(&object).ok_or(Error::Unbound(object))?;
                    sent.push(connection.post_set_param(proxy, id, &value)?);
                }
                Write::Default {
                    metadata,
                    key,
                    value,
                } => {
                    let proxy = self.proxies.get(&metadata).ok_or(Refusal::NoDefaults)?;
                    let (key, kind) = (key.parse::<Text>()?, JSON.parse::<Text>()?);
                    sent.push(connection.post_set_metadata(
                        proxy,
                        protocol::CORE,
                        &key,
                        Some((&kind, &value)),
                    )?);
                }
            }
        }
        let sequence = connection.post_sync()?;
        self.written.insert(sequence, sent);
        Ok(())
    }
}
