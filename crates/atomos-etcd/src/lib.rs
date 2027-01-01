// SPDX-License-Identifier: Apache-2.0

//! A cluster's etcd as a server of it asks its own member (decision 0148,
//! amended 2026-12-26): the one reader of what etcd answers, for the
//! updater, which restarts a member into a new version only while the other
//! voters keep the quorum without it, and for the test daemon, which takes
//! a voter for a claim or a breaker only then.
//!
//! - [`answers`] reads etcd's answers: its members, the other members its
//!   raft streams reach, a lease granted and a transaction run.
//! - [`quorum`] says whether the other voters keep the quorum without this
//!   server's, from what its member says: never from Kubernetes, whose node
//!   that is `Ready` says nothing of its etcd member.
//! - [`turn`] is the cluster's one turn to take a voter away: a key of
//!   etcd's taken by a transaction, so that of two members that ask at the
//!   same moment exactly one goes -- raft orders the two transactions, and
//!   the second finds the first's key -- and given back once its member is
//!   back and the quorum is whole again ([`turn::Admission`],
//!   [`turn::Rejoin`]).
//! - [`voters`] proposes a change of a voter set in one place, each only
//!   once every member applied the one before (etcd-io/raft#558): the
//!   sites' agreement group's rule 4 (decision 0081 as amended
//!   2026-12-31).
//! - [`client`] asks the member on the server, over mutual TLS at the
//!   listener k3s gives etcd's HTTP clients on the loopback, or the sites'
//!   agreement member at its own.
//!
//! A caller asks its member whether the other voters keep the quorum
//! without it -- here a member of three voters whose raft streams reach
//! both others, which may go at once:
//!
//! ```
//! use std::collections::BTreeSet;
//!
//! use atomos_etcd::answers::{Member, Members};
//! use atomos_etcd::quorum::kept_without_this;
//! use atomos_etcd::turn::WITHIN;
//! use atomos_etcd::{Error, Etcd};
//! use atomos_monotonic::Monotonic;
//!
//! /// Member 1 of three voters, reaching 2 and 3.
//! struct First;
//!
//! impl Etcd for First {
//!     fn members(&self) -> Result<Option<Members>, Error> {
//!         Ok(Some(Members {
//!             answering: 1,
//!             members: (1..=3).map(|id| Member { id, learner: false }).collect(),
//!         }))
//!     }
//!
//!     fn reached(&self) -> Result<BTreeSet<u64>, Error> {
//!         Ok(BTreeSet::from([2, 3]))
//!     }
//! }
//!
//! assert_eq!(kept_without_this(&First, &Monotonic, WITHIN), Ok(()));
//! ```

#![forbid(unsafe_code)]

pub mod answers;
pub mod client;
pub mod quorum;
pub mod turn;
pub mod voters;

use std::collections::BTreeSet;

use crate::answers::{Members, Transacted};

/// What the member of a cluster's etcd on this server is asked: one
/// question each, answered from what it holds -- the seam between the
/// questions' order and the member, which a test stands in for.
pub trait Etcd {
    /// Its members, as it lists them -- none where it takes no connection:
    /// this server's voter is down.
    ///
    /// # Errors
    ///
    /// Why it did not say them.
    fn members(&self) -> Result<Option<Members>, Error>;

    /// The other members its raft streams reach now, by their ids.
    ///
    /// # Errors
    ///
    /// Why it did not say them.
    fn reached(&self) -> Result<BTreeSet<u64>, Error>;
}

/// What the member is asked beside, to take the cluster's turn and give it
/// back ([`turn`]): a lease and a transaction.
pub trait Keys: Etcd {
    /// A lease granted for `seconds`, by its ID: what a key put under it
    /// lasts at most, its holder gone.
    ///
    /// # Errors
    ///
    /// Why it was not granted.
    fn granted(&self, seconds: u64) -> Result<i64, Error>;

    /// One transaction (etcd's `Txn`): where `key` is as `expected`, `then`
    /// done; otherwise the key read. What it came to.
    ///
    /// # Errors
    ///
    /// Why it was not run, or its answer not read.
    fn compared(&self, key: &str, expected: &Expected, then: &Then) -> Result<Transacted, Error>;
}

atomos_error::error! {
    /// Why this server's member of etcd was not asked, what it answered not
    /// read, or a wait not done within its bound.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A file of k3s's client of etcd could not be read.
        #[error("{file} could not be read: {why}")]
        Unread {
            /// Its path.
            file: String,
            /// What the system said.
            why: String,
        },
        /// Files of k3s's client of etcd that k3s has not made yet, each by
        /// the path it was read at: each handed as
        /// [`atomos_secret::credential::NOT_GIVEN`].
        #[error("k3s has not made {} yet", .0.join(" and "))]
        NotMadeYet(Vec<String>),
        /// The client's certificate and key make no client.
        #[error("etcd's client certificate: {0}")]
        Certificate(String),
        /// The cluster's authority makes no client: it holds no certificate,
        /// or one TLS does not take.
        #[error("{file}: {why}")]
        Authority {
            /// Its path.
            file: String,
            /// Why.
            why: String,
        },
        /// etcd was not reached, or its answer not read whole.
        #[error("{0}")]
        Unreached(String),
        /// Nothing answered at the address: no connection was taken there --
        /// refused, or no route to it --, or none within its time. Unlike
        /// [`Self::Unreached`], nothing there was heard at all: a TLS refusal,
        /// a connection broken after it was made, or an answer not read whole
        /// is no silence.
        #[error("{0}")]
        Silent(String),
        /// etcd answered with a status that is no success (RFC 9110 section
        /// 15.3: none of 200 to 299).
        #[error("HTTP {status}: {said}")]
        Status {
            /// The status.
            status: u16,
            /// What it said with it.
            said: String,
        },
        /// Its listener for HTTP clients refuses while its client port takes a
        /// connection: etcd runs, and is not asked where it is.
        #[error("{listener} refuses while etcd's client port {port} takes a connection")]
        Listener {
            /// The listener.
            listener: String,
            /// The client port.
            port: String,
        },
        /// What it answered is none of its answers.
        #[error(transparent)]
        Answer(#[from] answers::Error),
        /// The turn changed hands while this member took it again.
        #[error("it changed hands while this member took it again")]
        ChangedHands,
        /// A transaction that did not succeed said no value of its key.
        #[error("etcd said it was neither free nor held")]
        NeitherFreeNorHeld,
        /// The other voters did not keep the quorum without this one within
        /// the bound.
        #[error(
            "the other voters did not keep the cluster's quorum without this one within {seconds} s \
             -- {last}"
        )]
        NotKept {
            /// The bound, in seconds.
            seconds: u64,
            /// What the last look said.
            last: String,
        },
        /// A wait not done within its bound.
        #[error("not within {seconds} s: {last}")]
        NotWithin {
            /// The bound, in seconds.
            seconds: u64,
            /// What it waited for last.
            last: String,
        },
    }
}

/// What a transaction compares its key with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expected {
    /// No such key: its creation's revision none.
    Absent,
    /// The key holds this value.
    Holding(Vec<u8>),
}

/// What a transaction does where its comparison holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Then {
    /// The key put, holding `value`, under the lease `lease`: gone with it.
    Put {
        /// Its value.
        value: Vec<u8>,
        /// The lease's ID.
        lease: i64,
    },
    /// The key deleted.
    Delete,
}
