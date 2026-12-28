// SPDX-License-Identifier: Apache-2.0

//! The register kept as a log of the one log engine (decision 0307): its
//! entries the log's leaves, its head the log's checkpoint, in a
//! directory -- a project's store, where a project has no plane (decision
//! 0379 item 15), and an acceptor's tiles where it has one.
//!
//! Opening it reads every entry back, proven in the tree its head signs,
//! and replays each through the register's rule ([`Register::apply`]): a
//! log one of whose entries the rule refuses is no register, and is
//! refused whole, never read up to the entry. Its writer judges an act --
//! the rule, then the velocity brake over its own entries -- before it
//! appends it ([`Kept::offer`]); nothing is appended that it refused, and
//! nothing counts before it is appended.
//!
//! A record outside the register that names the register's head it was
//! judged against -- an entry of the project ledger (decision 0349 as
//! amended on 2026-12-27) -- is judged by the register as it stood there:
//! the root of every size ([`Read::root`]) shows the head is this
//! register's, a [`Replay`] stands where the register stood, and
//! [`Read::before`] counts the acts the record's day cannot have missed.

use std::path::Path;

use atomos_brake::limits::Limits;
use atomos_ledger::checkpoint::Checkpoint;
use atomos_ledger::hash::{self, Frontier, Hash};
use atomos_ledger::key::{Signer, Verifier};
use atomos_ledger::log::{self, Log, Reader};
use atomos_ledger::store::{Directory, Store};
use atomos_vault::administrator::{Day, GRACE};

use crate::act::{Body, Kind, Signed};
use crate::brake::{self, Alarm, Braked, Counted, Made, Weighed};
use crate::checkpoint::origin;
use crate::entry::{self, Entry};
use crate::standing::{Refusal, Register, Signers, Standing};

/// What keeping the register could not do.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store could not be opened.
    #[error("the register's store at {path} cannot be opened")]
    Store {
        /// Where it is.
        path: String,
        /// Why.
        #[source]
        why: std::io::Error,
    },
    /// The log engine refused.
    #[error("the register's log")]
    Log(#[from] log::Error),
    /// An entry that does not read.
    #[error("entry {index} of the register does not read")]
    Entry {
        /// Its index.
        index: u64,
        /// Why.
        #[source]
        why: entry::Error,
    },
    /// An entry the register's rule refuses: no register's log.
    #[error("entry {index} of the register is refused by the register's own rule")]
    Unruled {
        /// Its index.
        index: u64,
        /// Why.
        #[source]
        why: Refusal,
    },
    /// An act whose entry its reader would refuse, never logged.
    #[error("the act's entry would not read back, and is not logged")]
    Unwritable {
        /// Why it would not read.
        #[source]
        why: entry::Error,
    },
    /// An act the register's rule refuses.
    #[error("the register refuses the act")]
    Refused(#[from] Refusal),
    /// An act the velocity brake refuses.
    #[error("the velocity brake refuses the act")]
    Braked(#[from] Braked),
    /// A renewal signed by the key it renews alone, past the days that key
    /// renews itself in (Q-389): another administrator's four eyes, or the
    /// recovery key, renew it.
    #[error(
        "{fingerprint} expired on {expires} and renewed itself until the day before {until}: a \
         key past that renews itself no longer, and four eyes holding `full` -- or the recovery \
         key -- renew it"
    )]
    Expired {
        /// The key's fingerprint.
        fingerprint: String,
        /// The day it expired on.
        expires: Day,
        /// The day it no longer renews itself, [`GRACE`] days later.
        until: Day,
    },
}

/// Why a renewal signed by `signers` is refused at `now`: the key it renews
/// signed it alone, as its own, past the days it renews itself in. The
/// register's rule reads no clock: this is its writer's to judge, as the
/// velocity brake is.
fn expired(register: &Register, signed: &Signed, signers: &Signers, now: u64) -> Option<Error> {
    let Body::Renewal { replaces, .. } = &signed.act.body else {
        return None;
    };
    let (_, replaced) = register.administrators().find(|(id, _)| *id == replaces)?;
    let until = replaced.expires.days_later(GRACE);
    let today = Day::at(i64::try_from(now / 1000).unwrap_or(i64::MAX));
    (signers.own && today >= until).then(|| Error::Expired {
        fingerprint: replaced.key.fingerprint(),
        expires: replaced.expires,
        until,
    })
}

/// The register as read from its log: what it says, what the brake counts,
/// and the head it was read at.
#[derive(Debug, Clone)]
pub struct Read {
    /// What it says.
    pub register: Register,
    /// Every act it logged, as the brake counts them.
    pub made: Vec<Made>,
    /// Every entry, in the log's order.
    pub entries: Vec<Entry>,
    /// The head it was read at.
    pub checkpoint: Checkpoint,
    /// The root of the tree of its first `n` entries, for every `n` up to
    /// its size: the head it had at each size, its checkpoint's root last.
    pub roots: Vec<Hash>,
}

impl Read {
    /// The register of `project` before its first act, as a project that
    /// keeps none reads: nobody admitted, and nobody who may sign.
    #[must_use]
    pub fn empty(project: &str) -> Self {
        Self {
            register: Register::new(project),
            made: Vec::new(),
            entries: Vec::new(),
            checkpoint: Checkpoint {
                origin: origin(project),
                size: 0,
                root: hash::EMPTY,
                anchored: None,
                pruned: None,
            },
            roots: vec![hash::EMPTY],
        }
    }

    /// The root of the tree of its first `size` entries -- the head it had
    /// at that size -- where it holds that many.
    #[must_use]
    pub fn root(&self, size: u64) -> Option<Hash> {
        usize::try_from(size)
            .ok()
            .and_then(|size| self.roots.get(size))
            .copied()
    }

    /// How many of its first entries the writer logged, every one of them,
    /// on a day before `day`: asked for the day before a record's day, the
    /// register that record cannot have missed (decision 0349 as amended on
    /// 2026-12-27). The count ends at the first entry logged on `day` or
    /// later, though an entry after it reads an earlier day -- a writer's
    /// clock that ran slow: an act logged later never reaches back, and
    /// the count errs toward a register too short, never toward a verdict.
    #[must_use]
    pub fn before(&self, day: Day) -> u64 {
        self.entries
            .iter()
            .position(|entry| {
                Day::at(i64::try_from(entry.logged / 1000).unwrap_or(i64::MAX)) >= day
            })
            .unwrap_or(self.entries.len()) as u64
    }
}

/// The register as it stood at each size of its log, read forward: what a
/// record outside the register asks of it at the head it names -- an entry
/// of the project ledger (decision 0349 as 0379 amends it) -- without the
/// register kept once for every size. Each act it takes again was judged
/// when its [`Read`] was read.
#[derive(Debug, Clone)]
pub struct Replay {
    register: Register,
    size: usize,
}

impl Replay {
    /// Before the first act of the register `read`.
    #[must_use]
    pub fn new(read: &Read) -> Self {
        Self {
            register: Register::new(read.register.project()),
            size: 0,
        }
    }

    /// How many of its acts it has taken.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size as u64
    }

    /// The register `read` as it stood once its first `size` acts were
    /// logged -- all of them where it holds fewer -- read on from where
    /// this replay stands, and from the first act where `size` is behind
    /// it.
    pub fn at(&mut self, read: &Read, size: u64) -> &Register {
        let until = usize::try_from(size)
            .unwrap_or(usize::MAX)
            .min(read.entries.len());
        if until < self.size {
            *self = Self::new(read);
        }
        for entry in read.entries.iter().take(until).skip(self.size) {
            self.register.enact(&entry.act);
        }
        self.size = self.size.max(until);
        &self.register
    }
}

/// What an act weighs and is counted as, judged against `register` as it
/// stands before the act.
fn weighed(register: &Register, signed: &Signed) -> Weighed {
    let act = &signed.act;
    let held = register.subject(&act.about);
    let restricted =
        held.is_some_and(|held| matches!(held.standing, Standing::Locked | Standing::Wiped));
    Weighed {
        class: brake::class_of(&act.kind, act.subject),
        weight: u64::from(!(act.kind == Kind::Revoke && restricted)),
        infrastructure: act.kind == Kind::Lock
            && act.subject.is_machine()
            && held.is_some_and(|held| held.admission.role == crate::act::Role::Infrastructure),
    }
}

/// What the brake keeps of an act logged at `logged`, signed by
/// `signers`, weighed as `weighed`.
fn made(signed: &Signed, signers: &Signers, weighed: Weighed, logged: u64) -> Made {
    Made {
        logged,
        class: weighed.class,
        actor: Counted::of(&signers.actor),
        weight: weighed.weight,
        infrastructure: weighed.infrastructure,
        granted: match &signed.act.body {
            Body::Grant { person, .. } => Some(*person),
            _ => None,
        },
        granters: signers.holders.clone(),
    }
}

/// The register `reader`'s entries make, replayed from the empty register
/// of `project`: from its log alone, the recovery key it names among it.
fn replayed<S: Store>(reader: &Reader<S>, project: &str) -> Result<Read, Error> {
    let mut register = Register::new(project);
    let mut made_ = Vec::new();
    let mut entries = Vec::new();
    let mut tree = Frontier::new();
    let mut roots = vec![tree.root()];
    for index in 0..reader.checkpoint().size {
        let bytes = reader.entry(index)?;
        tree.push(hash::leaf(&bytes));
        roots.push(tree.root());
        let entry = entry::read(&bytes).map_err(|why| Error::Entry { index, why })?;
        let weighs = weighed(&register, &entry.act);
        let signers = register
            .apply(&entry.act)
            .map_err(|why| Error::Unruled { index, why })?;
        made_.push(made(&entry.act, &signers, weighs, entry.logged));
        entries.push(entry);
    }
    Ok(Read {
        register,
        made: made_,
        entries,
        checkpoint: reader.checkpoint().clone(),
        roots,
    })
}

/// The register of `project` in the directory `root`, its head held to the
/// keys `trusted`, read beside its writer: every entry proven and replayed.
///
/// # Errors
///
/// [`Error::Store`] where the directory cannot be read, [`Error::Log`]
/// where its head is no trusted checkpoint of the register or an entry is
/// not the tree's, [`Error::Entry`] and [`Error::Unruled`] for an entry
/// that does not read or that the register's rule refuses.
pub fn read(root: &Path, project: &str, trusted: &[Verifier]) -> Result<Read, Error> {
    let store = Directory::read_only(root).map_err(|why| Error::Store {
        path: root.display().to_string(),
        why,
    })?;
    let reader = Reader::open(store, &origin(project), trusted)?;
    replayed(&reader, project)
}

/// The register kept by its writer.
#[derive(Debug)]
pub struct Kept<G: Signer> {
    log: Log<Directory, G>,
    read: Read,
}

/// An act the writer logged.
#[derive(Debug, Clone)]
pub struct Logged {
    /// Its place in the log, from nought.
    pub index: u64,
    /// The alerts and alarms it was logged with.
    pub alarms: Vec<Alarm>,
    /// Who signed it.
    pub signers: Signers,
}

impl<G: Signer> Kept<G> {
    /// The register of `project` in the directory `root`, written by
    /// `signer`: begun where the directory holds none, else read whole and
    /// replayed.
    ///
    /// # Errors
    ///
    /// As [`read`], and where the signer's key is not the one the head
    /// was signed with.
    pub fn open(root: &Path, signer: G, project: &str) -> Result<Self, Error> {
        let store = Directory::open(root).map_err(|why| Error::Store {
            path: root.display().to_string(),
            why,
        })?;
        let log = Log::open(store, signer, &origin(project))?;
        let read = replayed(log.reader(), project)?;
        Ok(Self { log, read })
    }

    /// What it says, and has logged.
    #[must_use]
    pub fn read(&self) -> &Read {
        &self.read
    }

    /// The register as it stands.
    #[must_use]
    pub fn register(&self) -> &Register {
        &self.read.register
    }

    /// `signed` judged as [`Kept::offer`] judges it at `now` -- the
    /// register's rule, a renewal's expiry, the velocity brake against
    /// `limits` -- and nothing logged: who signed it, and the alerts and
    /// alarms it would be logged with. What a writer asks before it changes
    /// anything else the act goes with.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`], [`Error::Expired`] and [`Error::Braked`].
    pub fn weigh(
        &self,
        signed: &Signed,
        now: u64,
        limits: &Limits,
    ) -> Result<(Signers, Vec<Alarm>), Error> {
        let register = &self.read.register;
        let signers = register.judge(signed)?;
        if let Some(expired) = expired(register, signed, &signers, now) {
            return Err(expired);
        }
        let weighs = weighed(register, signed);
        let alarms = brake::judged(&self.read.made, limits, now, &signers, weighs)?;
        Ok((signers, alarms))
    }

    /// `signed` offered to the writer at `now` (milliseconds since the
    /// epoch): judged by the register's rule, then by the velocity brake
    /// against `limits` over the register's own entries, and logged where
    /// both take it -- with the alerts and alarms the brake raised.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`], [`Error::Expired`], [`Error::Braked`] and
    /// [`Error::Unwritable`], and nothing is logged; and
    /// [`Error::Log`] where the log engine could not append it, the
    /// register as it was.
    pub fn offer(&mut self, signed: Signed, now: u64, limits: &Limits) -> Result<Logged, Error> {
        let (signers, alarms) = self.weigh(&signed, now, limits)?;
        let weighs = weighed(&self.read.register, &signed);
        let entry = Entry {
            logged: now,
            alarms,
            act: signed,
        };
        let text = entry.text();
        // An entry its own reader refuses -- past a bound of the act's
        // reader, as a typed act may be -- would leave a log nothing reads:
        // it is refused before the append.
        entry::read(text.as_bytes()).map_err(|why| Error::Unwritable { why })?;
        self.log.append(&[text.as_bytes()], None)?;
        let index = self.read.checkpoint.size;
        self.read.register.apply(&entry.act)?;
        self.read
            .made
            .push(made(&entry.act, &signers, weighs, entry.logged));
        self.read.checkpoint = self.log.reader().checkpoint().clone();
        self.read.roots.push(self.read.checkpoint.root);
        let alarms = entry.alarms.clone();
        self.read.entries.push(entry);
        Ok(Logged {
            index,
            alarms,
            signers,
        })
    }
}
