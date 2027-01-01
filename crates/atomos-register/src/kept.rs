// SPDX-License-Identifier: Apache-2.0

//! The register kept as a log of the one log engine (decision 0307): its
//! entries the log's leaves, its head the log's checkpoint, in a
//! directory -- a project's store, where a project has no plane (decision
//! 0379 item 15), and an acceptor's tiles where it has one.
//!
//! Opening it reads every entry back, proven in the tree its head signs,
//! and replays each through the register's rule ([`Register::apply`]): a
//! log one of whose entries the rule refuses is no register, and is
//! refused whole, never read up to the entry -- but where the register's
//! answers compile it ([`read_each`]), which pass over each such entry,
//! granting nothing, and lock its subject's keys. A right or a kind of
//! scope a grant, a renewal or a scope names that this reader does not
//! know -- a later version's -- refuses nothing: it is held nowhere, the
//! act's other rights and every later entry are read, and the read names
//! it while a key on the list holds it ([`Read::unknown`]), for whoever
//! reads the register to say (decision 0379 item 3 as the coordinator
//! ruled on finding unknownright-1, 2026-12-29). Its writer judges an act
//! -- the rule, then the velocity brake over its own entries -- before it
//! appends it ([`Kept::offer`]); nothing is appended that it refused,
//! nothing that carries a right it does not know, and nothing counts
//! before it is appended. Where no log is, reading it is
//! [`Error::Absent`], never an empty register: whether one was begun there
//! is its keeper's to know -- a project's vault keeps the seed of its
//! checkpoint key -- and a keeper that knows opens it by [`Kept::reopen`],
//! which never begins one (D-20261225-0413-3).
//!
//! A record outside the register that names the register's head it was
//! judged against -- an entry of the project ledger (decision 0349 as
//! amended on 2026-12-27) -- is judged by the register as it stood there:
//! the root of every size ([`Read::root`]) shows the head is this
//! register's, a [`Replay`] stands where the register stood, and
//! [`Read::before`] counts the acts the record's day cannot have missed.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_brake::limits::Limits;
use atomos_ledger::checkpoint::Checkpoint;
use atomos_ledger::hash::{self, Frontier, Hash};
use atomos_ledger::key::{Signer, Verifier};
use atomos_ledger::log::{self, Log, Reader};
use atomos_ledger::store::{Directory, HEAD, Store};
use atomos_vault::administrator::{Day, GRACE, PublicKey, Schemed, Signature};

use crate::act::{ActId, Body, Kind, Signed, Unknown};
use crate::brake::{self, Alarm, Braked, Counted, Made, Weighed};
use crate::checkpoint::{Head, origin};
use crate::entry::{self, Entry};
use crate::identity::Id;
use crate::standing::{Refusal, Register, Signers, Standing};

/// What keeping the register could not do.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No log where a register is read: the directory is not there, or
    /// holds no head. Whether a register was begun there is the keeper's
    /// to know, never the directory's: this is no register read as none.
    #[error("the register's store at {path} holds no log")]
    Absent {
        /// Where it was looked for.
        path: String,
    },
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
    /// An act granting a right, or a kind of scope, this version does not
    /// know, never logged: a writer logs only what it judges whole.
    #[error(
        "atomos {version} does not know the right `{right}` the act grants, and logs no act it \
         cannot judge whole: a version that knows the right logs it",
        version = env!("CARGO_PKG_VERSION")
    )]
    Unknown {
        /// The right, by its words.
        right: Unknown,
    },
    /// An act its reader would refuse -- signed over past the form's
    /// count -- never judged nor logged.
    #[error("the act would not read back, and is not logged")]
    Unwritable {
        /// Why it would not read.
        #[source]
        why: crate::act::Error,
    },
    /// An act that reads back whose entry -- the entry's own lines, its
    /// alarms' and the act -- is longer than one entry of the register's
    /// log holds ([`entry::LARGEST`]): judged, and never logged.
    #[error("the act's entry would be longer than the register's log holds, and is not logged")]
    Unloggable {
        /// Why its entry would not read.
        #[source]
        why: entry::Error,
    },
    /// An act the register's rule refuses.
    #[error("the register refuses the act")]
    Refused(#[from] Refusal),
    /// An act the velocity brake refuses.
    #[error("the velocity brake refuses the act")]
    Braked(#[from] Braked),
    /// An admission made against a checkpoint this register never
    /// certified (decision 0379 item 16): its log was never that long, or
    /// its tree has another root at that size -- a state changed, or
    /// another register's.
    #[error(
        "the act was made against the register's checkpoint of {} entries, root {}, which this \
         register never certified: {why}",
        head.size,
        atomos_hexadecimal::encode(head.root)
    )]
    Uncertified {
        /// The checkpoint the act names.
        head: Head,
        /// What the log holds instead.
        why: String,
    },
    /// An admission whose device part names another list entry than the
    /// key that signed it first: the entry the act says made it is the one
    /// whose key made it.
    #[error(
        "the admission names the list entry {under} as the key that made it, and it was made by \
         {fingerprint}, whose entry is {signer}"
    )]
    Under {
        /// The entry the act names.
        under: Id,
        /// The entry of the key whose signature is its first.
        signer: Id,
        /// That key's fingerprint.
        fingerprint: String,
    },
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
    /// A register shorter than the highest checkpoint of it its keeper
    /// holds: put back from a copy older than its newest acts.
    #[error(
        "the register shown holds {found} acts, and the highest checkpoint of it held {kept}: a \
         copy of it older than its newest acts was put back, which undoes them"
    )]
    Rollback {
        /// How many acts the highest checkpoint held counts.
        kept: u64,
        /// How many the register shown holds.
        found: u64,
    },
    /// A register whose first acts are not those of the highest checkpoint
    /// of it its keeper holds: another register, or one written anew.
    #[error(
        "the register shown does not extend the {kept} acts of the highest checkpoint of it held: \
         its first acts are others than those it was signed over"
    )]
    Fork {
        /// How many acts the highest checkpoint held counts.
        kept: u64,
    },
}

/// Why a renewal signed by `signers` is refused at `now`: the key it renews
/// signed it alone, as its own, past the days it renews itself in. The
/// register's rule reads no clock: this is its writer's to judge, as the
/// velocity brake is.
fn expired(register: &Register, signed: &Signed, signers: &Signers, now: u64) -> Option<Error> {
    let Body::Renewal { replaces, .. } = &signed.act().body else {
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

/// A right, or a kind of scope, that a key on the register's administrator
/// list holds as granted and this reader does not know: held nowhere, and
/// named by the entry that granted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownGrant {
    /// The index in the log, from nought, of the entry that granted it: a
    /// grant, a renewal or a scope.
    pub index: u64,
    /// That entry's act's id.
    pub act: ActId,
    /// The administrator's key it was granted to.
    pub key: PublicKey,
    /// The right, by its words.
    pub right: Unknown,
}

/// Each right that a key `register` lists and has not removed holds as
/// granted and this reader does not know, named by the entry of `entries`
/// that last set the key's rights, in the log's order: what a later scope
/// takes away, or the key's removal, is named no longer.
fn unknown(register: &Register, entries: &[Entry]) -> Vec<UnknownGrant> {
    let mut granted = BTreeMap::new();
    for (index, entry) in (0_u64..).zip(entries) {
        let act = entry.act.act();
        if act.body.rights().is_some() {
            granted.insert(act.about, (index, act.id));
        }
    }
    let mut unknown: Vec<UnknownGrant> = register
        .administrators()
        .filter(|(_, administrator)| administrator.standing != Standing::Removed)
        .filter_map(|(id, administrator)| {
            granted
                .get(id)
                .map(|&(index, act)| (index, act, administrator))
        })
        .flat_map(|(index, act, administrator)| {
            administrator
                .rights
                .unknown()
                .map(move |right| UnknownGrant {
                    index,
                    act,
                    key: administrator.key.clone(),
                    right: right.clone(),
                })
        })
        .collect();
    unknown.sort_by_key(|unknown| unknown.index);
    unknown
}

/// The register as read from its log: what it says, what the brake counts,
/// and the head it was read at.
#[derive(Debug, Clone)]
pub struct Read {
    /// What it says.
    pub register: Register,
    /// Every right, or kind of scope, that a key on its administrator list
    /// holds as granted and this reader does not know, in the log's order:
    /// held nowhere, and for whoever reads the register to name.
    pub unknown: Vec<UnknownGrant>,
    /// Every act it logged, as the brake counts them.
    pub made: Vec<Made>,
    /// Every entry, in the log's order.
    pub entries: Vec<Entry>,
    /// The head it was read at.
    pub checkpoint: Checkpoint,
    /// That head as its writer signed it: the note a relying party is
    /// handed -- what atomos Setup's bundle carries (decision 0379 item
    /// 16).
    pub note: String,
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
            unknown: Vec::new(),
            made: Vec::new(),
            entries: Vec::new(),
            checkpoint: Checkpoint {
                origin: origin(project),
                size: 0,
                root: hash::EMPTY,
                anchored: None,
                pruned: None,
            },
            // No writer signed a head of a register it never kept.
            note: String::new(),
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

    /// That it extends `held`, the highest checkpoint of it its keeper holds
    /// -- a project's vault, beside the seed of its checkpoint key: no
    /// shorter, and its first `held.size` acts the tree `held` was signed
    /// over, as the root of every size it read them to shows. Whose `held`
    /// is -- signed by the register's key, of its log -- its keeper verifies
    /// as it reads it.
    ///
    /// # Errors
    ///
    /// [`Error::Rollback`] where it is shorter, and [`Error::Fork`] where
    /// its first acts are others.
    pub fn extends(&self, held: &Checkpoint) -> Result<(), Error> {
        if self.checkpoint.size < held.size {
            return Err(Error::Rollback {
                kept: held.size,
                found: self.checkpoint.size,
            });
        }
        if self.root(held.size) != Some(held.root) {
            return Err(Error::Fork { kept: held.size });
        }
        Ok(())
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
    let act = signed.act();
    let held = register.subject(&act.about);
    let restricted =
        held.is_some_and(|held| matches!(held.standing, Standing::Locked | Standing::WipeOrdered));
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
        granted: match &signed.act().body {
            Body::Grant { person, .. } => Some(*person),
            _ => None,
        },
        granters: signers.holders.clone(),
    }
}

/// The register `reader`'s entries make, replayed from the empty register
/// of `project`: from its log alone, the recovery key it names among it.
fn replayed<S: Store>(reader: &Reader<S>, project: &str) -> Result<Read, Error> {
    let (read, mut refused) = replayed_each(reader, project, false)?;
    match refused.pop() {
        Some(refused) => Err(refused.why),
        None => Ok(read),
    }
}

/// An entry of a register's log read entry by entry ([`read_each`]) that
/// counts for nothing: one that does not read, or that the register's rule
/// refuses.
#[derive(Debug)]
pub struct Refused {
    /// Its place in the log, from nought.
    pub index: u64,
    /// Its entry, where it reads: the act whose subject the register's
    /// answers lock, and the time it was logged.
    pub entry: Option<Entry>,
    /// Why it counts for nothing: [`Error::Entry`] or [`Error::Unruled`].
    pub why: Error,
}

/// As [`replayed`]; `each` the log read entry by entry -- every entry that
/// does not read or that the rule refuses passed over, granting nothing,
/// and returned -- and otherwise refused whole at the first such entry, the
/// one entry returned.
fn replayed_each<S: Store>(
    reader: &Reader<S>,
    project: &str,
    each: bool,
) -> Result<(Read, Vec<Refused>), Error> {
    let mut register = Register::new(project);
    let mut made_ = Vec::new();
    let mut entries = Vec::new();
    let mut refused = Vec::new();
    let mut tree = Frontier::new();
    let mut roots = vec![tree.root()];
    for index in 0..reader.checkpoint().size {
        let bytes = reader.entry(index)?;
        tree.push(hash::leaf(&bytes));
        roots.push(tree.root());
        let entry = match entry::read(&bytes) {
            Ok(entry) => entry,
            Err(why) => {
                refused.push(Refused {
                    index,
                    entry: None,
                    why: Error::Entry { index, why },
                });
                if each {
                    continue;
                }
                break;
            }
        };
        let weighs = weighed(&register, &entry.act);
        match register.apply(&entry.act) {
            Ok(signers) => {
                made_.push(made(&entry.act, &signers, weighs, entry.logged));
                entries.push(entry);
            }
            Err(why) => {
                refused.push(Refused {
                    index,
                    entry: Some(entry),
                    why: Error::Unruled { index, why },
                });
                if !each {
                    break;
                }
            }
        }
    }
    let read = Read {
        unknown: unknown(&register, &entries),
        register,
        made: made_,
        entries,
        checkpoint: reader.checkpoint().clone(),
        note: reader.note().to_owned(),
        roots,
    };
    Ok((read, refused))
}

/// The register of `project` in the directory `root`, its head held to the
/// keys `trusted`, read beside its writer: every entry proven and replayed.
///
/// # Errors
///
/// [`Error::Absent`] where the directory is not there or holds no head,
/// [`Error::Store`] where it cannot be read, [`Error::Log`] where its head
/// is no trusted checkpoint of the register or an entry is not the tree's,
/// [`Error::Entry`] and [`Error::Unruled`] for an entry that does not read
/// or that the register's rule refuses.
pub fn read(root: &Path, project: &str, trusted: &[Verifier]) -> Result<Read, Error> {
    let store = logged(root)?;
    let reader = Reader::open(store, &origin(project), trusted)?;
    replayed(&reader, project)
}

/// The register of `project` in the directory `root`, its head held to the
/// keys `trusted`, read entry by entry: every entry proven, and replayed
/// where it reads and the register's rule takes it; every other entry
/// passed over, granting nothing, and returned -- what the register's
/// answers compile from (decision 0379 item 9 as amended 2026-12-31; the
/// coordinator's ruling 1 on 47-registeranswer's review: a refused entry
/// grants nothing and locks its subject's keys), where a register read
/// whole is refused at its first such entry ([`read`]). The roots are of
/// every entry, read or not; the entries and acts counted only those taken.
///
/// # Errors
///
/// As [`read`], but for [`Error::Entry`] and [`Error::Unruled`].
pub fn read_each(
    root: &Path,
    project: &str,
    trusted: &[Verifier],
) -> Result<(Read, Vec<Refused>), Error> {
    let store = logged(root)?;
    let reader = Reader::open(store, &origin(project), trusted)?;
    replayed_each(&reader, project, true)
}

/// The store in `root` opened to read, where it holds a head.
///
/// # Errors
///
/// [`Error::Absent`] where `root` is not there or holds no head, and
/// [`Error::Store`] where it cannot be read.
fn logged(root: &Path) -> Result<Directory, Error> {
    let store = Directory::read_only(root).map_err(|why| unread(root, why))?;
    match store.head() {
        Ok(Some(_)) => Ok(store),
        Ok(None) => Err(Error::Absent {
            path: root.display().to_string(),
        }),
        Err(why) => Err(Error::Store {
            path: root.display().to_string(),
            why,
        }),
    }
}

/// Why the store in `root` could not be opened: [`Error::Absent`] where it
/// is not there, [`Error::Store`] for `why` else.
fn unread(root: &Path, why: std::io::Error) -> Error {
    let path = root.display().to_string();
    match why.kind() {
        std::io::ErrorKind::NotFound => Error::Absent { path },
        _ => Error::Store { path, why },
    }
}

/// What the log in `root` could not do, `error`, as its register says it:
/// [`Error::Absent`] where it holds no head -- taken away after it was
/// found, before its writer held it -- and [`Error::Log`] else.
fn unheaded(root: &Path, error: log::Error) -> Error {
    match error {
        log::Error::Absent { key } if key == HEAD => Error::Absent {
            path: root.display().to_string(),
        },
        error => Error::Log(error),
    }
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
    /// replayed. A keeper that knows a register was begun there opens it
    /// with [`Kept::reopen`], which never begins one.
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

    /// The register of `project` in the directory `root`, written by
    /// `signer`, where it was begun: read whole and replayed, and never
    /// begun -- what its keeper opens once it knows a register was begun
    /// there, so that a register lost is never begun again in its place.
    ///
    /// # Errors
    ///
    /// [`Error::Absent`] where `root` is not there or holds no head, which
    /// is not begun -- and nothing is made in it, neither its directory nor
    /// its writer's lock ([`Directory::begun`]); and as [`Kept::open`].
    pub fn reopen(root: &Path, signer: G, project: &str) -> Result<Self, Error> {
        // Held by its writer only where a head is, and that head read again
        // under the lock: a register is never begun here.
        let store = Directory::begun(root)
            .map_err(|why| unread(root, why))?
            .ok_or_else(|| Error::Absent {
                path: root.display().to_string(),
            })?;
        let log =
            Log::reopen(store, signer, &origin(project)).map_err(|error| unheaded(root, error))?;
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

    /// Its head, as its signed note: what its keeper holds as the highest
    /// checkpoint of it, once it is begun and after every act it logs, and
    /// every reading of it is held to extend ([`Read::extends`]).
    #[must_use]
    pub fn note(&self) -> &str {
        self.log.reader().note()
    }

    /// `signed` judged as [`Kept::offer`] judges it at `now` -- a right it
    /// grants that this version does not know, the register's rule, a
    /// renewal's expiry, the velocity brake against `limits` -- and nothing
    /// logged: who signed it, and the alerts and alarms it would be logged
    /// with. What a writer asks before it changes anything else the act
    /// goes with.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`], [`Error::Refused`], [`Error::Uncertified`],
    /// [`Error::Under`], [`Error::Expired`] and [`Error::Braked`];
    /// [`Error::Log`] where the log's tree could not be read.
    pub fn weigh(
        &self,
        signed: &Signed,
        now: u64,
        limits: &Limits,
    ) -> Result<(Signers, Vec<Alarm>), Error> {
        // Reading is narrow, writing exact: a right this version does not
        // know is held nowhere where it reads one, and never logged by it.
        if let Some(right) = signed
            .act()
            .body
            .rights()
            .and_then(|rights| rights.unknown().next())
        {
            return Err(Error::Unknown {
                right: right.clone(),
            });
        }
        let register = &self.read.register;
        let signers = register.judge(signed)?;
        self.certified(signed)?;
        self.under(signed)?;
        if let Some(expired) = expired(register, signed, &signers, now) {
            return Err(expired);
        }
        let weighs = weighed(register, signed);
        let alarms = brake::judged(&self.read.made, limits, now, &signers, weighs)?;
        Ok((signers, alarms))
    }

    /// Whether the checkpoint an admission names, where it names one, is
    /// one this register certified: its log's tree at that size has that
    /// root.
    fn certified(&self, signed: &Signed) -> Result<(), Error> {
        let (Body::Admission(admission) | Body::Supersession { admission, .. }) =
            &signed.act().body
        else {
            return Ok(());
        };
        let Some(head) = admission.checkpoint else {
            return Ok(());
        };
        let logged = self.read.checkpoint.size;
        if head.size > logged {
            return Err(Error::Uncertified {
                head,
                why: format!("its log holds {logged} entries"),
            });
        }
        if self.log.reader().root(head.size)? != head.root {
            return Err(Error::Uncertified {
                head,
                why: format!("its log's tree has another root at {} entries", head.size),
            });
        }
        Ok(())
    }

    /// Whether the list entry an admission's device part names, where it
    /// has one, is that of the key whose signature is the act's first.
    fn under(&self, signed: &Signed) -> Result<(), Error> {
        let (Body::Admission(admission) | Body::Supersession { admission, .. }) =
            &signed.act().body
        else {
            return Ok(());
        };
        let (Some(device), Some(first)) = (&admission.device, signed.signatures().first()) else {
            return Ok(());
        };
        let first = named(first)?;
        let entry = self.read.register.key_id(first.signer());
        if entry != device.under {
            return Err(Error::Under {
                under: device.under,
                signer: entry,
                fingerprint: first.signer().fingerprint(),
            });
        }
        Ok(())
    }

    /// `signed` offered to the writer at `now` (milliseconds since the
    /// epoch): judged by the register's rule, then by the velocity brake
    /// against `limits` over the register's own entries, and logged where
    /// both take it -- with the alerts and alarms the brake raised.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`], [`Error::Refused`], [`Error::Uncertified`],
    /// [`Error::Under`], [`Error::Expired`], [`Error::Braked`],
    /// [`Error::Unwritable`] and [`Error::Unloggable`] -- an act whose entry
    /// is longer than one of the log's -- and nothing is logged; and
    /// [`Error::Log`] where the log engine could not append it, the
    /// register as it was.
    pub fn offer(&mut self, signed: Signed, now: u64, limits: &Limits) -> Result<Logged, Error> {
        // An act its own reader refuses would leave a log nothing reads: it
        // is refused before it is judged, and what is judged and logged is
        // the act as every reader of the log reads it. Its entry is its
        // alarms' lines, each in its one writing, and the act.
        let signed = signed
            .read_back()
            .map_err(|why| Error::Unwritable { why })?;
        let (signers, alarms) = self.weigh(&signed, now, limits)?;
        let weighs = weighed(&self.read.register, &signed);
        let entry = Entry {
            logged: now,
            alarms,
            act: signed,
        };
        let text = entry.text();
        if text.len() > entry::LARGEST {
            return Err(Error::Unloggable {
                why: entry::Error::Large { size: text.len() },
            });
        }
        self.log.append(&[text.as_bytes()], None)?;
        let index = self.read.checkpoint.size;
        self.read.register.apply(&entry.act)?;
        self.read
            .made
            .push(made(&entry.act, &signers, weighs, entry.logged));
        self.read.checkpoint = self.log.reader().checkpoint().clone();
        self.read.note = self.log.reader().note().to_owned();
        self.read.roots.push(self.read.checkpoint.root);
        let alarms = entry.alarms.clone();
        self.read.entries.push(entry);
        // A scope or a removal logged takes a right named before away.
        self.read.unknown = unknown(&self.read.register, &self.read.entries);
        Ok(Logged {
            index,
            alarms,
            signers,
        })
    }
}

/// The Ed25519 signature `first` is, whose signer the device's entry is
/// held to; every scheme named, so that one added is judged here too. A
/// composite names no signer (decision 0353 item 4) and no act takes one
/// yet (decision 0452 item 7): refused by its scheme, as the rule refuses
/// it.
fn named(first: &Schemed) -> Result<&Signature, Error> {
    match first {
        Schemed::Ed25519(signature) => Ok(signature),
        Schemed::Composite(_) => Err(Error::Refused(Refusal::Scheme {
            scheme: first.scheme(),
        })),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_cryptography::signature::Namespace;
    use atomos_ledger::log;
    use atomos_ledger::store::HEAD;
    use atomos_vault::administrator::seed::Seed;
    use atomos_vault::administrator::{PrivateKey, Schemed, Signature};

    use super::{Error, named, unheaded};
    use crate::standing::Refusal;

    /// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
    /// specification.
    ///
    /// A log whose head went between the writer's finding it and holding
    /// it is the register's log not there; any other key not in its store,
    /// and any other fault, the log's.
    #[test]
    fn a_head_gone_before_the_writer_held_it_is_no_log() {
        let root = Path::new("/projects/office.register");
        let said = unheaded(
            root,
            log::Error::Absent {
                key: HEAD.to_owned(),
            },
        );
        assert!(
            matches!(&said, Error::Absent { path } if path == "/projects/office.register"),
            "{said:?}"
        );
        for error in [
            log::Error::Absent {
                key: "tile/0/000".to_owned(),
            },
            log::Error::Moved,
        ] {
            let said = unheaded(root, error);
            assert!(matches!(said, Error::Log(_)), "{said:?}");
        }
    }

    /// Verifies: D-20261225-0413-3. Technique: partition. Oracle: decision
    /// 0452 item 7 and decision 0353 item 4.
    ///
    /// The act's first signature names the key the device's entry is held
    /// to where it is Ed25519's; a composite, which names no signer and no
    /// act takes yet, is refused by its scheme.
    #[test]
    fn the_first_signature_names_its_signer_and_a_composite_is_refused_by_its_scheme() {
        let key = PrivateKey::generate().expect("a key");
        let signature = Signature::made(&key, "atomos-register", b"an act").expect("signed");
        let first = Schemed::Ed25519(signature.clone());
        assert_eq!(named(&first).expect("its signer"), &signature);
        let composite = Schemed::Composite(
            Seed::generate()
                .expect("a seed")
                .identity()
                .expect("its keys")
                .signing()
                .sign(Namespace::Ledger, b"an act")
                .expect("signed"),
        );
        assert!(
            matches!(
                named(&composite),
                Err(Error::Refused(Refusal::Scheme {
                    scheme: "composite"
                }))
            ),
            "{:?}",
            named(&composite)
        );
    }
}
