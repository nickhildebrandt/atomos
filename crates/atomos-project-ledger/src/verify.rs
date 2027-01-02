// SPDX-License-Identifier: Apache-2.0

//! Verification at a position: whether an entry holds where it stands, as a
//! pure function of the entries before it and of the project's admission
//! register (research `project-store.md` §6.3, decision 0349 as amended on
//! 2026-12-27, decision 0379).
//!
//! An entry at position *n* holds when
//!
//! - it is a statement of the one form, written in its one way, of a kind
//!   of the catalogue, never appended before, dated no earlier than the
//!   entry before it, and **no more than a day after today here**, whoever
//!   signed it and whatever register head it names ([`Error::Dated`]; the
//!   coordinator's rulings of 2026-12-30 on decision 0349, D-20261231-0250
//!   and D-20261231-1241): the clocks' day between, and no more -- an entry
//!   from a computer whose clock ran ahead is refused until its day;
//! - the checkpoint it names, `after`, is a prefix of this ledger at or
//!   below *n* -- the entry was made on this ledger, never on a fork;
//! - the register head it names, `register`, is a prefix of the project's
//!   admission register; where it is older than the newest an entry before
//!   it named, its actor is judged at that newer head as well, so that the
//!   register an entry is judged against never goes back, and a writer
//!   that held a register put back or lagging is not refused for it.
//!   Where it names a head beyond the register held here, its signer is
//!   asked first at the head held here (D-20261231-0250): a key it holds as
//!   removed, or as expired by the entry's day, is refused at once, both
//!   being final; one it knows and allows waits for a register that lags
//!   ([`Error::RegisterAhead`]); one it knows, but without the right the
//!   kind asks or suspended there, waits for the head the entry names, as a
//!   scope or a release act may come between ([`Error::Unentitled`],
//!   [`Error::Suspended`]); and a key the register here does not hold is not
//!   judged and never counted ([`Error::Unjudged`]). At that head, once the
//!   register here holds it, each that waits is judged as any entry there;
//! - it carries one signature, its actor's, and it holds: **no act needs
//!   a second administrator's approval, and none carries one**
//!   (D-20261227-1912, the owner's) -- a second signature is refused, so
//!   that the old form is never written again; and **the register at that
//!   head** says
//!   who the actor is: an administrator's key on its list, neither
//!   suspended nor removed, on a day before it expires, who holds what its
//!   kind asks ([`crate::kind::Signer`]). The recovery key is access, never
//!   a consent, and the actor of no entry;
//! - the same holds of **the register its day cannot have missed** -- its
//!   first acts, each logged two days or more before the entry's day, up to
//!   the first logged later, whatever day a slow clock gave an act after
//!   it -- where that is beyond the head it names: a key the register removed,
//!   suspended or lowered signs nothing from the second day after, whatever
//!   older head its entry names. The day between is the clocks': an entry
//!   is dated up to tomorrow where it is written, and an act logged later
//!   that day by another clock never reaches back to void it; and
//! - what its kind asks of the ledger holds: a version after a version
//!   the ledger holds, a publication of such a version onto the version
//!   published before it.
//!
//! So whether an entry holds is fixed where it stands: a later act of the
//! register -- a key removed, rights lowered, a person admitted -- neither
//! voids an earlier entry nor makes one hold that did not, and a register
//! that lags behind by no more than a day voids nothing.
//!
//! The day is its actor's word: until sync brings countersigned
//! checkpoints that bound it (roadmap M9.40), a removed key may still date
//! an entry before its removal on a ledger received from elsewhere. The
//! writer of a replica names the newest register head it holds.
//!
//! [`State`] is the project at a position; [`State::accept`] judges the
//! entry at its position and, where it holds, moves on past it -- and on a
//! refusal stays where it was. Appending therefore never changes an earlier
//! entry's verdict: nothing after an entry is read to judge it.
//!
//! **An entry that waits stops nothing** (the coordinator's ruling of
//! 2026-12-29, option B): a reader judges with [`State::judge`], which sets
//! aside an entry that names a head beyond the register here -- a lag, a
//! signer known but without the right or suspended there, or a signer
//! unknown here -- or that depends on one set aside, names it ([`Aside`]),
//! takes none of its effects, and judges the entries after it on. Nothing
//! set aside is called forged, and nothing set aside counts as holding; no
//! bound on the size an entry may name is drawn from the register's
//! velocity brake, which lets a `full` administrator past every limit
//! (D-20261224-1452).
//!
//! **An entry's own faults are judged before it waits behind another**
//! (finding foldtrainp-0r-9): its form, its day, its signature and its one
//! signer; at a head the register here holds, that head's root and its
//! signer's right there; and at a head beyond it, whether its signer is
//! removed or expired there, or signs a kind no administrator signs, are
//! judged first, as no entry set aside can change them; only then does it
//! wait for an entry set aside that it would be refused for once that one
//! holds.

use std::collections::BTreeMap;

use atomos_ledger::hash::{self, Frontier, Hash};
use atomos_register::act::Person;
use atomos_register::kept::{Read, Replay};
use atomos_register::standing::{Refusal, Register, Signatory, Standing};
use atomos_statement::{Digest, Unverified};
use atomos_vault::administrator::rights::Right;
use atomos_vault::administrator::{Day, PublicKey};

use crate::entry::{self, Body, Entry, Seen};
use crate::kind::{Kind, Signer};

/// An entry that holds where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// Its position.
    pub position: u64,
    /// Its statement's digest.
    pub digest: Digest,
    /// What it says.
    pub entry: Entry,
    /// Its actor, by the person the register grants their key to at the
    /// entry's head.
    pub actor: Person,
    /// The key it is signed with: its actor's.
    pub key: PublicKey,
}

/// Why an entry does not hold where it stands.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is no statement of the one form.
    #[error("it is no statement")]
    Form(#[source] atomos_statement::Error),
    /// It is no entry of the project ledger.
    #[error("it is no entry of the project ledger")]
    Entry(#[source] entry::Error),
    /// The same statement is an earlier entry.
    #[error("it is entry {first} again")]
    Replayed {
        /// The earlier entry's position.
        first: u64,
    },
    /// An entry dated before the one before it.
    #[error(
        "it is dated {day}, and the entry before it {last}: an entry here is dated {last} or later"
    )]
    Earlier {
        /// The entry's day.
        day: Day,
        /// The day of the entry before it.
        last: Day,
    },
    /// The checkpoint it names is not a prefix of this ledger.
    #[error(
        "it names the checkpoint of {size} entries with another root than this ledger's: it was \
         made on another ledger, or a fork of this one"
    )]
    Fork {
        /// The size it names.
        size: u64,
    },
    /// The checkpoint it names is beyond its own position.
    #[error("it names a checkpoint of {size} entries, beyond its own position")]
    Ahead {
        /// The size it names.
        size: u64,
    },
    /// The register head it names is beyond the register held here, and its
    /// signer is one the register held here knows and allows: a lag.
    #[error(
        "it was judged against the register at {size} acts, and the register here holds {held}: \
         it is judged where the register holds that head"
    )]
    RegisterAhead {
        /// The size it names.
        size: u64,
        /// The size of the register held here.
        held: u64,
    },
    /// The register head it names is beyond the register held here, and its
    /// signer is a key the register held here does not hold: an
    /// administrator admitted since, or a stranger. Neither a lag nor a
    /// forgery: not judged, and never counted as holding, until the
    /// register here holds that head -- where a signer still unknown is
    /// refused ([`Error::Register`]).
    #[error(
        "it is not judged: the register held here ends at {held} acts, the entry names {size}, \
         and its signer is a key the register here does not hold -- it counts for nothing until \
         the register's newest head is fetched, and is refused there if its signer is still \
         unknown"
    )]
    Unjudged {
        /// The size it names.
        size: u64,
        /// The size of the register held here.
        held: u64,
    },
    /// The register head it names is beyond the register held here, and its
    /// signer is known, but without the right at the head held here: the
    /// right its kind asks, or the recovery key, which is the actor of
    /// nothing there. A right is not final -- a scope act, or a recovery act
    /// that names another recovery key, may come between -- so it is not
    /// judged, and never counted as holding, until the register here holds
    /// the head it names, where it is judged as any entry there; and it is
    /// dated no further than tomorrow ([`Error::Dated`]).
    #[error(
        "it is not judged yet: its signer is known, but without the right at the head held here, \
         {held} acts -- the entry names the register at {size} acts, and is judged there once the \
         register here holds that head; it is dated no further than tomorrow"
    )]
    Unentitled {
        /// The size it names.
        size: u64,
        /// The size of the register held here.
        held: u64,
    },
    /// The register head it names is beyond the register held here, and its
    /// signer is known, but suspended at the head held here. A suspension is
    /// not final -- a release act may come between -- so it is not judged,
    /// and never counted as holding, until the register here holds the head
    /// it names, where it is judged as any entry there; and it is dated no
    /// further than tomorrow ([`Error::Dated`]).
    #[error(
        "it is not judged yet: its signer is known, but suspended at the head held here, {held} \
         acts -- the entry names the register at {size} acts, and is judged there once the \
         register here holds that head; it is dated no further than tomorrow"
    )]
    Suspended {
        /// The size it names.
        size: u64,
        /// The size of the register held here.
        held: u64,
    },
    /// The register head it names is not a prefix of the register.
    #[error(
        "it names the register at {size} acts with another root than this project's register: \
         it was judged against another project's register, or a fork of this one"
    )]
    RegisterFork {
        /// The size it names.
        size: u64,
    },
    /// It depends on an entry set aside before it -- a version that one
    /// proposed, a publication after one set aside, an entry dated before
    /// one, or a copy of one -- and waits for it.
    #[error(
        "it depends on entry {on}{}, which is not judged yet: it is judged once that one is",
        waited(.by.as_deref())
    )]
    Waits {
        /// The position of the entry set aside it depends on.
        on: u64,
        /// That entry, where it is named: who signed it, its day, and the
        /// register's head that settles it.
        by: Option<Box<Aside>>,
    },
    /// It is dated further ahead than a clock's error allows, more than a
    /// day after today here: refused for its day, whoever signed it and
    /// whatever register head it names, before anything else is asked of
    /// its signer and before it is set aside (the coordinator's rulings of
    /// 2026-12-30 on decision 0349, D-20261231-0250 and D-20261231-1241).
    /// Judged again on a later day, on its own day it is judged as any
    /// other.
    #[error(
        "it is dated {day}, more than a day after {today}, today here, signed by {signer}: the \
         clock that dated it ran ahead of the clock here -- no writer dates an entry past its \
         tomorrow, and it is judged again on a later day"
    )]
    Dated {
        /// The entry's day.
        day: Day,
        /// Today, by this machine's clock.
        today: Day,
        /// The fingerprint of the key that signed it.
        signer: String,
    },
    /// A signature over it does not hold.
    #[error("a signature over it does not hold")]
    Signature(#[source] Unverified),
    /// Another number of signatures than its actor's one.
    #[error(
        "it carries {signatures} signatures, and an act carries its actor's alone: no act needs \
         a second administrator's approval, and none carries one (D-20261227-1912)"
    )]
    Signatures {
        /// How many it carries.
        signatures: usize,
    },
    /// An actor the register at a size refuses.
    #[error("the register at {size} acts refuses its actor")]
    Register {
        /// The register's size it was judged at.
        size: u64,
        /// Why.
        #[source]
        why: Refusal,
    },
    /// An actor whose key the register had removed -- itself, or as the
    /// old key of a renewal. Returned at once, as a removal is final, for an
    /// entry naming a head beyond the register held here too.
    #[error(
        "it is signed by {fingerprint}, a key the register at {size} acts had removed: rights are \
         the register's where an entry stands"
    )]
    Retired {
        /// The key's fingerprint.
        fingerprint: String,
        /// The register's size it was judged at.
        size: u64,
    },
    /// A key that signs nothing on the entry's day: it expires on it or
    /// before, suspended or not. Returned at once, as an expiry is final,
    /// for an entry naming a head beyond the register held here too.
    #[error("the key {fingerprint} expires on {expires} and signs nothing on {day} (Q-389)")]
    Expired {
        /// The key's fingerprint.
        fingerprint: String,
        /// The day it expires on.
        expires: Day,
        /// The entry's day.
        day: Day,
    },
    /// The actor holds no right to sign the kind.
    #[error(
        "its actor holds no right to sign {kind} at the register's {size} acts: {}",
        who_may(*needs)
    )]
    Actor {
        /// The kind.
        kind: Kind,
        /// The register's size it was judged at.
        size: u64,
        /// The right the kind asks; none where any administrator of the
        /// project may sign it.
        needs: Option<Right>,
    },
    /// It names an entry no earlier entry is.
    #[error("it names {what} {digest}, which no earlier entry is")]
    Unknown {
        /// What it names.
        what: &'static str,
        /// Its digest.
        digest: Digest,
    },
    /// A publication of a version that does not follow the one published.
    #[error("the version follows {parent}, and the version published is {published}")]
    Behind {
        /// The version it follows.
        parent: String,
        /// The version published.
        published: String,
    },
    /// Its kind's signer is the Management Server's key.
    #[error(
        "{kind} is signed by the Management Server's key in its scope, which the project ledger \
         holds none of yet (roadmap M9.40)"
    )]
    Plane {
        /// The kind.
        kind: Kind,
    },
}

/// Why an entry set aside waits: it is neither held nor refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waiting {
    /// Its signer is one the register held here knows and allows, and it
    /// names a head beyond it: the register here lags ([`Error::RegisterAhead`]).
    Lag {
        /// The register's size it names.
        named: u64,
        /// The size of the register held here.
        held: u64,
    },
    /// Its signer is a key the register held here does not hold, and it
    /// names a head beyond it: who signed it is unknown here
    /// ([`Error::Unjudged`]).
    Unknown {
        /// The register's size it names.
        named: u64,
        /// The size of the register held here.
        held: u64,
    },
    /// Its signer is known, but without the right at the head held here,
    /// and it names a head beyond it: judged at the head it names once the
    /// register here holds it, and dated no further than tomorrow
    /// ([`Error::Unentitled`]).
    Unentitled {
        /// The register's size it names.
        named: u64,
        /// The size of the register held here.
        held: u64,
    },
    /// Its signer is known, but suspended at the head held here, and it
    /// names a head beyond it: judged at the head it names once the
    /// register here holds it, and dated no further than tomorrow
    /// ([`Error::Suspended`]).
    Suspended {
        /// The register's size it names.
        named: u64,
        /// The size of the register held here.
        held: u64,
    },
    /// It depends on an entry set aside before it ([`Error::Waits`]).
    On {
        /// The position of that entry.
        entry: u64,
    },
}

/// An entry set aside where it stands: named and counted, never counted as
/// holding, its effects not taken -- and the entries after it judged on
/// (the coordinator's ruling of 2026-12-29, option B).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aside {
    /// Its position.
    pub position: u64,
    /// Its statement's digest.
    pub digest: Digest,
    /// Why it waits.
    pub waiting: Waiting,
    /// The fingerprint of the key that signed it.
    pub signer: String,
    /// Its day.
    pub day: Day,
    /// The size of the register's head that settles it: the one it names,
    /// or the one that settles the entry it depends on.
    pub settles: u64,
}

/// What a refusal that waits for the entry `by` says of it, where it is
/// named.
fn waited(by: Option<&Aside>) -> String {
    by.map_or_else(String::new, |aside| {
        format!(
            ", signed by {} on {} and set aside until the register here holds its head at {} acts",
            aside.signer, aside.day, aside.settles
        )
    })
}

/// An entry judged where it stands by [`State::judge`]: held, or set aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judged {
    /// It holds.
    Held(Box<Accepted>),
    /// It is set aside.
    Aside(Aside),
}

/// What [`State::judged`] found of an entry that does not fail.
enum Outcome {
    /// It holds.
    Held(Box<Accepted>),
    /// It waits.
    Waits(Waits),
}

/// An entry that waits, as [`State::judged`] found it: what [`State::judge`]
/// keeps of it where it sets it aside.
struct Waits {
    digest: Digest,
    /// Whether it is a publication: one after it waits too.
    publication: bool,
    /// Its day: one dated before it waits too.
    day: Day,
    /// The fingerprint of the key that signed it.
    signer: String,
    waiting: Waiting,
}

/// An entry refused at its position.
#[derive(Debug, thiserror::Error)]
#[error("entry {position} does not hold")]
pub struct Refused {
    /// Its position.
    pub position: u64,
    /// Why.
    #[source]
    pub why: Error,
}

/// The project at a position of its ledger: everything an entry there is
/// judged by -- the entries before it, and the project's admission
/// register.
#[derive(Debug, Clone)]
pub struct State {
    /// The root of the tree of the first `n` entries, for every `n` up to
    /// the position.
    roots: Vec<Hash>,
    /// The tree of the entries so far.
    tree: Frontier,
    digests: BTreeMap<Digest, u64>,
    /// Every version proposed, by its entry's digest: the version it
    /// follows, none for the first.
    versions: BTreeMap<Digest, Option<Digest>>,
    published: Option<Digest>,
    /// The day of the entry before: no entry after it is dated earlier.
    last: Option<Day>,
    /// The project's admission register, read whole.
    register: Read,
    /// The register's size at the newest head an entry before named: an
    /// entry after it naming an older one is judged at it as well.
    named: u64,
    /// Every entry set aside, in order.
    aside: Vec<Aside>,
    /// The entries set aside, by digest: what an entry after one depends
    /// on waits with it.
    waiting: BTreeMap<Digest, u64>,
    /// The last publication set aside: a publication after it waits too.
    unpublished: Option<u64>,
    /// The latest day an entry set aside is dated, and the first such
    /// entry's position: an entry dated before it waits too, for once that
    /// one holds, an entry dated before it is refused.
    latest: Option<(Day, u64)>,
    /// Today here, by this machine's clock: an entry dated more than a day
    /// after it is refused for its day.
    today: Day,
    /// The register replayed to the head the entry judged last names.
    at: Replay,
    /// The register replayed to the acts the day of the entry judged last
    /// could not have missed: those logged two days or more before it.
    missed: Replay,
}

impl State {
    /// The empty ledger's, its entries judged against the project's
    /// admission register `register` on today by this machine's clock: no
    /// entry yet.
    #[must_use]
    pub fn new(register: Read) -> Self {
        Self::on(register, Day::today())
    }

    /// The empty ledger's, its entries judged against the project's
    /// admission register `register` on the day `today` here: the day a
    /// writer's own clock says, which it dates and judges by.
    #[must_use]
    pub fn on(register: Read, today: Day) -> Self {
        let tree = Frontier::new();
        Self {
            roots: vec![tree.root()],
            tree,
            digests: BTreeMap::new(),
            versions: BTreeMap::new(),
            published: None,
            last: None,
            named: 0,
            aside: Vec::new(),
            waiting: BTreeMap::new(),
            unpublished: None,
            latest: None,
            today,
            at: Replay::new(&register),
            missed: Replay::new(&register),
            register,
        }
    }

    /// The position the next entry stands at: how many entries are behind.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.tree.size()
    }

    /// The root of the tree of the entries behind, as the ledger's
    /// checkpoint at this position signs it.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.tree.root()
    }

    /// The checkpoint an entry made here names as `after`.
    #[must_use]
    pub fn seen(&self) -> Seen {
        Seen {
            size: self.position(),
            root: self.root(),
        }
    }

    /// The register's head an entry made here is judged against and names
    /// as `register`: the newest the register held here has.
    #[must_use]
    pub fn register_head(&self) -> Seen {
        Seen {
            size: self.register.checkpoint.size,
            root: self.register.checkpoint.root,
        }
    }

    /// The project's admission register, as this state judges entries by.
    #[must_use]
    pub fn register(&self) -> &Read {
        &self.register
    }

    /// The newest register head an entry before named: none named yet is
    /// the empty register's.
    #[must_use]
    pub fn named(&self) -> u64 {
        self.named
    }

    /// The version published last, by its entry's digest.
    #[must_use]
    pub fn published(&self) -> Option<&Digest> {
        self.published.as_ref()
    }

    /// Every entry set aside so far, in order.
    #[must_use]
    pub fn aside(&self) -> &[Aside] {
        &self.aside
    }

    /// Today here, which every entry is judged by.
    #[must_use]
    pub fn today(&self) -> Day {
        self.today
    }

    /// The last day of an entry held or set aside here: an entry dated
    /// before it is refused, or waits for the one set aside. None judged yet
    /// has none. It is never after tomorrow here, as no entry judged here is
    /// dated past it.
    #[must_use]
    pub fn last_day(&self) -> Option<Day> {
        let aside = self.latest.map(|(day, _)| day);
        self.last.max(aside)
    }

    /// The entry `bytes` judged at this position and, where it holds, the
    /// state moved past it; refused -- an entry that waits included -- the
    /// state is as it was. What a writer appends is held so.
    ///
    /// # Errors
    ///
    /// [`Refused`], at this position, with why.
    pub fn accept(&mut self, bytes: &[u8]) -> Result<Accepted, Refused> {
        let position = self.position();
        match self.judged(bytes, position) {
            Ok(Outcome::Held(accepted)) => {
                self.apply(&accepted, bytes);
                Ok(*accepted)
            }
            Ok(Outcome::Waits(waits)) => Err(Refused {
                position,
                why: match waits.waiting {
                    Waiting::Lag { named, held } => Error::RegisterAhead { size: named, held },
                    Waiting::Unknown { named, held } => Error::Unjudged { size: named, held },
                    Waiting::Unentitled { named, held } => Error::Unentitled { size: named, held },
                    Waiting::Suspended { named, held } => Error::Suspended { size: named, held },
                    Waiting::On { entry } => Error::Waits {
                        on: entry,
                        by: self.set_aside(entry).cloned().map(Box::new),
                    },
                },
            }),
            Err(why) => Err(Refused { position, why }),
        }
    }

    /// The entry `bytes` judged at this position, as a reader judges a
    /// ledger: held, and the state moved past it; or set aside where it
    /// waits -- a register here that lags, a signer known but without the
    /// right or suspended at the head held here, a signer unknown here, an
    /// entry set aside it depends on -- named and counted, its effects not
    /// taken, and the state moved past its position, so that the entries
    /// after it are judged on and no entry stops the judging (the
    /// coordinator's ruling of 2026-12-29, option B). Each costs the same
    /// whatever was set aside before it.
    ///
    /// # Errors
    ///
    /// [`Refused`], at this position, with why: the state is as it was.
    pub fn judge(&mut self, bytes: &[u8]) -> Result<Judged, Refused> {
        let position = self.position();
        match self.judged(bytes, position) {
            Ok(Outcome::Held(accepted)) => {
                self.apply(&accepted, bytes);
                Ok(Judged::Held(accepted))
            }
            Ok(Outcome::Waits(waits)) => {
                let Waits {
                    digest,
                    publication,
                    day,
                    signer,
                    waiting,
                } = waits;
                let settles = match waiting {
                    Waiting::Lag { named, .. }
                    | Waiting::Unknown { named, .. }
                    | Waiting::Unentitled { named, .. }
                    | Waiting::Suspended { named, .. } => named,
                    // An entry waits only on one set aside before it, which
                    // is found; were it not, the register held here.
                    Waiting::On { entry } => self
                        .set_aside(entry)
                        .map_or(self.register.checkpoint.size, |on| on.settles),
                };
                let aside = Aside {
                    position,
                    digest,
                    waiting,
                    signer,
                    day,
                    settles,
                };
                self.waiting.entry(digest).or_insert(position);
                if publication {
                    self.unpublished = Some(position);
                }
                if self.latest.is_none_or(|(latest, _)| day > latest) {
                    self.latest = Some((day, position));
                }
                self.aside.push(aside.clone());
                self.tree.push(hash::leaf(bytes));
                self.roots.push(self.tree.root());
                Ok(Judged::Aside(aside))
            }
            Err(why) => Err(Refused { position, why }),
        }
    }

    /// The entry `bytes` judged at `position`, which is this state's: the
    /// register's replays moved to the heads it is judged at, and nothing
    /// else of the state changed.
    fn judged(&mut self, bytes: &[u8], position: u64) -> Result<Outcome, Error> {
        let signed = atomos_statement::read(bytes).map_err(Error::Form)?;
        let entry = Entry::read(signed.statement()).map_err(Error::Entry)?;
        let digest = signed.statement().digest();
        self.placed(&entry, &digest)?;
        // The signatures first: a register that lags is no verdict, and an
        // entry whose signatures do not verify, or that carries another's
        // beside its actor's, is one whatever head it names. And its signer
        // before any lag: a stranger's entry naming a head the register
        // here does not hold is no lag (the coordinator's ruling of
        // 2026-12-29).
        let keys = signed.signers().map_err(Error::Signature)?;
        let [key] = keys.as_slice() else {
            return Err(Error::Signatures {
                signatures: keys.len(),
            });
        };
        self.dated(&entry, key)?;
        let waits = |waiting| {
            Ok(Outcome::Waits(Waits {
                digest,
                publication: published(&entry),
                day: entry.day,
                signer: key.fingerprint(),
                waiting,
            }))
        };
        // What it is refused for whatever an entry set aside becomes is
        // judged before it waits for one (finding foldtrainp-0r-9): its
        // signer at the head held here where it names one beyond, and the
        // register's root and its signer's right at the head it names where
        // the register here holds that.
        let head = entry.register;
        match self.register.root(head.size) {
            None => {
                let waiting = self.beyond(&entry, key, head.size)?;
                if let Some(on) = self.refused_once_held(&digest, entry.day) {
                    return waits(Waiting::On { entry: on });
                }
                return waits(waiting);
            }
            Some(root) if root != head.root => {
                return Err(Error::RegisterFork { size: head.size });
            }
            Some(_) => {}
        }
        let Self {
            register: ref read,
            ref mut at,
            ..
        } = *self;
        let actor = actor(
            &entry,
            key,
            At {
                register: at.at(read, head.size),
                size: head.size,
            },
        )?;
        if let Some(on) = self.refused_once_held(&digest, entry.day) {
            return waits(Waiting::On { entry: on });
        }
        // The register an entry is judged against never goes back: one
        // naming an older head than an entry before it named -- its writer
        // held a register put back, or lagging -- is judged at that newer
        // head as well, so that a key removed meanwhile signs nothing. That
        // head grows with what an entry set aside names once it holds, so it
        // is asked after the wait.
        let Self {
            register: ref read,
            ref mut missed,
            named,
            ..
        } = *self;
        let beyond = head
            .size
            .max(named)
            .max(read.before(entry.day.days_later(-1)));
        if beyond > head.size {
            let register = missed.at(read, beyond);
            self::actor(
                &entry,
                key,
                At {
                    register,
                    size: beyond,
                },
            )?;
        }
        match self.holds(&entry) {
            Ok(()) => {}
            Err(Error::Waits { on, .. }) => return waits(Waiting::On { entry: on }),
            Err(why) => return Err(why),
        }
        Ok(Outcome::Held(Box::new(Accepted {
            position,
            digest,
            entry,
            actor,
            key: key.clone(),
        })))
    }

    /// That `entry`, of the statement `digest`, stands in this ledger: dated
    /// no earlier than the entry before it, never appended before, and made
    /// after a checkpoint of this ledger at or below its position.
    ///
    /// # Errors
    ///
    /// [`Error::Earlier`], [`Error::Replayed`], [`Error::Ahead`] and
    /// [`Error::Fork`].
    fn placed(&self, entry: &Entry, digest: &Digest) -> Result<(), Error> {
        if let Some(last) = self.last
            && entry.day < last
        {
            return Err(Error::Earlier {
                day: entry.day,
                last,
            });
        }
        if let Some(first) = self.digests.get(digest) {
            return Err(Error::Replayed { first: *first });
        }
        let after = entry.after;
        let prefix = usize::try_from(after.size)
            .ok()
            .and_then(|size| self.roots.get(size));
        match prefix {
            None => Err(Error::Ahead { size: after.size }),
            Some(root) if *root != after.root => Err(Error::Fork { size: after.size }),
            Some(_) => Ok(()),
        }
    }

    /// That `entry`, signed by `key`, is dated no more than a day after
    /// today here: the one bound of an entry's day ahead, whoever signed it
    /// and whatever register head it names (the coordinator's rulings of
    /// 2026-12-30 on decision 0349, D-20261231-0250 and D-20261231-1241).
    ///
    /// # Errors
    ///
    /// [`Error::Dated`] for an entry dated later: the clock that dated it
    /// ran ahead of the clock here, as no writer dates one past its
    /// tomorrow.
    fn dated(&self, entry: &Entry, key: &PublicKey) -> Result<(), Error> {
        if entry.day > self.today.days_later(1) {
            return Err(Error::Dated {
                day: entry.day,
                today: self.today,
                signer: key.fingerprint(),
            });
        }
        Ok(())
    }

    /// The entry set aside at `position`, where one is.
    fn set_aside(&self, position: u64) -> Option<&Aside> {
        let index = self
            .aside
            .binary_search_by_key(&position, |aside| aside.position)
            .ok()?;
        self.aside.get(index)
    }

    /// Why the entry `entry` by `key`, naming the register at `named` acts
    /// -- beyond the register held here -- waits: its signer asked at the
    /// head held here before the lag (D-20261231-0250). One it knows and
    /// allows waits for a register that lags; one it knows, but without the
    /// right its kind asks there or suspended there, waits for the head the
    /// entry names, as a right or a suspension is not final; a key it does
    /// not hold is unknown here. Its day is judged before ([`State::dated`]).
    ///
    /// # Errors
    ///
    /// What is final whatever head it names: [`Error::Retired`] for a key
    /// the register here removed, [`Error::Expired`] for one that expires on
    /// the entry's day or before, and, before either, [`Error::Plane`] for
    /// a kind no administrator signs, whoever signed it: a key suspended or
    /// unknown here too.
    fn beyond(&self, entry: &Entry, key: &PublicKey, named: u64) -> Result<Waiting, Error> {
        let held = self.register.checkpoint.size;
        let here = At {
            register: &self.register.register,
            size: held,
        };
        match actor(entry, key, here) {
            Ok(_) => Ok(Waiting::Lag { named, held }),
            Err(Error::Actor { .. }) => Ok(Waiting::Unentitled { named, held }),
            Err(Error::Register {
                why: Refusal::Suspended { .. },
                ..
            }) => Ok(Waiting::Suspended { named, held }),
            Err(Error::Register { .. }) => Ok(Waiting::Unknown { named, held }),
            Err(why) => Err(why),
        }
    }

    /// The entry set aside that an entry of the statement `digest`, dated
    /// `day`, would be refused for once that one holds -- a copy of it, or
    /// one dated before it -- and so waits for: so that no entry held now
    /// is refused once the register here catches up, and a writer appends
    /// none such.
    fn refused_once_held(&self, digest: &Digest, day: Day) -> Option<u64> {
        if let Some(on) = self.waiting.get(digest) {
            return Some(*on);
        }
        self.latest
            .filter(|(latest, _)| day < *latest)
            .map(|(_, on)| on)
    }

    /// What the entry's kind asks of the ledger: a version after a version
    /// it holds, and a publication of such a version onto the one published
    /// last -- and [`Error::Waits`] where what it asks of is an entry set
    /// aside, or a publication set aside comes before it: that one, once it
    /// holds, is the one published last.
    fn holds(&self, entry: &Entry) -> Result<(), Error> {
        let unknown = |digest: &Digest| {
            self.waiting.get(digest).map_or(
                Error::Unknown {
                    what: "the version",
                    digest: *digest,
                },
                |on| Error::Waits { on: *on, by: None },
            )
        };
        match &entry.body {
            Body::Version {
                parent: Some(parent),
                ..
            } if !self.versions.contains_key(parent) => Err(unknown(parent)),
            Body::Publish { version, .. } => {
                let parent = self.versions.get(version).ok_or_else(|| unknown(version))?;
                if let Some(on) = self.unpublished {
                    return Err(Error::Waits { on, by: None });
                }
                if *parent == self.published {
                    return Ok(());
                }
                let said = |digest: Option<Digest>| {
                    digest.map_or_else(|| "none".to_owned(), |digest| digest.to_string())
                };
                Err(Error::Behind {
                    parent: said(*parent),
                    published: said(self.published),
                })
            }
            Body::Version { .. } | Body::Fields { .. } => Ok(()),
        }
    }

    /// The state moved past `accepted`, whose bytes are `bytes`.
    fn apply(&mut self, accepted: &Accepted, bytes: &[u8]) {
        let entry = &accepted.entry;
        match &entry.body {
            Body::Version { parent, .. } => {
                self.versions.insert(accepted.digest, *parent);
            }
            Body::Publish { version, .. } => self.published = Some(*version),
            Body::Fields { .. } => {}
        }
        self.digests.insert(accepted.digest, accepted.position);
        self.last = Some(entry.day);
        self.named = self.named.max(entry.register.size);
        self.tree.push(hash::leaf(bytes));
        self.roots.push(self.tree.root());
    }
}

/// The register as it stood at a size, which an entry's actor is judged
/// by.
#[derive(Clone, Copy)]
struct At<'a> {
    register: &'a Register,
    size: u64,
}

/// Whether `entry` is a publication: one after it waits where it is set
/// aside.
fn published(entry: &Entry) -> bool {
    matches!(entry.body, Body::Publish { .. })
}

/// The actor of `entry`, who signed it with `key`, judged by the register
/// `at` a size: an administrator it lists, neither suspended nor removed,
/// on a day their key signs on, who holds what the kind asks -- the
/// recovery key is the actor of nothing. A removal is said before an
/// expiry, and an expiry before a suspension; and, before any of them, a
/// kind no administrator signs ([`Error::Plane`]), whoever signed it.
fn actor(entry: &Entry, key: &PublicKey, at: At<'_>) -> Result<Person, Error> {
    let At { register, size } = at;
    let kind = entry.kind();
    // A kind no administrator signs is refused whoever signed it, before
    // the signer is asked of: so an entry of it is refused at once at every
    // head, its signer's standing there whatever it is, and never waits for
    // a head beyond (finding foldtrainp-0r-9).
    let right = match kind.signer() {
        Signer::Plane => return Err(Error::Plane { kind }),
        Signer::Holder(right) => Some(right),
        Signer::Administrator => None,
    };
    // A key the register refuses, asked of its record: a removal and an
    // expiry are final, and an expiry is judged before a suspension, so
    // that a reader that holds a later head refuses the entry for the same
    // reason.
    let signatory = register
        .signatory(key)
        .map_err(|why| match register.administrator(key) {
            Some(known) if known.standing == Standing::Removed => Error::Retired {
                fingerprint: key.fingerprint(),
                size,
            },
            Some(known) if entry.day >= known.expires => Error::Expired {
                fingerprint: key.fingerprint(),
                expires: known.expires,
                day: entry.day,
            },
            _ => Error::Register { size, why },
        })?;
    if let Signatory::Administrator(actor) = signatory {
        if entry.day >= actor.expires {
            return Err(Error::Expired {
                fingerprint: actor.key.fingerprint(),
                expires: actor.expires,
                day: entry.day,
            });
        }
        if right.is_none_or(|right| actor.holds(right)) {
            return Ok(actor.person);
        }
    }
    Err(Error::Actor {
        kind,
        size,
        needs: right,
    })
}

/// Who may sign a kind that asks `needs`, as a refusal says it.
fn who_may(needs: Option<Right>) -> String {
    match needs {
        Some(Right::Full) => format!("an owner, who holds `{}`", Right::Full),
        Some(right) => format!("an administrator who holds `{right}`"),
        None => "an administrator of the project".to_owned(),
    }
}

/// The project at the end of `entries`, each judged at its position against
/// the project's admission register `register`.
///
/// # Errors
///
/// [`Refused`] for the first entry that does not hold.
pub fn verify<'a>(
    entries: impl IntoIterator<Item = &'a [u8]>,
    register: Read,
) -> Result<State, Refused> {
    let mut state = State::new(register);
    for bytes in entries {
        state.accept(bytes)?;
    }
    Ok(state)
}
