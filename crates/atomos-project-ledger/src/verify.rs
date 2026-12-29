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
//!   entry before it;
//! - the checkpoint it names, `after`, is a prefix of this ledger at or
//!   below *n* -- the entry was made on this ledger, never on a fork;
//! - the register head it names, `register`, is a prefix of the project's
//!   admission register, and no older than the one the entry before it
//!   named. Where it names a head beyond the register held here, its signer
//!   is asked first: one the register held here knows and allows waits for
//!   a register that lags ([`Error::RegisterAhead`]); any other -- an
//!   administrator admitted since, or a stranger naming any size -- is not
//!   judged and never counted ([`Error::Unjudged`]), and at that head, once
//!   the register here holds it, a signer still unknown is refused;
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
//! writer of a replica names the newest register head it holds, which no
//! entry after it may name an older one than.
//!
//! [`State`] is the project at a position; [`State::accept`] judges the
//! entry at its position and, where it holds, moves on past it -- and on a
//! refusal stays where it was. Appending therefore never changes an earlier
//! entry's verdict: nothing after an entry is read to judge it.

use std::collections::{BTreeMap, HashMap};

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
    #[error("it is dated {day}, before {last}, the day of the entry before it")]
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
    /// signer is none the register held here knows and allows: an
    /// administrator admitted since, or a stranger. Neither a lag nor a
    /// forgery: not judged, and never counted as holding, until the
    /// register here holds that head -- where a signer still unknown is
    /// refused ([`Error::Register`]).
    #[error(
        "it is not judged: the register held here ends at {held} acts, the entry names {size}, \
         and its signer is none the register here knows and allows -- it counts for nothing until \
         the register's newest head is fetched, and is refused there if its signer is still \
         unknown"
    )]
    Unjudged {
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
    /// The register head it names is older than the one named before.
    #[error(
        "it names the register at {size} acts, and the entry before it was judged against {last}: \
         the register an entry is judged against never goes back"
    )]
    RegisterBehind {
        /// The size it names.
        size: u64,
        /// The size the entry before named.
        last: u64,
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
    /// An actor whose key the register had removed.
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
    /// A key that signs nothing on the entry's day.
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
    digests: HashMap<Digest, u64>,
    /// Every version proposed, by its entry's digest: the version it
    /// follows, none for the first.
    versions: BTreeMap<Digest, Option<Digest>>,
    published: Option<Digest>,
    /// The day of the entry before: no entry after it is dated earlier.
    last: Option<Day>,
    /// The project's admission register, read whole.
    register: Read,
    /// The register's size at the head the entry before named: no entry
    /// after it names an older one.
    named: u64,
    /// The register replayed to the head the entry judged last names.
    at: Replay,
    /// The register replayed to the acts the day of the entry judged last
    /// could not have missed: those logged two days or more before it.
    missed: Replay,
}

impl State {
    /// The empty ledger's, its entries judged against the project's
    /// admission register `register`: no entry yet.
    #[must_use]
    pub fn new(register: Read) -> Self {
        let tree = Frontier::new();
        Self {
            roots: vec![tree.root()],
            tree,
            digests: HashMap::new(),
            versions: BTreeMap::new(),
            published: None,
            last: None,
            named: 0,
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

    /// The register head the entry before named: none named yet is the
    /// empty register's.
    #[must_use]
    pub fn named(&self) -> u64 {
        self.named
    }

    /// The version published last, by its entry's digest.
    #[must_use]
    pub fn published(&self) -> Option<&Digest> {
        self.published.as_ref()
    }

    /// The entry `bytes` judged at this position and, where it holds, the
    /// state moved past it; refused, the state is as it was.
    ///
    /// # Errors
    ///
    /// [`Refused`], at this position, with why.
    pub fn accept(&mut self, bytes: &[u8]) -> Result<Accepted, Refused> {
        let position = self.position();
        let accepted = self
            .judged(bytes, position)
            .map_err(|why| Refused { position, why })?;
        self.apply(&accepted, bytes);
        Ok(accepted)
    }

    /// The entry `bytes` judged at `position`, which is this state's: the
    /// register's replays moved to the heads it is judged at, and nothing
    /// else of the state changed.
    fn judged(&mut self, bytes: &[u8], position: u64) -> Result<Accepted, Error> {
        let signed = atomos_statement::read(bytes).map_err(Error::Form)?;
        let entry = Entry::read(signed.statement()).map_err(Error::Entry)?;
        if let Some(last) = self.last
            && entry.day < last
        {
            return Err(Error::Earlier {
                day: entry.day,
                last,
            });
        }
        let digest = signed.statement().digest();
        if let Some(first) = self.digests.get(&digest) {
            return Err(Error::Replayed { first: *first });
        }
        let after = entry.after;
        let prefix = usize::try_from(after.size)
            .ok()
            .and_then(|size| self.roots.get(size));
        match prefix {
            None => return Err(Error::Ahead { size: after.size }),
            Some(root) if *root != after.root => return Err(Error::Fork { size: after.size }),
            Some(_) => {}
        }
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
        let head = entry.register;
        match self.register.root(head.size) {
            // The signer before the lag: only an entry whose signer the
            // register held here knows and allows may wait for a register
            // that lags; any other is not judged, and never counted.
            None => {
                let ends = self.register.checkpoint.size;
                let here = At {
                    register: &self.register.register,
                    size: ends,
                };
                return Err(if actor(&entry, key, here).is_ok() {
                    Error::RegisterAhead {
                        size: head.size,
                        held: ends,
                    }
                } else {
                    Error::Unjudged {
                        size: head.size,
                        held: ends,
                    }
                });
            }
            Some(root) if root != head.root => {
                return Err(Error::RegisterFork { size: head.size });
            }
            Some(_) => {}
        }
        if head.size < self.named {
            return Err(Error::RegisterBehind {
                size: head.size,
                last: self.named,
            });
        }
        let Self {
            register: ref read,
            ref mut at,
            ref mut missed,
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
        let beyond = head.size.max(read.before(entry.day.days_later(-1)));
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
        self.holds(&entry)?;
        Ok(Accepted {
            position,
            digest,
            entry,
            actor,
            key: key.clone(),
        })
    }

    /// What the entry's kind asks of the ledger: a version after a version
    /// it holds, and a publication of such a version onto the one published
    /// last.
    fn holds(&self, entry: &Entry) -> Result<(), Error> {
        let unknown = |digest: &Digest| Error::Unknown {
            what: "the version",
            digest: *digest,
        };
        match &entry.body {
            Body::Version {
                parent: Some(parent),
                ..
            } if !self.versions.contains_key(parent) => Err(unknown(parent)),
            Body::Publish { version, .. } => {
                let parent = self.versions.get(version).ok_or_else(|| unknown(version))?;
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
        self.named = entry.register.size;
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

/// The actor of `entry`, who signed it with `key`, judged by the register
/// `at` a size: an administrator it lists, neither suspended nor removed,
/// on a day their key signs on, who holds what the kind asks -- the
/// recovery key is the actor of nothing.
fn actor(entry: &Entry, key: &PublicKey, at: At<'_>) -> Result<Person, Error> {
    let At { register, size } = at;
    let kind = entry.kind();
    let signatory = register.signatory(key).map_err(|why| {
        let removed = matches!(why, Refusal::Stranger { .. })
            && register
                .administrator(key)
                .is_some_and(|known| known.standing == Standing::Removed);
        if removed {
            Error::Retired {
                fingerprint: key.fingerprint(),
                size,
            }
        } else {
            Error::Register { size, why }
        }
    })?;
    let right = match kind.signer() {
        Signer::Plane => return Err(Error::Plane { kind }),
        Signer::Holder(right) => Some(right),
        Signer::Administrator => None,
    };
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
