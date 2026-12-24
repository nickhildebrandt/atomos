// SPDX-License-Identifier: Apache-2.0

//! Verification at a position: whether an entry holds where it stands, as a
//! pure function of the entries before it (research `project-store.md`
//! §6.3, decision 0349).
//!
//! An entry at position *n* holds when
//!
//! - it is a statement of the one form, written in its one way, of a kind
//!   of the catalogue, never appended before;
//! - the checkpoint it names, `after`, is a prefix of this ledger at or
//!   below *n* -- the entry was made on this ledger, never on a fork;
//! - every signature over it holds, each by a party of the project at *n*
//!   -- an administrator by their key now, or the recovery key -- whose
//!   key signs on the entry's day;
//! - its first signer, the actor, holds the right its kind asks
//!   ([`crate::kind::Signer`]) at *n*;
//! - the consent its kind asks at *n* is given, by the one rule of four
//!   eyes (`atomos_brake::approval::Approvers::consent`, decision 0097):
//!   two competent administrators where several are, one of whom is
//!   neither the actor nor one the actor added in the last day, or the
//!   recovery key; and
//! - what its kind asks of the ledger holds: an admission's key new to the
//!   project, a renewal by the key before on a day it renews on, an
//!   approval by another than the version's author after they saw it, a
//!   publication onto the version published before it carrying approvals
//!   of its version and plan.
//!
//! [`State`] is the project at a position; [`State::accept`] judges the
//! entry at its position and, where it holds, moves on past it -- and on a
//! refusal stays where it was. Appending therefore never changes an earlier
//! entry's verdict: nothing after an entry is read to judge it.

use std::collections::{BTreeMap, HashMap};

use atomos_brake::approval::{self, Approvers};
use atomos_brake::decision::Consent;
use atomos_ledger::hash::{self, Hash};
use atomos_statement::{Digest, Unverified};
use atomos_vault::administrator::rights::Right;
use atomos_vault::administrator::{self, Day, PublicKey, YEARS};

use crate::entry::{self, Body, Entry, Keyed};
use crate::kind::{Kind, Signer};
use crate::rights::{Administrator, Admitter, RecoveryKey, Rights};

/// What signed an entry, as the ledger knows it at the entry's position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Party {
    /// An administrator, by their admission's digest.
    Administrator(Digest),
    /// The project's recovery key.
    Recovery,
}

/// An entry that holds where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// Its position.
    pub position: u64,
    /// Its statement's digest.
    pub digest: Digest,
    /// What it says.
    pub entry: Entry,
    /// Who signed it, the actor first.
    pub signers: Vec<Party>,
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
    /// The ledger's first entry is not its first administrator's admission
    /// of themselves.
    #[error(
        "the ledger begins with its first administrator admitting themselves to `full`, signed by \
         the key admitted, and this is not that"
    )]
    Genesis,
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
    /// A signature over it does not hold.
    #[error("a signature over it does not hold")]
    Signature(#[source] Unverified),
    /// A signer that is no party of the project here.
    #[error(
        "it is signed by {fingerprint}, which no administrator holds here and which is not the recovery key"
    )]
    Stranger {
        /// The key's fingerprint.
        fingerprint: String,
    },
    /// A signer removed before this position.
    #[error(
        "it is signed by {fingerprint}, the key of the administrator {administrator}, who was \
         removed at entry {removed}: rights are judged where an entry stands"
    )]
    Removed {
        /// The key's fingerprint.
        fingerprint: String,
        /// The administrator, by their admission's digest.
        administrator: Digest,
        /// The position of their removal.
        removed: u64,
    },
    /// A key that signs nothing on the entry's day.
    #[error("the key {fingerprint} signs nothing on {day}")]
    Day {
        /// The key's fingerprint.
        fingerprint: String,
        /// The entry's day.
        day: Day,
        /// Why.
        #[source]
        why: administrator::Error,
    },
    /// An entry dated before the one before it.
    #[error("it is dated {day}, before {last}, the day of the entry before it")]
    Earlier {
        /// The entry's day.
        day: Day,
        /// The day of the entry before it.
        last: Day,
    },
    /// The recovery key made on a day after the entry's.
    #[error("the recovery key is made on {created}, after the entry's day {day}")]
    Future {
        /// The day it says it was made.
        created: Day,
        /// The entry's day.
        day: Day,
    },
    /// The actor holds no right to sign the kind.
    #[error("its actor holds no right to sign {kind}: {needs}")]
    Right {
        /// The kind.
        kind: Kind,
        /// Who may.
        needs: &'static str,
    },
    /// The consent its kind asks is not given.
    #[error("{kind} wants {wants} here, and its signers do not give it")]
    Consent {
        /// The kind.
        kind: Kind,
        /// What it wants.
        wants: &'static str,
        /// Why not.
        #[source]
        why: approval::Refusal,
    },
    /// It names an entry no earlier entry is.
    #[error("it names {what} {digest}, which no earlier entry is")]
    Unknown {
        /// What it names.
        what: &'static str,
        /// Its digest.
        digest: Digest,
    },
    /// A key the project held before, or the recovery key.
    #[error("the key {fingerprint} was held in this project before: a key is in the list once")]
    Held {
        /// The key's fingerprint.
        fingerprint: String,
    },
    /// A key's days that a key of the project cannot have.
    #[error(
        "a key made {created} and expiring {expires} is none the project takes on {day}: made on no \
         day to come, renewed no earlier than the key before, good for a year at most"
    )]
    Days {
        /// The day it says it was made.
        created: Day,
        /// The day it says it expires.
        expires: Day,
        /// The entry's day.
        day: Day,
    },
    /// An approval by the version's author.
    #[error("the version's author approves it: an approval is a second administrator's")]
    Author,
    /// An approval of a version its approver did not see.
    #[error("the approver saw {seen} entries, and the version is entry {version}")]
    Unseen {
        /// How many entries its approver saw.
        seen: u64,
        /// The version's position.
        version: u64,
    },
    /// A publication of a version that does not follow the one published.
    #[error("the version follows {parent}, and the version published is {published}")]
    Behind {
        /// The version it follows.
        parent: String,
        /// The version published.
        published: String,
    },
    /// A publication carrying an approval of something else.
    #[error("the approval {approval} is of another version or plan than the publication")]
    Elsewhere {
        /// The approval's digest.
        approval: Digest,
    },
    /// An acknowledgement of what is no unacknowledged use of the recovery
    /// key.
    #[error("{entry} is no use of the recovery key that waits for an acknowledgement")]
    Acknowledged {
        /// The entry it names.
        entry: Digest,
    },
    /// An acknowledgement by an administrator the use is not independent
    /// of.
    #[error(
        "the acknowledgement is signed by an administrator admitted through the use, or after it, \
         or through another use nobody independent acknowledged"
    )]
    Dependent,
    /// The removal of the administrator who vouched for the recovery key
    /// that is current: they may hold its paper.
    #[error(
        "it removes the administrator who vouched for the recovery key at entry {vouched}, \
         which is current: the key is replaced first (decision 0060)"
    )]
    Voucher {
        /// The position of the entry that vouched for the key.
        vouched: u64,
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

/// A version proposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Version {
    position: u64,
    /// Its first signer: an owner, as [`Kind::Version`]'s signer is.
    author: Option<Party>,
    parent: Option<Digest>,
}

/// An approval made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Approved {
    /// Its first signer: an owner, as [`Kind::Approval`]'s signer is.
    approver: Option<Party>,
    version: Digest,
    plan: Digest,
}

/// The project at a position of its ledger: everything an entry there is
/// judged by.
#[derive(Debug, Clone)]
pub struct State {
    /// The root of the tree of the first `n` entries, for every `n` up to
    /// the position.
    roots: Vec<Hash>,
    /// The roots of the perfect subtrees the entries so far make, the
    /// largest first (RFC 9162, section 2.1.1).
    peaks: Vec<(u64, Hash)>,
    digests: HashMap<Digest, u64>,
    rights: Rights,
    versions: BTreeMap<Digest, Version>,
    approvals: BTreeMap<Digest, Approved>,
    published: Option<Digest>,
    /// The day of the entry before: no entry after it is dated earlier.
    last: Option<Day>,
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

/// The parties' digests as the brake names actors: their text.
fn named(id: &Digest) -> String {
    id.to_string()
}

impl State {
    /// The empty ledger's: no entry, nobody admitted.
    #[must_use]
    pub fn new() -> Self {
        Self {
            roots: vec![hash::EMPTY],
            peaks: Vec::new(),
            digests: HashMap::new(),
            rights: Rights::default(),
            versions: BTreeMap::new(),
            approvals: BTreeMap::new(),
            published: None,
            last: None,
        }
    }

    /// The position the next entry stands at: how many entries are behind.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.roots.len() as u64 - 1
    }

    /// The root of the tree of the entries behind, as the ledger's
    /// checkpoint at this position signs it.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.roots[self.roots.len() - 1]
    }

    /// The checkpoint an entry made here names as `after`.
    #[must_use]
    pub fn seen(&self) -> entry::Seen {
        entry::Seen {
            size: self.position(),
            root: self.root(),
        }
    }

    /// The administrators and the recovery key here.
    #[must_use]
    pub fn rights(&self) -> &Rights {
        &self.rights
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

    /// The entry `bytes` judged at `position`, which is this state's.
    fn judged(&self, bytes: &[u8], position: u64) -> Result<Accepted, Error> {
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
        let keys = signed.signers().map_err(Error::Signature)?;
        let signers = if position == 0 {
            self.genesis(&entry, &keys, &digest)?
        } else {
            self.parties(&entry, &keys)?
        };
        if position > 0 {
            self.actor(&entry, &signers)?;
            self.consent(&entry, &signers)?;
            self.holds(&entry, &signers)?;
        }
        Ok(Accepted {
            position,
            digest,
            entry,
            signers,
        })
    }

    /// The ledger's first entry held to being its first administrator's
    /// admission of themselves to `full`, signed by the key admitted alone.
    fn genesis(&self, entry: &Entry, keys: &[PublicKey], id: &Digest) -> Result<Vec<Party>, Error> {
        let Body::Admission { key, appointed, .. } = &entry.body else {
            return Err(Error::Genesis);
        };
        if keys != [key.key.clone()] || !appointed.grants.is_full() {
            return Err(Error::Genesis);
        }
        self.key_days(key, entry.day, None)?;
        vault(id, key)
            .signs_on(entry.day)
            .map_err(|why| Error::Day {
                fingerprint: key.key.fingerprint(),
                day: entry.day,
                why,
            })?;
        Ok(vec![Party::Administrator(*id)])
    }

    /// Each signer as a party of the project here, its key signing on the
    /// entry's day -- a renewal's actor on a day its key renews on.
    fn parties(&self, entry: &Entry, keys: &[PublicKey]) -> Result<Vec<Party>, Error> {
        let mut parties = Vec::with_capacity(keys.len());
        for (place, key) in keys.iter().enumerate() {
            if let Some(administrator) = self.rights.holder(key) {
                let renews = place == 0 && entry.kind() == Kind::Renewal;
                let signs = vault(&administrator.id, &administrator.key);
                let day = if renews {
                    signs.renews_on(entry.day)
                } else {
                    signs.signs_on(entry.day)
                };
                day.map_err(|why| Error::Day {
                    fingerprint: key.fingerprint(),
                    day: entry.day,
                    why,
                })?;
                parties.push(Party::Administrator(administrator.id));
                continue;
            }
            if self
                .rights
                .recovery()
                .is_some_and(|recovery| recovery.key == *key)
            {
                // Made no later than the entry that vouched for it, and
                // days never go back: the key signs on every day after.
                parties.push(Party::Recovery);
                continue;
            }
            return Err(match self.rights.former_holder(key) {
                Some((administrator, removed)) => Error::Removed {
                    fingerprint: key.fingerprint(),
                    administrator: administrator.id,
                    removed,
                },
                None => Error::Stranger {
                    fingerprint: key.fingerprint(),
                },
            });
        }
        Ok(parties)
    }

    /// The actor -- the first signer -- held to the signer its kind asks.
    fn actor(&self, entry: &Entry, signers: &[Party]) -> Result<(), Error> {
        let kind = entry.kind();
        let actor = signers.first().copied();
        let administrator = |party: Option<Party>| match party {
            Some(Party::Administrator(id)) => self.rights.administrator(&id),
            _ => None,
        };
        let refused = |needs| Err(Error::Right { kind, needs });
        match kind.signer() {
            Signer::Plane => Err(Error::Plane { kind }),
            Signer::Named => match (administrator(actor), entry.body.administrator()) {
                (Some(actor), Some(named)) if actor.id == *named => Ok(()),
                _ => refused("the named administrator's own key"),
            },
            Signer::Administrator => match administrator(actor) {
                Some(_) => Ok(()),
                None => refused("an administrator of the project"),
            },
            Signer::Holder(right) => {
                let holds = administrator(actor).is_some_and(|actor| actor.holds(right));
                let recovers = kind.recovers() && actor == Some(Party::Recovery);
                let leaves = kind == Kind::Removal
                    && administrator(actor).map(|actor| &actor.id) == entry.body.administrator();
                if holds || recovers || leaves {
                    return Ok(());
                }
                refused(match right {
                    Right::Full => "an owner, who holds `full`",
                    Right::Enrol => "an administrator holding `enrol` on the project",
                    _ => "an administrator holding `lock` on the project",
                })
            }
        }
    }

    /// The consent its kind asks here, given by its signers -- a
    /// publication's by its publisher and its approvals' approvers.
    fn consent(&self, entry: &Entry, signers: &[Party]) -> Result<(), Error> {
        let kind = entry.kind();
        let right = match kind.signer() {
            Signer::Holder(right) => right,
            _ => Right::Full,
        };
        let wants = self.wanted(entry, signers);
        // A competent co-signer holds the right the act uses (decision
        // 0096); an act any administrator signs, their own renewal and their
        // own removal are each one's own. Whom a grant names is no witness
        // of it: the one it gives to never counts towards its eyes.
        let own = matches!(kind.signer(), Signer::Administrator | Signer::Named);
        let names = |id: &Digest, of: Kind| kind == of && entry.body.administrator() == Some(id);
        let competent = |id: &Digest| {
            self.rights.administrator(id).is_some_and(|administrator| {
                (own || administrator.holds(right) || names(id, Kind::Removal))
                    && !names(id, Kind::Grant)
            })
        };
        let mut approvers = Approvers::default();
        let mut add = |party: &Party| match party {
            Party::Recovery => approvers.recovery = true,
            Party::Administrator(id) => {
                if competent(id) && !approvers.names.contains(&named(id)) {
                    approvers.names.push(named(id));
                }
            }
        };
        // A publication's eyes are its publisher's, its approvals'
        // approvers' and the recovery key's: an approval proves what its
        // approver saw (research `project-store.md` §6.7), a co-signature
        // on the publication does not.
        signers
            .iter()
            .enumerate()
            .filter(|(place, party)| {
                kind != Kind::Publish || *place == 0 || **party == Party::Recovery
            })
            .for_each(|(_, party)| add(party));
        if let Body::Publish { approvals, .. } = &entry.body {
            for approval in approvals {
                if let Some(approver) = self
                    .approvals
                    .get(approval)
                    .and_then(|approved| approved.approver)
                {
                    add(&approver);
                }
            }
        }
        let (actor, granted) = match signers.first() {
            Some(Party::Administrator(id)) => (named(id), self.granted(id, entry.day)),
            _ => (String::new(), Vec::new()),
        };
        let administrators = match kind.signer() {
            Signer::Holder(right) => self.rights.holding(right),
            _ => self.rights.administrators().count(),
        };
        approvers
            .consent(wants, &actor, administrators, &granted)
            .map_err(|why| Error::Consent {
                kind,
                wants: wants.said(),
                why,
            })
    }

    /// The consent the entry's kind asks here (decision 0097's table).
    fn wanted(&self, entry: &Entry, signers: &[Party]) -> Consent {
        // As an administrator added: the recovery key where one owner is,
        // as four eyes begin there; four eyes where several are.
        let added = if self.rights.holding(Right::Full) <= 1 {
            Consent::Recovery
        } else {
            Consent::FourEyes
        };
        match &entry.body {
            Body::Admission { .. } => added,
            Body::Grant {
                administrator,
                appointed,
            } => {
                let owner = self
                    .rights
                    .administrator(administrator)
                    .is_some_and(|administrator| administrator.appointed.grants.is_full());
                if appointed.grants.is_full() && !owner {
                    added
                } else {
                    Consent::FourEyes
                }
            }
            // A replacement is as an administrator added. The first key is
            // counted: it is always vouched where one owner is, as every
            // admission and every owner made wants the recovery key there.
            Body::RecoveryKey { .. } if self.rights.recovery().is_some() => added,
            // Removing oneself needs nobody where one founded nothing,
            // admitted nobody and signed nothing of the recovery key
            // (decision 0096); otherwise it is a removal as another's.
            Body::Removal { administrator }
                if signers.first() == Some(&Party::Administrator(*administrator))
                    && self.rights.leaves_alone(administrator) =>
            {
                Consent::Response
            }
            Body::Removal { .. }
            | Body::Publish { .. }
            | Body::Fields {
                kind:
                    Kind::DirectoryAdmission
                    | Kind::DirectoryRevocation
                    | Kind::DirectoryName
                    | Kind::DirectoryNetwork
                    | Kind::IncidentClose
                    | Kind::Erase,
                ..
            } => Consent::FourEyes,
            _ => Consent::Counted,
        }
    }

    /// The administrators `actor` admitted in the last day before `day`: no
    /// second pair of eyes (decision 0097).
    fn granted(&self, actor: &Digest, day: Day) -> Vec<String> {
        let since = day.days_later(-1);
        self.rights
            .administrators()
            .filter(|administrator| {
                administrator.admitted_by == Admitter::Administrator(*actor)
                    && administrator.admitted_on >= since
            })
            .map(|administrator| named(&administrator.id))
            .collect()
    }

    /// What the entry's kind asks of the ledger.
    fn holds(&self, entry: &Entry, signers: &[Party]) -> Result<(), Error> {
        let known = |what, digest: &Digest, present: bool| {
            if present {
                Ok(())
            } else {
                Err(Error::Unknown {
                    what,
                    digest: *digest,
                })
            }
        };
        match &entry.body {
            Body::Admission { key, .. } => self.key_days(key, entry.day, None),
            Body::Renewal { administrator, key } => {
                let before = self.rights.administrator(administrator);
                known("the administrator", administrator, before.is_some())?;
                self.key_days(key, entry.day, before.map(|before| before.key.created))
            }
            Body::Removal { administrator } => {
                known(
                    "the administrator",
                    administrator,
                    self.rights.administrator(administrator).is_some(),
                )?;
                let vouched = self.rights.recovery().filter(|recovery| {
                    recovery.vouched_by == Admitter::Administrator(*administrator)
                });
                match vouched {
                    Some(recovery) => Err(Error::Voucher {
                        vouched: recovery.vouched,
                    }),
                    None => Ok(()),
                }
            }
            Body::Grant { administrator, .. } => known(
                "the administrator",
                administrator,
                self.rights.administrator(administrator).is_some(),
            ),
            Body::RecoveryKey { key, created } => {
                if self.rights.known(key) {
                    return Err(Error::Held {
                        fingerprint: key.fingerprint(),
                    });
                }
                if *created > entry.day {
                    return Err(Error::Future {
                        created: *created,
                        day: entry.day,
                    });
                }
                Ok(())
            }
            Body::RecoveryAcknowledgement { entry: used, .. } => self.acknowledges(used, signers),
            Body::Version { parent, .. } => match parent {
                Some(parent) => known("the version", parent, self.versions.contains_key(parent)),
                None => Ok(()),
            },
            Body::Approval { version, .. } => {
                let Some(proposed) = self.versions.get(version) else {
                    return known("the version", version, false);
                };
                if signers.first() == proposed.author.as_ref() {
                    return Err(Error::Author);
                }
                if entry.after.size <= proposed.position {
                    return Err(Error::Unseen {
                        seen: entry.after.size,
                        version: proposed.position,
                    });
                }
                Ok(())
            }
            Body::Publish {
                version,
                plan,
                approvals,
            } => self.publishes(version, plan, approvals),
            Body::Fields { .. } => Ok(()),
        }
    }

    /// An acknowledgement of the use `used` held to a use waiting for one,
    /// and to an actor independent of it (decision 0060).
    fn acknowledges(&self, used: &Digest, signers: &[Party]) -> Result<(), Error> {
        let waiting = self
            .rights
            .uses()
            .iter()
            .find(|recorded| recorded.entry == *used && recorded.acknowledged.is_none());
        let Some(waiting) = waiting else {
            return Err(Error::Acknowledged { entry: *used });
        };
        match signers.first() {
            Some(Party::Administrator(id)) if self.rights.independent(id, waiting.position) => {
                Ok(())
            }
            _ => Err(Error::Dependent),
        }
    }

    /// A publication of `version` held to following the version published
    /// last, and to approvals of that version and `plan`.
    fn publishes(
        &self,
        version: &Digest,
        plan: &Digest,
        approvals: &[Digest],
    ) -> Result<(), Error> {
        let Some(proposed) = self.versions.get(version) else {
            return Err(Error::Unknown {
                what: "the version",
                digest: *version,
            });
        };
        if proposed.parent != self.published {
            let said = |digest: Option<Digest>| {
                digest.map_or_else(|| "none".to_owned(), |digest| digest.to_string())
            };
            return Err(Error::Behind {
                parent: said(proposed.parent),
                published: said(self.published),
            });
        }
        for approval in approvals {
            let Some(approved) = self.approvals.get(approval) else {
                return Err(Error::Unknown {
                    what: "the approval",
                    digest: *approval,
                });
            };
            if approved.version != *version || approved.plan != *plan {
                return Err(Error::Elsewhere {
                    approval: *approval,
                });
            }
        }
        Ok(())
    }

    /// A new key of the project held to its days: new to the project, made
    /// on no day after `day` and no earlier than the key before's
    /// `created`, good for a year at most (decision 0060).
    fn key_days(&self, key: &Keyed, day: Day, before: Option<Day>) -> Result<(), Error> {
        if self.rights.known(&key.key) {
            return Err(Error::Held {
                fingerprint: key.key.fingerprint(),
            });
        }
        let dated = key.created <= day
            && key.created < key.expires
            && key.expires <= key.created.years_later(YEARS)
            && before.is_none_or(|before| before <= key.created);
        if !dated {
            return Err(Error::Days {
                created: key.created,
                expires: key.expires,
                day,
            });
        }
        Ok(())
    }

    /// The state moved past `accepted`, whose bytes are `bytes`.
    fn apply(&mut self, accepted: &Accepted, bytes: &[u8]) {
        let position = accepted.position;
        let digest = accepted.digest;
        let entry = &accepted.entry;
        let actor = match accepted.signers.first() {
            Some(Party::Administrator(id)) if position > 0 => Admitter::Administrator(*id),
            Some(Party::Recovery) => Admitter::Recovery(position),
            _ => Admitter::Itself,
        };
        match &entry.body {
            Body::Admission {
                key,
                person,
                appointed,
            } => self.rights.admit(Administrator {
                id: digest,
                key: key.clone(),
                person: *person,
                appointed: appointed.clone(),
                admitted: position,
                admitted_on: entry.day,
                admitted_by: actor,
                through: accepted
                    .signers
                    .contains(&Party::Recovery)
                    .then_some(position),
            }),
            Body::Renewal { administrator, key } => self.rights.renew(administrator, key.clone()),
            Body::Removal { administrator } => self.rights.remove(administrator, position),
            Body::Grant {
                administrator,
                appointed,
            } => self.rights.appoint(administrator, appointed.clone()),
            Body::RecoveryKey { key, created } => self.rights.vouch(RecoveryKey {
                key: key.clone(),
                created: *created,
                vouched: position,
                vouched_by: actor,
            }),
            Body::RecoveryAcknowledgement { entry, .. } => self.rights.acknowledge(entry, actor),
            Body::Version { parent, .. } => {
                self.versions.insert(
                    digest,
                    Version {
                        position,
                        author: accepted.signers.first().copied(),
                        parent: *parent,
                    },
                );
            }
            Body::Approval { version, plan } => {
                self.approvals.insert(
                    digest,
                    Approved {
                        approver: accepted.signers.first().copied(),
                        version: *version,
                        plan: *plan,
                    },
                );
            }
            Body::Publish { version, .. } => self.published = Some(*version),
            Body::Fields { .. } => {}
        }
        if accepted.signers.contains(&Party::Recovery) {
            self.rights.used(position, digest);
        }
        if matches!(
            entry.body,
            Body::RecoveryKey { .. } | Body::RecoveryAcknowledgement { .. }
        ) {
            for party in &accepted.signers {
                if let Party::Administrator(id) = party {
                    self.rights.signed_recovery(*id);
                }
            }
        }
        self.digests.insert(digest, position);
        self.last = Some(entry.day);
        self.grow(hash::leaf(bytes));
    }

    /// The tree grown by the leaf `leaf`: its peaks merged, its root
    /// recorded.
    fn grow(&mut self, leaf: Hash) {
        let mut peak = (1, leaf);
        while let Some(&(size, left)) = self.peaks.last().filter(|(size, _)| *size == peak.0) {
            self.peaks.pop();
            peak = (size * 2, hash::node(&left, &peak.1));
        }
        self.peaks.push(peak);
        let mut peaks = self.peaks.iter().rev().map(|(_, hash)| *hash);
        let first = peaks.next().unwrap_or(hash::EMPTY);
        let root = peaks.fold(first, |right, left| hash::node(&left, &right));
        self.roots.push(root);
    }
}

/// The vault's record of the key `key` of the administrator `id`, which
/// says on which days it signs and renews (decision 0060): one rule for
/// both, the vault's.
fn vault(id: &Digest, key: &Keyed) -> administrator::Administrator {
    administrator::Administrator {
        name: id.to_string(),
        key: key.key.clone(),
        created: key.created,
        expires: key.expires,
    }
}

/// The project at the end of `entries`, each judged at its position.
///
/// # Errors
///
/// [`Refused`] for the first entry that does not hold.
pub fn verify<'a>(entries: impl IntoIterator<Item = &'a [u8]>) -> Result<State, Refused> {
    let mut state = State::new();
    for bytes in entries {
        state.accept(bytes)?;
    }
    Ok(state)
}
