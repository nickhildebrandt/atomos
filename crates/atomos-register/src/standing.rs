// SPDX-License-Identifier: Apache-2.0

//! What the register says now, and the one rule of who may sign what
//! (decision 0379 item 3): the standing of every subject and the
//! administrator list, as the register's entries make them, and the
//! validator the writer and every acceptor run before an entry is logged.
//!
//! The validator reads the register and the act alone -- no clock, no
//! other state -- so that every acceptor that holds the same entries
//! judges an act alike. What counts over time, the velocity brake, is the
//! writer's alone ([`crate::brake`]).
//!
//! **Who signs** (0379 item 3, Q-480, D-20261224-1353, D-20261224-1452-2):
//!
//! | Act | On | Signed by |
//! | --- | --- | --- |
//! | admit, supersede | a device, a guest, a foreign device | one holder of `enrol` where it is placed, or `full` |
//! | admit, supersede | a plane instance, an authority, a service | `full` |
//! | lock | an endpoint | one holder of `lock` where it is placed, `full`, or its owner |
//! | lock | an infrastructure machine, an authority, a service | `full` |
//! | unlock | an endpoint | four eyes holding `lock` where it is placed |
//! | unlock | an infrastructure machine, an authority, a service | four eyes holding `full` |
//! | revoke | an endpoint, an authority, a service | `full` |
//! | revoke | an infrastructure machine, a plane instance | four eyes holding `full` |
//! | lift | anything revoked | four eyes holding `full` |
//! | wipe | a locked endpoint device or guest | `full`, or its owner |
//! | wipe | a locked infrastructure device or guest | four eyes holding `full` |
//! | lock | a key, by its digest | one holder of `lock` on the whole project, or `full` |
//! | unlock | a key, by its digest | one holder of `lock` on the whole project, or `full` (decision 0418) |
//! | suspend | an administrator's key, a plane instance | one `full` administrator |
//! | release | a suspended key or instance | four eyes holding `full` |
//! | grant | the first administrator | their own key, granted `full` |
//! | grant | a second person's key | the recovery key: four eyes begin there (Q-480) |
//! | grant, scope, removal | any other | four eyes holding `full`; a key's own removal, that key alone |
//! | renewal | an admitted key, to the same person with the same rights | that key alone (Q-389), unless it has expired past its grace ([`crate::kept`]); or four eyes holding `full` |
//! | renewal | anything beyond: another person, other rights, a key suspended or removed | four eyes holding `full` |
//! | recovery | the project's recovery key named, at the founding and in place of the one before | four eyes holding `full` -- the lone administrator, or the recovery key before -- counted as an administrator added (0097) |
//! | a kind this reader does not know | anything but an administrator's key or a plane instance | `full` |
//!
//! **Four eyes are two different people** (D-20261224-1353): two keys of
//! one person are one pair of eyes. A supersession gives an admitted
//! subject a new identity and keeps its name, its site, its role, its owner
//! and its class, so that the right it is signed with is held where the
//! replaced subject stands and gives no owner's key a machine; a lift gives a revoked subject its name back only where no other
//! subject holds it since. The recovery key gives four eyes alone
//! (decision 0097), and every act's consent. **A lone administrator** --
//! one person among the administrators -- gives four eyes alone (Q-480).
//! **A suspended key signs nothing**: an act it signed is refused while it
//! is suspended, and its holder still counts among the administrators, so
//! that suspending another never makes one a lone administrator. Every
//! signature an act carries holds, and is a signer's the register knows:
//! one that does not is refused, never passed over, as the log holds only
//! what each acceptor can judge alike.
//!
//! **A right this reader does not know** ([`crate::act::Unknown`]) is held
//! nowhere: every question above asks an administrator's rights as the
//! catalogue this reader knows grants them ([`Rights::known`]), so that a
//! key granted only such rights is an administrator -- a person among the
//! administrators, and a signer the register knows -- who holds nothing
//! here. A renewal's "the same rights" compares them as written.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_cryptography::identity::Public as Seeded;
use atomos_vault::administrator::rights::{Grants, Place, Right, Scope};
use atomos_vault::administrator::{Day, PublicKey, Schemed};

use crate::act::{Act, ActId, Admission, Body, Kind, Person, Proposed, Rights, Role, Signed};
use crate::identity::{Id, Subject};

/// Where a subject or an administrator's key stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Standing {
    /// Admitted, and unrestricted: an admission, an unlock, a lift, a
    /// release; an administrator's key granted.
    Admitted,
    /// Locked: reversible by an unlock.
    Locked,
    /// Locked, and a wipe of it ordered: an order the register logs, not a
    /// wipe done.
    WipeOrdered,
    /// Revoked: until lifted.
    Revoked,
    /// Suspended: an administrator's key or a plane instance, until
    /// released.
    Suspended,
    /// Admitted anew under another identity: nothing more is decided of it.
    Superseded,
    /// An administrator's key removed: nothing more is decided of it.
    Removed,
}

impl Standing {
    /// The word the command line and the documentation say it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Locked => "locked",
            Self::WipeOrdered => "to be wiped",
            Self::Revoked => "revoked",
            Self::Suspended => "suspended",
            Self::Superseded => "superseded",
            Self::Removed => "removed",
        }
    }
}

impl fmt::Display for Standing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A subject the register admitted, and where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// What it is.
    pub kind: Subject,
    /// Where it stands.
    pub standing: Standing,
    /// Its admission.
    pub admission: Admission,
}

/// A key the register has locked by its digest (the coordinator's L2 on
/// simpler-r30, 2026-12-30): an entry of the one list of locked keys while
/// it is locked, naming no one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keyed {
    /// The SHA-256 of the key's public encoding in its own form.
    pub digest: [u8; 32],
    /// Where it stands: locked, or admitted again once unlocked.
    pub standing: Standing,
    /// The act that put it where it stands.
    pub act: ActId,
}

/// An administrator's key on the register's list, and where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Administrator {
    /// Whose key it is.
    pub person: Person,
    /// The key.
    pub key: PublicKey,
    /// The public halves of the keys the person's seed makes, as their
    /// grant or renewal bound them (decision 0452): what a signature by
    /// their composite key, a key wrapped to their HPKE key and their SSH
    /// login are judged by.
    pub seeded: Seeded,
    /// What it was granted, as written: the rights this reader knows hold,
    /// and those it does not are held nowhere ([`Rights::known`]).
    pub rights: Rights,
    /// The day it expires on.
    pub expires: Day,
    /// Where it stands: admitted, suspended or removed.
    pub standing: Standing,
}

impl Administrator {
    /// Whether it holds `right` on the whole project: that right granted
    /// there, or `full`.
    #[must_use]
    pub fn holds(&self, right: Right) -> bool {
        holds(self.rights.known(), right, None)
    }
}

/// The signer of a record the register does not keep, as the register
/// knows its key ([`Register::signatory`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signatory<'a> {
    /// An administrator's key on the list, admitted.
    Administrator(&'a Administrator),
    /// The project's recovery key.
    Recovery,
}

/// Who made an act: the key of its first signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actor {
    /// An administrator, by person.
    Person(Person),
    /// The project's recovery key.
    Recovery,
    /// A device's owner, by key.
    Owner(PublicKey),
    /// The first administrator, granting their own key.
    Founder(PublicKey),
}

/// Who signed an act that holds, as the brake asks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signers {
    /// Who made it.
    pub actor: Actor,
    /// Whether the actor holds `full`: the recovery key and the first
    /// administrator do.
    pub full: bool,
    /// The other persons among its signers competent for it: a second
    /// administrator's co-signature.
    pub cosigners: Vec<Person>,
    /// Every person among its signers competent for it, the actor among
    /// them where the actor is: the eyes four eyes rest on.
    pub holders: Vec<Person>,
    /// Whether its four eyes rest on two people: what two people one of
    /// whom granted the other a key lately do not give ([`crate::brake`]).
    /// Not where the recovery key or the lone administrator gave them.
    pub four: bool,
    /// Whether the key it removes or renews signed it alone, as its own:
    /// what an expired key does not do for its renewal ([`crate::kept`]).
    pub own: bool,
}

/// What an act needs of its signers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    /// One holder of the right where the subject is placed, or `full`, or
    /// the recovery key -- or the subject's owner, where that is allowed.
    One { right: Right, owner: bool },
    /// Four eyes holding the right: two different people, the lone
    /// administrator, or the recovery key.
    Four { right: Right },
    /// The recovery key: from one person to two (Q-480).
    Recovery,
    /// The key it removes or renews, alone; or four eyes holding `full`.
    Own,
}

impl Need {
    /// What it is, in a sentence of who signs.
    fn said(self, place: Option<&str>) -> String {
        let at = place.map_or_else(String::new, |name| format!(" on {name}"));
        match self {
            Self::One { right, owner } => format!(
                "one holder of `{right}`{at}, `full` or the recovery key{}",
                if owner { ", or its owner" } else { "" }
            ),
            Self::Four { right } => format!(
                "four eyes: two different people holding `{right}`{at}, the lone \
                 administrator, or the recovery key"
            ),
            Self::Recovery => {
                "the recovery key, as going from one administrator to two needs it (Q-480)"
                    .to_owned()
            }
            Self::Own => "the key it removes or renews, or four eyes holding `full`".to_owned(),
        }
    }
}

/// Why the register refuses an act.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Of another project.
    #[error("the act is of the project {found}, and this register is {expected}'s")]
    Project {
        /// The act's project.
        found: String,
        /// The register's.
        expected: String,
    },
    /// Its id is logged already.
    #[error("an act with the id {id} is logged already: an act counts once")]
    Repeated {
        /// The id.
        id: ActId,
    },
    /// A signature that does not hold.
    #[error(
        "the signature of {fingerprint} does not hold over the act in its namespace {namespace}"
    )]
    Forged {
        /// Its signer's fingerprint.
        fingerprint: String,
        /// The act's namespace.
        namespace: String,
    },
    /// A signature of a scheme an act is not signed with.
    #[error(
        "the act carries a {scheme} signature, and an act is signed by an administrator's \
         Ed25519 key"
    )]
    Scheme {
        /// The scheme it carries.
        scheme: &'static str,
    },
    /// The same key signed twice.
    #[error("{fingerprint} signed the act twice")]
    Twice {
        /// Its fingerprint.
        fingerprint: String,
    },
    /// A signer the register knows nothing of.
    #[error(
        "{fingerprint} is no administrator's key on the register, nor the recovery key, nor the \
         subject's owner's"
    )]
    Stranger {
        /// Its fingerprint.
        fingerprint: String,
    },
    /// A signer whose key is suspended.
    #[error("{fingerprint} is suspended, and a suspended key signs nothing until it is released")]
    Suspended {
        /// Its fingerprint.
        fingerprint: String,
    },
    /// A signer whose key is locked by its digest.
    #[error(
        "{fingerprint} is locked, and a locked key signs nothing until another administrator \
         unlocks it: a lock acts at once (D-20261230-0015-4)"
    )]
    KeyLocked {
        /// Its fingerprint.
        fingerprint: String,
    },
    /// An act its subject does not take.
    #[error("{} takes no {kind}", subject.said())]
    Inapplicable {
        /// The act's kind.
        kind: String,
        /// The subject's kind.
        subject: Subject,
    },
    /// An act its subject's standing does not take.
    #[error("{about} is {standing}, and {kind} does not apply to it there")]
    Standing {
        /// The act's kind.
        kind: String,
        /// The subject.
        about: Id,
        /// Where it stands: none where the register never admitted it.
        standing: Said,
    },
    /// An admission whose id is not its identity's.
    #[error("the act names {about}, and its identity's id is {computed}")]
    Identity {
        /// The id it names.
        about: Id,
        /// The id its identity has.
        computed: Id,
    },
    /// A supersession of a subject of another kind.
    #[error("{supersedes} is {}, and {} supersedes only its own kind", found.said(), subject.said())]
    Kind {
        /// The subject it would replace.
        supersedes: Id,
        /// Its kind.
        found: Subject,
        /// The new subject's kind.
        subject: Subject,
    },
    /// A supersession that names, places or serves its machine otherwise
    /// than the admission it replaces.
    #[error(
        "{supersedes} is replaced with its name, its site, its role, its owner and its class: a \
         supersession gives a subject a new identity and nothing else"
    )]
    Moved {
        /// The subject it would replace.
        supersedes: Id,
    },
    /// An admission of a name another subject holds.
    #[error(
        "the name {name} is held by {holder}, which is {standing}: a name is freed by a logged \
         revoke alone"
    )]
    Named {
        /// The name.
        name: String,
        /// The subject that holds it.
        holder: Id,
        /// Where it stands.
        standing: Standing,
    },
    /// The first administrator granted less than `full`.
    #[error("the first administrator is granted `full`, the owner's, and nothing less")]
    Founder,
    /// A key granted or named as the recovery key that the register names
    /// already, as an administrator's or as the recovery key: one key is
    /// never two pairs of eyes.
    #[error(
        "{about} is a key the register names already, as an administrator's or as the recovery \
         key, and one key is never two pairs of eyes"
    )]
    Held {
        /// The key's id.
        about: Id,
    },
    /// A lock by its digest of the key of the last administrator who holds
    /// `full`, admitted and with a key no lock holds.
    #[error(
        "{about} is the digest of the key of the last administrator who holds `full` and stands: \
         a lock never takes the last administrator holding `full` (D-20261230-0015-8)"
    )]
    LastFull {
        /// The key's id.
        about: Id,
    },
    /// Not signed by whom it must be.
    #[error("{kind} of {} is signed by {needs}", subject.said())]
    Unsigned {
        /// The act's kind.
        kind: String,
        /// The subject's kind.
        subject: Subject,
        /// Who signs it.
        needs: String,
    },
}

/// Where a subject stands, as a refusal says it: none where the register
/// never admitted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Said(pub Option<Standing>);

impl fmt::Display for Said {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(standing) => write!(formatter, "{standing}"),
            None => formatter.write_str("not on the register"),
        }
    }
}

/// The seal: a trait no code outside this crate can name, so none can
/// implement [`Attested`].
mod sealed {
    /// Implemented by [`super::Signed`] and [`super::Proposed`], and by
    /// nothing else.
    pub trait Sealed {}
}

impl sealed::Sealed for Signed {}
impl sealed::Sealed for Proposed {}

/// An act as the register judges it: the act, and the keys that sign it.
/// A [`Signed`] act's are its signatures', each held over the act in its
/// namespace; a [`Proposed`] act's are the keys it names, as though each
/// had signed -- one rule of who signs for both, so that a rehearsal is
/// judged as its act would be. Sealed: these two are all there is. Only a
/// [`Signed`] act is ever logged ([`crate::kept`]); a [`Proposed`] one
/// changes no register but the one it is applied to.
pub trait Attested: sealed::Sealed {
    /// The act.
    fn act(&self) -> &Act;

    /// The keys that sign it, in the order they do, each where its
    /// signature holds: a [`Signed`] act's signature that does not hold
    /// over the act in its namespace is [`Refusal::Forged`] in its place.
    fn signers(&self) -> Vec<Result<&PublicKey, Refusal>>;
}

impl Attested for Signed {
    fn act(&self) -> &Act {
        Signed::act(self)
    }

    fn signers(&self) -> Vec<Result<&PublicKey, Refusal>> {
        // Each signature held over the act's statement in its namespace,
        // the form's one check, signature by signature.
        let statement = self.statement().statement();
        let namespace = statement.namespace();
        let bytes = statement.bytes();
        self.signatures()
            .iter()
            .map(|schemed| {
                let Schemed::Ed25519(signature) = schemed else {
                    return Err(Refusal::Scheme {
                        scheme: schemed.scheme(),
                    });
                };
                let key = signature.signer();
                signature
                    .verify(namespace.word(), &bytes)
                    .map(|()| key)
                    .map_err(|_| Refusal::Forged {
                        fingerprint: key.fingerprint(),
                        namespace: namespace.to_string(),
                    })
            })
            .collect()
    }
}

impl Attested for Proposed {
    fn act(&self) -> &Act {
        &self.act
    }

    fn signers(&self) -> Vec<Result<&PublicKey, Refusal>> {
        self.signers.iter().map(Ok).collect()
    }
}

/// The signatures of an act, sorted by whose they are.
struct Eyes<'a> {
    /// The administrators who signed, by their entry on the list.
    administrators: Vec<&'a Administrator>,
    /// Whether the recovery key signed.
    recovery: bool,
    /// Whether the subject's owner signed.
    owner: bool,
    /// Whether the key a founding grant grants signed it.
    founder: bool,
    /// Who made it.
    actor: Option<Actor>,
}

/// Where an act of `kind` leaves its subject, where it moves its standing.
fn standing_after(kind: &Kind) -> Option<Standing> {
    match kind {
        Kind::Admit | Kind::Unlock | Kind::Lift | Kind::Release => Some(Standing::Admitted),
        Kind::Lock => Some(Standing::Locked),
        Kind::Wipe => Some(Standing::WipeOrdered),
        Kind::Revoke => Some(Standing::Revoked),
        Kind::Suspend => Some(Standing::Suspended),
        Kind::Removal => Some(Standing::Removed),
        Kind::Supersede
        | Kind::Grant
        | Kind::Renewal
        | Kind::Recovery
        | Kind::Scope
        | Kind::Unknown(_) => None,
    }
}

/// The register as its entries make it: every subject's standing, the
/// administrator list and every act's id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Register {
    project: String,
    recovery: Option<PublicKey>,
    subjects: BTreeMap<Id, Held>,
    administrators: BTreeMap<Id, Administrator>,
    keys: BTreeMap<Id, Keyed>,
    acts: BTreeSet<ActId>,
}

impl Register {
    /// The empty register of `project`: no administrator, and no recovery
    /// key until an act of its own names one, so that its history replays
    /// from its log alone.
    #[must_use]
    pub fn new(project: &str) -> Self {
        Self {
            project: project.to_owned(),
            recovery: None,
            subjects: BTreeMap::new(),
            administrators: BTreeMap::new(),
            keys: BTreeMap::new(),
            acts: BTreeSet::new(),
        }
    }

    /// The project it is of.
    #[must_use]
    pub fn project(&self) -> &str {
        &self.project
    }

    /// The recovery key it names now (Q-384), where it names one.
    #[must_use]
    pub fn recovery(&self) -> Option<&PublicKey> {
        self.recovery.as_ref()
    }

    /// The subject `about`, where the register admitted it.
    #[must_use]
    pub fn subject(&self, about: &Id) -> Option<&Held> {
        self.subjects.get(about)
    }

    /// Every subject, by id.
    pub fn subjects(&self) -> impl Iterator<Item = (&Id, &Held)> {
        self.subjects.iter()
    }

    /// The subject named `name`, of a kind of `kinds`: the one that holds
    /// the name -- neither revoked nor superseded -- where one does, else
    /// one revoked under it, which a lift may bring back. What the command
    /// line acts on by a machine's name.
    #[must_use]
    pub fn named(&self, name: &str, kinds: &[Subject]) -> Option<(&Id, &Held)> {
        let mut named = self.subjects.iter().filter(|(_, held)| {
            kinds.contains(&held.kind)
                && held.standing != Standing::Superseded
                && held.admission.name.as_deref() == Some(name)
        });
        let first = named.next()?;
        Some(
            std::iter::once(first)
                .chain(named)
                .find(|(_, held)| held.standing != Standing::Revoked)
                .unwrap_or(first),
        )
    }

    /// Every key the register has locked by its digest, by its id.
    pub fn keys(&self) -> impl Iterator<Item = (&Id, &Keyed)> {
        self.keys.iter()
    }

    /// The administrator list, by each key's id.
    pub fn administrators(&self) -> impl Iterator<Item = (&Id, &Administrator)> {
        self.administrators.iter()
    }

    /// The administrator whose key is `key`, where the list has it.
    #[must_use]
    pub fn administrator(&self, key: &PublicKey) -> Option<&Administrator> {
        self.administrators.get(&self.key_id(key))
    }

    /// Whether the act `id` is logged.
    #[must_use]
    pub fn holds(&self, id: &ActId) -> bool {
        self.acts.contains(id)
    }

    /// How many people the administrators are: every person with a key not
    /// removed, a suspended one too (0379 item 3).
    #[must_use]
    pub fn persons(&self) -> usize {
        self.administrators
            .values()
            .filter(|administrator| administrator.standing != Standing::Removed)
            .map(|administrator| administrator.person)
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// The id the register knows the administrator's key `key` by.
    #[must_use]
    pub fn key_id(&self, key: &PublicKey) -> Id {
        Id::of(&self.project, Subject::Administrator, &key.blob())
    }

    /// `attested` judged: whether the register logs it as it stands, and who
    /// signed it -- or, for a [`Proposed`] act, whether it would, signed by
    /// the keys it names, and who would have signed it.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: another project's act, an id logged before, a signature
    /// that does not hold or is no known signer's, a subject or a standing
    /// the act does not apply to, an admission whose id is not its
    /// identity's, or signers the act does not take.
    pub fn judge(&self, attested: &impl Attested) -> Result<Signers, Refusal> {
        let act = attested.act();
        if act.project != self.project {
            return Err(Refusal::Project {
                found: act.project.clone(),
                expected: self.project.clone(),
            });
        }
        if self.acts.contains(&act.id) {
            return Err(Refusal::Repeated { id: act.id });
        }
        let (need, place) = self.rule(act)?;
        let eyes = self.eyes(act, attested.signers())?;
        // The key it removes, or the key a renewal replaces.
        let owned = match &act.body {
            Body::Renewal { replaces, .. } => replaces,
            _ => &act.about,
        };
        let own = need == Need::Own
            && !eyes.recovery
            && eyes.administrators.len() == 1
            && self
                .administrators
                .get(owned)
                .is_some_and(|own| own.key == eyes.administrators[0].key);
        let place_name = place.map(|place| place.machine);
        let met = match need {
            Need::One { right, owner } => {
                eyes.recovery
                    || eyes.founder
                    || (owner && eyes.owner)
                    || eyes
                        .administrators
                        .iter()
                        .any(|administrator| holds(administrator.rights.known(), right, place))
            }
            Need::Four { right } => self.four(&eyes, right, place),
            Need::Recovery => eyes.recovery,
            Need::Own => own || self.four(&eyes, Right::Full, None),
        };
        if !met {
            return Err(Refusal::Unsigned {
                kind: act.kind.word().to_owned(),
                subject: act.subject,
                needs: need.said(place_name),
            });
        }
        let right = match need {
            Need::One { right, .. } | Need::Four { right } => right,
            Need::Recovery | Need::Own => Right::Full,
        };
        let actor = eyes.actor.clone().unwrap_or(Actor::Recovery);
        let full = match &actor {
            Actor::Person(person) => eyes.administrators.iter().any(|administrator| {
                administrator.person == *person && administrator.rights.known().is_full()
            }),
            Actor::Recovery | Actor::Founder(_) => true,
            Actor::Owner(_) => false,
        };
        let mut holders: Vec<Person> = Vec::new();
        for administrator in &eyes.administrators {
            if holds(administrator.rights.known(), right, place)
                && !holders.contains(&administrator.person)
            {
                holders.push(administrator.person);
            }
        }
        let cosigners: Vec<Person> = holders
            .iter()
            .copied()
            .filter(|person| actor != Actor::Person(*person))
            .collect();
        let four = !eyes.recovery
            && self.persons() > 1
            && match need {
                Need::Four { .. } => true,
                Need::Own => !own,
                Need::One { .. } | Need::Recovery => false,
            };
        Ok(Signers {
            actor,
            full,
            cosigners,
            holders,
            four,
            own,
        })
    }

    /// `attested` judged and, where it holds, applied: the register as it
    /// stands once the act is logged -- or, for a [`Proposed`] act, as it
    /// would.
    ///
    /// # Errors
    ///
    /// As [`Register::judge`]; nothing changes then.
    pub fn apply(&mut self, attested: &impl Attested) -> Result<Signers, Refusal> {
        let signers = self.judge(attested)?;
        self.enact(attested);
        Ok(signers)
    }

    /// `attested`, an act the register judged and logged, applied: what a
    /// reader replaying a register it read whole does again, without
    /// judging it a second time ([`crate::kept::Replay`]).
    pub(crate) fn enact(&mut self, attested: &impl Attested) {
        let act = attested.act();
        self.acts.insert(act.id);
        match (&act.body, standing_after(&act.kind)) {
            (Body::Admission(admission), _) => {
                self.subjects.insert(
                    act.about,
                    Held {
                        kind: act.subject,
                        standing: Standing::Admitted,
                        admission: admission.clone(),
                    },
                );
            }
            (
                Body::Supersession {
                    supersedes,
                    admission,
                },
                _,
            ) => {
                self.subjects
                    .entry(*supersedes)
                    .and_modify(|old| old.standing = Standing::Superseded);
                self.subjects.insert(
                    act.about,
                    Held {
                        kind: act.subject,
                        standing: Standing::Admitted,
                        admission: admission.clone(),
                    },
                );
            }
            (Body::Grant { .. } | Body::Renewal { .. }, _) => self.admit_granted(act),
            (Body::Scope(rights), _) => {
                self.administrators
                    .entry(act.about)
                    .and_modify(|administrator| administrator.rights = rights.clone());
            }
            (Body::Bare, Some(standing)) if act.subject == Subject::Administrator => {
                self.administrators
                    .entry(act.about)
                    .and_modify(|administrator| administrator.standing = standing);
            }
            (Body::Bare, Some(standing)) => {
                self.subjects
                    .entry(act.about)
                    .and_modify(|held| held.standing = standing);
            }
            (Body::Recovery(key), _) => self.recovery = Some(key.clone()),
            (Body::Digest(digest), Some(standing)) => {
                self.keys.insert(
                    act.about,
                    Keyed {
                        digest: *digest,
                        standing,
                        act: act.id,
                    },
                );
            }
            (Body::Bare | Body::Fields(_) | Body::Digest(_), _) => {}
        }
    }

    /// Who `key` is -- the signer of a record the register does not keep,
    /// its signature checked by the record's own reader: the actor of a
    /// project ledger's entry (decision 0349 as 0379 amends it) -- as the
    /// register knows it now. The register is atomos's one reader of who
    /// may sign: a record outside it asks it, and keeps no list of its own.
    ///
    /// # Errors
    ///
    /// [`Refusal::Suspended`] for a suspended key, which signs nothing;
    /// [`Refusal::Stranger`] for a key that is neither an administrator's
    /// on the list nor the recovery key -- a key removed among them.
    pub fn signatory(&self, key: &PublicKey) -> Result<Signatory<'_>, Refusal> {
        if self.recovery.as_ref() == Some(key) {
            return Ok(Signatory::Recovery);
        }
        match self.listed(key)? {
            Some(administrator) => Ok(Signatory::Administrator(administrator)),
            None => Err(Refusal::Stranger {
                fingerprint: key.fingerprint(),
            }),
        }
    }

    /// The administrator whose key `key` is, where the list holds it and
    /// has not removed it.
    ///
    /// # Errors
    ///
    /// [`Refusal::Suspended`] where it is suspended: a suspended key signs
    /// nothing until it is released.
    fn listed(&self, key: &PublicKey) -> Result<Option<&Administrator>, Refusal> {
        let Some(administrator) = self
            .administrators
            .get(&self.key_id(key))
            .filter(|administrator| administrator.standing != Standing::Removed)
        else {
            return Ok(None);
        };
        if administrator.standing == Standing::Suspended {
            return Err(Refusal::Suspended {
                fingerprint: key.fingerprint(),
            });
        }
        // A key locked by its digest signs nothing, its own unlock neither:
        // the lock acts at once, in the register as in the table
        // (D-20261230-0015-4).
        let digest = atomos_cryptography::digest::standard(
            atomos_cryptography::digest::Standard::OpenSshFingerprint,
            &key.blob(),
        );
        if self
            .keys
            .get(&Id::of(&self.project, Subject::Key, &digest))
            .is_some_and(|keyed| keyed.standing == Standing::Locked)
        {
            return Err(Refusal::KeyLocked {
                fingerprint: key.fingerprint(),
            });
        }
        Ok(Some(administrator))
    }

    /// The administrator `act`, a grant or a renewal, admits -- in place of
    /// the key a renewal replaces, which it removes.
    fn admit_granted(&mut self, act: &Act) {
        let (Body::Grant {
            person,
            key,
            seeded,
            expires,
            rights,
        }
        | Body::Renewal {
            person,
            key,
            seeded,
            expires,
            rights,
            ..
        }) = &act.body
        else {
            return;
        };
        if let Body::Renewal { replaces, .. } = &act.body {
            self.administrators
                .entry(*replaces)
                .and_modify(|old| old.standing = Standing::Removed);
        }
        self.administrators.insert(
            act.about,
            Administrator {
                person: *person,
                key: key.clone(),
                seeded: seeded.clone(),
                rights: rights.clone(),
                expires: *expires,
                standing: Standing::Admitted,
            },
        );
    }

    /// Whether `eyes` are four eyes holding `right` on `place`: two
    /// different people, the lone administrator, or the recovery key.
    fn four(&self, eyes: &Eyes<'_>, right: Right, place: Option<Place<'_>>) -> bool {
        let persons: BTreeSet<Person> = eyes
            .administrators
            .iter()
            .filter(|administrator| holds(administrator.rights.known(), right, place))
            .map(|administrator| administrator.person)
            .collect();
        eyes.recovery || persons.len() >= 2 || (persons.len() == 1 && self.persons() <= 1)
    }

    /// Who `keys`, the keys an act's signatures are of, are to the register
    /// judging `act`, in their order: the first that is refused -- its
    /// signature forged, a key twice, suspended or unknown -- refuses it.
    fn eyes<'a>(
        &'a self,
        act: &Act,
        keys: Vec<Result<&PublicKey, Refusal>>,
    ) -> Result<Eyes<'a>, Refusal> {
        let owner = match &act.body {
            Body::Bare => self
                .subjects
                .get(&act.about)
                .and_then(|held| held.admission.owner.as_ref()),
            _ => None,
        };
        let founding = match &act.body {
            Body::Grant { key, .. } if self.administrators.is_empty() => Some(key),
            _ => None,
        };
        let mut eyes = Eyes {
            administrators: Vec::new(),
            recovery: false,
            owner: false,
            founder: false,
            actor: None,
        };
        let mut seen: Vec<&PublicKey> = Vec::new();
        for key in keys {
            let key = key?;
            let fingerprint = key.fingerprint();
            if seen.contains(&key) {
                return Err(Refusal::Twice { fingerprint });
            }
            seen.push(key);
            // An owner who is also an administrator is both eyes.
            let owns = owner == Some(key);
            eyes.owner |= owns;
            let actor = if self.recovery.as_ref() == Some(key) {
                eyes.recovery = true;
                Actor::Recovery
            } else if let Some(administrator) = self.listed(key)? {
                eyes.administrators.push(administrator);
                Actor::Person(administrator.person)
            } else if owns {
                Actor::Owner(key.clone())
            } else if founding == Some(key) {
                eyes.founder = true;
                Actor::Founder(key.clone())
            } else {
                return Err(Refusal::Stranger { fingerprint });
            };
            eyes.actor.get_or_insert(actor);
        }
        Ok(eyes)
    }

    /// What `act` needs of its signers and where its subject is placed,
    /// once its subject and its standing take it.
    fn rule<'a>(&'a self, act: &'a Act) -> Result<(Need, Option<Place<'a>>), Refusal> {
        let kind = act.kind.word();
        let inapplicable = || Refusal::Inapplicable {
            kind: kind.to_owned(),
            subject: act.subject,
        };
        let standing = |wanted: &[Standing], found: Option<Standing>| {
            if found.is_some_and(|found| wanted.contains(&found)) {
                Ok(())
            } else {
                Err(Refusal::Standing {
                    kind: kind.to_owned(),
                    about: act.about,
                    standing: Said(found),
                })
            }
        };
        if act.subject == Subject::Administrator {
            return self.administrators_rule(act, inapplicable, standing);
        }
        if act.subject == Subject::Key {
            return self.key_rule(act, inapplicable, standing);
        }
        if matches!(act.kind, Kind::Admit | Kind::Supersede) {
            return self.admission_rule(act).ok_or_else(inapplicable)?;
        }
        let held = self
            .subjects
            .get(&act.about)
            .filter(|held| held.kind == act.subject);
        let found = held.map(|held| held.standing);
        let infrastructure = act.subject == Subject::Plane
            || (act.subject.is_machine()
                && held.is_some_and(|held| held.admission.role == Role::Infrastructure));
        let (wanted, need) =
            table(&act.kind, act.subject, infrastructure).ok_or_else(inapplicable)?;
        if let Some(wanted) = wanted {
            standing(wanted, found)?;
        }
        // A lift gives the subject its name back, which a revoke freed:
        // held by another since, it is not the lifted subject's again.
        if let (Kind::Lift, Some(held)) = (&act.kind, held) {
            self.free(&held.admission, Some(&act.about))?;
        }
        let place = held.and_then(|held| placed(&held.admission));
        Ok((need, place))
    }

    /// The rule of an admission, `act` of a kind that admits: none where
    /// its body is no admission.
    fn admission_rule<'a>(
        &self,
        act: &'a Act,
    ) -> Option<Result<(Need, Option<Place<'a>>), Refusal>> {
        let kind = act.kind.word();
        let found = self.subjects.get(&act.about).map(|held| held.standing);
        let machine = act.subject.is_machine();
        let full = Need::One {
            right: Right::Full,
            owner: false,
        };
        let need = if machine {
            Need::One {
                right: Right::Enrol,
                owner: false,
            }
        } else {
            full
        };
        let judged = || -> Result<&'a Admission, Refusal> {
            match (&act.kind, &act.body) {
                (Kind::Admit, Body::Admission(admission)) => {
                    self.admissible(act, admission)?;
                    if found.is_some() {
                        return Err(Refusal::Standing {
                            kind: kind.to_owned(),
                            about: act.about,
                            standing: Said(found),
                        });
                    }
                    self.free(admission, None)?;
                    Ok(admission)
                }
                (
                    Kind::Supersede,
                    Body::Supersession {
                        supersedes,
                        admission,
                    },
                ) => {
                    self.admissible(act, admission)?;
                    let old = self.subjects.get(supersedes);
                    if let Some(old) = old.filter(|old| old.kind != act.subject) {
                        return Err(Refusal::Kind {
                            supersedes: *supersedes,
                            found: old.kind,
                            subject: act.subject,
                        });
                    }
                    if self.subjects.contains_key(&act.about) {
                        return Err(Refusal::Standing {
                            kind: kind.to_owned(),
                            about: act.about,
                            standing: Said(found),
                        });
                    }
                    let Some(old) = old.filter(|old| old.standing == Standing::Admitted) else {
                        return Err(Refusal::Standing {
                            kind: kind.to_owned(),
                            about: *supersedes,
                            standing: Said(old.map(|old| old.standing)),
                        });
                    };
                    // Everything but the identity stays: the place the
                    // signer's right is held to is the one the replaced
                    // machine stands at, so a right scoped to one site
                    // supersedes no machine of another; and the owner, whose
                    // key locks and wipes the machine, and its class are
                    // never given by a key that holds `enrol` alone.
                    if beyond_identity(&old.admission) != beyond_identity(admission) {
                        return Err(Refusal::Moved {
                            supersedes: *supersedes,
                        });
                    }
                    self.free(admission, Some(supersedes))?;
                    Ok(admission)
                }
                _ => Err(Refusal::Inapplicable {
                    kind: kind.to_owned(),
                    subject: act.subject,
                }),
            }
        };
        if !matches!(act.body, Body::Admission(_) | Body::Supersession { .. }) {
            return None;
        }
        Some(judged().map(|admission| (need, placed(admission))))
    }

    /// The rule of an act on a key by its digest: its lock, by one holder
    /// of `lock` on the whole project, and its unlock, by one holder of it
    /// (decision 0418) -- each naming the key's digest, whose id the act's
    /// subject is.
    fn key_rule<'a>(
        &self,
        act: &Act,
        inapplicable: impl FnOnce() -> Refusal,
        standing: impl Fn(&[Standing], Option<Standing>) -> Result<(), Refusal>,
    ) -> Result<(Need, Option<Place<'a>>), Refusal> {
        let Body::Digest(digest) = &act.body else {
            return Err(inapplicable());
        };
        let computed = Id::of(&self.project, Subject::Key, digest);
        if computed != act.about {
            return Err(Refusal::Identity {
                about: act.about,
                computed,
            });
        }
        let found = self.keys.get(&act.about).map(|keyed| keyed.standing);
        let need = match act.kind {
            Kind::Lock => {
                if self.takes_the_last_full(digest) {
                    return Err(Refusal::LastFull { about: act.about });
                }
                if found.is_some() {
                    standing(&[Standing::Admitted], found)?;
                }
                Need::One {
                    right: Right::Lock,
                    owner: false,
                }
            }
            // One holder's, as every act is (decision 0418): no second
            // administrator's signature is asked.
            Kind::Unlock => {
                standing(&[Standing::Locked], found)?;
                Need::One {
                    right: Right::Lock,
                    owner: false,
                }
            }
            _ => return Err(inapplicable()),
        };
        Ok((need, None))
    }

    /// Whether a lock of the key whose digest is `digest` -- the SHA-256 of
    /// its OpenSSH fingerprint's blob, as the table of standing locks an
    /// administrator's key by -- takes the last administrator who holds
    /// `full`, admitted and with a key no lock holds: every such
    /// administrator's key is that one.
    fn takes_the_last_full(&self, digest: &[u8; 32]) -> bool {
        let locked: BTreeSet<[u8; 32]> = self
            .keys
            .values()
            .filter(|keyed| keyed.standing == Standing::Locked)
            .map(|keyed| keyed.digest)
            .collect();
        let mut standing = self
            .administrators
            .values()
            .filter(|administrator| {
                administrator.standing == Standing::Admitted && administrator.holds(Right::Full)
            })
            .map(|administrator| {
                atomos_cryptography::digest::standard(
                    atomos_cryptography::digest::Standard::OpenSshFingerprint,
                    &administrator.key.blob(),
                )
            })
            .filter(|fingerprinted| !locked.contains(fingerprinted))
            .peekable();
        standing.peek().is_some() && standing.all(|fingerprinted| fingerprinted == *digest)
    }

    /// The rule of an act on an administrator's key: the list's grants,
    /// scopes and removals, a suspension and its release.
    fn administrators_rule<'a>(
        &self,
        act: &Act,
        inapplicable: impl FnOnce() -> Refusal,
        standing: impl Fn(&[Standing], Option<Standing>) -> Result<(), Refusal>,
    ) -> Result<(Need, Option<Place<'a>>), Refusal> {
        let found = self
            .administrators
            .get(&act.about)
            .map(|administrator| administrator.standing);
        let four = Need::Four { right: Right::Full };
        // A key granted, renewed to or named the recovery key: its own id,
        // and no key the register names already.
        let fresh = |key: &PublicKey| -> Result<(), Refusal> {
            let computed = self.key_id(key);
            if computed != act.about {
                return Err(Refusal::Identity {
                    about: act.about,
                    computed,
                });
            }
            if found.is_some() {
                standing(&[], found)?;
            }
            if self.recovery.as_ref() == Some(key) {
                return Err(Refusal::Held { about: act.about });
            }
            Ok(())
        };
        let need = match (&act.kind, &act.body) {
            (
                Kind::Grant,
                Body::Grant {
                    person,
                    key,
                    rights,
                    ..
                },
            ) => {
                fresh(key)?;
                self.granted(person, rights)?
            }
            // A renewal (Q-389): the same person's key with the same rights,
            // in place of a key admitted, is that key's own to sign, as its
            // removal is; anything beyond -- another person, a right more or
            // less, a key suspended or removed -- is four eyes'.
            (
                Kind::Renewal,
                Body::Renewal {
                    replaces,
                    person,
                    key,
                    rights,
                    ..
                },
            ) => {
                fresh(key)?;
                self.renewed(&act.kind, replaces, person, rights)?
            }
            // The recovery key named, at the founding and in place of the
            // one before: as an administrator added (0097).
            (Kind::Recovery, Body::Recovery(key)) => {
                fresh(key)?;
                four
            }
            (Kind::Scope, _) => {
                standing(&[Standing::Admitted, Standing::Suspended], found)?;
                four
            }
            (Kind::Removal, _) => {
                standing(&[Standing::Admitted, Standing::Suspended], found)?;
                Need::Own
            }
            (Kind::Suspend, _) => {
                standing(&[Standing::Admitted], found)?;
                Need::One {
                    right: Right::Full,
                    owner: false,
                }
            }
            (Kind::Release, _) => {
                standing(&[Standing::Suspended], found)?;
                four
            }
            _ => return Err(inapplicable()),
        };
        Ok((need, None))
    }

    /// Who grants `person` a key with `rights`: the first administrator's
    /// own key, `full`; the one administrator's own second key, or the
    /// recovery key (0097); four eyes for any other.
    fn granted(&self, person: &Person, rights: &Rights) -> Result<Need, Refusal> {
        if self.administrators.is_empty() {
            if !rights.known().is_full() {
                return Err(Refusal::Founder);
            }
            // The key it grants is an eye of `full` for it alone
            // ([`Register::eyes`]), as is the recovery key.
            return Ok(Need::One {
                right: Right::Full,
                owner: false,
            });
        }
        let own = self.administrators.values().any(|administrator| {
            administrator.person == *person && administrator.standing != Standing::Removed
        });
        Ok(if self.persons() == 1 && !own {
            Need::Recovery
        } else {
            Need::Four { right: Right::Full }
        })
    }

    /// Who renews the key `replaces` to `person` with `rights` (Q-389):
    /// that key alone if it is admitted and the person and the rights are
    /// its own, four eyes for anything beyond. The rights are compared as
    /// written, a right this reader does not know by its words, so that a
    /// reader that knows it judges the renewal alike.
    fn renewed(
        &self,
        kind: &Kind,
        replaces: &Id,
        person: &Person,
        rights: &Rights,
    ) -> Result<Need, Refusal> {
        let old = self
            .administrators
            .get(replaces)
            .ok_or_else(|| Refusal::Standing {
                kind: kind.word().to_owned(),
                about: *replaces,
                standing: Said(None),
            })?;
        Ok(
            if old.person == *person && old.rights == *rights && old.standing == Standing::Admitted
            {
                Need::Own
            } else {
                Need::Four { right: Right::Full }
            },
        )
    }

    /// Whether `admission` is one `act` may make: the id it names its
    /// identity's.
    fn admissible(&self, act: &Act, admission: &Admission) -> Result<(), Refusal> {
        let computed = Id::of(&self.project, act.subject, &admission.identity);
        if computed != act.about {
            return Err(Refusal::Identity {
                about: act.about,
                computed,
            });
        }
        Ok(())
    }

    /// Whether the name `admission` gives is held by no subject but
    /// `replaces`, where it replaces one: a name is freed by a logged
    /// revoke alone.
    fn free(&self, admission: &Admission, replaces: Option<&Id>) -> Result<(), Refusal> {
        if let Some(name) = &admission.name
            && let Some((holder, held)) = self.subjects.iter().find(|(id, held)| {
                Some(*id) != replaces
                    && held.admission.name.as_ref() == Some(name)
                    && !matches!(held.standing, Standing::Revoked | Standing::Superseded)
            })
        {
            return Err(Refusal::Named {
                name: name.clone(),
                holder: *holder,
                standing: held.standing,
            });
        }
        Ok(())
    }
}

/// The decision table of an act of `kind` on a `subject` that is no
/// administrator's key, `infrastructure` or not: the standings it applies to
/// -- any, for a kind this reader does not know -- and who signs it; none
/// where the subject takes no such act (the module's table, decision 0379
/// item 3).
fn table(
    kind: &Kind,
    subject: Subject,
    infrastructure: bool,
) -> Option<(Option<&'static [Standing]>, Need)> {
    let endpoint = subject.is_machine() && !infrastructure;
    let plane = subject == Subject::Plane;
    let full = Need::One {
        right: Right::Full,
        owner: false,
    };
    let four = Need::Four { right: Right::Full };
    let wipes = matches!(subject, Subject::Device | Subject::Guest);
    Some(match kind {
        Kind::Lock if !plane => (
            Some(&[Standing::Admitted]),
            if endpoint {
                Need::One {
                    right: Right::Lock,
                    owner: true,
                }
            } else {
                full
            },
        ),
        Kind::Unlock if !plane => (
            Some(&[Standing::Locked]),
            if endpoint {
                Need::Four { right: Right::Lock }
            } else {
                four
            },
        ),
        Kind::Revoke => (
            Some(&[
                Standing::Admitted,
                Standing::Locked,
                Standing::WipeOrdered,
                Standing::Suspended,
            ]),
            if infrastructure { four } else { full },
        ),
        Kind::Lift => (Some(&[Standing::Revoked]), four),
        Kind::Wipe if wipes => (
            Some(&[Standing::Locked]),
            if infrastructure {
                four
            } else {
                Need::One {
                    right: Right::Full,
                    owner: true,
                }
            },
        ),
        Kind::Suspend if plane => (Some(&[Standing::Admitted]), full),
        Kind::Release if plane => (Some(&[Standing::Suspended]), four),
        Kind::Unknown(_) if !plane => (None, full),
        _ => return None,
    })
}

/// What `admission` says beside its identity and its key hashes: what a
/// supersession keeps.
fn beyond_identity(
    admission: &Admission,
) -> (
    &Option<String>,
    &Option<String>,
    Role,
    &Option<PublicKey>,
    &Option<String>,
) {
    (
        &admission.name,
        &admission.site,
        admission.role,
        &admission.owner,
        &admission.class,
    )
}

/// Where `admission` places its subject: at its machine's name and site,
/// where it has a name.
fn placed(admission: &Admission) -> Option<Place<'_>> {
    admission.name.as_deref().map(|machine| Place {
        machine,
        site: admission.site.as_deref(),
    })
}

/// Whether `rights` hold `right` on `place`: there, or `full`; and where
/// the subject has no place, on the whole project.
fn holds(rights: &Grants, right: Right, place: Option<Place<'_>>) -> bool {
    match place {
        Some(place) => rights.cosigns(right, place),
        None => {
            rights.is_full()
                || rights
                    .iter()
                    .any(|grant| grant.right == right && grant.scope == Scope::Project)
        }
    }
}
