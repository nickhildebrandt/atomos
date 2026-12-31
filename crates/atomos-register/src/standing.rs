// SPDX-License-Identifier: Apache-2.0

//! What the register says now, and the one rule of who may sign what
//! (decision 0379 item 3): the standing of every subject and the
//! administrator list, as the register's entries make them, and the
//! validator the writer and every acceptor run before an entry is logged.
//!
//! The validator reads the register, the act and the time the act is
//! logged at -- the entry's own, never a clock of the acceptor's -- and no
//! other state, so that every acceptor that holds the same entries judges
//! an act alike; the time counts only for a succession's probation. What
//! counts over time beyond it, the velocity brake, is the writer's alone
//! ([`crate::brake`]).
//!
//! **One signer, its actor** (decision 0418, D-20261227-1912): every act is
//! signed by one key alone, and no act asks a second administrator's
//! signature -- an act carries none ([`crate::act::Signed`]). The key holds
//! the right the act asks where its subject is placed, or `full`; the
//! project's recovery key signs what a holder of `full` signs, but for what
//! gives an administrator rights -- a grant, a scope, a renewal beyond its
//! key's own -- which it does only by a succession, in place of every
//! holder of `full` (D-20261229-2152-17, -18). A key that holds `full` it
//! enters, replaces or stops by a succession alone, never by a removal, a
//! suspension or a renewal (D-20261231-0245): a sole administrator who lost
//! their key comes back by a succession too, the same person with a new
//! key. Any other key on the administrator list it removes, suspends or
//! renews only where no key holding `full` stands admitted; a release is
//! its own whatever stands, the way back in (decision 0418 item 5):
//!
//! | Act | On | Signed by |
//! | --- | --- | --- |
//! | admit, supersede | a device, a guest, a foreign device | one holder of `enrol` where it is placed, `full`, or the recovery key |
//! | admit, supersede | a plane instance, an authority, a service | one holder of `full`, or the recovery key |
//! | lock | an endpoint | one holder of `lock` where it is placed, `full`, the recovery key, or its owner |
//! | lock | an infrastructure machine, an authority, a service | one holder of `full`, or the recovery key |
//! | unlock | anything locked | one holder of `full`, or the recovery key -- never the owner, who only locks it (Q-486 as amended) |
//! | revoke | anything admitted | one holder of `full`, or the recovery key |
//! | lift | anything revoked | one holder of `full`, or the recovery key |
//! | wipe | a locked endpoint device or guest | one holder of `full`, the recovery key, or its owner |
//! | wipe | a locked infrastructure device or guest | one holder of `full`, or the recovery key |
//! | suspend | an administrator's key, a plane instance | one holder of `full` (D-20261224-1452-2); the recovery key a plane instance, or a key holding no `full` where no key holding `full` stands admitted |
//! | release | a suspended key or instance | one holder of `full`, or the recovery key: the way back in where a stolen key suspended every holder of `full` (0418 item 5) |
//! | grant | the first administrator | their own key, granted `full` |
//! | grant, scope | any other | one holder of `full` |
//! | removal | a key | that key alone, or one holder of `full`; the recovery key a key holding no `full` where no key holding `full` stands admitted |
//! | renewal | an admitted key, to the same person with the same rights | that key alone (Q-389), unless it has expired past its grace ([`crate::kept`]); one holder of `full`; the recovery key a key holding no `full` where no key holding `full` stands admitted |
//! | renewal | a suspended key, to the same person with the same rights | one holder of `full`; the recovery key a key holding no `full` where no key holding `full` stands admitted |
//! | renewal | anything beyond: another person, other rights, a key removed | one holder of `full` |
//! | recovery | the project's recovery key named where the register names none | one holder of `full` |
//! | recovery | a recovery key named in place of the one the register names | that recovery key alone: no one key holding `full` names one of its own (decision 0418 item 5); a lost one is replaced by a fenced act of the administrators, not built yet; nobody while a succession is on probation |
//! | succession | an administrator entered, granted `full`, in place of every holder of `full` | the recovery key alone, naming every admitted key holding `full`, each suspended by it; in force at once until 10-absencefence's announced window lands, which 1.0 does not ship without, and on probation for [`PROBATION`] from its logged time |
//! | a kind this reader does not know | anything but an administrator's key or a plane instance | one holder of `full`, or the recovery key |
//!
//! No verdict depends on how many administrators the project has: one
//! person among them acts as any of several does. A supersession gives an
//! admitted subject a new identity and keeps its name, its site, its role,
//! its owner and its class, so that the right it is signed with is held
//! where the replaced subject stands and gives no owner's key a machine; a
//! lift gives a revoked subject its name back only where no other subject
//! holds it since. **A succession** is what the register can judge of an
//! administrator gone: it sees no person, only acts, so the recovery key's
//! act names and suspends every key that holds `full` and is admitted, and
//! an act that would leave one of them beside the person it enters is
//! refused -- only a holder of `full` grants, so only `full` counts as able
//! to sign (the coordinator's ruling on C1 and C2, 2026-12-29). **A
//! suspended key signs nothing**: an act it signed is refused while it is
//! suspended. **A succession is on probation** for [`PROBATION`] from the
//! time it is logged (D-20261231-0245): until then nobody but a key it
//! carried forward -- one that held `full` before it -- removes such a key,
//! changes its rights or renews it away, and nobody names a recovery key
//! anew, so that the paper stays the way back: whoever holds it releases
//! the suspended administrator, and a thief of it cannot make the takeover
//! final ([`Register::probation_of`]). The one signature an act carries
//! holds, and is a signer's the register knows: one that does not is
//! refused, never passed over, as the log holds only what each acceptor can
//! judge alike.
//!
//! **A right this reader does not know** ([`crate::act::Unknown`]) is held
//! nowhere: every question above asks an administrator's rights as the
//! catalogue this reader knows grants them ([`Rights::known`]), so that a
//! key granted only such rights is an administrator -- a signer the
//! register knows -- who holds nothing here. A renewal's "the same rights"
//! compares them as written.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_vault::administrator::rights::{Grants, Place, Right};
use atomos_vault::administrator::{Day, PublicKey, Schemed};

use crate::act::{Act, ActId, Admission, Body, Kind, Person, Rights, Role, Signed, namespace};
use crate::identity::{Id, Subject};

/// Where a subject or an administrator's key stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Standing {
    /// Admitted, and unrestricted: an admission, an unlock, a lift, a
    /// release; an administrator's key granted.
    Admitted,
    /// Locked: reversible by an unlock.
    Locked,
    /// Locked, and ordered to wipe itself.
    Wiped,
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
            Self::Wiped => "wiped",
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

/// An administrator's key on the register's list, and where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Administrator {
    /// Whose key it is.
    pub person: Person,
    /// The key.
    pub key: PublicKey,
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

/// Who made an act: the key of its one signature.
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

/// Who signed an act that holds, as the brake and the writer ask it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signers {
    /// Who made it: the key of its one signature.
    pub actor: Actor,
    /// Whether the actor holds `full`: the recovery key and the first
    /// administrator do.
    pub full: bool,
    /// Whether the key it removes or renews signed it, as its own: what an
    /// expired key does not do for its renewal ([`crate::kept`]).
    pub own: bool,
}

/// What an act needs of its one signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    /// One holder of the right where the subject is placed, or `full`, or
    /// the recovery key -- or the subject's owner, where that is allowed.
    One { right: Right, owner: bool },
    /// One holder of `full`, never the recovery key: what gives an
    /// administrator rights, which the recovery key gives only by a
    /// succession (D-20261229-2152-18). The first administrator's own key
    /// meets it for their founding grant.
    Granting,
    /// The key it removes or renews; one holder of `full`, or the recovery
    /// key.
    Own,
    /// The recovery key alone: a succession.
    Succession,
    /// The recovery key the act replaces, alone: a recovery key named in
    /// place of one the register names, so that no one key holding `full`
    /// names a recovery key of its own and then suspends the others, whom
    /// the recovery key before releases (decision 0418 item 5).
    Replacing,
}

impl Need {
    /// What it is, in a sentence of who signs.
    fn said(self, place: Option<&str>) -> String {
        let at = place.map_or_else(String::new, |name| format!(" on {name}"));
        match self {
            Self::One { right, owner } => format!(
                "one holder of `{right}`{}or the recovery key{}",
                if right == Right::Full {
                    " ".to_owned()
                } else {
                    format!("{at}, `full` ")
                },
                if owner { ", or its owner" } else { "" }
            ),
            Self::Granting => "one holder of `full` under their own signature; the recovery key \
                               enters an administrator only by a succession, in place of every \
                               holder of `full` (D-20261229-2152-18)"
                .to_owned(),
            Self::Own => {
                "the key it removes or renews, one holder of `full`, or the recovery key".to_owned()
            }
            Self::Replacing => "the recovery key it replaces, alone, so that no one key holding \
                                `full` names a recovery key of its own (decision 0418 item 5); \
                                a lost recovery key is replaced by a fenced act of the \
                                administrators, which atomos does not have yet"
                .to_owned(),
            Self::Succession => "the recovery key alone, in place of every holder of `full` \
                                 (D-20261229-2152-18): a holder of `full` enters an \
                                 administrator by a grant under their own signature"
                .to_owned(),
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
    /// The recovery key's removal, suspension or renewal of a key that
    /// holds `full`: a holder of `full` is entered, replaced or stopped by
    /// the recovery key only by a succession (D-20261231-0245).
    #[error(
        "{about} holds `full`, and the recovery key enters, replaces or stops a holder of `full` \
         by a succession alone, which suspends it in the same act (D-20261231-0245): an \
         administrator who lost their key comes back by a succession too, entering the same \
         person with a new key"
    )]
    Paper {
        /// The key it would remove, suspend or renew.
        about: Id,
    },
    /// An act on a key a succession carried forward, by a key it did not
    /// carry forward, within the succession's probation.
    #[error(
        "{about} held `full` before a succession that is on probation until {from}: until then \
         nobody but a key it carried forward removes it, changes its rights or renews it away \
         (D-20261231-0245), so that whoever holds the recovery key can still release it"
    )]
    Probation {
        /// The key carried forward.
        about: Id,
        /// The first day it may be.
        from: Day,
    },
    /// A recovery key named anew within a succession's probation.
    #[error(
        "a succession is on probation until {from}, and no recovery key is named anew before it \
         (D-20261231-0245): the recovery key stays the way back to the keys it suspended"
    )]
    Unrenamed {
        /// The first day one may be.
        from: Day,
    },
    /// An act of the recovery key on the administrator list while a key
    /// holding `full` other than the one it acts on stands admitted.
    #[error(
        "{holder} holds `full` and stands admitted: the recovery key acts on the administrator \
         list only where no other holder of `full` can sign (D-20261229-2152-18, decision 0418 \
         item 5), and a holder of `full` does it under their own signature"
    )]
    Living {
        /// The key that stands.
        holder: Id,
    },
    /// An administrator entered by a succession granted less than `full`.
    #[error(
        "an administrator the recovery key enters stands in for every holder of `full`, and is \
         granted `full` and nothing less"
    )]
    Successor,
    /// A succession that leaves a key holding `full` admitted beside the
    /// administrator it enters.
    #[error(
        "{holder} holds `full` and stays admitted beside the administrator the act enters: the \
         recovery key enters one only in place of every holder of `full`, suspending each \
         (D-20261229-2152-18), and a holder of `full` enters one by a grant under their own \
         signature"
    )]
    Beside {
        /// The key left admitted.
        holder: Id,
    },
    /// A succession that names a key to suspend that is no admitted key
    /// holding `full`.
    #[error(
        "{about} is no admitted key holding `full`, and a succession suspends those keys alone"
    )]
    Unheld {
        /// The key named.
        about: Id,
    },
    /// A key granted or named as the recovery key that the register names
    /// already, as an administrator's or as the recovery key: one key is one
    /// signer, whose signature says whose act it is.
    #[error(
        "{about} is a key the register names already, as an administrator's or as the recovery \
         key, and one key is one signer"
    )]
    Held {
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

/// Whose an act's one signature is.
struct Signer<'a> {
    /// The administrator who signed, by their entry on the list, where the
    /// list holds the key.
    administrator: Option<&'a Administrator>,
    /// Whether the recovery key signed.
    recovery: bool,
    /// Whether the subject's owner signed: an owner who is also an
    /// administrator is both.
    owner: bool,
    /// Whether the key a founding grant grants signed it.
    founder: bool,
    /// Who made it.
    actor: Actor,
}

impl Signer<'_> {
    /// Whether it holds `right` on `place`: as an administrator, or as the
    /// recovery key, which holds what `full` holds.
    fn holds(&self, right: Right, place: Option<Place<'_>>) -> bool {
        self.recovery
            || self
                .administrator
                .is_some_and(|administrator| holds(administrator.rights.known(), right, place))
    }

    /// Whether it is an administrator holding `full`, or the first
    /// administrator's own key at the founding: never the recovery key.
    fn grants(&self) -> bool {
        self.founder
            || self
                .administrator
                .is_some_and(|administrator| administrator.rights.known().is_full())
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
    acts: BTreeSet<ActId>,
    probations: Vec<Probation>,
}

/// How long the administrator a succession entered is on probation, from
/// the succession's logged time, in milliseconds: 30 days
/// (D-20261231-0245).
pub const PROBATION: u64 = 30 * 24 * 60 * 60 * 1000;

/// A succession's probation: until when, and the keys it carried forward
/// -- every key that held `full` before it and was not removed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Probation {
    /// Its end, in milliseconds since the epoch.
    until: u64,
    /// The keys it carried forward.
    carried: BTreeSet<Id>,
}

impl Probation {
    /// The first day after it.
    fn from(&self) -> Day {
        Day::at(i64::try_from(self.until.div_ceil(1000)).unwrap_or(i64::MAX))
    }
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
            acts: BTreeSet::new(),
            probations: Vec::new(),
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

    /// Refused where `act` is a removal, a suspension or a renewal the
    /// recovery key may not sign: of a key that holds `full`, which the
    /// recovery key enters, replaces or stops by a succession alone
    /// (D-20261231-0245); of any other key while a key holding `full`
    /// stands admitted, who signs it under their own signature
    /// (D-20261229-2152-18). Its naming of its successor, a succession and
    /// a release -- 0418 item 5's way back -- are never refused here.
    fn paper(&self, act: &Act) -> Result<(), Refusal> {
        if act.subject != Subject::Administrator
            || !matches!(act.kind, Kind::Removal | Kind::Suspend | Kind::Renewal)
        {
            return Ok(());
        }
        let acted = match &act.body {
            Body::Renewal { replaces, .. } => replaces,
            _ => &act.about,
        };
        if self
            .administrators
            .get(acted)
            .is_some_and(|held| held.rights.known().is_full())
        {
            return Err(Refusal::Paper { about: *acted });
        }
        match self.full_holders().into_iter().next() {
            Some(holder) => Err(Refusal::Living { holder }),
            None => Ok(()),
        }
    }

    /// Refused where `act`, signed by `by` at `at`, is within a
    /// succession's probation one it forbids (D-20261231-0245): a recovery
    /// key named anew, or the removal, a change of the rights or a renewal
    /// of a key it carried forward by a key it did not carry forward -- the
    /// administrator it entered, one they grant, or the recovery key. A
    /// release is never refused here.
    fn probation(&self, act: &Act, by: &Signer<'_>, at: u64) -> Result<(), Refusal> {
        let signer = by
            .administrator
            .map(|administrator| self.key_id(&administrator.key));
        let acted = match (&act.kind, &act.body) {
            (Kind::Renewal, Body::Renewal { replaces, .. }) => Some(replaces),
            (Kind::Removal | Kind::Scope, _) => Some(&act.about),
            _ => None,
        };
        for probation in self
            .probations
            .iter()
            .filter(|probation| at < probation.until)
        {
            if act.kind == Kind::Recovery {
                return Err(Refusal::Unrenamed {
                    from: probation.from(),
                });
            }
            if let Some(about) = acted.filter(|about| probation.carried.contains(about))
                && !signer.is_some_and(|signer| probation.carried.contains(&signer))
            {
                return Err(Refusal::Probation {
                    about: *about,
                    from: probation.from(),
                });
            }
        }
        Ok(())
    }

    /// A succession logged at `at` on probation: every key that holds
    /// `full` and is not removed carried forward by it, before it suspends
    /// them.
    fn carry(&mut self, at: u64) {
        let carried = self
            .administrators
            .iter()
            .filter(|(_, held)| held.standing != Standing::Removed && held.rights.known().is_full())
            .map(|(id, _)| *id)
            .collect();
        self.probations.push(Probation {
            until: at.saturating_add(PROBATION),
            carried,
        });
    }

    /// When `key`, carried forward by a succession, leaves its last
    /// probation -- in milliseconds since the epoch: from then on the
    /// administrator the succession entered may remove it
    /// (D-20261231-0245). None where no succession carried it forward.
    #[must_use]
    pub fn probation_of(&self, key: &Id) -> Option<u64> {
        self.probations
            .iter()
            .filter(|probation| probation.carried.contains(key))
            .map(|probation| probation.until)
            .max()
    }

    /// The keys holding `full` that stand admitted, by id: what a
    /// succession names and suspends (D-20261229-2152-18).
    #[must_use]
    pub fn full_holders(&self) -> BTreeSet<Id> {
        self.administrators
            .iter()
            .filter(|(_, held)| {
                held.standing == Standing::Admitted && held.rights.known().is_full()
            })
            .map(|(id, _)| *id)
            .collect()
    }

    /// How many people the administrators are: every person with a key not
    /// removed, a suspended one too. No rule of who signs reads it: one
    /// person acts as any of several does (decision 0418).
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

    /// `signed` judged: whether the register logs it as it stands at `at`
    /// (milliseconds since the epoch: the time it is offered, or was
    /// logged), and who signed it.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: another project's act, an id logged before, a signature
    /// that does not hold or is no known signer's, a subject or a standing
    /// the act does not apply to, an admission whose id is not its
    /// identity's, a signer the act does not take, or an act a succession's
    /// probation forbids at `at`.
    pub fn judge(&self, signed: &Signed, at: u64) -> Result<Signers, Refusal> {
        let act = &signed.act;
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
        let by = self.signer(signed)?;
        // The key it removes, or the key a renewal replaces.
        let owned = match &act.body {
            Body::Renewal { replaces, .. } => replaces,
            _ => &act.about,
        };
        let own = need == Need::Own
            && by.administrator.is_some_and(|administrator| {
                self.administrators
                    .get(owned)
                    .is_some_and(|own| own.key == administrator.key)
            });
        let met = match need {
            Need::One { right, owner } => (owner && by.owner) || by.holds(right, place),
            Need::Granting => by.grants(),
            Need::Own => own || by.holds(Right::Full, None),
            Need::Succession | Need::Replacing => by.recovery,
        };
        if !met {
            return Err(Refusal::Unsigned {
                kind: act.kind.word().to_owned(),
                subject: act.subject,
                needs: need.said(place.map(|place| place.machine)),
            });
        }
        if by.recovery {
            self.paper(act)?;
        }
        self.probation(act, &by, at)?;
        let full = by.grants() || by.recovery;
        Ok(Signers {
            actor: by.actor,
            full,
            own,
        })
    }

    /// `signed` judged at `at` and, where it holds, applied as logged then:
    /// the register as it stands once the act is logged.
    ///
    /// # Errors
    ///
    /// As [`Register::judge`]; nothing changes then.
    pub fn apply(&mut self, signed: &Signed, at: u64) -> Result<Signers, Refusal> {
        let signers = self.judge(signed, at)?;
        self.enact(signed, at);
        Ok(signers)
    }

    /// `signed`, an act the register judged and logged at `at`, applied:
    /// what a reader replaying a register it read whole does again,
    /// without judging it a second time ([`crate::kept::Replay`]). A
    /// succession puts the administrator it enters on probation from `at`.
    pub(crate) fn enact(&mut self, signed: &Signed, at: u64) {
        let act = &signed.act;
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
            (
                Body::Grant {
                    person,
                    key,
                    expires,
                    rights,
                }
                | Body::Renewal {
                    person,
                    key,
                    expires,
                    rights,
                    ..
                }
                | Body::Succession {
                    person,
                    key,
                    expires,
                    rights,
                    ..
                },
                _,
            ) => {
                // A renewal removes the key it replaces; a succession
                // suspends every key it names, in the same act, and puts
                // the administrator it enters on probation.
                let (replaced, standing): (Vec<Id>, _) = match &act.body {
                    Body::Renewal { replaces, .. } => (vec![*replaces], Standing::Removed),
                    Body::Succession { suspends, .. } => {
                        self.carry(at);
                        (suspends.iter().copied().collect(), Standing::Suspended)
                    }
                    _ => (Vec::new(), Standing::Admitted),
                };
                for replaced in replaced {
                    self.administrators
                        .entry(replaced)
                        .and_modify(|old| old.standing = standing);
                }
                self.administrators.insert(
                    act.about,
                    Administrator {
                        person: *person,
                        key: key.clone(),
                        rights: rights.clone(),
                        expires: *expires,
                        standing: Standing::Admitted,
                    },
                );
            }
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
            (Body::Bare | Body::Fields(_), _) => {}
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
        Ok(Some(administrator))
    }

    /// Whose the one signature `signed` carries is, held over the act in its
    /// namespace.
    fn signer<'a>(&'a self, signed: &Signed) -> Result<Signer<'a>, Refusal> {
        let act = &signed.act;
        let namespace = namespace(&act.kind);
        let Schemed::Ed25519(signature) = &signed.signature;
        let key = signature.signer();
        let fingerprint = key.fingerprint();
        if signature
            .verify(&namespace, act.statement().as_bytes())
            .is_err()
        {
            return Err(Refusal::Forged {
                fingerprint,
                namespace,
            });
        }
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
        let mut found = Signer {
            administrator: None,
            recovery: false,
            owner: owner == Some(key),
            founder: false,
            actor: Actor::Recovery,
        };
        if self.recovery.as_ref() == Some(key) {
            found.recovery = true;
        } else if let Some(administrator) = self.listed(key)? {
            found.administrator = Some(administrator);
            found.actor = Actor::Person(administrator.person);
        } else if found.owner {
            found.actor = Actor::Owner(key.clone());
        } else if founding == Some(key) {
            found.founder = true;
            found.actor = Actor::Founder(key.clone());
        } else {
            return Err(Refusal::Stranger { fingerprint });
        }
        Ok(found)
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

    /// The rule of an act on an administrator's key: the list's grants,
    /// renewals, scopes and removals, the recovery key named, a suspension
    /// and its release, and a succession.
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
        let full = Need::One {
            right: Right::Full,
            owner: false,
        };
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
            (Kind::Grant, Body::Grant { key, rights, .. }) => {
                fresh(key)?;
                if self.administrators.is_empty() && !rights.known().is_full() {
                    return Err(Refusal::Founder);
                }
                Need::Granting
            }
            // A renewal (Q-389): the same person's key with the same rights,
            // in place of a key admitted, is that key's own to sign, as its
            // removal is; anything beyond is one holder of `full`'s.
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
            // The recovery key named, as an administrator added (0097):
            // where the register names none yet, by one holder of `full`;
            // in place of one, by the one before alone.
            (Kind::Recovery, Body::Recovery(key)) => {
                fresh(key)?;
                if self.recovery.is_some() {
                    Need::Replacing
                } else {
                    full
                }
            }
            (
                Kind::Succession,
                Body::Succession {
                    key,
                    rights,
                    suspends,
                    ..
                },
            ) => {
                fresh(key)?;
                self.succeeded(rights, suspends)?
            }
            (Kind::Scope, _) => {
                standing(&[Standing::Admitted, Standing::Suspended], found)?;
                Need::Granting
            }
            (Kind::Removal, _) => {
                standing(&[Standing::Admitted, Standing::Suspended], found)?;
                Need::Own
            }
            (Kind::Suspend, _) => {
                standing(&[Standing::Admitted], found)?;
                full
            }
            (Kind::Release, _) => {
                standing(&[Standing::Suspended], found)?;
                full
            }
            _ => return Err(inapplicable()),
        };
        Ok((need, None))
    }

    /// Whether a succession granting `rights` and suspending `suspends` is
    /// one the register takes: `full` granted, and every admitted key
    /// holding `full` named, and nothing else (the coordinator's ruling on
    /// C1 and C2, 2026-12-29).
    fn succeeded(&self, rights: &Rights, suspends: &BTreeSet<Id>) -> Result<Need, Refusal> {
        if !rights.known().is_full() {
            return Err(Refusal::Successor);
        }
        let holders = self.full_holders();
        if let Some(about) = suspends.difference(&holders).next() {
            return Err(Refusal::Unheld { about: *about });
        }
        if let Some(holder) = holders.difference(suspends).next() {
            return Err(Refusal::Beside { holder: *holder });
        }
        Ok(Need::Succession)
    }

    /// Who renews the key `replaces` to `person` with `rights` (Q-389):
    /// that key if it is admitted and the person and the rights are its
    /// own, or one holder of `full` or the recovery key; one holder of
    /// `full` or the recovery key for a suspended key of the same person
    /// and rights; one holder of `full` alone for anything beyond, as a
    /// grant is.
    /// The rights are compared as written, a right this reader does not
    /// know by its words, so that a reader that knows it judges the renewal
    /// alike.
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
        let same = old.person == *person && old.rights == *rights;
        Ok(match old.standing {
            Standing::Admitted if same => Need::Own,
            Standing::Suspended if same => Need::One {
                right: Right::Full,
                owner: false,
            },
            _ => Need::Granting,
        })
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
/// item 3 as decision 0418 amends it).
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
        // An unlock is a full administrator's act (Q-486 as amended), an
        // endpoint's too: never its owner's, who only locks it.
        Kind::Unlock if !plane => (Some(&[Standing::Locked]), full),
        Kind::Revoke => (
            Some(&[
                Standing::Admitted,
                Standing::Locked,
                Standing::Wiped,
                Standing::Suspended,
            ]),
            full,
        ),
        Kind::Lift => (Some(&[Standing::Revoked]), full),
        Kind::Wipe if wipes => (
            Some(&[Standing::Locked]),
            Need::One {
                right: Right::Full,
                owner: endpoint,
            },
        ),
        Kind::Suspend if plane => (Some(&[Standing::Admitted]), full),
        Kind::Release if plane => (Some(&[Standing::Suspended]), full),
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
        Some(place) => rights.permits(right, place),
        None => rights.throughout(right),
    }
}

/// Where a bare act of `kind` leaves its subject; none for a kind that
/// carries what it changes, or one this reader does not know.
fn standing_after(kind: &Kind) -> Option<Standing> {
    match kind {
        Kind::Admit | Kind::Unlock | Kind::Lift | Kind::Release => Some(Standing::Admitted),
        Kind::Lock => Some(Standing::Locked),
        Kind::Wipe => Some(Standing::Wiped),
        Kind::Revoke => Some(Standing::Revoked),
        Kind::Suspend => Some(Standing::Suspended),
        Kind::Removal => Some(Standing::Removed),
        Kind::Supersede
        | Kind::Grant
        | Kind::Renewal
        | Kind::Recovery
        | Kind::Succession
        | Kind::Scope
        | Kind::Unknown(_) => None,
    }
}
