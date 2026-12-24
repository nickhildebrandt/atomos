// SPDX-License-Identifier: Apache-2.0

//! The administrators and the recovery key at a position of the ledger: the
//! fold of the `admin.*` and `recovery.*` entries before it (research
//! `project-store.md` §6.3, decision 0349).
//!
//! **Rights are a function of the position.** An entry is judged by the
//! rights held when it was appended, never by those held today: an
//! admission an owner made stays an admission when that owner is removed
//! later, and nothing an administrator signs after their removal holds.
//! So a removal re-signs nothing -- where the project's file kept the
//! administrators, decision 0060 had the remover sign every admission of
//! the removed one again, as a list without order could not say what came
//! first; a ledger says it.
//!
//! The catalogue of rights and its scopes are decision 0096's
//! (`atomos_vault::administrator::rights`); this module holds who holds
//! them, and since when.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use atomos_statement::Digest;
use atomos_vault::administrator::rights::{Right, Scope};
use atomos_vault::administrator::{Day, PublicKey};

use crate::entry::{Appointed, Keyed};

/// Who acted in an entry of the rights: who admitted an administrator,
/// vouched for a recovery key or acknowledged a use of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admitter {
    /// They admitted themselves: the ledger's first entry.
    Itself,
    /// An administrator, by their admission's digest.
    Administrator(Digest),
    /// The recovery key, alone, at the position of the entry that admitted
    /// them -- a use of the recovery key.
    Recovery(u64),
}

/// An administrator as the ledger has them at a position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Administrator {
    /// Their admission's digest: how every entry names them.
    pub id: Digest,
    /// Their key now, and its days.
    pub key: Keyed,
    /// Their name and mail, encrypted apart, by its digest.
    pub person: Digest,
    /// What they are appointed to now.
    pub appointed: Appointed,
    /// The position of their admission.
    pub admitted: u64,
    /// The day of their admission.
    pub admitted_on: Day,
    /// Who admitted them.
    pub admitted_by: Admitter,
    /// The use of the recovery key their admission was, at its position,
    /// where the recovery key signed it -- as its actor or as a co-signer.
    pub through: Option<u64>,
}

impl Administrator {
    /// Whether they hold `right` on the whole project: `full`, which holds
    /// every right everywhere, or `right` granted with the project's scope
    /// (decision 0096). A right held on chosen machines or sites alone
    /// signs no act of the project ledger, whose kinds act on the project.
    #[must_use]
    pub fn holds(&self, right: Right) -> bool {
        self.appointed.grants.iter().any(|grant| {
            grant.right == Right::Full || (grant.right == right && grant.scope == Scope::Project)
        })
    }
}

/// The project's recovery key at a position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryKey {
    /// Its public half.
    pub key: PublicKey,
    /// The day it was made.
    pub created: Day,
    /// The position of the entry that vouched for it.
    pub vouched: u64,
    /// Who vouched for it: an administrator, who may hold its paper
    /// (decision 0060), or the recovery key before it.
    pub vouched_by: Admitter,
}

/// A use of the recovery key: an entry it signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Use {
    /// The entry's position.
    pub position: u64,
    /// The entry's digest.
    pub entry: Digest,
    /// The owner independent of it who acknowledged it, while they are
    /// an administrator: an acknowledgement is withdrawn with its signer
    /// (decision 0060).
    pub acknowledged: Option<Admitter>,
}

/// The administrators, the former ones and the recovery key at a position.
#[derive(Debug, Clone, Default)]
pub struct Rights {
    administrators: BTreeMap<Digest, Administrator>,
    former: BTreeMap<Digest, (Administrator, u64)>,
    keys: HashSet<PublicKey>,
    recovery: Option<RecoveryKey>,
    uses: Vec<Use>,
    /// The administrators who signed an entry of the recovery key: a
    /// `recovery.key` or a `recovery.acknowledgement`.
    recovery_signers: BTreeSet<Digest>,
}

impl Rights {
    /// Every administrator, in the order of their digests.
    pub fn administrators(&self) -> impl Iterator<Item = &Administrator> {
        self.administrators.values()
    }

    /// The administrator `id` names, while admitted.
    #[must_use]
    pub fn administrator(&self, id: &Digest) -> Option<&Administrator> {
        self.administrators.get(id)
    }

    /// The administrator `id` names and the position they were removed at,
    /// where they were.
    #[must_use]
    pub fn former(&self, id: &Digest) -> Option<(&Administrator, u64)> {
        self.former
            .get(id)
            .map(|(administrator, removed)| (administrator, *removed))
    }

    /// The administrator whose key is `key` now.
    #[must_use]
    pub fn holder(&self, key: &PublicKey) -> Option<&Administrator> {
        self.administrators
            .values()
            .find(|administrator| administrator.key.key == *key)
    }

    /// The former administrator whose key was `key` when they were removed,
    /// and the position of their removal.
    #[must_use]
    pub fn former_holder(&self, key: &PublicKey) -> Option<(&Administrator, u64)> {
        self.former
            .values()
            .find(|(administrator, _)| administrator.key.key == *key)
            .map(|(administrator, removed)| (administrator, *removed))
    }

    /// Whether `key` was ever an administrator's or the recovery key: a key
    /// is in the list once (decision 0060).
    #[must_use]
    pub fn known(&self, key: &PublicKey) -> bool {
        self.keys.contains(key)
    }

    /// The recovery key, where one was vouched for.
    #[must_use]
    pub fn recovery(&self) -> Option<&RecoveryKey> {
        self.recovery.as_ref()
    }

    /// Every use of the recovery key, in order.
    #[must_use]
    pub fn uses(&self) -> &[Use] {
        &self.uses
    }

    /// How many administrators hold `right` on the whole project: the
    /// competent co-signers of an act that uses it (decision 0096).
    #[must_use]
    pub fn holding(&self, right: Right) -> usize {
        self.administrators
            .values()
            .filter(|administrator| administrator.holds(right))
            .count()
    }

    /// Whether `id`'s admission leads back to no use of the recovery key
    /// nobody acknowledged, and was before the position `before`: whether
    /// they may acknowledge a use made there (decision 0060). Every
    /// admission on the way is held to the use it was, where it was one.
    #[must_use]
    pub fn independent(&self, id: &Digest, before: u64) -> bool {
        let acknowledged = |position: u64| {
            self.uses
                .iter()
                .any(|used| used.position == position && used.acknowledged.is_some())
        };
        let mut next = self
            .record(id)
            .filter(|administrator| administrator.admitted < before);
        while let Some(administrator) = next {
            if administrator
                .through
                .is_some_and(|position| !acknowledged(position))
            {
                return false;
            }
            next = match administrator.admitted_by {
                Admitter::Itself | Admitter::Recovery(_) => return true,
                Admitter::Administrator(admitter) => self.record(&admitter),
            };
        }
        false
    }

    /// The administrator `id` names, admitted now or before.
    fn record(&self, id: &Digest) -> Option<&Administrator> {
        self.administrators
            .get(id)
            .or_else(|| self.former.get(id).map(|(administrator, _)| administrator))
    }

    /// `administrator` admitted.
    pub(crate) fn admit(&mut self, administrator: Administrator) {
        self.keys.insert(administrator.key.key.clone());
        self.administrators.insert(administrator.id, administrator);
    }

    /// `id`'s key renewed to `key`.
    pub(crate) fn renew(&mut self, id: &Digest, key: Keyed) {
        self.keys.insert(key.key.clone());
        if let Some(administrator) = self.administrators.get_mut(id) {
            administrator.key = key;
        }
    }

    /// `id` appointed anew to `appointed`.
    pub(crate) fn appoint(&mut self, id: &Digest, appointed: Appointed) {
        if let Some(administrator) = self.administrators.get_mut(id) {
            administrator.appointed = appointed;
        }
    }

    /// Whether `id` may remove themselves alone (decision 0096): they
    /// founded nothing, admitted nobody and signed nothing of the recovery
    /// key.
    #[must_use]
    pub fn leaves_alone(&self, id: &Digest) -> bool {
        let founded = self
            .record(id)
            .is_some_and(|administrator| administrator.admitted_by == Admitter::Itself);
        let admitted = self
            .administrators
            .values()
            .chain(self.former.values().map(|(administrator, _)| administrator))
            .any(|administrator| administrator.admitted_by == Admitter::Administrator(*id));
        !founded && !admitted && !self.recovery_signers.contains(id)
    }

    /// `id` removed at `position`, and every acknowledgement they signed
    /// withdrawn with them (decision 0060): later verdicts read the uses
    /// they acknowledged as waiting again.
    pub(crate) fn remove(&mut self, id: &Digest, position: u64) {
        if let Some(administrator) = self.administrators.remove(id) {
            self.former.insert(*id, (administrator, position));
        }
        for used in &mut self.uses {
            if used.acknowledged == Some(Admitter::Administrator(*id)) {
                used.acknowledged = None;
            }
        }
    }

    /// `id` signed an entry of the recovery key.
    pub(crate) fn signed_recovery(&mut self, id: Digest) {
        self.recovery_signers.insert(id);
    }

    /// The recovery key `key` vouched for.
    pub(crate) fn vouch(&mut self, key: RecoveryKey) {
        self.keys.insert(key.key.clone());
        self.recovery = Some(key);
    }

    /// A use of the recovery key recorded.
    pub(crate) fn used(&mut self, position: u64, entry: Digest) {
        self.uses.push(Use {
            position,
            entry,
            acknowledged: None,
        });
    }

    /// The use of the recovery key that is the entry `entry` acknowledged
    /// by `by`.
    pub(crate) fn acknowledge(&mut self, entry: &Digest, by: Admitter) {
        for used in &mut self.uses {
            if used.entry == *entry {
                used.acknowledged = Some(by);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_statement::Digest;
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::administrator::rights::Grants;

    use super::{Administrator, Admitter, Rights};
    use crate::entry::{Appointed, Keyed};

    /// An owner named `name`, admitted at `admitted` by `admitted_by`.
    fn owner(name: &str, admitted: u64, admitted_by: Admitter) -> Administrator {
        Administrator {
            id: Digest::of("atomos test", name.as_bytes()),
            key: Keyed {
                key: PrivateKey::generate()
                    .expect("a key")
                    .public()
                    .expect("its public half"),
                created: "2026-12-01".parse().expect("a day"),
                expires: "2027-12-01".parse().expect("a day"),
            },
            person: Digest::of("atomos test", b"a person"),
            appointed: Appointed {
                external: false,
                grants: Grants::full(),
            },
            admitted,
            admitted_on: "2026-12-24".parse().expect("a day"),
            admitted_by,
            through: None,
        }
    }

    #[test]
    fn an_administrator_nobody_admitted_is_renewed_appointed_and_removed_as_nothing() {
        // Technique: equivalence class (an unknown id); oracle: decision
        // 0096 -- the rights are the fold of the entries, and an entry
        // naming nobody folds to nothing.
        let mut rights = Rights::default();
        let first = owner("first", 0, Admitter::Itself);
        rights.admit(first.clone());
        let nobody = Digest::of("atomos test", b"nobody");
        rights.renew(&nobody, owner("other", 1, Admitter::Itself).key);
        rights.appoint(&nobody, first.appointed.clone());
        rights.remove(&nobody, 2);
        assert_eq!(
            rights.administrators().cloned().collect::<Vec<_>>(),
            [first]
        );
        assert!(rights.former(&nobody).is_none());
    }

    #[test]
    fn independence_follows_an_admitter_removed_since() {
        // Technique: state transition; oracle: decision 0060 -- an
        // admission leads back through whoever admitted it, removed or not.
        let mut rights = Rights::default();
        let first = owner("first", 0, Admitter::Itself);
        let second = owner("second", 1, Admitter::Administrator(first.id));
        rights.admit(first.clone());
        rights.admit(second.clone());
        rights.remove(&first.id, 2);
        assert!(rights.independent(&second.id, 3));
        assert!(!rights.independent(&second.id, 1));
    }
}
