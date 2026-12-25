// SPDX-License-Identifier: Apache-2.0

//! The acts that want four eyes where several administrators are trusted,
//! whatever their number: a closed list, each with its reason (the owner,
//! 2026-12-24 14:52, translated from the German: "where there are several
//! administrators, four eyes for especially critical things"; Q-480;
//! decision 0097).
//!
//! No count blocks an administrator of full rights
//! ([`crate::decision::Authority`]); what bounds a stolen full key with its
//! passphrase is this list, the alert every act past a limit raises until a
//! second administrator acknowledges it, the suspension any other
//! administrator makes alone, and the records kept away from the machine.
//! So the list holds the acts that **cannot be given back**, or that **give
//! a key more** than it had: what a second pair of eyes has to read before
//! it happens, as nobody can undo it after.
//!
//! Four eyes are a second signature, never a limit and never a wait: the
//! approval's one form ([`crate::approval`]), signed by a co-signer -- not
//! the actor, and no administrator the actor added in the last day -- and
//! carried as a file over any channel (`atomos approve` writes it; a mail,
//! a chat, a USB stick or a QR code of the file carry it), or replaced by
//! the recovery key's signature alone, from its paper, where nobody else
//! answers. Where one administrator is trusted, the one acts alone (Q-480):
//! a second signature of the same person's key proves nothing; going from
//! one administrator to two -- an administrator added, the recovery key
//! changed -- wants the recovery key, as four eyes begin there.
//!
//! Never on the list, and never blocked: the **responses** -- one's own key
//! revoked, a machine contained, another administrator's key suspended
//! (the owner, 2026-12-24 14:52) -- as braking the defenders helps only the
//! intruder. Not on it either: reads of the vault, which are logged and
//! alerted, never four eyes -- braked for everyone but an owner, whom no
//! count blocks (Q-587 (6), amended 2026-12-24).

use std::fmt;

use crate::class::{Class, Executor};
use crate::decision::Consent;

/// An act that wants four eyes where several administrators are trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Critical {
    /// A version published for machines.
    Publication,
    /// An administrator added.
    AdministratorAdded,
    /// Another administrator's entry changed: their key replaced, their
    /// days extended or cut, their rights changed, or they removed.
    AdministratorChanged,
    /// The recovery key replaced, added or removed.
    RecoveryKeyChanged,
    /// A limit of this brake raised.
    LimitRaised,
    /// A protection in force weakened: a security warning acknowledged, a
    /// guard opened, a lock or a containment lifted, a device unlocked.
    ProtectionWeakened,
    /// A suspension of an administrator's key lifted.
    SuspensionLifted,
    /// What takes away the way back: a backup deleted outside its
    /// keeping, its keeping cut, a target removed, a deletion's lock lifted.
    BackupsReduced,
    /// Data deleted: a dataset, a pool or a virtual machine's disk.
    DataDeleted,
    /// The certificate authority's own trust changed: an issuing
    /// authority created or revoked, or its key replaced.
    CertificateAuthorityChanged,
}

impl Critical {
    /// Every one, in the list's order.
    pub const ALL: [Self; 10] = [
        Self::Publication,
        Self::AdministratorAdded,
        Self::AdministratorChanged,
        Self::RecoveryKeyChanged,
        Self::LimitRaised,
        Self::ProtectionWeakened,
        Self::SuspensionLifted,
        Self::BackupsReduced,
        Self::DataDeleted,
        Self::CertificateAuthorityChanged,
    ];

    /// What it is, said for a person.
    #[must_use]
    pub fn act(self) -> &'static str {
        match self {
            Self::Publication => "a version published",
            Self::AdministratorAdded => "an administrator added",
            Self::AdministratorChanged => {
                "another administrator's key replaced, their days extended or cut, their rights \
                 changed, or they removed"
            }
            Self::RecoveryKeyChanged => "the recovery key replaced, added or removed",
            Self::LimitRaised => "a limit of the velocity brake raised",
            Self::ProtectionWeakened => {
                "a security warning acknowledged, a guard opened, a lock or a containment lifted, \
                 a device unlocked"
            }
            Self::SuspensionLifted => "the suspension of an administrator's key lifted",
            Self::BackupsReduced => {
                "a backup deleted outside its keeping, its keeping cut, a target removed or a \
                 deletion's lock lifted"
            }
            Self::DataDeleted => "a dataset, a pool or a virtual machine's disk deleted",
            Self::CertificateAuthorityChanged => {
                "an issuing certificate authority created or revoked, or its key replaced"
            }
        }
    }

    /// Why it wants a second pair of eyes, whatever its number.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Publication => {
                "an image is its own executor: one built from changed sources carries an updater \
                 without a brake, and nothing on the machine takes it back (decision 0097)"
            }
            Self::AdministratorAdded => {
                "a key that adds a key of its own holds the project after its own removal: the \
                 door a key opens for itself (Q-480)"
            }
            Self::AdministratorChanged => {
                "a stolen key that replaces, cuts or removes the others locks the project's \
                 owners out; its own key revoked or replaced stays the holder's alone (Q-389)"
            }
            Self::RecoveryKeyChanged => {
                "the recovery key gives every consent alone: whoever replaces it holds every \
                 second pair of eyes (Q-384)"
            }
            Self::LimitRaised => {
                "a raised limit silences the alerts every other actor is held to, and the \
                 machines take it only once it runs (decision 0097)"
            }
            Self::ProtectionWeakened => {
                "a protection lifted lets in what it held off, and an intruder lifts it first \
                 (Q-480, Q-587 (2))"
            }
            Self::SuspensionLifted => {
                "a suspension is the others' answer to a stolen key; lifted by the key alone, it \
                 answers nothing (the owner, 2026-12-24 14:52)"
            }
            Self::BackupsReduced => {
                "attacks begin by taking away the way back, and a backup deleted is never given \
                 back (Q-480, ATT&CK T1490)"
            }
            Self::DataDeleted => {
                "data deleted is never given back by anyone; a second pair of eyes is the last \
                 to read what goes (the owner, 2026-12-24 14:52)"
            }
            Self::CertificateAuthorityChanged => {
                "a certificate authority revoked or re-keyed is not given back: every \
                 certificate it issued goes with it (revocationway)"
            }
        }
    }

    /// The classes that count it as well, the one it is most often first:
    /// four eyes are wanted whatever its count, and its count is kept as
    /// every class's. As a machine counts them (`atomos_update::braked`):
    /// another's key replaced is a removal and a grant, and their days
    /// extended a grant; the recovery key set or replaced a grant, and
    /// taken away a removal; a suspension lifted gives a key back, a grant
    /// (the security review, finding 9).
    #[must_use]
    pub fn classes(self) -> &'static [Class] {
        match self {
            Self::Publication => &[Class::Publications],
            Self::AdministratorAdded | Self::SuspensionLifted => &[Class::AdministratorGrants],
            Self::AdministratorChanged => {
                &[Class::AdministratorRemovals, Class::AdministratorGrants]
            }
            Self::RecoveryKeyChanged => &[Class::AdministratorGrants, Class::AdministratorRemovals],
            Self::LimitRaised | Self::ProtectionWeakened => &[Class::Weakenings],
            Self::BackupsReduced => &[Class::BackupReductions],
            Self::DataDeleted => &[Class::Deletions],
            Self::CertificateAuthorityChanged => &[Class::CertificateRevocations],
        }
    }

    /// Where it takes effect, and so where its four eyes are asked.
    #[must_use]
    pub fn asked_by(self) -> &'static [Executor] {
        match self {
            Self::Publication | Self::LimitRaised => {
                &[Executor::Machine, Executor::ManagementServer]
            }
            Self::AdministratorAdded | Self::AdministratorChanged | Self::RecoveryKeyChanged => &[
                Executor::Machine,
                Executor::CertificateAuthority,
                Executor::ManagementServer,
            ],
            // A suspension is an act of the register of revocations
            // (revocationway), which the machines read once it is built.
            Self::SuspensionLifted => &[Executor::CertificateAuthority, Executor::ManagementServer],
            Self::ProtectionWeakened => &[
                Executor::ManagementServer,
                Executor::CertificateAuthority,
                Executor::Containment,
            ],
            Self::BackupsReduced | Self::DataDeleted => &[Executor::BackupHub],
            Self::CertificateAuthorityChanged => &[Executor::CertificateAuthority],
        }
    }

    /// What an executor that trusts `trusted` administrators asks of it:
    /// four eyes where several are trusted; where one is, the recovery key
    /// to go from one to two, and the one alone for everything else (Q-480).
    #[must_use]
    pub fn consent(self, trusted: usize) -> Consent {
        match (self, trusted >= 2) {
            (_, true) => Consent::FourEyes,
            (Self::AdministratorAdded | Self::RecoveryKeyChanged, false) => Consent::Recovery,
            (_, false) => Consent::Counted,
        }
    }
}

impl fmt::Display for Critical {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.act())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Critical;
    use crate::class::{Class, Executor};
    use crate::decision::Consent;

    /// Requirement: the owner, 2026-12-24 14:52, and Q-480 -- four eyes
    /// where several administrators are trusted, for what is especially
    /// critical, whatever its number; a lone administrator acts alone, and
    /// goes from one to two by the recovery key. Technique: the whole
    /// list against one, two and five administrators. Oracle: Q-480.
    #[test]
    fn four_eyes_where_several_are_trusted_and_the_one_alone_but_from_one_to_two() {
        for critical in Critical::ALL {
            for trusted in [2, 5] {
                assert_eq!(critical.consent(trusted), Consent::FourEyes, "{critical}");
            }
            let alone = critical.consent(1);
            match critical {
                Critical::AdministratorAdded | Critical::RecoveryKeyChanged => {
                    assert_eq!(alone, Consent::Recovery, "{critical}");
                }
                _ => assert_eq!(alone, Consent::Counted, "{critical}"),
            }
        }
    }

    #[test]
    fn every_act_on_the_list_says_what_it_is_why_and_where_it_is_asked() {
        let said: BTreeSet<&str> = Critical::ALL
            .iter()
            .map(|critical| critical.act())
            .collect();
        assert_eq!(said.len(), Critical::ALL.len());
        for critical in Critical::ALL {
            assert_ne!(critical.reason(), "", "{critical}");
            assert_eq!(critical.to_string(), critical.act());
            assert!(!critical.asked_by().is_empty(), "{critical}");
        }
        // What a machine asks today: what a publish does to its trust.
        let machine: Vec<Critical> = Critical::ALL
            .into_iter()
            .filter(|critical| critical.asked_by().contains(&Executor::Machine))
            .collect();
        assert_eq!(
            machine,
            [
                Critical::Publication,
                Critical::AdministratorAdded,
                Critical::AdministratorChanged,
                Critical::RecoveryKeyChanged,
                Critical::LimitRaised,
            ]
        );
        // Each counted where its class is.
        let (grants, removals) = (Class::AdministratorGrants, Class::AdministratorRemovals);
        assert_eq!(
            Critical::ALL.map(Critical::classes),
            [
                &[Class::Publications][..],
                &[grants],
                &[removals, grants],
                &[grants, removals],
                &[Class::Weakenings],
                &[Class::Weakenings],
                &[grants],
                &[Class::BackupReductions],
                &[Class::Deletions],
                &[Class::CertificateRevocations],
            ]
        );
    }
}
