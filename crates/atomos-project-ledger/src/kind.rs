// SPDX-License-Identifier: Apache-2.0

//! The kinds of act the project ledger records, a closed catalogue
//! (research `project-store.md` §6.3, decision 0349): each with its
//! namespace, who may sign it, and the four-eyes rule of its class.
//!
//! Every kind is here, so that every entry a ledger holds is verified by a
//! rule of this crate, and none is taken because nobody defined it. Who
//! signs is a right of decision 0096's catalogue, the named
//! administrator's own key, or nobody yet ([`Signer`]); what a kind wants
//! beyond its signer is a consent of the velocity brake (decision 0097),
//! asked of [`atomos_brake::approval::Approvers::consent`] -- the one rule
//! of four eyes, the same here as at every executor.
//!
//! The fields of a kind are [`crate::entry`]'s. Some kinds' fields are
//! another row's to define -- the vault's and the directory's M9.43's, the
//! incidents' M4.42's, the lock list's M9.40's, erasure's M9.44's -- and
//! until then read as fields of the form alone (decision 0349).

use std::fmt;

use atomos_statement::{Malformed, Namespace};
use atomos_vault::administrator::rights::Right;

/// The ledger's name in every namespace: `atomos-project/<kind>`.
pub const LEDGER: &str = "atomos-project";

/// A kind of act, by its word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A proposal: a version of the project's files, after its parent.
    Version,
    /// A second administrator's approval of a version and its plan.
    Approval,
    /// A version published, onto the version published before it.
    Publish,
    /// An administrator admitted: their key, its days, their rights.
    Admission,
    /// An administrator's key renewed by the key before (Q-389).
    Renewal,
    /// An administrator removed.
    Removal,
    /// An administrator appointed anew to other rights.
    Grant,
    /// The project's recovery key vouched for, or replaced (Q-384).
    RecoveryKey,
    /// A use of the recovery key acknowledged by an owner independent of
    /// it.
    RecoveryAcknowledgement,
    /// A compartment of the vault written (research `project-store.md`
    /// §6.9).
    VaultWrite,
    /// A device admitted to the project (Q-486).
    DirectoryAdmission,
    /// A device's admission revoked (Q-486).
    DirectoryRevocation,
    /// A device named (Q-486).
    DirectoryName,
    /// A device given a network (Q-486, Q-487).
    DirectoryNetwork,
    /// An incident opened (decision 0083).
    IncidentOpen,
    /// An incident's event recorded (decision 0083).
    IncidentRecord,
    /// An incident's event acknowledged by a second administrator
    /// (decision 0083).
    IncidentAcknowledgement,
    /// An incident closed (decision 0083).
    IncidentClose,
    /// The lock list raised by the Management Server (Q-381).
    LockRaise,
    /// A body removed for good, its record kept (research
    /// `project-store.md` §6.10).
    Erase,
}

/// Who may sign an entry of a kind as its actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signer {
    /// An administrator holding the right on the whole project -- `full`
    /// holds every right -- or, where [`Kind::recovers`], the recovery
    /// key.
    Holder(Right),
    /// Any administrator the project admitted, whatever they hold.
    Administrator,
    /// The administrator the entry names, by their own key.
    Named,
    /// The Management Server's key, in scope: no key holds that role in
    /// the project ledger yet (roadmap M9.40, M9.56), so every such entry
    /// is refused.
    Plane,
}

impl Kind {
    /// Every kind, in the catalogue's order.
    pub const ALL: [Self; 20] = [
        Self::Version,
        Self::Approval,
        Self::Publish,
        Self::Admission,
        Self::Renewal,
        Self::Removal,
        Self::Grant,
        Self::RecoveryKey,
        Self::RecoveryAcknowledgement,
        Self::VaultWrite,
        Self::DirectoryAdmission,
        Self::DirectoryRevocation,
        Self::DirectoryName,
        Self::DirectoryNetwork,
        Self::IncidentOpen,
        Self::IncidentRecord,
        Self::IncidentAcknowledgement,
        Self::IncidentClose,
        Self::LockRaise,
        Self::Erase,
    ];

    /// The word its namespace names it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::Approval => "approval",
            Self::Publish => "publish",
            Self::Admission => "admin.admit",
            Self::Renewal => "admin.renew",
            Self::Removal => "admin.remove",
            Self::Grant => "admin.grant",
            Self::RecoveryKey => "recovery.key",
            Self::RecoveryAcknowledgement => "recovery.acknowledgement",
            Self::VaultWrite => "vault.write",
            Self::DirectoryAdmission => "directory.admission",
            Self::DirectoryRevocation => "directory.revocation",
            Self::DirectoryName => "directory.name",
            Self::DirectoryNetwork => "directory.network",
            Self::IncidentOpen => "incident.open",
            Self::IncidentRecord => "incident.record",
            Self::IncidentAcknowledgement => "incident.acknowledgement",
            Self::IncidentClose => "incident.close",
            Self::LockRaise => "lock.raise",
            Self::Erase => "erase",
        }
    }

    /// The kind `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == word)
    }

    /// Its namespace: the second line of its statements, and the namespace
    /// every signature over one is made in.
    ///
    /// # Errors
    ///
    /// None for a kind of the catalogue, whose words are all a namespace's
    /// (a test holds every one); the type is the form's.
    pub fn namespace(self) -> Result<Namespace, Malformed> {
        Namespace::new(LEDGER, self.word())
    }

    /// Who may sign it as its actor: publishing and everything of the
    /// administrators, the recovery key and the vault is an owner's
    /// (decision 0096); a device's admission, name and network the right
    /// `enrol`'s, its revocation `lock`'s (Q-486); an incident's events any
    /// administrator's, never a machine's key (decision 0083); a renewal
    /// the renewed key's own (decision 0060); raising the lock list the
    /// Management Server's (Q-381).
    #[must_use]
    pub const fn signer(self) -> Signer {
        match self {
            Self::Version
            | Self::Approval
            | Self::Publish
            | Self::Admission
            | Self::Removal
            | Self::Grant
            | Self::RecoveryKey
            | Self::RecoveryAcknowledgement
            | Self::VaultWrite
            | Self::Erase => Signer::Holder(Right::Full),
            Self::DirectoryAdmission | Self::DirectoryName | Self::DirectoryNetwork => {
                Signer::Holder(Right::Enrol)
            }
            Self::DirectoryRevocation => Signer::Holder(Right::Lock),
            Self::IncidentOpen
            | Self::IncidentRecord
            | Self::IncidentAcknowledgement
            | Self::IncidentClose => Signer::Administrator,
            Self::Renewal => Signer::Named,
            Self::LockRaise => Signer::Plane,
        }
    }

    /// Whether the recovery key may sign it as its actor, alone: an
    /// administrator admitted, where no owner can (decision 0060), and the
    /// recovery key replaced by itself.
    #[must_use]
    pub const fn recovers(self) -> bool {
        matches!(self, Self::Admission | Self::RecoveryKey)
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::rights::Right;

    use super::{Kind, LEDGER, Signer};

    #[test]
    fn every_kind_reads_back_from_its_word_and_is_a_namespace() {
        // Technique: exhaustive over the closed catalogue; oracle: one
        // word a kind, read back to it, each a kind of the form's
        // namespace in the ledger `atomos-project`.
        for kind in Kind::ALL {
            assert_eq!(Kind::read(kind.word()), Some(kind));
            let namespace = kind.namespace().expect("a namespace");
            assert_eq!(namespace.ledger(), LEDGER);
            assert_eq!(namespace.kind(), kind.word());
            assert_eq!(kind.to_string(), kind.word());
        }
        assert_eq!(Kind::read("admin"), None);
        assert_eq!(Kind::read("admin.revoke"), None);
    }

    #[test]
    fn every_kind_names_its_signer_as_research_s_table_and_the_rights_say() {
        // Technique: decision table; oracle: research `project-store.md`
        // §6.3's "signed by" column read with decision 0096's catalogue
        // (publishing, the administrators, the recovery key and the vault
        // are `full`'s), Q-486 (a device's acts `enrol`'s, its revocation
        // `lock`'s), decision 0083 (an incident's events an
        // administrator's) and Q-381 (the lock list the Management
        // Server's).
        let expected = |kind: Kind| match kind.word() {
            "admin.renew" => Signer::Named,
            "lock.raise" => Signer::Plane,
            "directory.revocation" => Signer::Holder(Right::Lock),
            word if word.starts_with("directory.") => Signer::Holder(Right::Enrol),
            word if word.starts_with("incident.") => Signer::Administrator,
            _ => Signer::Holder(Right::Full),
        };
        for kind in Kind::ALL {
            assert_eq!(kind.signer(), expected(kind), "{kind}");
            assert_eq!(
                kind.recovers(),
                matches!(kind.word(), "admin.admit" | "recovery.key"),
                "{kind}"
            );
        }
    }
}
