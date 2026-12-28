// SPDX-License-Identifier: Apache-2.0

//! The kinds of act the project ledger records, a closed catalogue
//! (research `project-store.md` §6.3, decision 0349 as amended on
//! 2026-12-27): each with its namespace and who may sign it as its actor --
//! its actor alone, by the right its kind asks (D-20261227-1912: no act needs
//! a second administrator's approval).
//!
//! Every kind is here, so that every entry a ledger holds is verified by a
//! rule of this crate, and none is taken because nobody defined it. Whether
//! a subject is admitted -- a device, a guest, a foreign device, an
//! administrator's key, the recovery key -- is no kind of this ledger: it
//! is an act of the admission register alone (decision 0379), and the
//! ledger asks the register who may sign ([`crate::verify`]). Who signs is
//! a right of decision 0096's catalogue held on the whole project, any
//! administrator on the register, or nobody yet ([`Signer`]).
//!
//! The fields of a kind are [`crate::entry`]'s. Some kinds' fields are
//! another row's to define -- the vault's M9.43's, the incidents' M4.42's,
//! the lock list's M9.40's, erasure's M9.44's -- and until then read as
//! fields of the form alone (decision 0349).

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
    /// A version published, onto the version published before it.
    Publish,
    /// A compartment of the vault written (research `project-store.md`
    /// §6.9).
    VaultWrite,
    /// An incident opened (decision 0083).
    IncidentOpen,
    /// An incident's event recorded (decision 0083).
    IncidentRecord,
    /// An incident closed, with a sentence why (decision 0083 as
    /// D-20261227-1912 amends it).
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
    /// holds every right.
    Holder(Right),
    /// Any administrator the register lists, whatever they hold.
    Administrator,
    /// The Management Server's key, in scope: no key holds that role in
    /// the project ledger yet (roadmap M9.40, M9.56), so every such entry
    /// is refused.
    Plane,
}

impl Kind {
    /// Every kind, in the catalogue's order.
    pub const ALL: [Self; 8] = [
        Self::Version,
        Self::Publish,
        Self::VaultWrite,
        Self::IncidentOpen,
        Self::IncidentRecord,
        Self::IncidentClose,
        Self::LockRaise,
        Self::Erase,
    ];

    /// The word its namespace names it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::Publish => "publish",
            Self::VaultWrite => "vault.write",
            Self::IncidentOpen => "incident.open",
            Self::IncidentRecord => "incident.record",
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

    /// Who may sign it as its actor, alone: publishing, the vault and
    /// erasure an owner's (decision 0096); an incident opened and its
    /// events recorded any administrator's, never a machine's key
    /// (decision 0083); an incident closed an owner's, the one it concerns
    /// among them (D-20261227-1912); raising the lock list the
    /// Management Server's (Q-381).
    #[must_use]
    pub const fn signer(self) -> Signer {
        match self {
            Self::Version
            | Self::Publish
            | Self::VaultWrite
            | Self::IncidentClose
            | Self::Erase => Signer::Holder(Right::Full),
            Self::IncidentOpen | Self::IncidentRecord => Signer::Administrator,
            Self::LockRaise => Signer::Plane,
        }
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
        assert_eq!(Kind::read("incident"), None);
    }

    #[test]
    fn every_kind_names_its_one_signer_as_the_decisions_say() {
        // Technique: decision table; oracle: research `project-store.md`
        // §6.3's "signed by" column read with decision 0096's catalogue
        // (publishing, the vault and erasure are `full`'s), decision 0083
        // (an incident opened and its events an administrator's),
        // D-20261227-1912 (no approval and no second administrator's
        // acknowledgement is a kind; an incident is closed by one owner)
        // and Q-381 (the lock list the Management Server's).
        let expected = |kind: Kind| match kind.word() {
            "lock.raise" => Signer::Plane,
            "incident.open" | "incident.record" => Signer::Administrator,
            _ => Signer::Holder(Right::Full),
        };
        for kind in Kind::ALL {
            assert_eq!(kind.signer(), expected(kind), "{kind}");
        }
        for gone in ["approval", "incident.acknowledgement"] {
            assert_eq!(Kind::read(gone), None, "{gone}");
        }
    }
}
