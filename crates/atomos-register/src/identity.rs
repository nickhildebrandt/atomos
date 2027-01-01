// SPDX-License-Identifier: Apache-2.0

//! A subject of the register and its identity id (decision 0379 item 2):
//! SHA-256 over the project, the subject's kind and its public identity --
//! an atomos device's endorsement key's public area, a foreign `WireGuard`
//! device's key, an administrator's key, a locked key's digest -- so that
//! one TPM is never linked across projects, and a relying party that holds
//! an id checks that the key presented to it is the one the register names
//! for it.

use std::fmt;

use atomos_cryptography::digest::framed;

/// What a subject of the register is (decision 0379 item 1), in the order
/// every list of them is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    /// An atomos device, known by its TPM's endorsement key.
    Device,
    /// A guest: an atomos virtual machine, known by its virtual TPM.
    Guest,
    /// A device atomos does not build (Q-487), known by its `WireGuard` key.
    Foreign,
    /// An administrator's key.
    Administrator,
    /// An instance of the management plane.
    Plane,
    /// An issuing certificate authority.
    Authority,
    /// A service's certificate.
    Service,
    /// A leaf key, by its digest alone -- a person's SSH key, an
    /// administrator's key, a backup's client key --, locked and unlocked
    /// into the one list of locked keys and naming no one (the
    /// coordinator's L2 on simpler-r30, 2026-12-30): its public identity is
    /// the SHA-256 of the key's public encoding in its own form.
    Key,
}

impl Subject {
    /// Every kind, in the catalogue's order.
    pub const ALL: [Self; 8] = [
        Self::Device,
        Self::Guest,
        Self::Foreign,
        Self::Administrator,
        Self::Plane,
        Self::Authority,
        Self::Service,
        Self::Key,
    ];

    /// The word an act writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Guest => "guest",
            Self::Foreign => "foreign",
            Self::Administrator => "administrator",
            Self::Plane => "plane",
            Self::Authority => "authority",
            Self::Service => "service",
            Self::Key => "key",
        }
    }

    /// The kind `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == word)
    }

    /// It with its article, as a sentence names a subject of the kind.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Device => "a device",
            Self::Guest => "a guest",
            Self::Foreign => "a foreign device",
            Self::Administrator => "an administrator's key",
            Self::Plane => "a plane instance",
            Self::Authority => "an issuing authority",
            Self::Service => "a service's certificate",
            Self::Key => "a key",
        }
    }

    /// Whether it is a machine a person can lose: one a lock, an unlock and
    /// a wipe apply to, besides an admission and a revoke -- a device and a
    /// guest; a foreign device is locked and unlocked, never wiped by atomos.
    #[must_use]
    pub const fn is_machine(self) -> bool {
        matches!(self, Self::Device | Self::Guest | Self::Foreign)
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// An identity id: the SHA-256 of the project, the subject's kind and its
/// public identity, named by their parts ([`framed`], in the domain
/// [`DOMAIN`]), so that no two triples hash the same bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(pub [u8; 32]);

/// The domain an identity id is named in.
pub const DOMAIN: &str = "atomos register identity";

impl Id {
    /// The id of the subject of `kind` whose public identity is `public`,
    /// in the project `project`.
    #[must_use]
    pub fn of(project: &str, kind: Subject, public: &[u8]) -> Self {
        Self(framed(
            DOMAIN,
            &[project.as_bytes(), kind.word().as_bytes(), public],
        ))
    }

    /// The id `written` says, as [`Display`](fmt::Display) writes it: 64
    /// lowercase hexadecimal digits, and nothing else.
    #[must_use]
    pub fn read(written: &str) -> Option<Self> {
        atomos_hexadecimal::decode(written).ok().map(Self)
    }
}

impl fmt::Display for Id {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Id, Subject};

    #[test]
    fn every_kind_reads_back_from_its_word_and_no_other_word_is_one() {
        for kind in Subject::ALL {
            assert_eq!(Subject::read(kind.word()), Some(kind));
            assert_eq!(kind.to_string(), kind.word());
        }
        assert_eq!(Subject::read("Device"), None);
        assert_eq!(Subject::read("person"), None);
    }

    #[test]
    fn a_machine_is_a_device_a_guest_or_a_foreign_device() {
        let machines: Vec<Subject> = Subject::ALL
            .into_iter()
            .filter(|kind| kind.is_machine())
            .collect();
        assert_eq!(
            machines,
            [Subject::Device, Subject::Guest, Subject::Foreign]
        );
    }

    #[test]
    fn an_id_is_the_known_answer_of_its_length_prefixed_parts() {
        // SHA-256 over le64(24) "atomos register identity" le64(6) "office"
        // le64(6) "device" le64(3) "ek!", computed apart from this crate
        // (Python's hashlib).
        let id = Id::of("office", Subject::Device, b"ek!");
        assert_eq!(
            id.to_string(),
            "e7ca2dd4bd943323cdde776e51e4428636b3b5aa43b0da742540577af82937f3"
        );
        assert_eq!(Id::read(&id.to_string()), Some(id));
    }

    #[test]
    fn an_id_reads_only_as_sixty_four_lowercase_hexadecimal_digits() {
        let id = Id([0xab; 32]);
        assert_eq!(Id::read(&"ab".repeat(32)), Some(id));
        assert_eq!(Id::read(&"AB".repeat(32)), None);
        assert_eq!(Id::read(&"ab".repeat(31)), None);
        assert_eq!(Id::read(&format!("{} ", "ab".repeat(32))), None);
        assert_eq!(Id::read(&"ag".repeat(32)), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_project_the_kind_and_the_identity_each_change_the_id(
            project in "[a-z]{1,8}",
            other in "[a-z]{1,8}",
            public in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let id = Id::of(&project, Subject::Device, &public);
            prop_assert_eq!(id, Id::of(&project, Subject::Device, &public));
            prop_assert_ne!(id, Id::of(&project, Subject::Guest, &public));
            if other != project {
                prop_assert_ne!(id, Id::of(&other, Subject::Device, &public));
            }
            let mut changed = public.clone();
            changed.push(0);
            prop_assert_ne!(id, Id::of(&project, Subject::Device, &changed));
        }
    }
}
