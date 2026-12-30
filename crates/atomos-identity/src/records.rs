// SPDX-License-Identifier: Apache-2.0

//! The directory's records: the four kinds of runtime data Identity owns
//! (Q-356) -- persons, groups, devices and assignments of roles -- and the
//! identifiers they are kept under.
//!
//! Every person, group and device is kept under an [`Identifier`] the act
//! that adds it gives, never under its name: a name may be given again once
//! its holder is removed, and what referred to the holder -- an entry of the
//! ledger, a token's subject, a provider's record of it by SCIM -- must
//! never come to mean the next one (RFC 7643 section 3.1: an `id` is stable
//! and never reassigned; REQ-IDENTITY-320). The act carries it, so that the
//! same acts played again give the same directory.

use std::fmt;

use crate::names::{AccountName, DeviceName, DisplayName, Mail, RoleName};

/// The 128 bits a record is kept under, as the act that adds it gives them:
/// drawn by the caller from the cryptography's random source, as a version 4
/// UUID is (RFC 9562), and written as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identifier([u8; 16]);

impl Identifier {
    /// The identifier these bytes are.
    #[must_use]
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    #[must_use]
    pub const fn bytes(self) -> [u8; 16] {
        self.0
    }
}

impl fmt::Display for Identifier {
    /// RFC 9562's text: 32 hexadecimal digits in lower case, in groups of 8,
    /// 4, 4, 4 and 12 joined by hyphens.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digits = atomos_hexadecimal::encode(self.0);
        write!(
            formatter,
            "{}-{}-{}-{}-{}",
            &digits[..8],
            &digits[8..12],
            &digits[12..16],
            &digits[16..20],
            &digits[20..]
        )
    }
}

/// A person's identifier: what every membership and device that names the
/// person names, typed so that no group's or device's stands in its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PersonIdentifier(pub Identifier);

/// A group's identifier, typed as [`PersonIdentifier`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupIdentifier(pub Identifier);

/// A device's identifier, typed as [`PersonIdentifier`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceIdentifier(pub Identifier);

/// Where a person is in their life in the directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifeCycle {
    /// The person holds the roles of their groups.
    Active,
    /// The person holds no role, keeps their memberships and devices, and
    /// may be removed (REQ-IDENTITY-317).
    Disabled,
}

impl LifeCycle {
    /// Its word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
        }
    }
}

/// A person of the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// Their account's name, which no other person or group holds and no
    /// image of the project uses (REQ-IDENTITY-312, REQ-IDENTITY-313).
    pub name: AccountName,
    /// What they are called where people read it.
    pub display_name: DisplayName,
    /// Their mail address, held by no other person, where they have one.
    pub mail: Option<Mail>,
    /// Where they are in their life in the directory.
    pub life_cycle: LifeCycle,
}

/// A group of the directory: a name, its members persons alone
/// ([`Membership`]), and the roles assigned to it ([`Assignment`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// Its name, which no person or other group holds and no image of the
    /// project uses.
    pub name: AccountName,
}

/// A device of the directory: its identity and the person it belongs to,
/// where it belongs to one (Q-486, Q-487); its register, compliance and
/// approvals are roadmap M6.11's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its name, which no other device holds.
    pub name: DeviceName,
    /// The person it belongs to.
    pub owner: Option<PersonIdentifier>,
}

/// A person's membership of a group: a group's members are persons alone,
/// so no group is ever a member of another (REQ-IDENTITY-316).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Membership {
    /// The group.
    pub group: GroupIdentifier,
    /// The person who is its member.
    pub person: PersonIdentifier,
}

/// A role of the catalogue assigned to a group: the one way a person comes
/// to hold a role, by being a member of the group (Q-356, roadmap M6.15 as
/// the owner changed it on 2026-12-22; REQ-IDENTITY-315).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Assignment {
    /// The group the role is assigned to.
    pub group: GroupIdentifier,
    /// The role.
    pub role: RoleName,
}

#[cfg(test)]
mod tests {
    use super::{Identifier, LifeCycle};

    /// Verifies: REQ-IDENTITY-320. Technique: partition. Oracle: specification.
    #[test]
    fn an_identifier_is_written_as_rfc_9562_writes_a_uuid() {
        let identifier = Identifier::new([
            0xf8, 0x1d, 0x4f, 0xae, 0x7d, 0xec, 0x11, 0xd0, 0xa7, 0x65, 0x00, 0xa0, 0xc9, 0x1e,
            0x6b, 0xf6,
        ]);
        // RFC 9562 section 4's example.
        assert_eq!(
            identifier.to_string(),
            "f81d4fae-7dec-11d0-a765-00a0c91e6bf6"
        );
        assert_eq!(Identifier::new(identifier.bytes()), identifier);
    }

    /// Verifies: REQ-IDENTITY-319. Technique: partition. Oracle: specification.
    #[test]
    fn each_stage_of_a_person_s_life_has_its_word() {
        assert_eq!(LifeCycle::Active.word(), "active");
        assert_eq!(LifeCycle::Disabled.word(), "disabled");
    }
}
