// SPDX-License-Identifier: Apache-2.0

//! Whose table and history the permission service keeps: a person's
//! [`Account`], by an immutable random identifier, never by the uid
//! (permissionseverywhere section 3, weak spot 5; decision 0274, section 4
//! as amended 2026-12-28).
//!
//! A uid is given again: an account removed from the image frees its uid,
//! and the next account given it -- on a machine that skipped the version
//! that removed the first -- would find the first person's answers kept
//! for it. An account's identifier is 128 bits drawn once from the
//! cryptography's random source and never given to another: atomos
//! Identity's identifier of a person who logs in through it. Where a local
//! person's comes from, and that a table whose account is gone is removed,
//! are the permission service's (roadmap M22.174), which hands it here;
//! nothing writes one yet. The service names the person's files by it,
//! [`Account::table`] and [`Account::history`] under [`crate::STATE`].

use std::fmt;
use std::path::PathBuf;

/// A person's account, by the 128 bits it is given once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Account([u8; 16]);

impl Account {
    /// The account these bits are given to.
    #[must_use]
    pub const fn new(bits: [u8; 16]) -> Self {
        Self(bits)
    }

    /// Its bits.
    #[must_use]
    pub const fn bits(self) -> [u8; 16] {
        self.0
    }

    /// Where its table is kept: `<account>` under [`crate::STATE`].
    #[must_use]
    pub fn table(self) -> PathBuf {
        PathBuf::from(crate::STATE).join(self.to_string())
    }

    /// Where its history is kept, beside its table: `<account>.history`
    /// under [`crate::STATE`].
    #[must_use]
    pub fn history(self) -> PathBuf {
        PathBuf::from(crate::STATE).join(format!("{self}.history"))
    }
}

impl fmt::Display for Account {
    /// Its bits as 32 lowercase hexadecimal digits: a name of a file that
    /// no uid's decimal digits can be.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::Account;

    /// Verifies: REQ-PERM-287. Technique: two accounts, one of every bit and one of none. Oracle:
    /// the identifier's bits in hexadecimal, as written by hand.
    ///
    /// A person's table and history are named by their account's identifier, never by a uid that a
    /// later account may be given (permissionseverywhere section 3, weak spot 5).
    #[test]
    fn a_person_s_files_are_named_by_the_account_s_bits() {
        let ada = Account::new([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ]);
        assert_eq!(ada.to_string(), "0123456789abcdeffedcba9876543210");
        assert_eq!(
            ada.table(),
            Path::new("/var/lib/atomos-permissions/0123456789abcdeffedcba9876543210")
        );
        assert_eq!(
            ada.history(),
            Path::new("/var/lib/atomos-permissions/0123456789abcdeffedcba9876543210.history")
        );
        assert_eq!(Account::new(ada.bits()), ada);
        let none = Account::new([0; 16]);
        assert_eq!(none.to_string(), "0".repeat(32));
        assert_ne!(none.table(), ada.table());
    }
}
