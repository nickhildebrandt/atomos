// SPDX-License-Identifier: Apache-2.0

//! References into the vault.
//!
//! A configuration never holds a secret. It holds the **name** of a vault
//! entry, written `vault:<entry>`, and the value is fetched when the system
//! needs it.
//!
//! This is a type rather than a check, and deliberately so. A check can be
//! forgotten when a new field arrives; a type cannot -- a field declared as
//! [`VaultRef`] does not read a WLAN passphrase typed in by hand, and the
//! refusal says what to do instead. That is the difference between a rule and
//! a rule that holds.
//!
//! The refusal comes from reading, which precedes every check: a passphrase
//! typed where its reference belongs is refused before any check of the
//! configuration says a mistake, so that it does not stay in the file -- and
//! in whatever the file is committed to -- while that mistake is fixed. What
//! reading refuses before it is only what makes the file unreadable: a
//! mistake of the text earlier in it, or in the project's file, read first.
//! It names the file, the line and the column (the reader places it at the
//! value), and never the value, nor its length: written in that place, the
//! value is the secret.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer};

/// The longest entry name the vault keeps.
const LONGEST: usize = atomos_brake::kept::NAME;

/// What every reference starts with.
const PREFIX: &str = "vault:";

/// The name of a vault entry, as `vault:<entry>` names it: never anything
/// else, since nothing else reads as one.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultRef {
    entry: String,
}

/// The reference as it is written, by the debug form too.
impl fmt::Debug for VaultRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VaultRef").field(&self.to_string()).finish()
    }
}

impl VaultRef {
    /// The entry name, without the `vault:` prefix.
    #[must_use]
    pub fn entry(&self) -> &str {
        &self.entry
    }
}

/// Why a text is not a vault reference: said without the text, which may be
/// the secret itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// Text that does not start with `vault:`: in the place of a reference,
    /// the secret itself.
    #[error(
        "a value where a vault reference belongs, not repeated here: written in this place, it \
         is the secret itself; expected vault:<entry>, such as vault:wifi-passphrase. Secrets \
         are never written in the configuration: put it in the vault with `atomos vault set \
         <configuration> <entry>`, name the entry here, and take it out of the file -- and out \
         of its history, if the file is in version control"
    )]
    NotAReference,
    /// A reference whose entry name the vault would not keep.
    #[error(
        "a vault reference whose entry is not a usable entry name, not repeated here; expected \
         vault:<entry>, such as vault:wifi-passphrase. An entry is named as everything is \
         (docs/schema/rules.md#names), as the vault keeps it: {}",
        super::units::name_expected(LONGEST)
    )]
    UnusableEntry,
}

impl FromStr for VaultRef {
    type Err = Refused;

    fn from_str(written: &str) -> Result<Self, Refused> {
        let entry = written.strip_prefix(PREFIX).ok_or(Refused::NotAReference)?;
        // A name as every name is written. The vault holds underscores too,
        // for the entries atomos keeps itself -- `ca_root`,
        // `wireguard_<network>` -- which no reference can then name by
        // mistake.
        if atomos_brake::kept::is_name(entry, LONGEST) {
            Ok(Self {
                entry: entry.to_owned(),
            })
        } else {
            Err(Refused::UnusableEntry)
        }
    }
}

impl fmt::Display for VaultRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}{}", self.entry)
    }
}

impl<'de> Deserialize<'de> for VaultRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{LONGEST, Refused, VaultRef};

    #[test]
    fn a_reference_is_read_by_its_entry_and_written_as_it_was() {
        // Partition: the one form that reads, `vault:` and a name.
        let reference: VaultRef = "vault:office-wifi".parse().expect("a reference");
        assert_eq!(reference.entry(), "office-wifi");
        assert_eq!(reference.to_string(), "vault:office-wifi");
        assert_eq!(format!("{reference:?}"), "VaultRef(\"vault:office-wifi\")");
    }

    #[test]
    fn text_without_the_prefix_is_refused_as_the_secret_itself() {
        // Partition: anything not starting `vault:` -- a passphrase, the
        // empty text, a prefix in another case or with a space.
        for written in ["hunter2", "", "Vault:wifi", " vault:wifi", "vault wifi"] {
            assert_eq!(
                written.parse::<VaultRef>(),
                Err(Refused::NotAReference),
                "{written:?}"
            );
        }
    }

    #[test]
    fn an_entry_the_vault_would_not_keep_is_refused_at_its_bounds() {
        // Boundary: the longest name the vault keeps reads, one more does
        // not; the name rule's other edges likewise.
        let longest = format!("vault:a{}", "b".repeat(LONGEST - 1));
        assert!(longest.parse::<VaultRef>().is_ok(), "{LONGEST} characters");
        for written in [
            format!("vault:a{}", "b".repeat(LONGEST)),
            "vault:".to_owned(),
            "vault:Wifi".to_owned(),
            "vault:wifi psk".to_owned(),
            "vault:1wifi".to_owned(),
            "vault:ca_root".to_owned(),
        ] {
            assert_eq!(
                written.parse::<VaultRef>(),
                Err(Refused::UnusableEntry),
                "{written:?}"
            );
        }
    }

    #[test]
    fn a_refusal_says_what_to_write_and_neither_the_value_nor_its_length() {
        // The value is 23 characters; neither it, a part of it, nor that
        // count is in what is said.
        let typed = "correct-horse-battery-9";
        let said = typed.parse::<VaultRef>().expect_err("refused").to_string();
        assert!(!said.contains("horse") && !said.contains("23"), "{said}");
        for part in ["vault:<entry>", "atomos vault set", "out of its history"] {
            assert!(said.contains(part), "{part:?} in {said}");
        }
        let said = Refused::UnusableEntry.to_string();
        assert!(said.contains("docs/schema/rules.md#names"), "{said}");
        assert!(
            said.contains(&format!("{LONGEST} characters at most")),
            "{said}"
        );
    }
}
