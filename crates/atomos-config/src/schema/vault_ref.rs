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

use crate::schema::registry::{Shape, Shaped, Value};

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

impl Shaped for VaultRef {
    const SHAPE: Shape = Shape::Value(Value::Secret);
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
/// the secret itself. Said on one line, its parts as [`Refused::said`]
/// gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// Text that does not start with `vault:`: in the place of a reference,
    /// the secret itself.
    #[error("{}", self.said())]
    NotAReference,
    /// A reference whose entry name the vault would not keep: said by the
    /// rule the name breaks ([`unusable`]), never by its text.
    #[error("{}", self.said())]
    UnusableEntry(&'static str),
}

impl Refused {
    /// The refusal's parts, as a value refused at its field is shown
    /// (D-20261225-0413-6): what is wrong, what is taken, what was there by
    /// its kind -- never the text -- and what to do.
    #[must_use]
    pub fn said(self) -> atomos_yaml::Refused {
        let expected = "vault:<entry>, such as vault:wifi-passphrase".to_owned();
        match self {
            Self::NotAReference => atomos_yaml::Refused {
                problem: "a value where a vault reference belongs".to_owned(),
                expected,
                found: "a value, not repeated here: written in this place, it is the secret \
                        itself"
                    .to_owned(),
                help: "secrets are never written in the configuration. Put it in the vault \
                       with `atomos vault set <configuration> <entry>`, name the entry here, \
                       and take it out of the file -- and out of its history, if the file is \
                       in version control"
                    .to_owned(),
            },
            Self::UnusableEntry(why) => atomos_yaml::Refused {
                problem: "not a usable entry name".to_owned(),
                expected,
                found: format!(
                    "{why}, not repeated here: what follows `vault:` may be the secret itself"
                ),
                help: "an entry is named as everything is (docs/schema/rules.md#names): \
                       lowercase letters, digits and hyphens, a letter first, as the vault \
                       keeps it"
                    .to_owned(),
            },
        }
    }
}

impl FromStr for VaultRef {
    type Err = Refused;

    fn from_str(written: &str) -> Result<Self, Refused> {
        let entry = written.strip_prefix(PREFIX).ok_or(Refused::NotAReference)?;
        // A name as every name is written. The vault holds underscores too,
        // for the entries atomos keeps itself -- `ca_issuing_<machine>`,
        // `wireguard_<network>` -- which no reference can then name by
        // mistake.
        if atomos_brake::kept::is_name(entry, LONGEST) {
            Ok(Self {
                entry: entry.to_owned(),
            })
        } else {
            Err(Refused::UnusableEntry(unusable(entry)))
        }
    }
}

/// What makes `entry` no name the vault keeps, by the rule it breaks and
/// never by its text: what follows `vault:` in a refused reference is where
/// a person who mistypes pastes the secret itself (D-20261225-0413-6).
fn unusable(entry: &str) -> &'static str {
    if entry.is_empty() {
        "nothing"
    } else if entry.chars().count() > LONGEST {
        "longer than an entry's name may be"
    } else if entry.chars().any(char::is_whitespace) {
        "a name with a space in it"
    } else if entry.chars().any(|letter| letter.is_ascii_uppercase()) {
        "a name with a capital letter in it"
    } else if !entry.starts_with(|first: char| first.is_ascii_lowercase()) {
        "a name that does not begin with a letter"
    } else if entry.ends_with('-') {
        "a name that ends with a hyphen"
    } else {
        "a name with a character other than a lowercase letter, a digit or a hyphen in it"
    }
}

impl fmt::Display for VaultRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}{}", self.entry)
    }
}

/// The canonical form writes the reference, `vault:<entry>`, never the text
/// read where it stood: the check step has accepted it by then, and a value
/// typed in its place is not carried further.
impl serde::Serialize for VaultRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for VaultRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let written = String::deserialize(deserializer)?;
        // Refused as the value is read, its parts handed to the reader
        // whole: shown as every value refused at its field is.
        written
            .parse()
            .map_err(|refused: Refused| atomos_yaml::refuse(refused.said()))
    }
}

#[cfg(test)]
mod tests {
    use super::{LONGEST, Refused, VaultRef};

    /// Partition: each rule of a name broken, and none. Oracle: the rule's
    /// own words; the text after `vault:` never among them.
    #[test]
    fn a_refused_entry_is_said_by_the_rule_it_breaks_never_by_its_text() {
        let long = "x".repeat(super::LONGEST + 1);
        for (entry, said) in [
            ("", "nothing"),
            (long.as_str(), "longer than"),
            ("pppoe isp XYZZY", "a space"),
            ("PppoeXYZZY", "a capital letter"),
            ("9xyzzy", "does not begin with a letter"),
            ("xyzzy-", "ends with a hyphen"),
            ("xy_zzy", "a character other than"),
        ] {
            let found = Refused::UnusableEntry(super::unusable(entry)).to_string();
            assert!(found.contains(said), "{entry:?}: {found}");
            assert!(
                entry.is_empty() || !found.contains(entry),
                "{entry:?}: {found}"
            );
            assert!(
                !found.contains("XYZZY") && !found.contains("xyzzy"),
                "{found}"
            );
        }
    }

    /// Verifies: Q-397, decision 0268 (class S: the entries that never go
    /// onto a machine). Technique: partition -- each such entry, and a
    /// name a person gives. Oracle: specification: a reference names an
    /// entry as a person names one, which none of
    /// `atomos_vault::NEVER_ON_A_MACHINE` is, so no field of a
    /// configuration can bring one onto a machine.
    #[test]
    fn no_reference_names_an_entry_that_never_goes_onto_a_machine() {
        let validated = |written: &str| written.parse::<VaultRef>();
        for entry in atomos_vault::NEVER_ON_A_MACHINE {
            assert!(validated(&format!("vault:{entry}")).is_err(), "{entry}");
        }
        assert!(validated("vault:wifi-passphrase").is_ok());
    }

    #[test]
    fn a_reference_is_read_by_any_reader_as_its_text() {
        let read: VaultRef = atomos_json::from_str("\"vault:wifi\"").expect("text");
        assert_eq!(read.entry(), "wifi");
    }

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
            "vault:ca_issuing_gw".to_owned(),
        ] {
            assert!(
                matches!(written.parse::<VaultRef>(), Err(Refused::UnusableEntry(_))),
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
        let said = Refused::UnusableEntry("nothing").to_string();
        assert!(said.contains("docs/schema/rules.md#names"), "{said}");
        assert!(
            said.contains("lowercase letters, digits and hyphens"),
            "{said}"
        );
    }
}
