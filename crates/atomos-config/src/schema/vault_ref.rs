// SPDX-License-Identifier: Apache-2.0

//! References into the vault.
//!
//! A configuration never holds a secret. It holds the **name** of a vault
//! entry, written `vault:<entry>`, and the value is fetched when the system
//! needs it.
//!
//! This is a type rather than a check, and deliberately so. A check can be
//! forgotten when a new field arrives; a type cannot — a field declared as
//! [`VaultRef`] will not accept a WLAN passphrase typed in by hand, and the
//! error says what to do instead. That is the difference between a rule and a
//! rule that holds.

use std::fmt;

use atomos_yaml::Spanned;
use serde::{Deserialize, Deserializer};

use super::at;
use crate::error::Error;
use crate::schema::registry::{Shape, Shaped, Value};

/// The longest entry name the vault keeps.
const LONGEST: usize = atomos_brake::kept::NAME;

/// The name of a vault entry.
///
/// Read as whatever was written, and checked by the check step rather than by
/// the parser: a parse error quotes the line it is about, and when somebody
/// typed the secret itself where the reference belongs, that line is the
/// secret. The check step names the line and never repeats what is on it.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultRef {
    written: String,
}

impl Shaped for VaultRef {
    const SHAPE: Shape = Shape::Value(Value::Secret);
}

/// The reference, never the value: a configuration printed for debugging is
/// printed with whatever was written in it, and a passphrase typed where its
/// reference belongs would be printed with it.
impl fmt::Debug for VaultRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.written.starts_with("vault:") {
            f.debug_tuple("VaultRef").field(&self.written).finish()
        } else {
            f.write_str("VaultRef(<not a reference, not shown>)")
        }
    }
}

impl VaultRef {
    /// The entry name, without the `vault:` prefix. Meaningful once the check
    /// step has accepted the configuration.
    #[must_use]
    pub fn entry(&self) -> &str {
        self.written.strip_prefix("vault:").unwrap_or_default()
    }
}

/// Refuse a value that is not a vault reference, or one whose entry name the
/// vault would not keep.
///
/// # Errors
///
/// [`Error::Invalid`] at the value, which it does not quote.
pub(crate) fn validate(
    path: &str,
    field: &str,
    reference: &Spanned<VaultRef>,
) -> Result<(), Error> {
    let refuse = |problem: &str, found: String, remedy: &str| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(reference),
            field: field.to_owned(),
            problem: problem.to_owned(),
            expected: "vault:<entry>, such as vault:wifi-passphrase".to_owned(),
            found,
            remedy: remedy.to_owned(),
        }
        .at())
    };
    let Some(entry) = reference.value.written.strip_prefix("vault:") else {
        return refuse(
            "a value where a vault reference belongs",
            "a value, not repeated here: written in this place, it is the secret itself".to_owned(),
            "secrets are never written in the configuration. Put it in the vault with \
             `atomos vault set <configuration> <entry>`, name the entry here, and take it out \
             of the file -- and out of its history, if the file is in version control",
        );
    };
    // A name as every name is written. The vault holds underscores too, for
    // the entries atomos keeps itself -- `ca_issuing_<machine>`, `wireguard_<network>` --
    // which no reference can then name by mistake.
    let usable = atomos_brake::kept::is_name(entry, LONGEST);
    if usable {
        return Ok(());
    }
    refuse(
        "not a usable entry name",
        unusable(entry),
        "an entry is named as everything is (docs/schema/rules.md#names): lowercase letters, \
         digits and hyphens, a letter first, as the vault keeps it",
    )
}

/// What makes `entry` no name the vault keeps, by the rule it breaks and
/// never by its text: what follows `vault:` in a refused reference is where
/// a person who mistypes pastes the secret itself (D-20261225-0413-6).
fn unusable(entry: &str) -> String {
    let why = if entry.is_empty() {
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
    };
    format!("{why}, not repeated here: what follows `vault:` may be the secret itself")
}

impl fmt::Display for VaultRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "vault:{}", self.entry())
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
        // Any text is read, checked by the check step, which never repeats
        // it ([`validate`]).
        let written = String::deserialize(deserializer)?;
        Ok(Self { written })
    }
}

#[cfg(test)]
mod tests {
    use super::VaultRef;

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
            let found = super::unusable(entry);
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
        let validated = |written: &str| {
            let reference: atomos_yaml::Spanned<VaultRef> =
                atomos_yaml::read(written).expect("any text is read");
            super::validate("gw.atomos.yaml", "networks.wifi.passphrase", &reference)
        };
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
    fn a_value_read_where_a_reference_belongs_is_not_printed_for_debugging() {
        // Between reading and the check step, the value is whatever was typed;
        // a configuration printed then must not carry the secret with it.
        let typed: VaultRef = atomos_yaml::read("hunter2").expect("any text is read");
        let printed = format!("{typed:?}");
        assert!(!printed.contains("hunter2"), "{printed}");
        assert_eq!(typed.entry(), "", "and it names no entry");
    }
}
