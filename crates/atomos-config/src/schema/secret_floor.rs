// SPDX-License-Identifier: Apache-2.0

//! The least a secret must be, by the role its field gives it.
//!
//! A configuration holds the name of a vault entry, never the secret
//! ([`super::VaultRef`]), so `validate` cannot see how strong a secret is.
//! What reads the vault can: the build of a machine of a project, which puts
//! each entry its configuration refers to into the machine's own vault, and
//! `atomos test`, which hands the access points it stands for their
//! passphrases. Both hold every secret to the floor of the field that refers
//! to it, here -- the one place every such floor lives (the cryptography
//! standard of 2026-12-13, 5.2), so that a floor added is held wherever a
//! secret is read.
//!
//! What a refusal says names the entry and the field, and never the secret
//! nor its length: a length is a fact about a secret.

use std::fmt;

/// What a floor counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Measure {
    /// Unicode scalar values of text: what a person types, and what a
    /// passphrase's guidance counts (NIST SP 800-63B-4, 3.1.1.2). A secret
    /// that is not UTF-8 has no characters, and reaches no floor of them.
    Characters,
    /// Bytes, for a key: what a cryptographic strength is.
    Bytes,
}

impl fmt::Display for Measure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Characters => "characters",
            Self::Bytes => "bytes",
        })
    }
}

/// The least the secret of one field must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    /// The field whose secret it holds, as the file writes it and
    /// [`super::Reference::field`] names it.
    pub field: &'static str,
    /// The least it must be, in `measure`.
    pub least: usize,
    /// What `least` counts.
    pub measure: Measure,
    /// Why, in a sentence a refusal ends with.
    pub because: &'static str,
}

/// The field a WLAN's passphrase is written in.
pub const WIFI_PASSPHRASE: &str = "networks.wifi.passphrase";

/// A WLAN's passphrase, which SAE alone is joined with.
pub const SAE_PASSPHRASE: Floor = Floor {
    field: WIFI_PASSPHRASE,
    least: 12,
    measure: Measure::Characters,
    because: "SAE takes the guessing of a passphrase off the air, where WPA2 let an \
              eavesdropper guess offline, but not off the access point: every guess costs an \
              exchange with it, and a short passphrase is within reach of guessing online \
              all the same (the cryptography standard of 2026-12-13, 5.2)",
};

/// Every floor a secret is held to.
pub const FLOORS: &[Floor] = &[SAE_PASSPHRASE];

/// Why a secret falls short of its floor: named by the vault's entry and the
/// place that refers to it, never by the secret, nor its length.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Fewer characters or bytes than the floor.
    #[error(
        "the vault's entry {entry:?}, which {place} refers to, is shorter than the {} {} {} \
         needs: {}. Put a longer one in with `atomos vault set`, or have one made with \
         `atomos vault set --generate`",
        floor.least,
        floor.measure,
        floor.field,
        floor.because
    )]
    Short {
        /// The vault's entry.
        entry: String,
        /// Where its field refers to it.
        place: String,
        /// The floor it falls short of.
        floor: Floor,
    },
    /// Not text, where the floor counts characters or text is asked for.
    #[error(
        "the vault's entry {entry:?}, which {place} refers to, is not text, and {field} is a \
         passphrase: put it in again with `atomos vault set`"
    )]
    NotText {
        /// The vault's entry.
        entry: String,
        /// Where its field refers to it.
        place: String,
        /// The field.
        field: &'static str,
    },
}

impl Floor {
    /// The floor of `field`, where it has one.
    #[must_use]
    pub fn of(field: &str) -> Option<&'static Self> {
        FLOORS.iter().find(|floor| floor.field == field)
    }

    /// Why `secret`, the vault's entry `entry`, falls short of it -- `place`
    /// being where its field refers to it -- or nothing where it reaches it.
    #[must_use]
    pub fn refused(&self, entry: &str, place: &str, secret: &[u8]) -> Option<Error> {
        let size = match self.measure {
            Measure::Characters => match std::str::from_utf8(secret) {
                Ok(text) => text.chars().count(),
                Err(_) => return Some(self.not_text(entry, place)),
            },
            Measure::Bytes => secret.len(),
        };
        (size < self.least).then(|| Error::Short {
            entry: entry.to_owned(),
            place: place.to_owned(),
            floor: *self,
        })
    }

    /// `secret` as text that reaches it: what hands a passphrase on reads it
    /// by.
    ///
    /// # Errors
    ///
    /// What [`Floor::refused`] says, or [`Error::NotText`].
    pub fn text<'a>(&self, entry: &str, place: &str, secret: &'a [u8]) -> Result<&'a str, Error> {
        if let Some(why) = self.refused(entry, place, secret) {
            return Err(why);
        }
        std::str::from_utf8(secret).map_err(|_| self.not_text(entry, place))
    }

    fn not_text(&self, entry: &str, place: &str) -> Error {
        Error::NotText {
            entry: entry.to_owned(),
            place: place.to_owned(),
            field: self.field,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FLOORS, Floor, Measure, SAE_PASSPHRASE, WIFI_PASSPHRASE};

    const AT: &str = "networks.wifi.passphrase, line 9";

    #[test]
    fn an_sae_passphrase_reaches_its_floor_at_twelve_characters_of_text() {
        let floor = Floor::of(WIFI_PASSPHRASE).expect("the SAE floor");
        assert_eq!(*floor, SAE_PASSPHRASE);
        assert_eq!((floor.least, floor.measure), (12, Measure::Characters));
        let admits = |secret: &[u8]| floor.refused("home-wifi", AT, secret).is_none();
        assert!(!admits(b""), "nothing");
        assert!(!admits(b"eleven char"), "eleven");
        assert!(admits(b"twelve chars"), "twelve");
        // Characters, not bytes: twelve letters of two bytes each pass, and
        // six of them -- twelve bytes -- do not.
        assert!(admits("\u{e4}".repeat(12).as_bytes()));
        assert!(!admits("\u{e4}".repeat(6).as_bytes()));
        assert_eq!(Floor::of("networks.pppoe.password"), None);
        assert_eq!(
            floor.text("home-wifi", AT, b"twelve chars"),
            Ok("twelve chars")
        );
    }

    #[test]
    fn a_refusal_names_the_entry_the_field_and_the_floor_and_nothing_of_the_secret() {
        let refused = SAE_PASSPHRASE
            .refused("home-wifi", AT, b"eleven char")
            .expect("refused");
        let said = refused.to_string();
        for part in [
            "\"home-wifi\", which networks.wifi.passphrase, line 9 refers to",
            "shorter than the 12 characters networks.wifi.passphrase needs",
            "the cryptography standard of 2026-12-13",
            "atomos vault set",
            "atomos vault set --generate",
        ] {
            assert!(said.contains(part), "{part:?} in {said}");
        }
        assert!(
            !said.contains("eleven char") && !said.contains("11"),
            "{said}"
        );
        assert_eq!(
            SAE_PASSPHRASE.text("home-wifi", AT, b"eleven char"),
            Err(refused)
        );
        // Not text: said so, rather than short.
        let said = SAE_PASSPHRASE
            .text("home-wifi", AT, &[0xff; 32])
            .expect_err("not text")
            .to_string();
        assert!(said.contains("is not text"), "{said}");
        assert!(FLOORS.iter().all(|floor| floor.because.ends_with(')')));
    }

    #[test]
    fn a_floor_of_bytes_counts_bytes_whatever_they_are_and_text_is_asked_apart() {
        let floor = Floor {
            field: "a.key",
            least: 4,
            measure: Measure::Bytes,
            because: "a test's",
        };
        assert_eq!(floor.refused("k", AT, &[0xff; 4]), None);
        let short = floor
            .refused("k", AT, &[0xff; 3])
            .expect("short")
            .to_string();
        assert!(short.contains("the 4 bytes a.key needs"), "{short}");
        let said = floor
            .text("k", AT, &[0xff; 4])
            .expect_err("not text")
            .to_string();
        assert!(said.contains("is not text"), "{said}");
        assert_eq!(Measure::Bytes.to_string(), "bytes");
    }
}
