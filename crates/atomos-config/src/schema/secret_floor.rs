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

use crate::error::Location;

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

/// A field that refers to a secret: what a [`super::Reference`] is of, and
/// what a [`Floor`] is held by -- by its type, never by a path written out,
/// which a field spelled otherwise would miss. A field added goes at the end
/// of [`Self::ALL`] as well, in the order written here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretField {
    /// A WLAN's passphrase.
    WifiPassphrase,
    /// The password a PPPoE uplink dials with.
    PppoePassword,
    /// The password of the account the domain is kept with.
    DyndnsPassword,
    /// The TSIG key the domain is kept with.
    DyndnsKey,
    /// A keyed threat feed's key.
    ThreatsKey,
    /// The location service's key.
    LocationKey,
    /// A `WireGuard` access, whose server key the vault keeps under its
    /// network's name.
    WireguardNetwork,
    /// A link between sites, whose end's key the vault keeps.
    LinksName,
    /// The providing network's role, for which the internal CA's root is
    /// kept.
    NetworksRole,
    /// A pair's instances, for which the pair's authority is kept.
    MachinesInstances,
    /// A hub's pool that holds backups, for which a machine's keys there are
    /// kept.
    PoolsHolds,
    /// A machine's site, for which its backup's keys are kept.
    MachinesSite,
    /// The administrators, for which the receiver's key is kept.
    Administrators,
    /// The telemetry, for which the shipper's certificate is kept.
    Telemetry,
}

impl SecretField {
    /// Every field that refers to a secret, in the order declared.
    pub const ALL: &'static [Self] = &[
        Self::WifiPassphrase,
        Self::PppoePassword,
        Self::DyndnsPassword,
        Self::DyndnsKey,
        Self::ThreatsKey,
        Self::LocationKey,
        Self::WireguardNetwork,
        Self::LinksName,
        Self::NetworksRole,
        Self::MachinesInstances,
        Self::PoolsHolds,
        Self::MachinesSite,
        Self::Administrators,
        Self::Telemetry,
    ];

    /// The field's path, as the file writes it.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::WifiPassphrase => "networks.wifi.passphrase",
            Self::PppoePassword => "networks.pppoe.password",
            Self::DyndnsPassword => "dyndns.password",
            Self::DyndnsKey => "dyndns.key",
            Self::ThreatsKey => "threats.key",
            Self::LocationKey => "location.key",
            Self::WireguardNetwork => "wireguard.network",
            Self::LinksName => "links.name",
            Self::NetworksRole => "networks.role",
            Self::MachinesInstances => "machines.instances",
            Self::PoolsHolds => "pools.holds",
            Self::MachinesSite => "machines.site",
            Self::Administrators => "administrators",
            Self::Telemetry => "telemetry",
        }
    }
}

impl SecretField {
    /// The least the secret it refers to must be, where it has a floor: one
    /// arm for each field, so that a field added says whether it has one.
    #[must_use]
    pub const fn floor(self) -> Option<&'static Floor> {
        match self {
            Self::WifiPassphrase => Some(&SAE_PASSPHRASE),
            Self::PppoePassword
            | Self::DyndnsPassword
            | Self::DyndnsKey
            | Self::ThreatsKey
            | Self::LocationKey
            | Self::WireguardNetwork
            | Self::LinksName
            | Self::NetworksRole
            | Self::MachinesInstances
            | Self::PoolsHolds
            | Self::MachinesSite
            | Self::Administrators
            | Self::Telemetry => None,
        }
    }
}

impl fmt::Display for SecretField {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.path())
    }
}

/// The least the secret of one field must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    /// The field whose secret it holds.
    pub field: SecretField,
    /// The least it must be, in `measure`.
    pub least: usize,
    /// What `least` counts.
    pub measure: Measure,
    /// Why, in a sentence a refusal ends with.
    pub because: &'static str,
}

/// A WLAN's passphrase, which SAE alone is joined with.
pub const SAE_PASSPHRASE: Floor = Floor {
    field: SecretField::WifiPassphrase,
    least: 12,
    measure: Measure::Characters,
    because: "SAE takes the guessing of a passphrase off the air, where WPA2 let an \
              eavesdropper guess offline, but not off the access point: every guess costs an \
              exchange with it, and a short passphrase is within reach of guessing online \
              all the same (the cryptography standard of 2026-12-13, 5.2)",
};

/// Where a configuration refers to a secret, as a refusal names it: the
/// file before it where that is the project's -- a machine of a project
/// takes a WLAN from there -- then the field as that file writes it, and its
/// line and column, as every claim's origin is said:
/// `atomos.project.yaml: networks.wifi.passphrase:6:19`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// Whether the file is the project's rather than the machine's own.
    pub in_project: bool,
    /// The field, as that file writes it.
    pub field: String,
    /// Its line and column there.
    pub at: Location,
}

impl fmt::Display for Place {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.in_project {
            write!(formatter, "{}: ", crate::project::FILE)?;
        }
        write!(formatter, "{}:{}", self.field, self.at)
    }
}

/// Why a secret falls short of its floor: named by the vault's entry and the
/// place that refers to it, never by the secret, nor its length.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Fewer characters or bytes than the floor.
    #[error(
        "the vault's entry {entry:?}, which {place} refers to, is shorter than the {} {} {} \
         needs: {}. Put a longer one in with `atomos vault set`, or have one made with \
         `atomos vault generate`",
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
        field: SecretField,
    },
}

impl Floor {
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
    use super::{Floor, Location, Measure, Place, SAE_PASSPHRASE, SecretField};

    const AT: &str = "networks.wifi.passphrase:9:19";

    #[test]
    fn every_floor_is_found_by_the_type_of_the_field_it_holds() {
        // Property over every field there is: a field's floor is the floor
        // of that field, so a floor is never found for another one; each
        // path is one field's; each floor ends with its source.
        for field in SecretField::ALL {
            if let Some(floor) = field.floor() {
                assert_eq!(floor.field, *field);
                assert!(floor.because.ends_with(')'), "{field}");
            }
            assert_eq!(field.to_string(), field.path());
        }
        let paths: std::collections::BTreeSet<&str> =
            SecretField::ALL.iter().map(|field| field.path()).collect();
        assert_eq!(paths.len(), SecretField::ALL.len(), "one path, one field");
        // The list holds every field once, in the order declared: a field
        // left out would shift each one after it off its place, and the last
        // one declared ends it.
        for (index, field) in SecretField::ALL.iter().enumerate() {
            assert_eq!(*field as usize, index, "{field} listed out of order");
        }
        assert_eq!(SecretField::ALL.last(), Some(&SecretField::Telemetry));
        // The floors there are, as the cryptography standard of 2026-12-13
        // sets them for a secret a configuration refers to (5.2): SAE's
        // passphrase alone, until M4.39 adds the TSIG key's.
        let floored: Vec<SecretField> = SecretField::ALL
            .iter()
            .copied()
            .filter(|field| field.floor().is_some())
            .collect();
        assert_eq!(floored, [SecretField::WifiPassphrase]);
    }

    #[test]
    fn an_sae_passphrase_reaches_its_floor_at_twelve_characters_of_text() {
        let floor = SecretField::WifiPassphrase.floor().expect("the SAE floor");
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
        assert_eq!(SecretField::PppoePassword.floor(), None);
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
            "\"home-wifi\", which networks.wifi.passphrase:9:19 refers to",
            "shorter than the 12 characters networks.wifi.passphrase needs",
            "the cryptography standard of 2026-12-13",
            "atomos vault set",
            "atomos vault generate",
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
    }

    #[test]
    fn a_floor_of_bytes_counts_bytes_whatever_they_are_and_text_is_asked_apart() {
        // A TSIG key's floor counts bytes (roadmap M4.39, which absorbs
        // M4.38's 32 bytes): any field held to one is measured this way.
        let floor = Floor {
            field: SecretField::DyndnsKey,
            least: 4,
            measure: Measure::Bytes,
            because: "a test's",
        };
        assert_eq!(floor.refused("k", AT, &[0xff; 4]), None);
        let short = floor
            .refused("k", AT, &[0xff; 3])
            .expect("short")
            .to_string();
        assert!(short.contains("the 4 bytes dyndns.key needs"), "{short}");
        let said = floor
            .text("k", AT, &[0xff; 4])
            .expect_err("not text")
            .to_string();
        assert!(said.contains("is not text"), "{said}");
        assert_eq!(Measure::Bytes.to_string(), "bytes");
    }

    #[test]
    fn a_place_is_said_as_a_claim_s_origin_is_with_the_file_where_it_is_the_project_s() {
        // Partition by file, the machine's own and the project's; the oracle
        // is docs/boot/testd.md's "origin", which a refusal says alike.
        let place = |in_project| Place {
            in_project,
            field: "networks.wifi.passphrase".to_owned(),
            at: Location {
                line: 6,
                column: 19,
            },
        };
        assert_eq!(place(false).to_string(), "networks.wifi.passphrase:6:19");
        assert_eq!(
            place(true).to_string(),
            "atomos.project.yaml: networks.wifi.passphrase:6:19"
        );
    }
}
