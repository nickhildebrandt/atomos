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
//! What a refusal says names the entry and the field, and never the secret.
//! A passphrase's length is not said either: it is a fact about a secret a
//! person chose. A key's is, where a provider gave it ([`TSIG_SECRET`]):
//! what the person asks the provider for is a key of the floor's length,
//! and the length it gave is what they tell it (the coordinator's ruling
//! of 2026-12-30 on REQ-CRYPTO-166).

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
    /// The bytes a key written in base64 decodes to, as `tsig-keygen`
    /// prints a TSIG secret: the key's own length, never its text's -- 32
    /// bytes are 44 characters of base64, and 32 characters of it are 24
    /// bytes. Text that is no canonical base64 is no key, and reaches no
    /// floor.
    Base64Bytes,
}

impl fmt::Display for Measure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Characters => "characters",
            Self::Bytes | Self::Base64Bytes => "bytes",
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
    /// A foreign device a `WireGuard` access lets in, whose preshared key
    /// the vault keeps under its name and its network's.
    WireguardPeersName,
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
    /// A service's bearer token for its metrics' endpoint (decision 0278).
    MetricsBearerToken,
    /// A site's cluster, for which its authorities and token are kept.
    SitesCluster,
    /// A workload's variable read from a file of the vault's.
    WorkloadsEnvironmentSecretFile,
    /// A workload's variable set from the vault.
    WorkloadsEnvironmentSecret,
    /// A file of the vault's a workload is given.
    WorkloadsSecretFiles,
    /// A credential a service is handed (Q-128, decision 0033).
    ServicesCredentialsSecret,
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
        Self::WireguardPeersName,
        Self::LinksName,
        Self::NetworksRole,
        Self::MachinesInstances,
        Self::PoolsHolds,
        Self::MachinesSite,
        Self::Administrators,
        Self::Telemetry,
        Self::MetricsBearerToken,
        Self::SitesCluster,
        Self::WorkloadsEnvironmentSecretFile,
        Self::WorkloadsEnvironmentSecret,
        Self::WorkloadsSecretFiles,
        Self::ServicesCredentialsSecret,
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
            Self::MetricsBearerToken => "services.metrics.bearer_token",
            Self::SitesCluster => "sites.cluster",
            Self::WorkloadsEnvironmentSecretFile => "workloads.environment.secret_file",
            Self::WorkloadsEnvironmentSecret => "workloads.environment.secret",
            Self::WorkloadsSecretFiles => "workloads.secret_files",
            Self::ServicesCredentialsSecret => "services.credentials.secret",
            Self::WireguardPeersName => "wireguard.peers.name",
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
            Self::DyndnsKey => Some(&TSIG_SECRET),
            Self::PppoePassword
            | Self::DyndnsPassword
            | Self::ThreatsKey
            | Self::LocationKey
            | Self::WireguardNetwork
            | Self::LinksName
            | Self::NetworksRole
            | Self::MachinesInstances
            | Self::PoolsHolds
            | Self::MachinesSite
            | Self::Administrators
            | Self::Telemetry
            | Self::MetricsBearerToken
            | Self::SitesCluster
            | Self::WorkloadsEnvironmentSecretFile
            | Self::WorkloadsEnvironmentSecret
            | Self::WorkloadsSecretFiles
            | Self::ServicesCredentialsSecret
            | Self::WireguardPeersName => None,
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

/// A TSIG secret: an HMAC-SHA-256 key the DNS provider gives, of the MAC's
/// floor ([`atomos_cryptography::mac::FLOOR`]), measured decoded: the floor
/// of `dyndns.key`, the key `dyndns` keeps its domain with by RFC 2136.
pub const TSIG_SECRET: Floor = Floor {
    field: SecretField::DyndnsKey,
    least: atomos_cryptography::mac::FLOOR,
    measure: Measure::Base64Bytes,
    because: "a TSIG secret keys HMAC-SHA-256, whose key the cryptography standard of \
              2026-12-13 holds to 256 bits at least, whoever made it (REQ-CRYPTO-166)",
};

atomos_error::error! {
    /// Why a secret falls short of its floor: named by the vault's entry and the
    /// place that refers to it, never by the secret; a key a provider gave by
    /// its length too ([`Error::ShortKey`]).
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// Fewer bytes than the floor, decoded from base64: a key a provider
        /// gave, said with its length, never its value, and with what makes a
        /// key that reaches the floor.
        #[error(
            "the vault's entry {entry:?}, which {place} refers to, is a key of {length} bytes, \
             decoded from its base64, and {} needs at least {}: {}. Ask the DNS provider for a \
             secret of at least {} bytes -- `tsig-keygen -a hmac-sha256` makes one that long -- and \
             put its base64 in with `atomos vault set {entry}` in the project's directory",
            floor.field,
            floor.least,
            floor.because,
            floor.least
        )]
        ShortKey {
            /// The vault's entry.
            entry: String,
            /// Where its field refers to it.
            place: String,
            /// How many bytes it decodes to.
            length: usize,
            /// The floor it falls short of.
            floor: Floor,
        },
        /// Not base64, where the floor counts the bytes a key in base64
        /// decodes to.
        #[error(
            "the vault's entry {entry:?}, which {place} refers to, is no key in base64, as \
             `tsig-keygen` prints a secret, and {field} is one: put the DNS provider's secret in \
             again with `atomos vault set {entry}` in the project's directory"
        )]
        NotBase64 {
            /// The vault's entry.
            entry: String,
            /// Where its field refers to it.
            place: String,
            /// The field.
            field: SecretField,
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
            Measure::Base64Bytes => {
                // As the program that keys it reads it: the text without the
                // white space around it, decoded into wiped memory.
                let Some(decoded) = std::str::from_utf8(secret)
                    .ok()
                    .and_then(|text| atomos_cryptography::base64::decode_secret(text.trim()).ok())
                else {
                    return Some(Error::NotBase64 {
                        entry: entry.to_owned(),
                        place: place.to_owned(),
                        field: self.field,
                    });
                };
                let length = decoded.expose_secret().len();
                return (length < self.least).then(|| Error::ShortKey {
                    entry: entry.to_owned(),
                    place: place.to_owned(),
                    length,
                    floor: *self,
                });
            }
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
    use super::{Error, Floor, Measure, SAE_PASSPHRASE, SecretField, TSIG_SECRET};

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
        assert_eq!(
            SecretField::ALL.last(),
            Some(&SecretField::ServicesCredentialsSecret)
        );
        // The floors there are, as the cryptography standard of 2026-12-13
        // sets them for a secret a configuration refers to (5.2): SAE's
        // passphrase and the TSIG key's (M4.39, REQ-CRYPTO-166).
        let floored: Vec<SecretField> = SecretField::ALL
            .iter()
            .copied()
            .filter(|field| field.floor().is_some())
            .collect();
        assert_eq!(
            floored,
            [SecretField::WifiPassphrase, SecretField::DyndnsKey]
        );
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
    }

    /// Verifies: REQ-CRYPTO-166. Technique: boundary. Oracle: specification.
    ///
    /// A TSIG secret is held to the MAC's floor by the bytes its base64
    /// decodes to, as `tsig-keygen` prints it and the program keys it: 31
    /// refused and 32 taken, each 44 characters of base64; 24 bytes, whose
    /// 32 characters alone would reach the floor, refused; text that is no
    /// base64, or no text, refused as no key. A refusal says the length and
    /// the act that makes a key that reaches the floor, and never the
    /// secret.
    #[test]
    fn a_tsig_secret_is_held_to_the_mac_s_floor_decoded_and_said_by_its_length() {
        let floor = SecretField::DyndnsKey.floor().expect("the TSIG floor");
        assert_eq!(*floor, TSIG_SECRET);
        assert_eq!(
            (floor.least, floor.measure),
            (atomos_cryptography::mac::FLOOR, Measure::Base64Bytes)
        );
        assert_eq!(floor.least, 32, "REQ-CRYPTO-166's 32 bytes");
        // As the vault holds a secret typed or read from a file: its line
        // ended.
        let text = |length: usize| {
            format!(
                "{}\n",
                atomos_cryptography::base64::encode(&vec![0x5a; length])
            )
        };
        let at = "dyndns.key, line 4";
        assert_eq!(text(32).trim().len(), 44);
        assert_eq!(floor.refused("tsig", at, text(32).as_bytes()), None);
        let refused = floor
            .refused("tsig", at, text(31).as_bytes())
            .expect("31 bytes");
        assert_eq!(
            refused,
            Error::ShortKey {
                entry: "tsig".to_owned(),
                place: at.to_owned(),
                length: 31,
                floor: TSIG_SECRET,
            }
        );
        let said = refused.to_string();
        for part in [
            "\"tsig\", which dyndns.key, line 4 refers to, is a key of 31 bytes, decoded",
            "dyndns.key needs at least 32",
            "(REQ-CRYPTO-166)",
            "Ask the DNS provider for a secret of at least 32 bytes",
            "`tsig-keygen -a hmac-sha256`",
            "`atomos vault set tsig` in the project's directory",
        ] {
            assert!(said.contains(part), "{part:?} in {said}");
        }
        assert!(!said.contains(text(31).trim()), "{said}");
        // The text's length is not the key's.
        let short = text(24);
        assert_eq!(short.trim().len(), 32);
        assert!(matches!(
            floor.refused("tsig", at, short.as_bytes()),
            Some(Error::ShortKey { length: 24, .. })
        ));
        for unread in [&b"not base64!"[..], &[0xff_u8; 44]] {
            let refused = floor.refused("tsig", at, unread).expect("no key");
            assert!(matches!(refused, Error::NotBase64 { .. }), "{refused}");
            assert!(
                refused.to_string().contains("is no key in base64"),
                "{refused}"
            );
        }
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
}
