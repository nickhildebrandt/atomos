// SPDX-License-Identifier: Apache-2.0

//! What a key ID is made of: the cluster's name, the key's generation and
//! the key encryption key itself, and the key ID made of the three
//! (cluster-secrets research, section 4.4):
//!
//! ```text
//! <cluster>.<generation>.<hex of the 32 bytes the key derives under "atomos kms key id">
//! ```
//!
//! The generation in the key ID makes two generations' IDs differ by
//! construction, the cluster's name two clusters', and the bytes the key
//! derives two keys' of one generation -- a vault made anew -- while
//! revealing nothing of the key. The key is never used as it is: each use
//! takes a key derived from it under a label of its own, the key ID's
//! `atomos kms key id` and the seal's `atomos kms seal`, by the policy's HKDF
//! (`atomos_cryptography::derive`, decision 0074), so that the key ID a
//! plugin publishes is no output of the key that seals.

use std::fmt;
use std::num::NonZeroU32;

use atomos_cryptography::derive::{self, Underived};
use atomos_secret::{KEY, Key, SecretBox};

/// The longest name of a cluster: a DNS label's, 63 bytes (RFC 1123).
pub const CLUSTER_LONGEST: usize = 63;

/// The label the bytes of a key ID are derived under.
const KEY_ID_LABEL: &[u8] = b"atomos kms key id";

/// The label the key that seals is derived under.
const SEAL_LABEL: &[u8] = b"atomos kms seal";

/// Why a cluster's name is none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{name:?} is no cluster's name: a DNS label is 1 to 63 lower-case letters, digits and \
     hyphens, neither first nor last a hyphen"
)]
pub struct Unnamed {
    /// The name refused.
    pub name: String,
}

/// The name of the cluster a key belongs to: its site's name, a DNS label
/// (RFC 1123), as the site's vault entry and the key ID carry it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cluster(String);

impl Cluster {
    /// `name`, if it is a DNS label of lower-case letters, digits and
    /// hyphens, 1 to [`CLUSTER_LONGEST`] bytes, neither first nor last a
    /// hyphen.
    ///
    /// # Errors
    ///
    /// [`Unnamed`] where it is not.
    pub fn new(name: &str) -> Result<Self, Unnamed> {
        let bytes = name.as_bytes();
        let label = (1..=CLUSTER_LONGEST).contains(&bytes.len())
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
            && bytes.first() != Some(&b'-')
            && bytes.last() != Some(&b'-');
        if label {
            Ok(Self(name.to_owned()))
        } else {
            Err(Unnamed {
                name: name.to_owned(),
            })
        }
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Cluster {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A key's generation: 1 for a cluster's first key, one more for each key
/// a rotation makes (cluster-secrets research, section 4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(NonZeroU32);

impl Generation {
    /// A cluster's first generation.
    pub const FIRST: Self = Self(NonZeroU32::MIN);

    /// Generation `number`, which is never 0.
    #[must_use]
    pub const fn new(number: NonZeroU32) -> Self {
        Self(number)
    }

    /// Its number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// A key encryption key: 32 bytes of the project's vault, a cluster's
/// generation of it, held in the box every secret is held in.
pub struct Kek(Key);

impl fmt::Debug for Kek {
    /// Nothing of the key.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Kek { .. }")
    }
}

impl Kek {
    /// The key `key`.
    #[must_use]
    pub const fn new(key: Key) -> Self {
        Self(key)
    }

    /// The key that seals: the key derived under [`SEAL_LABEL`].
    ///
    /// # Errors
    ///
    /// [`Underived`], where OpenSSL's HKDF refused.
    pub(crate) fn sealing(&self) -> Result<Key, Underived> {
        let mut key = SecretBox::new(Box::new([0; KEY]));
        derive::subkey(self.0.expose_secret(), SEAL_LABEL, key.expose_secret_mut())?;
        Ok(key)
    }
}

/// A key ID: `<cluster>.<generation>.` and the hexadecimal 32 bytes the
/// key derives under `atomos kms key id` -- made only of the three, by
/// [`KeyId::of`]. At most 63 + 1 + 10 + 1 + 64 = 139 bytes, within the
/// API server's 1 KiB ([`crate::message::KEY_ID_LONGEST`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(String);

impl KeyId {
    /// The key ID of `kek`, generation `generation` of `cluster`'s key.
    ///
    /// # Errors
    ///
    /// [`Underived`], where OpenSSL's HKDF refused.
    pub fn of(cluster: &Cluster, generation: Generation, kek: &Kek) -> Result<Self, Underived> {
        let mut tag = [0; 32];
        derive::subkey(kek.0.expose_secret(), KEY_ID_LABEL, &mut tag)?;
        Ok(Self(format!(
            "{cluster}.{generation}.{}",
            atomos_hexadecimal::encode(tag)
        )))
    }

    /// The key ID as the API server is told it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use atomos_secret::{KEY, SecretBox};

    use super::{CLUSTER_LONGEST, Cluster, Generation, Kek, KeyId, Unnamed};

    fn kek(byte: u8) -> Kek {
        Kek::new(SecretBox::new(Box::new([byte; KEY])))
    }

    /// Verifies: REQ-KMS-10. Technique: decision-table, boundary. Oracle: specification.
    /// RFC 1123's label, as a site's name is one. The decision's four
    /// conditions -- the length, the characters, the first and the last --
    /// each shown deciding alone against "office" (MC/DC): "" and 64 bytes,
    /// "Office", "-office", "office-".
    #[test]
    fn a_cluster_is_named_by_a_dns_label() {
        for name in ["a", "office", "site-2", "0", &"x".repeat(CLUSTER_LONGEST)] {
            assert_eq!(
                Cluster::new(name).map(|cluster| cluster.to_string()),
                Ok(name.to_owned())
            );
        }
        for name in [
            "",
            "-office",
            "office-",
            "Office",
            "off.ice",
            "off ice",
            "b\u{fc}ro",
            &"x".repeat(CLUSTER_LONGEST + 1),
        ] {
            assert_eq!(
                Cluster::new(name),
                Err(Unnamed {
                    name: name.to_owned()
                }),
                "{name:?}"
            );
        }
        let refused = Cluster::new("A").expect_err("upper case");
        assert_eq!(
            refused.to_string(),
            "\"A\" is no cluster's name: a DNS label is 1 to 63 lower-case letters, digits and \
             hyphens, neither first nor last a hyphen"
        );
    }

    /// Verifies: REQ-KMS-10. Technique: partition. Oracle: specification.
    /// The key ID's form, cluster-secrets section 4.4.
    #[test]
    fn a_key_id_names_its_cluster_its_generation_and_the_bytes_its_key_derives() {
        let cluster = Cluster::new("office").expect("a name");
        let id = KeyId::of(&cluster, Generation::FIRST, &kek(7)).expect("an ID");
        let text = id.as_str();
        let (prefix, derived) = text.rsplit_once('.').expect("three parts");
        assert_eq!(prefix, "office.1");
        assert_eq!(derived.len(), 64, "32 bytes in hexadecimal: {text}");
        assert!(
            derived
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        );
        assert_eq!(id.to_string(), text);
        // The same key, generation and cluster: the same ID, every time.
        assert_eq!(
            KeyId::of(&cluster, Generation::FIRST, &kek(7)).expect("again"),
            id
        );
        let longest = Cluster::new(&"x".repeat(CLUSTER_LONGEST)).expect("a name");
        let largest = Generation::new(NonZeroU32::MAX);
        let id = KeyId::of(&longest, largest, &kek(7)).expect("an ID");
        assert_eq!(id.as_str().len(), 139, "the longest key ID");
        assert_eq!(largest.get(), u32::MAX);
        assert_eq!(Generation::FIRST.to_string(), "1");
    }

    /// Verifies: REQ-KMS-10. Technique: differential. Oracle: reference.
    /// RFC 5869's HKDF computed by Python's `hmac` module, independent of
    /// OpenSSL: extract under a salt of 32 zeros from 32 bytes of 0x2a, then
    /// expand under `atomos kms key id` to 32 bytes.
    #[test]
    fn a_key_id_s_bytes_are_hkdf_sha_256_of_the_key_under_its_label() {
        let cluster = Cluster::new("c").expect("a name");
        let id = KeyId::of(&cluster, Generation::FIRST, &kek(0x2a)).expect("an ID");
        assert_eq!(
            id.as_str(),
            "c.1.0c641acc7549f2d1c699fea08db67bd110561ab28576e3bbd9aae540dabfb46a"
        );
    }

    /// Verifies: REQ-KMS-9. Technique: partition. Oracle: specification.
    /// Each use takes a key derived under a label of its own: the key that
    /// seals is neither the key encryption key nor the key ID's bytes.
    #[test]
    fn the_key_that_seals_is_derived_apart_from_the_key_id() {
        let kek = kek(0x2a);
        let sealing = kek.sealing().expect("derived");
        let id =
            KeyId::of(&Cluster::new("c").expect("a name"), Generation::FIRST, &kek).expect("an ID");
        assert_ne!(sealing.expose_secret(), &[0x2a; KEY]);
        assert!(
            !id.as_str()
                .ends_with(&atomos_hexadecimal::encode(sealing.expose_secret()))
        );
        // The same key derives the same key that seals, every time.
        assert_eq!(
            kek.sealing().expect("again").expose_secret(),
            sealing.expose_secret()
        );
    }

    /// Verifies: REQ-KMS-9. Technique: partition. Oracle: specification.
    /// Nothing of the key is printed, CONTRIBUTING §12.
    #[test]
    fn a_key_encryption_key_prints_nothing_of_itself() {
        assert_eq!(format!("{:?}", kek(0x41)), "Kek { .. }");
    }
}
