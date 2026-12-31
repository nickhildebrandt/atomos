// SPDX-License-Identifier: Apache-2.0

//! The key the machine record is tagged under (decision 0304 §3, roadmap
//! M7.33 and M7.61): HKDF-SHA256 of the vault's unlock key under the label
//! `atomos machine record`, a constant of this code, held as an HMAC-SHA-256
//! key -- derived, never kept, as the early key is, so that only a start
//! whose vault opened tags or verifies a copy, and two devices never share
//! the key (D-20261224-0120).
//!
//! The tag is a MAC, not an AEAD or a signature (decision 0074's `mac` row
//! names HMAC for the protocols that fix it): the record's copies are
//! tagged again at every write under one long-lived key, which a nonce-based
//! AEAD's tag would need a nonce kept unique across every ESP for, and the
//! one who verifies is the one who tags, so that a signature's public half
//! would buy nothing. The format and which copy counts are
//! `atomos-machine-record`'s; this module derives and uses the key alone.

use atomos_cryptography::mac;
use atomos_secret::Key;

use crate::format::Error;
use crate::unlock::UnlockKey;

/// What the record's key is derived under, from the unlock key.
const RECORD_LABEL: &[u8] = b"atomos machine record";

/// The length of a tag: HMAC-SHA-256's.
pub const RECORD_TAG: usize = mac::LENGTH;

/// The machine record's key: never printed, and wiped when it goes.
pub struct RecordKey(Key);

impl std::fmt::Debug for RecordKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RecordKey")
    }
}

impl RecordKey {
    /// The record's key `unlock` gives: what an opened vault gives
    /// ([`crate::Vault::machine_record_key`]), and a writer's test of a
    /// device's key.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the derivation refuses, which it does for no
    /// key of this length.
    pub fn of(unlock: &UnlockKey) -> Result<Self, Error> {
        unlock
            .derived_under(RECORD_LABEL, "the machine record's key")
            .map(Self)
    }

    /// The key as the library holds an HMAC key.
    fn mac(&self) -> Result<mac::Key, mac::Refused> {
        mac::Key::new(&self.0)
    }

    /// The tag of `message`, a copy's head and body: its HMAC-SHA-256,
    /// whose [`RECORD_TAG`] bytes the library gives whole.
    ///
    /// # Errors
    ///
    /// [`mac::Refused`], where the library would not compute the MAC.
    pub fn tag(&self, message: &[u8]) -> Result<[u8; RECORD_TAG], mac::Refused> {
        self.mac()?.sign::<RECORD_TAG>(message)
    }

    /// Whether `tag` is the tag of `message` under this key, compared in
    /// constant time.
    ///
    /// # Errors
    ///
    /// [`mac::Refused`], where the library would not compute the MAC.
    pub fn holds(&self, message: &[u8], tag: &[u8; RECORD_TAG]) -> Result<bool, mac::Refused> {
        self.mac()?.verify::<RECORD_TAG>(message, tag)
    }
}

#[cfg(test)]
mod tests {
    use super::{RECORD_TAG, RecordKey};
    use crate::unlock::{UNLOCK_KEY, UnlockKey};

    /// Verifies: REQ-BOOT-250. Technique: partition. Oracle: an
    /// independent implementation of RFC 5869 and RFC 2104 -- Python's
    /// `hmac` and `hashlib`, which give the early key's known answer of
    /// `early.rs` as well: `hkdf(bytes([7]*32), b"atomos machine record")`,
    /// then `hmac.new(key, message, sha256)`.
    #[test]
    fn the_tag_is_hmac_sha256_under_hkdf_of_the_unlock_key_and_its_label() {
        let unlock = UnlockKey::unsealed(&[7; UNLOCK_KEY]).expect("32 bytes");
        let key = RecordKey::of(&unlock).expect("derived");
        let tag = key.tag(b"atomos record\n\0\0").expect("tagged");
        assert_eq!(
            atomos_hexadecimal::encode(tag),
            "5e02b51ba3d88334d43c8210e71d2bd8c9683ca10c0ceb205f917cedd76b931b"
        );
        assert!(key.holds(b"atomos record\n\0\0", &tag).expect("verified"));
        assert_eq!(format!("{key:?}"), "RecordKey");
    }

    /// Verifies: REQ-BOOT-250. Technique: partition (a byte of the message,
    /// a byte of the tag, another device's key). Oracle: RFC 2104.
    #[test]
    fn a_changed_byte_or_another_device_s_key_does_not_hold() {
        let key = RecordKey::of(&UnlockKey::unsealed(&[7; UNLOCK_KEY]).expect("32 bytes"))
            .expect("derived");
        let other = RecordKey::of(&UnlockKey::unsealed(&[8; UNLOCK_KEY]).expect("32 bytes"))
            .expect("derived");
        let message = b"a copy's head and body".to_vec();
        let tag = key.tag(&message).expect("tagged");
        for at in 0..message.len() {
            let mut changed = message.clone();
            changed[at] ^= 0x80;
            assert!(!key.holds(&changed, &tag).expect("verified"), "byte {at}");
        }
        let mut flipped = tag;
        flipped[31] ^= 1;
        assert!(!key.holds(&message, &flipped).expect("verified"));
        assert!(!other.holds(&message, &tag).expect("verified"));
        assert_ne!(other.tag(&message).expect("tagged"), tag);
    }

    /// Verifies: REQ-BOOT-250. Technique: partition. Oracle: specification
    /// (each label gives a key of its own).
    #[test]
    fn the_record_s_key_is_none_of_the_other_keys_the_unlock_key_gives() {
        let unlock = UnlockKey::unsealed(&[7; UNLOCK_KEY]).expect("32 bytes");
        let early = crate::EarlyKey::of(&unlock).expect("derived");
        let record = RecordKey::of(&unlock).expect("derived");
        // Were the record's key the early key, its tag of the empty message
        // would be HMAC under the early key's bytes.
        let as_early = atomos_cryptography::mac::Key::new(&atomos_secret::SecretBox::new(
            Box::new(*early.expose_secret()),
        ))
        .expect("a key")
        .sign::<RECORD_TAG>(b"")
        .expect("signed");
        assert_ne!(
            record.tag(b"").expect("tagged").as_slice(),
            as_early.as_slice()
        );
    }
}
