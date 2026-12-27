// SPDX-License-Identifier: Apache-2.0

//! A vault's unlock key: the 32 bytes the key that wraps its master key and
//! the machine's early key (Q-399) are derived from, each by HKDF-SHA256
//! (RFC 5869) under a label of its own (the coordinator's ruling of
//! 2026-12-22, decision 0258 as amended).
//!
//! ```text
//! passphrase --Argon2id, the header's cost and salt--> unlock key K   (a person types)
//! TPM ---------------------unsealed as it is---------> unlock key K   (the machine starts)
//!
//! K --HKDF "atomos vault wrapping"--> the key the vault's master key is wrapped with
//! K --HKDF "atomos early key"-------> the early key (Q-399), on no disk
//! ```
//!
//! Where a person types the passphrase -- or the hypervisor hands it over --
//! K is derived from it at the cost the vault's header in the
//! verity-protected image says, the one derivation a start makes. Where the
//! TPM opens the vault, it holds K itself: what it unseals is the key, and
//! nothing on that path derives from a passphrase or reads a cost
//! ([`UnlockKey::unsealed`] takes the bytes alone). Argon2id is spent only
//! on what a person types (decision 0001).

use atomos_secret::{KEY, Key, SecretBox};

use crate::format::{self, Error, Half};

/// How long an unlock key is: a key of the seal's, 32 bytes, as the TPM
/// seals it.
pub const UNLOCK_KEY: usize = KEY;

/// What the key the vault's master key is wrapped with is derived under.
const WRAPPING_LABEL: &[u8] = b"atomos vault wrapping";

/// A vault's unlock key: never printed, and wiped when it goes.
pub struct UnlockKey(Key);

impl std::fmt::Debug for UnlockKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("UnlockKey")
    }
}

impl UnlockKey {
    /// The unlock key `passphrase` gives for the vault `written`: Argon2id
    /// at the cost and under the salt its header carries -- the one
    /// derivation of a passphrase, made where a person typed it or the
    /// hypervisor handed it over, and where a vault's key is sealed.
    ///
    /// # Errors
    ///
    /// What reading `written` refuses, before anything is derived;
    /// [`Error::Weak`] or [`Error::Excessive`] for a header asking a cost
    /// below the floor or above the ceiling (decision 0001); and
    /// [`Error::Unusable`] where the machine cannot derive.
    pub fn derived(written: &str, passphrase: &SecretBox<str>) -> Result<Self, Error> {
        let file = format::read(written, Half::Build)?;
        Self::from_passphrase(passphrase, &file.header)
    }

    /// [`UnlockKey::derived`] under `header`, read already.
    pub(crate) fn from_passphrase(
        passphrase: &SecretBox<str>,
        header: &str,
    ) -> Result<Self, Error> {
        format::derive(passphrase, header).map(Self)
    }

    /// The unlock key as the TPM unsealed it: exactly [`UNLOCK_KEY`] bytes,
    /// taken as they are. Nothing is derived and no cost is read: a start
    /// the TPM opens spends no Argon2id, whatever a header says.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] for any other length.
    pub fn unsealed(bytes: &[u8]) -> Result<Self, Error> {
        let key: &[u8; UNLOCK_KEY] = bytes.try_into().map_err(|_| Error::Damaged {
            what: format!(
                "the unlock key is {} bytes, where one is {UNLOCK_KEY}",
                bytes.len()
            ),
        })?;
        Ok(Self(SecretBox::init_with_mut(|into: &mut [u8; KEY]| {
            into.copy_from_slice(key);
        })))
    }

    /// The key itself, as it is sealed to the TPM: read, as every secret
    /// is, by naming it (decision 0156).
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; UNLOCK_KEY] {
        self.0.expose_secret()
    }

    /// The key the vault's master key is wrapped with.
    pub(crate) fn wrapping(&self) -> Result<Key, Error> {
        self.derived_under(WRAPPING_LABEL, "the vault's wrapping key")
    }

    /// The key of 32 bytes this one gives under `label` by HKDF-SHA256,
    /// `what` it is for said where the derivation refuses.
    pub(crate) fn derived_under(&self, label: &[u8], what: &str) -> Result<Key, Error> {
        crate::derived_under(self.0.expose_secret().as_slice(), label, what)
    }
}

#[cfg(test)]
mod tests {
    use super::{UNLOCK_KEY, UnlockKey, WRAPPING_LABEL};
    use crate::Error;

    #[test]
    fn an_unsealed_key_is_its_bytes_and_any_other_length_is_refused() {
        // Boundary values around the one length the TPM seals.
        let key = UnlockKey::unsealed(&[7; UNLOCK_KEY]).expect("32 bytes");
        assert_eq!(key.expose_secret(), &[7; UNLOCK_KEY]);
        assert_eq!(format!("{key:?}"), "UnlockKey");
        for length in [0, 1, UNLOCK_KEY - 1, UNLOCK_KEY + 1, 64] {
            let refused = UnlockKey::unsealed(&vec![7; length]).expect_err("another length");
            assert!(
                matches!(&refused, Error::Damaged { what }
                    if what == &format!("the unlock key is {length} bytes, where one is 32")),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn the_wrapping_key_is_hkdf_sha256_of_the_unlock_key_under_its_label() {
        // Oracle: OpenSSL's own command line, independent of this code:
        // `openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt hexkey:<32
        // bytes of 0x07> -kdfopt info:'atomos vault wrapping' -kdfopt
        // mode:EXTRACT_AND_EXPAND HKDF`.
        let key = UnlockKey::unsealed(&[7; UNLOCK_KEY]).expect("32 bytes");
        let wrapping = key.wrapping().expect("derived");
        assert_eq!(WRAPPING_LABEL, b"atomos vault wrapping");
        assert_eq!(
            hex::encode(wrapping.expose_secret()),
            "79d1dc30ce193653460e2c86d3f890e9be9c2513c57afbdccb59e0d7d15173bf"
        );
    }
}
