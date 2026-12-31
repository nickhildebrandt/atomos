// SPDX-License-Identifier: Apache-2.0

//! A machine's early key (Q-399): the key of the datasets its first pool
//! holds for what starts before the vault opens -- the device vault's and
//! the journal's.
//!
//! The pool's other datasets are encrypted with keys the vault derives
//! (Q-131, Q-369), which the keyring gives once the vault is open. The
//! device vault lives on one of these two datasets and the journal is
//! written to the other before the keyring starts, so neither can wait for
//! the vault: each is encrypted with the early key instead.
//!
//! The early key is derived, never kept: HKDF-SHA256 of the vault's unlock
//! key ([`crate::UnlockKey`]) under the label `atomos early key`, a constant
//! of this code. The early unit derives it at every start from the unlock
//! key that opened the vault the image carries ([`crate::Vault::early_key`])
//! -- the TPM's, or the one a passphrase gives -- so that nothing of it is
//! on the pool, no header and no version, and nothing anyone holding the
//! disk writes reaches the derivation (Q-122).

use atomos_secret::SecretBox;

use crate::format::Error;
use crate::unlock::UnlockKey;

/// How long the early key is: the raw key `aes-256-gcm` takes, as ZFS reads
/// one (`keyformat=raw`).
pub const EARLY_KEY: usize = 32;

/// What the early key is derived under, from the unlock key.
pub(crate) const EARLY_LABEL: &[u8] = b"atomos early key";

/// The word the early unit is told after the way the vault opens where no
/// dataset of the machine's pools is the early key's -- its state pool is
/// not encrypted --, so that it opens the vault before any pool is read and
/// gives the keyring the unlock key alone (roadmap M4.60): `atomos-keyring
/// early <way> without-early-key`. The one word both sides read: the unit
/// written with it, and the program that reads it.
pub const WITHOUT_EARLY_KEY: &str = "without-early-key";

/// The keyring's command that asks, once the moment the vault's seal opens
/// in is over, whether the TPM refuses the seal for it (roadmap M4.60):
/// `atomos-keyring shut`, which the claim `vault:seal_shut/tpm` runs. The
/// one word both sides read: the claim that runs it, and the program.
pub const SEAL_SHUT: &str = "shut";

/// A machine's early key: never printed, and wiped when it goes.
pub struct EarlyKey(SecretBox<[u8; EARLY_KEY]>);

impl std::fmt::Debug for EarlyKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EarlyKey")
    }
}

impl EarlyKey {
    /// The early key `unlock` gives.
    pub(crate) fn of(unlock: &UnlockKey) -> Result<Self, Error> {
        const _: () = assert!(EARLY_KEY == atomos_secret::KEY, "one derivation's length");
        unlock.derived_under(EARLY_LABEL, "the early key").map(Self)
    }

    /// The key itself, as ZFS is handed it: read, as every secret is, by
    /// naming it (decision 0156).
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; EARLY_KEY] {
        self.0.expose_secret()
    }
}

#[cfg(test)]
mod tests {
    use super::{EARLY_LABEL, EarlyKey};
    use crate::unlock::{UNLOCK_KEY, UnlockKey};

    #[test]
    fn the_early_key_is_hkdf_sha256_of_the_unlock_key_under_its_label() {
        // Oracle: OpenSSL's own command line, independent of this code:
        // `openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt hexkey:<32
        // bytes of 0x07> -kdfopt info:'atomos early key' -kdfopt
        // mode:EXTRACT_AND_EXPAND HKDF`.
        let unlock = UnlockKey::unsealed(&[7; UNLOCK_KEY]).expect("32 bytes");
        let early = EarlyKey::of(&unlock).expect("derived");
        assert_eq!(EARLY_LABEL, b"atomos early key");
        assert_eq!(
            atomos_hexadecimal::encode(early.expose_secret()),
            "b41f048008c7efaddd607e6b27d0a15909f42d728c4f1361e9b9240ff993d307"
        );
        // Printed, it says what it is and nothing of the key.
        assert_eq!(format!("{early:?}"), "EarlyKey");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (the ruling's distinct labels): from any one unlock
        /// key, the early key and the vault's wrapping key are two keys --
        /// and the early key is a function of the unlock key alone, the
        /// same at every start.
        #[test]
        fn one_unlock_key_gives_one_early_key_never_its_wrapping_key(
            bytes in proptest::array::uniform32(proptest::num::u8::ANY),
        ) {
            let unlock = UnlockKey::unsealed(&bytes).expect("32 bytes");
            let early = EarlyKey::of(&unlock).expect("derived");
            let again = EarlyKey::of(&UnlockKey::unsealed(&bytes).expect("32 bytes"))
                .expect("derived");
            proptest::prop_assert_eq!(early.expose_secret(), again.expose_secret());
            let wrapping = unlock.wrapping().expect("derived");
            proptest::prop_assert_ne!(early.expose_secret(), wrapping.expose_secret());
            proptest::prop_assert_ne!(early.expose_secret(), unlock.expose_secret());
        }
    }
}
