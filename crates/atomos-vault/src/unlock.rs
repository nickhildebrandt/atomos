// SPDX-License-Identifier: Apache-2.0

//! A vault's unlock key: the 32 bytes the key that wraps its master key,
//! the machine's early key (Q-399), its device vault's key (Q-128) and
//! each of its pools' keys (Q-131) are derived from, each by HKDF-SHA256
//! (RFC 5869) under a label of its own (the coordinator's ruling of
//! 2026-12-22, decision 0258 as amended).
//!
//! ```text
//! passphrase --Argon2id, the header's cost and salt--> the image's unlock key   (typed, or handed over)
//! kernel's and TPM's generators --HKDF---------------> unlock key K   (installation, a device's own)
//! TPM ---------------------unsealed as it is---------> unlock key K   (the TPM's way)
//! the image's unlock key --opens the key wrap--------> unlock key K   (a passphrase's way)
//!
//! K --HKDF "atomos vault wrapping"--> the key the vault's master key is wrapped with
//! K --HKDF "atomos early key"-------> the early key (Q-399), on no disk
//! K --HKDF "atomos device vault"----> the device vault's key (Q-128)
//! K --HKDF "atomos pool <pool>"-----> each pool's key (Q-131)
//! ```
//!
//! Every installed device's K is its own: random, made once by the
//! installation ([`UnlockKey::combined`], D-20261224-0120), the vault's
//! master key wrapped under it ([`crate::MasterWrap`]). Where the TPM opens
//! the vault, the installation seals K, and what the TPM unseals is the
//! key: nothing on that path derives from a passphrase or reads a cost
//! ([`UnlockKey::unsealed`] takes the bytes alone). Where a person types
//! the passphrase -- or the hypervisor hands it over -- the installation
//! wraps K under the image's unlock key ([`crate::KeyWrap`]), and a start
//! derives the image's key from the passphrase at the cost the vault's
//! header in the verity-protected image says, the one derivation it makes:
//! that key opens the wrap, and nothing a start uses is derived from it.
//! Argon2id is spent only on what a person types (decision 0001).

use atomos_cryptography::password::Header;
use atomos_secret::{KEY, Key, SecretBox};

use crate::format::{self, Error};

/// How long an unlock key is: a key of the seal's, 32 bytes, as the TPM
/// seals it.
pub const UNLOCK_KEY: usize = KEY;

/// What the key the vault's master key is wrapped with is derived under.
const WRAPPING_LABEL: &[u8] = b"atomos vault wrapping";

/// What a device's unlock key is derived under, from its two sources.
const DEVICE_LABEL: &[u8] = b"atomos device key";

/// What an unlock key's fingerprint is derived under.
const FINGERPRINT_LABEL: &[u8] = b"atomos device key fingerprint";

/// How many bytes each source of a device's unlock key gives.
pub const SOURCE: usize = 32;

/// How many bytes of the derivation an unlock key's fingerprint is.
const FINGERPRINT: usize = 16;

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
        let file = format::read(written)?;
        Self::from_passphrase(passphrase, file.key.header())
    }

    /// [`UnlockKey::derived`] under `header`, read already.
    pub(crate) fn from_passphrase(
        passphrase: &SecretBox<str>,
        header: &Header,
    ) -> Result<Self, Error> {
        Ok(Self(header.derive(passphrase)?))
    }

    /// The unlock key `key` is, as a key wrap held it.
    pub(crate) fn from_key(key: Key) -> Self {
        Self(key)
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

    /// A device's own unlock key (D-20261224-0120): HKDF-SHA256 (RFC 5869)
    /// over the [`SOURCE`] bytes the kernel's generator gave followed by the
    /// [`SOURCE`] bytes the TPM's gave, under `atomos device key`. Combined
    /// by a key derivation from independent sources, it is as strong as the
    /// stronger of them (NIST SP 800-133 Rev. 2, section 6.3): the kernel's
    /// generator is the floor, and the TPM's stands in where the kernel's
    /// pool is weak early in a start or repeated by a cloned virtual
    /// machine. Made once, by the installation, and kept nowhere but in
    /// the TPM's seal and the escrow.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the TPM gave fewer or more than [`SOURCE`]
    /// bytes -- `TPM2_GetRandom` may answer fewer than it is asked, and a
    /// key made from the kernel's alone would be made unsaid -- or the
    /// derivation refuses, which it does for no input of this length.
    pub fn combined(kernel: &SecretBox<[u8; SOURCE]>, tpm: &[u8]) -> Result<Self, Error> {
        if tpm.len() != SOURCE {
            return Err(Error::Unusable {
                what: format!(
                    "the TPM gave {} random bytes, where the device's key takes {SOURCE}",
                    tpm.len()
                ),
            });
        }
        // The two sources side by side in a box of their own, never on the
        // stack.
        let both = atomos_secret::Bytes::from([kernel.expose_secret().as_slice(), tpm].concat());
        crate::derived_under(
            both.expose_secret(),
            DEVICE_LABEL,
            "the device's unlock key",
        )
        .map(Self)
    }

    /// The unlock key's fingerprint: the first 16 bytes of
    /// HKDF-SHA256 of it under `atomos device key fingerprint`, as
    /// hexadecimal. It names the key -- its installation's escrow, the
    /// device a start says it opened -- and says nothing of it or of any
    /// key derived from it: each is HKDF of the key under a label of its
    /// own.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the derivation refuses, which it does for no
    /// key of this length.
    pub fn fingerprint(&self) -> Result<String, Error> {
        let derived = self.derived_under(FINGERPRINT_LABEL, "the unlock key's fingerprint")?;
        Ok(atomos_hexadecimal::encode(
            &derived.expose_secret()[..FINGERPRINT],
        ))
    }

    /// The key itself, as it is sealed to the TPM: read, as every secret
    /// is, by naming it (decision 0156).
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; UNLOCK_KEY] {
        self.0.expose_secret()
    }

    /// The key itself, for a derivation the cryptography makes whole: the
    /// machine record's key ([`mac::Key::derived`]).
    ///
    /// [`mac::Key::derived`]: atomos_cryptography::mac::Key::derived
    pub(crate) fn key(&self) -> &Key {
        &self.0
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

/// What a person is asked for the passphrase of the vault of the machine
/// called `machine`, typed in the layout `keyboard` -- the configuration's
/// code: one line, as the agents' question has one, so that the layout is
/// said before the request on the row the agents show -- and that on a
/// serial line the terminal's own layout applies, since every agent shows
/// the one question and the line's takes no keymap of the machine's. A
/// prompt, so it ends with a colon; what systemd's agents add after it --
/// `(press TAB for no echo)` and a mark for each character typed -- is
/// theirs (systemd 257, `ask_password_tty`). Here, with the vault the keyring
/// opens, so that the keyring asks it and a test of a machine reads it
/// at its console from the one place, never a copy of its text.
#[must_use]
pub fn passphrase_question(keyboard: &str, machine: &str) -> String {
    format!(
        "Keyboard layout: {keyboard} (on a serial line, the terminal's). Enter the passphrase \
         of the vault of {machine}:"
    )
}

#[cfg(test)]
mod tests {
    use atomos_secret::SecretBox;

    use super::{DEVICE_LABEL, FINGERPRINT_LABEL, SOURCE, UNLOCK_KEY, UnlockKey, WRAPPING_LABEL};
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
            atomos_hexadecimal::encode(wrapping.expose_secret()),
            "79d1dc30ce193653460e2c86d3f890e9be9c2513c57afbdccb59e0d7d15173bf"
        );
    }

    /// Verifies: REQ-VAULT-282. Technique: specification. Oracle:
    /// OpenSSL's own command line, independent of this code: `openssl kdf
    /// -keylen 32 -kdfopt digest:SHA256 -kdfopt hexkey:<32 bytes of 0x07,
    /// then 32 of 0x09> -kdfopt info:'atomos device key' -kdfopt
    /// mode:EXTRACT_AND_EXPAND HKDF`.
    #[test]
    fn a_device_s_unlock_key_is_hkdf_sha256_of_its_two_sources_under_its_label() {
        let kernel = SecretBox::new(Box::new([7; SOURCE]));
        let combined = UnlockKey::combined(&kernel, &[9; SOURCE]).expect("derived");
        assert_eq!(DEVICE_LABEL, b"atomos device key");
        assert_eq!(
            atomos_hexadecimal::encode(combined.expose_secret()),
            "5eec8d2cf3e163d5dedc5c8db9814ad5a6e1ad9ccbef8d9874bf9457523d9aff"
        );
    }

    /// Verifies: REQ-VAULT-282. Technique: boundary. Oracle: specification.
    /// A TPM that answers fewer random bytes than asked -- which
    /// `TPM2_GetRandom` may -- or more makes no key, said with the count.
    #[test]
    fn a_tpm_s_answer_of_another_length_than_a_source_s_makes_no_key() {
        let kernel = SecretBox::new(Box::new([7; SOURCE]));
        for given in [0, SOURCE - 1, SOURCE + 1] {
            let refused = UnlockKey::combined(&kernel, &vec![9; given]);
            assert!(
                matches!(
                    &refused,
                    Err(Error::Unusable { what })
                        if *what == format!(
                            "the TPM gave {given} random bytes, where the device's key takes 32"
                        )
                ),
                "{given}"
            );
        }
    }

    /// Verifies: REQ-VAULT-282. Technique: specification. Oracle:
    /// OpenSSL, as above, of 32 bytes of 0x07 under `atomos device key
    /// fingerprint`: its first 16 bytes.
    #[test]
    fn an_unlock_key_s_fingerprint_is_the_first_half_of_its_own_derivation() {
        let key = UnlockKey::unsealed(&[7; UNLOCK_KEY]).expect("32 bytes");
        assert_eq!(FINGERPRINT_LABEL, b"atomos device key fingerprint");
        assert_eq!(
            key.fingerprint().expect("derived"),
            "25c5b3f206f602961b6b48e6feea86a1"
        );
    }

    #[test]
    fn the_key_register_says_each_key_an_unlock_key_gives_and_where_the_device_s_is_kept() {
        // Verifies: decision 0258 as amended (D-20261224-0120) against the
        // register of keys (Q-489, roadmap M4.62).
        // Class: S. Two statements of one design held to each other: every
        // key this crate derives from an unlock key is a row the register
        // derives from a device's own, kept nowhere, and the register
        // derives no other from it; the device's key is a program's, sealed
        // to the TPM and escrowed, so no generator of the register makes it.
        // Technique: specification-based over the labels derived under
        // (oracle: the labels, and the register's rows).
        use atomos_cryptography::policy::keys::{Algorithm, Home, KeyKind, Origin, Place};

        let derived = [
            (crate::DEVICE_LABEL, KeyKind::RuntimeVaultOpening),
            (crate::POOL_LABEL, KeyKind::Pool),
            (crate::early::EARLY_LABEL, KeyKind::EarlyDatasets),
            (crate::record::RECORD_LABEL, KeyKind::MachineRecord),
        ];
        let unlock = UnlockKey::unsealed(&[7; UNLOCK_KEY]).expect("32 bytes");
        let mut seen = vec![*unlock.wrapping().expect("derived").expose_secret()];
        for (label, kind) in derived {
            let row = kind.row();
            assert_eq!(
                row.origin,
                Origin::Derived(KeyKind::DeviceUnlock),
                "{kind:?}"
            );
            assert_eq!(row.home, Home::Memory, "{kind:?}");
            assert_eq!(row.kept, &[Place::Memory][..], "{kind:?}");
            let key = unlock.derived_under(label, kind.word()).expect("derived");
            assert!(!seen.contains(key.expose_secret()), "{kind:?}");
            seen.push(*key.expose_secret());
        }
        let from_the_device: Vec<KeyKind> = KeyKind::ALL
            .into_iter()
            .filter(|kind| kind.row().origin == Origin::Derived(KeyKind::DeviceUnlock))
            .collect();
        assert_eq!(from_the_device, derived.map(|(_, kind)| kind));

        let device = KeyKind::DeviceUnlock.row();
        assert!(
            matches!(device.origin, Origin::Program(_)),
            "{:?}",
            device.origin
        );
        assert!(!KeyKind::DeviceUnlock.is_made());
        assert_eq!(device.home, Home::Tpm);
        assert_eq!(device.kept, &[Place::TpmSealed][..]);
        assert_eq!(device.copies, &[Place::Escrow][..]);
        assert_eq!(
            KeyKind::DeviceUnlock.algorithm(),
            Some(Algorithm::Symmetric(UNLOCK_KEY))
        );
        // The machine vault's key is wrapped under the device's on every
        // ESP, and the image's passphrase leaves no copy on the device.
        assert!(
            KeyKind::MachineVault
                .row()
                .copies
                .contains(&Place::MasterWrap)
        );
        let none: &[Place] = &[];
        assert_eq!(KeyKind::MachinePassphrase.row().copies, none);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-VAULT-282. Technique: property. Oracle: relation.
        /// Either source changed, the device's unlock key changes, and so
        /// does its fingerprint: neither source alone decides it.
        #[test]
        fn either_source_changed_changes_the_device_s_key(
            kernel in proptest::array::uniform32(proptest::num::u8::ANY),
            tpm in proptest::array::uniform32(proptest::num::u8::ANY),
            flipped in 0..SOURCE,
        ) {
            let key = |kernel: [u8; SOURCE], tpm: [u8; SOURCE]| {
                UnlockKey::combined(&SecretBox::new(Box::new(kernel)), &tpm).expect("derived")
            };
            let mut other_kernel = kernel;
            other_kernel[flipped] ^= 1;
            let mut other_tpm = tpm;
            other_tpm[flipped] ^= 1;
            let base = key(kernel, tpm);
            for other in [key(other_kernel, tpm), key(kernel, other_tpm)] {
                proptest::prop_assert_ne!(base.expose_secret(), other.expose_secret());
                proptest::prop_assert_ne!(
                    base.fingerprint().expect("derived"),
                    other.fingerprint().expect("derived")
                );
            }
        }
    }
}
