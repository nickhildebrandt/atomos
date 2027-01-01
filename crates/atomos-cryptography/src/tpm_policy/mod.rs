// SPDX-License-Identifier: Apache-2.0

//! TPM 2.0 as data, worked out without a TPM: the one home of atomos's
//! NV indices, its policy digests and its signed policies (the
//! coordinator's ruling of 2026-12-31 09:13 on coretech-r81 S-1 and K-3).
//! Outside the feature `tpm`, so that what names an index or reckons a
//! policy links no TPM stack, and the binding (`crate::tpm`) names the
//! same values:
//!
//! - [`nv`]: atomos's NV indices as one type, decision 0094's table, each
//!   index's handle, attributes, size and Name;
//! - the policy digests (TPM 2.0 Part 3, §23): [`pcr`], [`authorise`],
//!   [`or`] and the approval a key signs, [`approval`] -- the one reckoner
//!   of them (coretech-r81 S-1), which the image's build
//!   (`atomos_image::pcr`, the policy `.pcrsig` signs), the machine's TPM
//!   objects (`atomos_tpm::policy`, the moment's policy) and the binding,
//!   which hands the TPM the approval it checks, all take; so what the build
//!   signs, what the machine seals to and what the TPM is asked to verify
//!   cannot be reckoned apart;
//! - [`pcrsig`]: `.pcrsig`, the one type of the file the build writes and
//!   the machine reads.
//!
//! Each assertion extends the digest as its `PolicyUpdate` or its own rule
//! does, in the SHA-256 bank every policy of atomos's is in ([`SHA256`]).
//!
//! ```
//! use std::collections::BTreeMap;
//!
//! use atomos_cryptography::tpm_policy::{self, Pcr};
//!
//! // PCR 11 holding a value, from a policy of noughts: the policy a
//! // `.pcrsig` signs.
//! let signed = tpm_policy::pcr(&[0u8; 32], &BTreeMap::from([(Pcr::KERNEL_BOOT, [0x5a; 32])]));
//! // What the PCR-policy key signs to approve it, as systemd-measure signs
//! // a `.pcrsig`: the SHA-256 of the policy, the reference empty.
//! assert_ne!(tpm_policy::approval(&signed, b""), signed);
//! // Approved by that key, named by `TPM_ALG_SHA256` and its digest:
//! // whatever came before is replaced, so the policy an object is sealed to
//! // names the key and the reference alone.
//! let key = [[0x00, 0x0B].as_slice(), &[0x42; 32]].concat();
//! assert_ne!(tpm_policy::authorise(&key, b""), signed);
//! // A PCR a PC's TPM has not is no PCR of a policy.
//! assert!(Pcr::new(24).is_err());
//! ```

pub mod nv;
pub mod pcrsig;

use std::collections::BTreeMap;

use crate::digest::{Hashing, Standard, standard};

/// `TPM_ALG_SHA256` (TPM 2.0 Part 2, §6.3), written once: the PCR bank
/// atomos reads and binds (decision 0065) and a firmware's event log names,
/// the hash of atomos's policies and sessions, and every NV index's and
/// object's name algorithm.
pub const SHA256: u16 = 0x000B;

/// How many PCRs a PC's TPM has, which a selection's three bytes of bitmap
/// hold: the 24 of the TCG PC Client Platform TPM Profile.
pub const PCRS: u8 = 24;

/// `TPM_CC_PolicyOR` (TPM 2.0 Part 2, §6.5.2).
pub const POLICY_OR: u32 = 0x0000_0171;

/// `TPM_CC_PolicyAuthorize`.
pub const POLICY_AUTHORISE: u32 = 0x0000_016A;

/// `TPM_CC_PolicyPCR`.
pub const POLICY_PCR: u32 = 0x0000_017F;

/// `TPM_CC_PolicyAuthValue`.
pub const POLICY_AUTH_VALUE: u32 = 0x0000_016B;

/// A PCR a PC's TPM has: one below [`PCRS`], and no other, so that a
/// selection or a policy of PCRs binds every PCR it is asked to -- a PCR
/// past the bitmap is refused where it is named ([`Pcr::new`]), never left
/// out of a policy that would then bind fewer, or hashed into a digest no
/// TPM makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pcr(u8);

impl Pcr {
    /// PCR 2, the code of the option ROMs the firmware ran (TCG PC Client
    /// Platform Firmware Profile).
    pub const OPTION_ROMS: Self = Self(2);
    /// PCR 4, the boot manager's code the firmware started.
    pub const BOOT_MANAGER: Self = Self(4);
    /// PCR 7, the Secure Boot state: the firmware's keys, its db and dbx,
    /// and the db entry that let the boot loader in.
    pub const SECURE_BOOT: Self = Self(7);
    /// PCR 11, which the stub measures the image into, and the signed
    /// policy binds: systemd's `TPM2_PCR_KERNEL_BOOT`.
    pub const KERNEL_BOOT: Self = Self(11);
    /// PCR 12, what configures the kernel from outside the image: systemd's
    /// `TPM2_PCR_KERNEL_CONFIG`.
    pub const KERNEL_CONFIG: Self = Self(12);

    /// PCR `index`.
    ///
    /// # Errors
    ///
    /// [`Error::Pcr`] where `index` is [`PCRS`] or above: a PC's TPM has no
    /// such PCR.
    pub const fn new(index: u8) -> Result<Self, Error> {
        if index < PCRS {
            Ok(Self(index))
        } else {
            Err(Error::Pcr { index })
        }
    }

    /// Its number.
    #[must_use]
    pub const fn index(self) -> u8 {
        self.0
    }
}

atomos_error::error! {
    /// What is refused before anything is reckoned.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// A PCR no PC's TPM has was named.
        #[error(
            "PCR {index} is none of the {PCRS} a PC's TPM has; a selection or a policy of it would \
             bind fewer PCRs than it was asked to"
        )]
        Pcr {
            /// The number named.
            index: u8,
        },
    }
}

/// `TPML_PCR_SELECTION` of the SHA-256 bank selecting `pcrs`: one
/// selection, the bank, three bytes of bitmap, PCR `n` bit `n % 8` of byte
/// `n / 8` (TPM 2.0 Part 2, §10.6.1). A [`Pcr`] has its bit by
/// construction.
#[must_use]
pub fn selection(pcrs: impl IntoIterator<Item = Pcr>) -> [u8; 10] {
    let mut selection = [0u8; 10];
    selection[..4].copy_from_slice(&1u32.to_be_bytes());
    selection[4..6].copy_from_slice(&SHA256.to_be_bytes());
    selection[6] = 3;
    for Pcr(pcr) in pcrs {
        if let Some(byte) = selection.get_mut(7 + usize::from(pcr / 8)) {
            *byte |= 1 << (pcr % 8);
        }
    }
    selection
}

/// The SHA-256 of what the PCRs of `values` hold, one after the other in
/// the order of the selection, lowest PCR first: the `pcrDigest` of
/// `TPM2_PolicyPCR` (TPM 2.0 Part 3, §23.7), which a trial session is given
/// for them, and the last part of [`pcr`]. The map holds each PCR once, in
/// that order, by construction.
#[must_use]
pub fn pcr_values(values: &BTreeMap<Pcr, [u8; 32]>) -> [u8; 32] {
    let mut concatenated = Hashing::standard(Standard::TpmPolicy);
    for value in values.values() {
        concatenated.update(value);
    }
    concatenated.finish()
}

/// TPM2's `PolicyPCR` digest after `before`, of each PCR of `values`
/// holding its value in the SHA-256 bank (TPM 2.0 Part 3, §23.7): SHA-256
/// of the digest before, the command, the [`selection`] and the
/// [`pcr_values`]. Each PCR is given with its value, once, and a PC's
/// TPM has it: so the values can be neither more nor fewer than the PCRs
/// selected, nor in another order than the TPM takes them.
#[must_use]
pub fn pcr(before: &[u8; 32], values: &BTreeMap<Pcr, [u8; 32]>) -> [u8; 32] {
    let mut digest = Hashing::standard(Standard::TpmPolicy);
    digest.update(before);
    digest.update(&POLICY_PCR.to_be_bytes());
    digest.update(&selection(values.keys().copied()));
    digest.update(&pcr_values(values));
    digest.finish()
}

/// TPM2's `PolicyAuthorize` digest by the key named `name` under
/// `reference` (TPM 2.0 Part 3, §23.16, its `PolicyUpdate`): whatever came
/// before is replaced by SHA-256 of noughts, the command and the key's
/// Name, and that by SHA-256 of itself and the reference. A policy so
/// authorised opens by an approval the key signed under that reference
/// alone: under another -- the empty one of a `.pcrsig` -- it is another
/// digest.
#[must_use]
pub fn authorise(name: &[u8], reference: &[u8]) -> [u8; 32] {
    let mut named = Hashing::standard(Standard::TpmPolicy);
    named.update(&[0u8; 32]);
    named.update(&POLICY_AUTHORISE.to_be_bytes());
    named.update(name);
    let mut referenced = Hashing::standard(Standard::TpmPolicy);
    referenced.update(&named.finish());
    referenced.update(reference);
    referenced.finish()
}

/// TPM2's `PolicyOR` digest of `branches` (TPM 2.0 Part 3, §23.6): SHA-256
/// of noughts, the command and every branch's digest in order -- whatever
/// came before it, which had to be one of them.
#[must_use]
pub fn or(branches: &[[u8; 32]]) -> [u8; 32] {
    let mut digest = Hashing::standard(Standard::TpmPolicy);
    digest.update(&[0u8; 32]);
    digest.update(&POLICY_OR.to_be_bytes());
    for branch in branches {
        digest.update(branch);
    }
    digest.finish()
}

/// TPM2's `PolicyAuthValue` digest after `before` (TPM 2.0 Part 3, §23.18,
/// its `PolicyUpdate` with the command's code alone): SHA-256 of the digest
/// before and the command. An object made to it opens by its authorization
/// value given in the policy session, never as a password.
#[must_use]
pub fn auth_value(before: &[u8; 32]) -> [u8; 32] {
    let mut digest = Hashing::standard(Standard::TpmPolicy);
    digest.update(before);
    digest.update(&POLICY_AUTH_VALUE.to_be_bytes());
    digest.finish()
}

/// What a key signs to approve `approved` under `reference`, and what the
/// TPM is given to verify the signature by, its `aHash` (TPM 2.0 Part 3,
/// §23.16): SHA-256 of the policy and the reference. Under the empty
/// reference it is the SHA-256 of the policy alone, as systemd-measure
/// signs a `.pcrsig`.
#[must_use]
pub fn approval(approved: &[u8; 32], reference: &[u8]) -> [u8; 32] {
    standard(
        Standard::TpmPolicy,
        &[approved.as_slice(), reference].concat(),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        Error, PCRS, Pcr, approval, auth_value, authorise, or, pcr, pcr_values, selection,
    };
    use crate::digest::{Standard, standard};

    /// Verifies: REQ-TPM-3. Technique: known answer. Oracle: specification
    /// (TPM 2.0 Part 3, §23.18, written out byte by byte): SHA-256 of the
    /// digest before and `TPM_CC_PolicyAuthValue`; another digest before is
    /// another policy.
    #[test]
    fn a_policy_of_the_auth_value_hashes_the_digest_before_and_the_command() {
        let before = [0x5au8; 32];
        assert_eq!(
            auth_value(&before),
            standard(
                Standard::TpmPolicy,
                &[&before[..], &[0x00, 0x00, 0x01, 0x6b]].concat()
            )
        );
        assert_ne!(auth_value(&[0u8; 32]), auth_value(&before));
    }

    /// `index` as a PCR, in a test that names one a PC's TPM has.
    fn at(index: u8) -> Pcr {
        Pcr::new(index).expect("a PCR of a PC")
    }

    /// Verifies: REQ-TPM-2. Technique: boundary. Oracle: specification
    /// (the TCG PC Client Platform TPM Profile's 24 PCRs).
    #[test]
    fn a_pcr_is_one_of_the_24_of_a_pc_s_tpm_and_no_other() {
        // Partition: the first and the last of the bitmap; the first past
        // it, and the largest number.
        assert_eq!(at(0).index(), 0);
        assert_eq!(at(PCRS - 1).index(), 23);
        for index in [PCRS, u8::MAX] {
            assert_eq!(Pcr::new(index), Err(Error::Pcr { index }));
        }
        assert_eq!(
            atomos_error::said(&Error::Pcr { index: 24 }),
            "PCR 24 is none of the 24 a PC's TPM has; a selection or a policy of it would bind \
             fewer PCRs than it was asked to"
        );
        assert_eq!(
            [
                Pcr::OPTION_ROMS,
                Pcr::BOOT_MANAGER,
                Pcr::SECURE_BOOT,
                Pcr::KERNEL_BOOT,
                Pcr::KERNEL_CONFIG
            ]
            .map(Pcr::index),
            [2, 4, 7, 11, 12]
        );
    }

    /// Verifies: REQ-TPM-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_selection_is_the_sha_256_bank_and_one_bit_a_pcr() {
        // Oracle: TPM 2.0 Part 2, 10.6.1, written out. Partition: PCR 0, 7
        // and 23, the first and last of the bitmap; none.
        assert_eq!(
            selection([at(0), at(7), at(23)]),
            [0, 0, 0, 1, 0x00, 0x0B, 3, 0x81, 0x00, 0x80]
        );
        assert_eq!(selection([]), [0, 0, 0, 1, 0x00, 0x0B, 3, 0, 0, 0]);
    }

    /// Verifies: REQ-TPM-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_policy_of_pcrs_hashes_the_command_the_selection_and_the_values_in_their_order() {
        // Oracle: TPM 2.0 Part 3, 23.7, written out byte by byte; the
        // hardware harness holds the same to a TPM's own `PolicyGetDigest`.
        // Partition: the pairs given lowest first and highest first are
        // one policy -- the TPM takes the values in the order of the PCRs.
        let seven = [0x07u8; 32];
        let eleven = [0x0bu8; 32];
        let before = [0x5au8; 32];
        let values_of_both = [seven.as_slice(), &eleven].concat();
        let expected = standard(
            Standard::TpmPolicy,
            &[
                before.as_slice(),
                &0x0000_017Fu32.to_be_bytes(),
                &[0, 0, 0, 1, 0x00, 0x0b, 3, 0x80, 0x08, 0x00],
                &standard(Standard::TpmPolicy, &values_of_both),
            ]
            .concat(),
        );
        let lowest_first = BTreeMap::from([(at(7), seven), (at(11), eleven)]);
        let highest_first = BTreeMap::from([(at(11), eleven), (at(7), seven)]);
        assert_eq!(pcr(&before, &lowest_first), expected);
        assert_eq!(pcr(&before, &highest_first), expected);
        assert_eq!(
            pcr_values(&lowest_first),
            standard(Standard::TpmPolicy, &values_of_both)
        );
        // Each PCR's value is its own: swapped, the policy is another.
        let swapped = BTreeMap::from([(at(7), eleven), (at(11), seven)]);
        assert_ne!(pcr(&before, &swapped), expected);
    }

    /// Verifies: REQ-TPM-2. Technique: partition. Oracle: specification.
    #[test]
    fn an_authorised_policy_names_the_key_and_the_reference_and_nothing_before_it() {
        // Oracle: TPM 2.0 Part 3, 23.16 and its PolicyUpdate, written out.
        // Partition: the empty reference of a `.pcrsig` and a named one.
        let name = [[0x00, 0x0b].as_slice(), &[0x42; 32]].concat();
        let first = standard(
            Standard::TpmPolicy,
            &[[0u8; 32].as_slice(), &0x0000_016Au32.to_be_bytes(), &name].concat(),
        );
        for reference in [&b""[..], b"atomos-floor"] {
            assert_eq!(
                authorise(&name, reference),
                standard(Standard::TpmPolicy, &[first.as_slice(), reference].concat())
            );
        }
        assert_ne!(authorise(&name, b""), authorise(&name, b"atomos-floor"));
    }

    /// Verifies: REQ-TPM-2. Technique: partition. Oracle: specification.
    #[test]
    fn an_or_hashes_its_branches_in_order_from_noughts() {
        // Oracle: TPM 2.0 Part 3, 23.6, written out. Metamorphic: the
        // branches' order is part of the digest.
        let (one, two) = ([1u8; 32], [2u8; 32]);
        assert_eq!(
            or(&[one, two]),
            standard(
                Standard::TpmPolicy,
                &[
                    [0u8; 32].as_slice(),
                    &0x0000_0171u32.to_be_bytes(),
                    &one,
                    &two
                ]
                .concat()
            )
        );
        assert_ne!(or(&[one, two]), or(&[two, one]));
    }

    /// Verifies: REQ-TPM-2. Technique: partition. Oracle: specification.
    #[test]
    fn an_approval_is_the_policy_and_its_reference_hashed() {
        // Oracle: the TPM's aHash, TPM 2.0 Part 3, 23.16; under the empty
        // reference the SHA-256 of the policy alone, which systemd-measure
        // signs.
        let approved = [0x33u8; 32];
        assert_eq!(
            approval(&approved, b""),
            standard(Standard::TpmPolicy, &approved)
        );
        assert_eq!(
            approval(&approved, b"atomos-floor"),
            standard(
                Standard::TpmPolicy,
                &[approved.as_slice(), b"atomos-floor"].concat()
            )
        );
    }
}
