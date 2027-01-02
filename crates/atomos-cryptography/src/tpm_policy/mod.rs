// SPDX-License-Identifier: Apache-2.0

//! TPM 2.0 as data, worked out without a TPM: the one home of atomos's
//! NV indices, its policy digests and its signed policies (the
//! coordinator's ruling of 2026-12-31 09:13 on coretech-r81 S-1 and K-3).
//! Outside the feature `tpm`, so that what names an index or reckons a
//! policy links no TPM stack, and the binding (`crate::tpm`) names the
//! same values:
//!
//! - [`nv`](mod@nv): atomos's NV indices as one type, decision 0094's table, each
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
//!   the machine reads;
//! - [`root`]: the seal's root (decision 0065 as amended 2027-01-01): the
//!   indices that name who authorises the seal and which image signers it
//!   admits, their write policies and the approvals their writers sign.
//!
//! Each assertion extends the digest as its `PolicyUpdate` or its own rule
//! does, in the SHA-256 bank every policy of atomos's is in ([`SHA256`]):
//! beside those above, the comparison of an NV index ([`nv()`]), whether an
//! index was written ([`nv_written`]), the command a session authorises
//! ([`command_code`]) and its parameters ([`cp_hash`], of
//! [`nv_write_hash`] or [`nv_increment_hash`]), and the policy an NV index
//! holds ([`authorise_nv`]).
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
pub mod root;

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

/// `TPM_CC_PolicyNV`.
pub const POLICY_NV: u32 = 0x0000_0149;

/// `TPM_CC_PolicyCommandCode`.
pub const POLICY_COMMAND_CODE: u32 = 0x0000_016C;

/// `TPM_CC_PolicyCpHash`.
pub const POLICY_CP_HASH: u32 = 0x0000_016E;

/// `TPM_CC_PolicyNvWritten`.
pub const POLICY_NV_WRITTEN: u32 = 0x0000_018F;

/// `TPM_CC_PolicyAuthorizeNV`.
pub const POLICY_AUTHORISE_NV: u32 = 0x0000_0192;

/// `TPM_CC_NV_Write`: an ordinary index written.
pub const NV_WRITE: u32 = 0x0000_0137;

/// `TPM_CC_NV_Increment`: a counter counted.
pub const NV_INCREMENT: u32 = 0x0000_0134;

/// `TPM_CC_Unseal`: a sealed object opened.
pub const UNSEAL: u32 = 0x0000_015E;

/// `TPM_CC_Sign`: a digest signed by a key of the TPM's.
pub const SIGN: u32 = 0x0000_015D;

/// The most bytes an NV index's comparison takes as its operand: a
/// `TPM2B_OPERAND` is "size limited to the same as the digest structure"
/// (TPM 2.0 Part 2, §10.4.6), which on a chip whose largest hash is
/// SHA-256 is 32 bytes -- so a longer comparison is two (sealrootattack,
/// SRA-7), never one a chip may refuse at unmarshalling.
pub const LARGEST_OPERAND: usize = 32;

/// How an NV index's comparison compares what the index holds (operand A)
/// with the operand the policy names (operand B): the operations of
/// `TPM_EO` (TPM 2.0 Part 2, §6.8) atomos's policies use, each unsigned,
/// both operands big-endian. `TPM_EO_BITCLEAR` is none of them: it
/// belonged to attack-r4's form of void bits, which the seal's design
/// does not take, and no term of atomos's tests bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation {
    /// `TPM_EO_EQ`: the index holds the operand, byte for byte.
    Equal,
    /// `TPM_EO_UNSIGNED_LT`: the index holds less than the operand -- a
    /// window that a count past it closes (the gate, [`root`]).
    Below,
    /// `TPM_EO_UNSIGNED_LE`: the index holds at most the operand -- a
    /// floor an image's own version stands on (00-floorseal's term, which
    /// no policy takes before that block).
    AtMost,
    /// `TPM_EO_UNSIGNED_GE`: the index holds at least the operand -- a
    /// count read, below which nothing holds (00-floorseal's, as
    /// [`Self::AtMost`]).
    AtLeast,
}

impl Operation {
    /// Its `TPM_EO` code.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Equal => 0x0000,
            Self::Below => 0x0005,
            Self::AtLeast => 0x0007,
            Self::AtMost => 0x0009,
        }
    }
}

/// The operand of an NV index's comparison: at most [`LARGEST_OPERAND`]
/// bytes, by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operand(Vec<u8>);

impl Operand {
    /// `bytes` as an operand.
    ///
    /// # Errors
    ///
    /// [`Error::Operand`] where they are more than [`LARGEST_OPERAND`].
    pub fn new(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > LARGEST_OPERAND {
            return Err(Error::Operand {
                length: bytes.len(),
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// A count, eight bytes most significant first: what a counter and an
    /// index of atomos's that records a count hold.
    #[must_use]
    pub fn count(count: u64) -> Self {
        Self(count.to_be_bytes().to_vec())
    }

    /// Its bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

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

/// What is refused before anything is reckoned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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
    /// An NV index's comparison was given a longer operand than every chip
    /// takes.
    #[error(
        "an operand of {length} bytes, where a chip whose largest hash is SHA-256 takes one of \
         {LARGEST_OPERAND} at most"
    )]
    Operand {
        /// Its length.
        length: usize,
    },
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

/// TPM2's `PolicyNV` digest after `before` (TPM 2.0 Part 3, §23.9): the
/// index named `index` holding, from `offset` on, what compares to
/// `operand` by `operation` -- SHA-256 of the digest before, the command,
/// the SHA-256 of the operand, the offset and the operation, and the
/// index's Name. Checked when the session is walked, not when the command
/// it authorises runs (sealrootattack, SRA-2).
#[must_use]
pub fn nv(
    before: &[u8; 32],
    index: &[u8; 34],
    operand: &Operand,
    offset: u16,
    operation: Operation,
) -> [u8; 32] {
    let mut arguments = Hashing::standard(Standard::TpmPolicy);
    arguments.update(operand.bytes());
    arguments.update(&offset.to_be_bytes());
    arguments.update(&operation.code().to_be_bytes());
    let mut digest = Hashing::standard(Standard::TpmPolicy);
    digest.update(before);
    digest.update(&POLICY_NV.to_be_bytes());
    digest.update(&arguments.finish());
    digest.update(index);
    digest.finish()
}

/// TPM2's `PolicyNvWritten` digest after `before` (TPM 2.0 Part 3,
/// §23.20): the index the command acts on written where `written` says --
/// checked when the command runs, so that a policy of "not yet written"
/// authorises the index's first write and no later one.
#[must_use]
pub fn nv_written(before: &[u8; 32], written: bool) -> [u8; 32] {
    let mut digest = Hashing::standard(Standard::TpmPolicy);
    digest.update(before);
    digest.update(&POLICY_NV_WRITTEN.to_be_bytes());
    digest.update(&[u8::from(written)]);
    digest.finish()
}

/// TPM2's `PolicyCommandCode` digest after `before` (TPM 2.0 Part 3,
/// §23.11): the session authorises the command `command` and no other.
#[must_use]
pub fn command_code(before: &[u8; 32], command: u32) -> [u8; 32] {
    let mut digest = Hashing::standard(Standard::TpmPolicy);
    digest.update(before);
    digest.update(&POLICY_COMMAND_CODE.to_be_bytes());
    digest.update(&command.to_be_bytes());
    digest.finish()
}

/// TPM2's `PolicyCpHash` digest after `before` (TPM 2.0 Part 3, §23.13):
/// the session authorises the one command whose code, handles' Names and
/// parameters hash to `parameters` ([`nv_write_hash`],
/// [`nv_increment_hash`]). A session so bound is neither bound to an
/// object nor encrypts the command's parameters, whose hash would then be
/// of their ciphertext (§23.13, NOTE 2).
#[must_use]
pub fn cp_hash(before: &[u8; 32], parameters: &[u8; 32]) -> [u8; 32] {
    let mut digest = Hashing::standard(Standard::TpmPolicy);
    digest.update(before);
    digest.update(&POLICY_CP_HASH.to_be_bytes());
    digest.update(parameters);
    digest.finish()
}

/// TPM2's `PolicyAuthorizeNV` digest (TPM 2.0 Part 3, §23.22): whatever came
/// before is replaced by SHA-256 of noughts, the command and the Name of
/// the index, `index`, whose content the session's digest must then equal
/// -- the policy the index holds, which whoever writes the index changes
/// without changing this digest.
#[must_use]
pub fn authorise_nv(index: &[u8; 34]) -> [u8; 32] {
    let mut digest = Hashing::standard(Standard::TpmPolicy);
    digest.update(&[0u8; 32]);
    digest.update(&POLICY_AUTHORISE_NV.to_be_bytes());
    digest.update(index);
    digest.finish()
}

/// The `cpHash` of `TPM2_NV_Write` of `data` at `offset` into the index
/// named `index`, authorised by the index itself (TPM 2.0 Part 1, §18.7):
/// SHA-256 of the command, its two handles' Names -- the index's, twice
/// -- and its parameters, `data` as a `TPM2B` and the offset. The data's
/// length is its type's, held by the compiler to what a `TPM2B` says: an
/// index's size is a u16.
#[must_use]
pub fn nv_write_hash<const N: usize>(index: &[u8; 34], data: &[u8; N], offset: u16) -> [u8; 32] {
    const { assert!(N <= 0xFFFF, "an index holds at most a u16's count of bytes") };
    let mut digest = Hashing::standard(Standard::TpmPolicy);
    digest.update(&NV_WRITE.to_be_bytes());
    digest.update(index);
    digest.update(index);
    // Never the fallback: the assertion above holds N to a u16.
    digest.update(&u16::try_from(N).unwrap_or(u16::MAX).to_be_bytes());
    digest.update(data);
    digest.update(&offset.to_be_bytes());
    digest.finish()
}

/// The `cpHash` of `TPM2_NV_Increment` of the counter named `index`,
/// authorised by the counter itself (TPM 2.0 Part 1, §18.7): SHA-256 of
/// the command and its two handles' Names, the counter's twice; it has no
/// parameters.
#[must_use]
pub fn nv_increment_hash(index: &[u8; 34]) -> [u8; 32] {
    let mut digest = Hashing::standard(Standard::TpmPolicy);
    digest.update(&NV_INCREMENT.to_be_bytes());
    digest.update(index);
    digest.update(index);
    digest.finish()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        Error, LARGEST_OPERAND, Operand, Operation, PCRS, Pcr, approval, auth_value, authorise,
        authorise_nv, command_code, cp_hash, nv, nv_increment_hash, nv_write_hash, nv_written, or,
        pcr, pcr_values, selection,
    };
    use crate::digest::{Standard, standard};

    /// SHA-256 of `parts`, one after the other.
    fn hashed(parts: &[&[u8]]) -> [u8; 32] {
        standard(Standard::TpmPolicy, &parts.concat())
    }

    /// An index's Name as a test names one: the algorithm, then `byte`.
    fn named(byte: u8) -> [u8; 34] {
        let mut name = [byte; 34];
        name[..2].copy_from_slice(&[0x00, 0x0b]);
        name
    }

    /// Verifies: REQ-TPM-2. Technique: known answer. Oracle: specification
    /// (TPM 2.0 Part 3, §23.9, written out byte by byte; the attack line's
    /// plays held the same form to swtpm's sessions,
    /// sealrootattack-runall.log T06b-T06d): SHA-256 of the digest before,
    /// `TPM_CC_PolicyNV`, SHA-256 of the operand, the offset and the
    /// operation, and the index's Name. And a known answer worked out by a
    /// script of its own (Python's hashlib over the same bytes), not by
    /// this code.
    #[test]
    fn a_comparison_of_an_index_hashes_its_arguments_and_then_the_index_s_name() {
        let before = [0x5au8; 32];
        let operand = Operand::count(3);
        for (operation, code) in [
            (Operation::Equal, [0, 0]),
            (Operation::Below, [0, 5]),
            (Operation::AtLeast, [0, 7]),
            (Operation::AtMost, [0, 9]),
        ] {
            let arguments = hashed(&[&3u64.to_be_bytes(), &[0, 32], &code]);
            assert_eq!(
                nv(&before, &named(7), &operand, 32, operation),
                hashed(&[&before, &[0, 0, 0x01, 0x49], &arguments, &named(7)]),
                "{operation:?}"
            );
        }
        assert_eq!(
            atomos_hexadecimal::encode(nv(
                &[0; 32],
                &named(7),
                &Operand::count(1),
                0,
                Operation::Equal
            )),
            "8ea7e9f7eb96537871b47eb821011a3b2410648402f6e2d66a09f1ad39e5bdbd"
        );
        // Metamorphic: the offset, the operation, the operand and the index
        // each make another policy.
        let base = nv(&before, &named(7), &operand, 0, Operation::Equal);
        assert_ne!(base, nv(&before, &named(7), &operand, 1, Operation::Equal));
        assert_ne!(base, nv(&before, &named(7), &operand, 0, Operation::Below));
        assert_ne!(
            base,
            nv(&before, &named(7), &Operand::count(4), 0, Operation::Equal)
        );
        assert_ne!(base, nv(&before, &named(8), &operand, 0, Operation::Equal));
    }

    /// Verifies: REQ-TPM-2. Technique: boundary. Oracle: specification
    /// (TPM 2.0 Part 2, §10.4.6: `TPM2B_OPERAND` is a digest's size at
    /// most; sealrootattack, SRA-7).
    #[test]
    fn an_operand_is_a_sha_256_digest_s_length_at_most() {
        assert_eq!(
            Operand::new(&[7; LARGEST_OPERAND]).map(|o| o.0.len()),
            Ok(32)
        );
        assert_eq!(Operand::new(&[]).map(|o| o.0.len()), Ok(0));
        assert_eq!(
            Operand::new(&[7; LARGEST_OPERAND + 1]),
            Err(Error::Operand { length: 33 })
        );
        assert_eq!(
            atomos_error::said(&Error::Operand { length: 42 }),
            "an operand of 42 bytes, where a chip whose largest hash is SHA-256 takes one of 32 \
             at most"
        );
        assert_eq!(Operand::count(0x0102).bytes(), [0, 0, 0, 0, 0, 0, 1, 2]);
    }

    /// Verifies: REQ-TPM-2. Technique: partition. Oracle: specification
    /// (TPM 2.0 Part 3, §23.20, §23.11, §23.13, §23.22, written out).
    #[test]
    fn the_written_the_command_the_parameters_and_the_index_s_policy_are_each_their_command_s() {
        let before = [0x5au8; 32];
        // PolicyNvWritten: TPMI_YES_NO, one byte.
        assert_eq!(
            nv_written(&before, false),
            hashed(&[&before, &[0, 0, 0x01, 0x8f], &[0]])
        );
        assert_eq!(
            nv_written(&before, true),
            hashed(&[&before, &[0, 0, 0x01, 0x8f], &[1]])
        );
        // PolicyCommandCode.
        assert_eq!(
            command_code(&before, 0x0000_0137),
            hashed(&[&before, &[0, 0, 0x01, 0x6c], &[0, 0, 0x01, 0x37]])
        );
        // PolicyCpHash: the digest itself, with no size before it.
        let parameters = [0x33u8; 32];
        assert_eq!(
            cp_hash(&before, &parameters),
            hashed(&[&before, &[0, 0, 0x01, 0x6e], &parameters])
        );
        // PolicyAuthorizeNV: from noughts, whatever came before.
        assert_eq!(
            authorise_nv(&named(9)),
            hashed(&[&[0u8; 32], &[0, 0, 0x01, 0x92], &named(9)])
        );
        assert_ne!(authorise_nv(&named(9)), authorise_nv(&named(8)));
    }

    /// Verifies: REQ-TPM-2. Technique: partition. Oracle: specification
    /// (TPM 2.0 Part 1, §18.7, the command's code, its handles' Names and
    /// its parameters; Part 3, §31.7 and §31.8 for `TPM2_NV_Write`'s and
    /// `TPM2_NV_Increment`'s; the plays held the same to swtpm, T04, T07).
    #[test]
    fn a_command_s_parameters_hash_its_code_its_index_twice_and_what_it_writes() {
        let index = named(7);
        assert_eq!(
            nv_write_hash(&index, &[1, 2, 3], 32),
            hashed(&[
                &[0, 0, 0x01, 0x37],
                &index,
                &index,
                &[0, 3, 1, 2, 3],
                &[0, 32]
            ])
        );
        assert_eq!(
            nv_increment_hash(&index),
            hashed(&[&[0, 0, 0x01, 0x34], &index, &index])
        );
        // Another index, other data, another offset: another command.
        let write = nv_write_hash(&index, &[1, 2, 3], 0);
        assert_ne!(write, nv_write_hash(&named(8), &[1, 2, 3], 0));
        assert_ne!(write, nv_write_hash(&index, &[1, 2, 4], 0));
        assert_ne!(write, nv_write_hash(&index, &[1, 2, 3], 1));
        assert_ne!(nv_increment_hash(&index), nv_increment_hash(&named(8)));
    }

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
