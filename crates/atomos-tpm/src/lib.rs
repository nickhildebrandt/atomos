// SPDX-License-Identifier: Apache-2.0

//! atomos's own objects in the TPM, and what they mean: the storage parent
//! they are made under, taken as the machine keeps it ([`parent`]); the
//! moment of decision 0065 as a policy ([`policy`]) -- its digest worked out
//! without a TPM, and a session walked through it from the signature the
//! image carries; the journal's anchor key ([`key`]), a signing key that
//! signs in that moment alone and never leaves the TPM it was made in
//! (decision 0065 as amended 2026-12-23; roadmap M18.4, M4.123); the
//! vault's seal ([`vault`]); a device's own unlock key, made, kept and
//! sealed by its installation ([`device`], D-20261224-0120); and the NV
//! indices of decision 0094's table ([`nv`]), each held to its Name.
//!
//! The TPM itself is reached through `atomos_cryptography::tpm` -- the one
//! place atomos's code talks to it (decision 0074): a context on the
//! kernel's resource manager, `/dev/tpmrm0`, never on a device or a stack's
//! configuration taken from the environment.

#![forbid(unsafe_code)]

pub mod device;
pub mod key;
pub mod nv;
pub mod parent;
pub mod policy;
pub mod vault;

/// Why a TPM object of atomos's could not be made, read or used.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The TPM, or the stack in front of it, refused.
    #[error(transparent)]
    Tpm(#[from] atomos_cryptography::tpm::Error),
    /// What is kept at the storage parent's handle is no storage key.
    #[error(
        "the object at {handle:#010x} is no storage key ({what}): atomos makes its keys only under \
         a restricted decryption key that is fixedTPM, fixedParent and noDA"
    )]
    NoStorageKey {
        /// The handle.
        handle: u32,
        /// What is there, and what it lacks.
        what: String,
    },
    /// The image's PCR public key could not be read, or is no RSA-2048 key
    /// of the exponent 65537.
    #[error("the image's PCR public key is unfit: {0}")]
    PolicyKey(String),
    /// The image's signature of PCR 11 could not be read, or names another
    /// key or PCR.
    #[error("the image's PCR signature is unfit: {0}")]
    PolicySignature(String),
    /// PCR 12 holds something: this boot configured the kernel from outside
    /// its image, and nothing is bound to it (decision 0065).
    #[error(
        "PCR 12 holds {0}, not noughts: this boot configured the kernel from outside its image, and \
         no key is bound to it"
    )]
    Configured(String),
    /// A key kept outside the TPM is no key atomos makes.
    #[error("the key is not the journal's anchor key: {0}")]
    NotTheKey(String),
    /// An object kept outside the TPM is not the vault's seal as atomos
    /// seals it: another kind, other attributes, or another policy than the
    /// moment's.
    #[error("the object is not the vault's seal: {0}")]
    NotTheSeal(String),
    /// The vault's seal, made by this TPM for this image's PCR-policy key
    /// and reference, under another PCR 7: the machine's measured Secure
    /// Boot state is not the one it was sealed for -- a firmware update, a
    /// certificate enrolled in db or dbx, Secure Boot turned off (Q-499).
    #[error(
        "the vault's seal was made for another Secure Boot state of this machine: PCR 7 was {sealed} \
         when it was sealed, and is {now} now"
    )]
    AnotherSecureBootState {
        /// PCR 7 the seal was made for, hexadecimal.
        sealed: String,
        /// PCR 7 now, hexadecimal.
        now: String,
    },
    /// The policy worked out without a TPM is not the one the TPM works out
    /// for the same steps: nothing is sealed to a policy that might never
    /// open.
    #[error(
        "the policy worked out here, {computed}, is not the TPM's own for the same steps, \
         {tpm}: nothing is sealed to it"
    )]
    Disagrees {
        /// The digest worked out without a TPM, hexadecimal.
        computed: String,
        /// The TPM's, hexadecimal.
        tpm: String,
    },
    /// An index of atomos's is missing from the TPM: atomos Setup defines
    /// each as it installs the machine, and nothing at run time does
    /// (D-20261223-0423-2).
    #[error(
        "the TPM holds no NV index at the handle of {0}: atomos Setup defines it as it installs \
         the machine, and nothing defines it again at run time -- the TPM was cleared, or the \
         index taken away, since"
    )]
    Missing(atomos_tpm_model::NvIndex),
    /// What the TPM holds at the handle of an index of atomos's is named
    /// otherwise: another program's, or defined of other attributes or
    /// under another policy.
    #[error(
        "the NV index at the handle of {index} is named {}, which no index atomos defines there \
         is: another program defined it, or it was taken away and defined anew of other \
         attributes or under another policy, and atomos neither reads, writes nor takes it away",
        hex::encode(found)
    )]
    Foreign {
        /// The index of atomos's whose handle it holds.
        index: atomos_tpm_model::NvIndex,
        /// The Name the TPM gives it.
        found: Vec<u8>,
    },
    /// Bytes given as a key kept outside the TPM are none.
    #[error("the bytes are no kept key: {0}")]
    Unread(&'static str),
}
