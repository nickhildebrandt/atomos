// SPDX-License-Identifier: Apache-2.0

//! The attestation key (the device identity, as proposed for M18.4: the LAK of
//! TCG's "TPM 2.0 Keys for Device Identity and Attestation", §3.7): a
//! restricted ECDSA signing key the TPM makes under the storage parent, which
//! signs only what the TPM itself made -- a quote of its PCRs ([`quote`]), a
//! certification of another of its keys ([`certify`]) -- and so speaks for the
//! TPM. A verifier learns that it lives in the TPM of an endorsement key by a
//! credential only that TPM opens for its Name ([`crate::credential`]).
//!
//! **Its attributes** ([`ATTRIBUTES`], the one way it is made):
//!
//! - `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`: made by the TPM, and
//!   never leaving it or its parent.
//! - `restricted` and `sign`: it signs a digest only where the TPM made
//!   what is signed, or hashed it itself and found it no structure of its
//!   own (`TPM_GENERATED_VALUE`).
//! - `userWithAuth` with the empty authorization: it has no policy, so
//!   that whoever may open the TPM may ask it to quote -- a quote says the
//!   TPM's state truly, whoever asked -- and `adminWithPolicy` clear.
//! - `noDA`: a lockout after a run of power losses (the device identity's
//!   measurements, M18.4) must not take the device's identity with it.
//! - In the storage hierarchy, a child of the storage parent, never
//!   persisted: the next owner's `TPM2_Clear` ends it (the TCG's device
//!   identity specification, §3.7). Its blob is the caller's to keep.
//!
//! **Its curve**: P-384 where the TPM offers it, else P-256 (EX-3), its
//! scheme ECDSA with the digest of its curve's strength.
//!
//! **What its attestations hold.** The storage hierarchy offsets an
//! attestation's reset and restart counts and its firmware version by a
//! constant of the key's, as every hierarchy but the endorsement and the
//! platform hierarchies does (TPM 2.0 Part 3, §18.1); the clock never. The
//! firmware version is to be read in an audit session whose digest the key signs
//! (`TPM2_GetSessionAuditDigest`, the device identity, as proposed for M18.4):
//! the binding's present stack offers no such command, and 10-tssbinding's own
//! binding brings it.

use atomos_attestation::public::Public as Area;
use atomos_cryptography::tpm::{Attestation, Template, Tpm, attribute};

use crate::Error;
use crate::key::{self, KeyBlob, Public};
use crate::parent::StorageParent;

/// The attestation key's `TPMA_OBJECT`: `fixedTPM`, `fixedParent`,
/// `sensitiveDataOrigin`, `userWithAuth`, `noDA`, `restricted` and `sign`;
/// nothing else.
pub const ATTRIBUTES: u32 = attribute::FIXED_TPM
    | attribute::FIXED_PARENT
    | attribute::SENSITIVE_DATA_ORIGIN
    | attribute::USER_WITH_AUTH
    | attribute::NO_DA
    | attribute::RESTRICTED
    | attribute::SIGN;

/// What the attestation key is called where a key is held to it.
const KEY: &str = "the attestation key";

/// A new attestation key, made by `tpm` under `parent`, with its public
/// half.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM does not make it.
pub fn create(tpm: &mut Tpm, parent: &StorageParent) -> Result<(KeyBlob, Public), Error> {
    let curve = key::curve(tpm)?;
    let pair = tpm.create(
        parent.handle(),
        &Template {
            attributes: ATTRIBUTES,
            curve,
            policy: None,
        },
    )?;
    let blob = KeyBlob::of(pair);
    let public = check(tpm, parent, &blob)?;
    Ok((blob, public))
}

/// `blob` held to the attestation key: loaded under `parent` -- so made by
/// this TPM --, an ECDSA key of its curve's digest, of exactly
/// [`ATTRIBUTES`] and no policy; its public half.
///
/// # Errors
///
/// [`Error::Tpm`] where it does not load; [`Error::NotTheKey`] where it is
/// another key, naming how.
pub fn check(tpm: &mut Tpm, parent: &StorageParent, blob: &KeyBlob) -> Result<Public, Error> {
    let (public, policy) = key::held(tpm.loaded(parent.handle(), blob.pair())?, ATTRIBUTES, KEY)?;
    if !policy.is_empty() {
        return Err(Error::NotTheKey {
            key: KEY,
            why: format!("it has the policy {}", atomos_hexadecimal::encode(&policy)),
        });
    }
    Ok(public)
}

/// The attestation key's public area, as its blob keeps it -- the
/// `TPM2B_PUBLIC` a verifier is handed and reads an attestation's signer
/// by.
///
/// # Errors
///
/// [`Error::Structure`] where the blob's public half is no `TPM2B_PUBLIC`.
pub fn area(blob: &KeyBlob) -> Result<Area, Error> {
    Ok(Area::read_sized(&blob.pair().public)?)
}

/// `pcrs` of the SHA-256 bank quoted by the attestation key `blob` under
/// `parent`, with `qualifying` -- what the verifier binds the quote to --
/// as its extra data: the TPM's `TPM2B_ATTEST` and its signature.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM refuses; [`Error::NotTheKey`] where `blob`
/// is no attestation key.
pub fn quote(
    tpm: &mut Tpm,
    parent: &StorageParent,
    blob: &KeyBlob,
    pcrs: &[u8],
    qualifying: &[u8],
) -> Result<Attestation, Error> {
    check(tpm, parent, blob)?;
    Ok(tpm.quote(parent.handle(), blob.pair(), pcrs, qualifying)?)
}

/// The key `object`, kept under `parent`, certified by the attestation key
/// `blob` with `qualifying` as its extra data: that `object` is a key of
/// this TPM of the Name and qualified Name the attestation says.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM refuses -- among it a key whose ADMIN role
/// asks a policy (`adminWithPolicy`) --; [`Error::NotTheKey`] where `blob`
/// is no attestation key.
pub fn certify(
    tpm: &mut Tpm,
    parent: &StorageParent,
    blob: &KeyBlob,
    object: &KeyBlob,
    qualifying: &[u8],
) -> Result<Attestation, Error> {
    check(tpm, parent, blob)?;
    Ok(tpm.certify(parent.handle(), object.pair(), blob.pair(), qualifying)?)
}

#[cfg(test)]
mod tests {
    use super::ATTRIBUTES;

    /// Verifies: REQ-TPM-25. Technique: partition. Oracle: specification (TPM
    /// 2.0 Part 2, §8.3; the device identity's table, as proposed for M18.4).
    #[test]
    fn the_attestation_key_s_attributes_are_its_seven_bits() {
        // fixedTPM 1, fixedParent 4, sensitiveDataOrigin 5, userWithAuth 6,
        // noDA 10, restricted 16, sign 18; adminWithPolicy 7, decrypt 17
        // clear.
        assert_eq!(
            ATTRIBUTES,
            (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 10) | (1 << 16) | (1 << 18)
        );
        for clear in [7, 17] {
            assert_eq!(ATTRIBUTES & (1 << clear), 0, "bit {clear}");
        }
    }
}
