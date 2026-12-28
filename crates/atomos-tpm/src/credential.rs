// SPDX-License-Identifier: Apache-2.0

//! A verifier's credential opened by the TPM (`TPM2_ActivateCredential`, TPM
//! 2.0 Part 3, §12.5): the device's half of the round trip that proves its
//! attestation key lives in the TPM of its endorsement key (the device
//! identity, as proposed for M18.4; the TCG's device identity specification,
//! §6.6). The verifier's half, the credential made without a TPM, is
//! `atomos_attestation::credential`'s.
//!
//! The TPM opens it only where it holds the endorsement key it was made for
//! and the attestation key holds the Name it was made for; any other
//! answer is the TPM's refusal. What it opens is the verifier's secret,
//! handed back in the one box every secret is held in.

use atomos_attestation::credential::{Credential, halves};
use atomos_cryptography::tpm::Tpm;

use crate::Error;
use crate::attestation;
use crate::endorsement::EndorsementKey;
use crate::key::KeyBlob;
use crate::parent::StorageParent;

/// The secret of `credential`, opened by the TPM for the attestation key
/// `blob` under `parent` by its endorsement key `endorsement`.
///
/// # Errors
///
/// [`Error::Structure`] where the credential's halves are no `TPM2B`s of
/// their kinds; [`Error::NotTheKey`] where `blob` is no attestation key;
/// [`Error::Tpm`] where the TPM refuses -- a credential made for another
/// endorsement key or another Name (`TPM_RC_INTEGRITY`) among it.
pub fn activate(
    tpm: &mut Tpm,
    parent: &StorageParent,
    blob: &KeyBlob,
    endorsement: &EndorsementKey,
    credential: &Credential,
) -> Result<atomos_secret::Bytes, Error> {
    let (identity, encrypted) = halves(&credential.blob, &credential.encrypted)?;
    attestation::check(tpm, parent, blob)?;
    Ok(tpm.activate_credential(
        parent.handle(),
        blob.pair(),
        endorsement.place(),
        endorsement.role(),
        identity,
        encrypted,
    )?)
}
