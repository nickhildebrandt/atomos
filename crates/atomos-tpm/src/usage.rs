// SPDX-License-Identifier: Apache-2.0

//! A device's usage keys (the device identity, as proposed for M18.4):
//! unrestricted ECDSA signing keys the TPM makes under the storage parent --
//! the SSH host key, a device's local identity key, a node's authority over
//! endorsement certificates, an issuing authority's key -- which sign any
//! digest, but only in a state two approvals chain, each by a key of its own
//! and neither 0065's PCR-policy key (which opens the vault and the early key;
//! one of these must never do that, nor the reverse):
//!
//! 1. `TPM2_PolicyPCR` over PCR 2, 4 and 7, then `TPM2_PolicyAuthorize` by
//!    the verifier's **boot approval key** under `atomos-boot-approval-v1`
//!    ([`BOOT_REFERENCE`]): the boot path the verifier replayed from this
//!    device's event log;
//! 2. `TPM2_PolicyPCR` over PCR 11 and 12, then `TPM2_PolicyAuthorize` by
//!    the image's **identity approval key** under
//!    `atomos-image-approval-v1` ([`IMAGE_REFERENCE`]): "a boot path the
//!    verifier approved, and this image's running phase";
//! 3. where the project admits more than one signer, `TPM2_PolicyOR` of one
//!    branch per signer's identity approval key.
//!
//! `TPM2_PolicyAuthorize` replaces the digest so far by its own, so a key's
//! `authPolicy` holds the identity approval keys alone ([`Approvers`]); the
//! boot approval key's Name and PCR 11 and 12 are in what the image's key
//! approves ([`image_policy`]), and PCR 2, 4 and 7 in what the boot approval
//! key approves ([`boot_policy`]). Neither approval expires in the TPM; the
//! verifier refuses an old one at its next contact (the device identity of
//! M18.4 §1).
//!
//! **Its attributes** are the anchor key's ([`crate::key::ATTRIBUTES`]):
//! `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `sign` and `noDA`,
//! `userWithAuth` clear -- every signature behind the policy --, and
//! `adminWithPolicy` clear, so that the attestation key certifies it (the
//! device identity's departure, as proposed for M18.4, from the TCG's device
//! identity specification, §3.10, measured).
//!
//! What signs with a usage key on a machine is the one device signer
//! (`atomos-device-signer`, roadmap M4.69), which builds each purpose's
//! message itself; this module is what it calls.

use atomos_cryptography::tpm::{Authorization, SigningKey, Step, Template, Tpm};
use atomos_cryptography::tpm_policy::{self, Pcr};

use crate::Error;
use crate::key::{self, ATTRIBUTES, KeyBlob, Public};
use crate::parent::StorageParent;
use crate::policy::{PolicyKey, policy_authorise};

/// The `policyRef` of a boot approval.
pub const BOOT_REFERENCE: &[u8] = b"atomos-boot-approval-v1";

/// The `policyRef` of an identity approval.
pub const IMAGE_REFERENCE: &[u8] = b"atomos-image-approval-v1";

/// The PCRs a boot approval binds: the option ROMs, the boot applications,
/// the Secure Boot state.
pub const BOOT_PCRS: [Pcr; 3] = [Pcr::OPTION_ROMS, Pcr::BOOT_MANAGER, Pcr::SECURE_BOOT];

/// The PCRs an identity approval binds: the UKI's phase, and what
/// configured the kernel from outside it.
pub const IMAGE_PCRS: [Pcr; 2] = [Pcr::KERNEL_BOOT, Pcr::KERNEL_CONFIG];

/// The most signers a `TPM2_PolicyOR` names branches for.
const MOST_SIGNERS: usize = 8;

/// What a usage key is called where a key is held to it.
const KEY: &str = "a usage key of the device's identity";

/// The identity approval keys of the project's admitted signers, one to
/// eight, in the order their branches are listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approvers {
    /// The keys.
    keys: Vec<PolicyKey>,
}

impl Approvers {
    /// The signers of `keys`.
    ///
    /// # Errors
    ///
    /// [`Error::PolicyKey`] for none, or more than eight.
    pub fn new(keys: Vec<PolicyKey>) -> Result<Self, Error> {
        if keys.is_empty() || keys.len() > MOST_SIGNERS {
            return Err(Error::PolicyKey(format!(
                "{} identity approval keys, where a usage key names one to {MOST_SIGNERS}",
                keys.len()
            )));
        }
        Ok(Self { keys })
    }

    /// Each signer's branch: `PolicyAuthorize` by its key under
    /// [`IMAGE_REFERENCE`].
    fn branches(&self) -> Vec<[u8; 32]> {
        self.keys
            .iter()
            .map(|key| policy_authorise(key, IMAGE_REFERENCE))
            .collect()
    }

    /// The usage keys' `authPolicy`: the one signer's branch, or
    /// `PolicyOR` of every signer's.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let branches = self.branches();
        match branches.as_slice() {
            [one] => *one,
            _ => tpm_policy::or(&branches),
        }
    }
}

/// What a boot approval key approves for a device: `PolicyPCR` over
/// [`BOOT_PCRS`] at `values`, each its PCR's, from noughts.
#[must_use]
pub fn boot_policy(values: &[[u8; 32]; 3]) -> [u8; 32] {
    tpm_policy::pcr(&[0; 32], &BOOT_PCRS.into_iter().zip(*values).collect())
}

/// What an identity approval key approves for an image:
/// `PolicyAuthorize` by `boot` under [`BOOT_REFERENCE`], then `PolicyPCR`
/// over [`IMAGE_PCRS`] at `values` -- PCR 11 the image's running phase,
/// PCR 12 noughts.
#[must_use]
pub fn image_policy(boot: &PolicyKey, values: &[[u8; 32]; 2]) -> [u8; 32] {
    tpm_policy::pcr(
        &policy_authorise(boot, BOOT_REFERENCE),
        &IMAGE_PCRS.into_iter().zip(*values).collect(),
    )
}

/// An approval: the policy approved and the approving key's signature of
/// it under its reference -- RSASSA-PKCS1-v1_5 over SHA-256 of the policy
/// and the reference (TPM 2.0 Part 3, §23.16's `aHash`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// The approved policy.
    pub approved: [u8; 32],
    /// The signature.
    pub signature: Vec<u8>,
}

/// The template a usage key under `approvers` is made to on `curve`.
#[must_use]
pub fn template(approvers: &Approvers, curve: atomos_cryptography::public_key::Curve) -> Template {
    Template {
        attributes: ATTRIBUTES,
        curve,
        policy: Some(approvers.digest()),
    }
}

/// A new usage key, made by `tpm` under `parent`, usable where one of
/// `approvers` approves the state, with its public half.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM does not make it.
pub fn create(
    tpm: &mut Tpm,
    parent: &StorageParent,
    approvers: &Approvers,
) -> Result<(KeyBlob, Public), Error> {
    let curve = key::curve(tpm)?;
    let blob = KeyBlob::of(tpm.create(parent.handle(), &template(approvers, curve))?);
    let public = check(tpm, parent, &blob, approvers)?;
    Ok((blob, public))
}

/// `blob` held to a usage key of `approvers`: loaded under `parent`, an
/// ECDSA key of its curve's digest, of exactly [`ATTRIBUTES`] and the
/// approvers' policy; its public half.
///
/// # Errors
///
/// [`Error::Tpm`] where it does not load; [`Error::NotTheKey`] where it is
/// another key, naming how.
pub fn check(
    tpm: &mut Tpm,
    parent: &StorageParent,
    blob: &KeyBlob,
    approvers: &Approvers,
) -> Result<Public, Error> {
    let (public, policy) = key::held(tpm.loaded(parent.handle(), blob.pair())?, ATTRIBUTES, KEY)?;
    if policy != approvers.digest() {
        return Err(Error::NotTheKey {
            key: KEY,
            why: format!(
                "its policy is {}, not these approvers' {}",
                atomos_hexadecimal::encode(&policy),
                atomos_hexadecimal::encode(approvers.digest())
            ),
        });
    }
    Ok(public)
}

/// The state a usage key signs in, as its two approvals show it.
#[derive(Debug, Clone, Copy)]
pub struct Approved<'a> {
    /// The verifier's boot approval key.
    pub boot_key: &'a PolicyKey,
    /// Its approval of this device's boot path ([`boot_policy`]).
    pub boot: &'a Approval,
    /// Which of the approvers approved the image, by its place among them.
    pub signer: usize,
    /// That signer's approval of the image's running phase
    /// ([`image_policy`]).
    pub image: &'a Approval,
}

/// `message` signed by the usage key `blob`, in the state `approved`
/// shows: ECDSA over the curve's digest of it, as DER. Whether the state
/// holds is the TPM's to decide.
///
/// # Errors
///
/// [`Error::PolicyKey`] for a signer `approvers` has not;
/// [`Error::Tpm`] with `atomos_cryptography::tpm::Error::PolicyRefused`
/// where the state is not what the approvals approve, or an approval is
/// not its key's; [`Error::NotTheKey`] for another key.
pub fn sign(
    tpm: &mut Tpm,
    parent: &StorageParent,
    blob: &KeyBlob,
    approvers: &Approvers,
    approved: Approved<'_>,
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let Approved {
        boot_key,
        boot,
        signer,
        image,
    } = approved;
    let image_key = approvers.keys.get(signer).ok_or_else(|| {
        Error::PolicyKey(format!(
            "no signer {signer} among {} identity approval keys",
            approvers.keys.len()
        ))
    })?;
    let public = check(tpm, parent, blob, approvers)?;
    let mut steps = vec![
        Step::Pcrs(BOOT_PCRS.map(Pcr::index).to_vec()),
        Step::Authorise(Authorization {
            approved: boot.approved,
            reference: BOOT_REFERENCE.to_vec(),
            modulus: boot_key.modulus().to_vec(),
            signature: boot.signature.clone(),
        }),
        Step::Pcrs(IMAGE_PCRS.map(Pcr::index).to_vec()),
        Step::Authorise(Authorization {
            approved: image.approved,
            reference: IMAGE_REFERENCE.to_vec(),
            modulus: image_key.modulus().to_vec(),
            signature: image.signature.clone(),
        }),
    ];
    if approvers.keys.len() > 1 {
        steps.push(Step::Or(approvers.branches()));
    }
    let (r, s) = tpm.sign(
        parent.handle(),
        SigningKey::Kept(blob.pair()),
        public.curve,
        &steps,
        &public.curve.digest(message),
    )?;
    key::signature(&r, &s)
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tpm_policy::Pcr;

    use super::{BOOT_PCRS, BOOT_REFERENCE, IMAGE_PCRS, IMAGE_REFERENCE};

    /// Verifies: REQ-TPM-29. Technique: partition. Oracle: specification
    /// (the device identity, as proposed for M18.4: the two approvals' PCRs and
    /// references, each its own).
    #[test]
    fn the_two_approvals_bind_their_own_pcrs_under_their_own_references() {
        assert_eq!(BOOT_PCRS.map(Pcr::index), [2, 4, 7]);
        assert_eq!(IMAGE_PCRS.map(Pcr::index), [11, 12]);
        assert_eq!(BOOT_REFERENCE, b"atomos-boot-approval-v1");
        assert_eq!(IMAGE_REFERENCE, b"atomos-image-approval-v1");
    }
}
