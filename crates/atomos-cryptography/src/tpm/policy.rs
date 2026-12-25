// SPDX-License-Identifier: Apache-2.0

//! A policy session walked step by step, and a digest signed under it.

use tss_esapi::constants::SessionType;
use tss_esapi::handles::KeyHandle;
use tss_esapi::handles::SessionHandle;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Digest, HashScheme, HashcheckTicket, Nonce, PcrSelectionListBuilder, Public, PublicBuilder,
    PublicKeyRsa, PublicRsaParametersBuilder, RsaExponent, RsaScheme, RsaSignature, Signature,
    SignatureScheme, SymmetricDefinitionObject,
};

use super::{Error, KeyPair, Tpm, refused, refused_in_policy};
use crate::public_key::Curve;

/// An approved policy's authorization: the policy, and a signature over it
/// by an RSA key outside the TPM, which the TPM checks
/// (`TPM2_VerifySignature`) before it takes it (`TPM2_PolicyAuthorize`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    /// The approved policy digest, SHA-256.
    pub approved: [u8; 32],
    /// The signing key's modulus, big-endian; its exponent is 65537.
    pub modulus: Vec<u8>,
    /// RSASSA-PKCS1-v1_5 over SHA-256 of the approved policy, by that key.
    pub signature: Vec<u8>,
}

/// One step of a policy, in the order a session is walked through it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// `TPM2_PolicyPCR` over `pcrs` in the SHA-256 bank, as they are now.
    Pcrs(Vec<u8>),
    /// `TPM2_PolicyAuthorize`: the session's digest so far replaced by the
    /// key's name, where it is the approved policy the key signed.
    Authorise(Authorization),
}

/// The public area an RSA key outside the TPM is loaded as to check a
/// signature: `modulus` with the exponent 65537, the attributes and the
/// null schemes systemd 257 loads a PCR public key with
/// (`tpm2_tpm2b_public_from_openssl_pkey`), its name in SHA-256 -- so that
/// its name, which a policy authorised by it names, is the one
/// `systemd-creds` sealed to (measured: `atomos-tpm`'s differential test).
///
/// # Errors
///
/// Where the binding refuses the modulus: not 2048 bits.
fn checking_key(modulus: &[u8]) -> Result<Public, tss_esapi::Error> {
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Rsa)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(tss_esapi::attributes::ObjectAttributes::from(
            super::attribute::DECRYPT | super::attribute::SIGN | super::attribute::USER_WITH_AUTH,
        ))
        .with_rsa_parameters(
            PublicRsaParametersBuilder::new()
                .with_scheme(RsaScheme::Null)
                .with_key_bits(RsaKeyBits::Rsa2048)
                .with_exponent(RsaExponent::create(65537)?)
                .with_is_signing_key(true)
                .with_is_decryption_key(true)
                .with_restricted(false)
                .with_symmetric(SymmetricDefinitionObject::Null)
                .build()?,
        )
        .with_rsa_unique_identifier(PublicKeyRsa::try_from(modulus.to_vec())?)
        .build()
}

/// How many sessions a signature is asked in before the TPM is taken for
/// too busy: a PCR measured while a session is open fails it
/// (`TPM_RC_PCR_CHANGED`), and in the moment systemd's early units measure
/// beside the caller -- systemd 257 starts an opening again up to 30 times
/// for it (`RETRY_UNSEAL_MAX`), and so does this.
const ATTEMPTS: usize = 30;

impl Tpm {
    /// `digest` signed by the key `pair`, loaded under the persistent
    /// `parent`, in a policy session salted by the parent and walked through
    /// `policy` first -- the key's own `authPolicy` decides whether the TPM
    /// signs. ECDSA on `curve`, the signature as its two integers,
    /// big-endian.
    ///
    /// # Errors
    ///
    /// [`Error::PolicyRefused`] where the TPM's state is not what the policy
    /// binds, or the approved policy's signature is not its key's;
    /// [`Error::Unfit`] for a digest of another length than `curve` signs;
    /// [`Error::PcrsChanged`] where a PCR was measured during each of
    /// 30 sessions; [`Error::Refused`] for any other refusal.
    pub fn sign(
        &mut self,
        parent: u32,
        pair: &KeyPair,
        curve: Curve,
        policy: &[Step],
        digest: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        if digest.len() != curve.digest_length() {
            return Err(Error::Unfit(format!(
                "a digest of {} bytes, where {curve} signs one of {}",
                digest.len(),
                curve.digest_length()
            )));
        }
        let parent_handle = self.kept(parent)?;
        let key = self.load(parent, pair)?;
        let mut signed = Err(Error::PcrsChanged(0));
        for attempt in 1..=ATTEMPTS {
            signed = self.signed_once(parent_handle, key, curve, policy, digest);
            if !matches!(signed, Err(Error::PcrsChanged(_))) {
                break;
            }
            signed = Err(Error::PcrsChanged(attempt));
        }
        self.flushed(key.into());
        signed
    }

    /// One attempt of [`Self::sign`]: a session started, walked through
    /// `policy`, and `digest` signed in it.
    fn signed_once(
        &mut self,
        parent: KeyHandle,
        key: KeyHandle,
        curve: Curve,
        policy: &[Step],
        digest: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let session = self.session(parent, SessionType::Policy)?;
        let signed = self
            .walked(session, policy)
            .and_then(|()| self.signed(key, session, curve, digest));
        self.flushed(SessionHandle::from(session).into());
        signed
    }

    /// `session` walked through `policy`.
    fn walked(&mut self, session: AuthSession, policy: &[Step]) -> Result<(), Error> {
        let policy_session = PolicySession::try_from(session)
            .map_err(|why| refused("TPM2_StartAuthSession", why))?;
        for step in policy {
            match step {
                Step::Pcrs(pcrs) => {
                    let slots = pcrs
                        .iter()
                        .map(|&pcr| super::context::slot(pcr))
                        .collect::<Result<Vec<_>, _>>()?;
                    let selection = PcrSelectionListBuilder::new()
                        .with_selection(HashingAlgorithm::Sha256, &slots)
                        .build()
                        .map_err(|why| refused("TPM2_PolicyPCR", why))?;
                    self.context
                        .execute_without_session(|context| {
                            context.policy_pcr(policy_session, Digest::default(), selection)
                        })
                        .map_err(|why| refused_in_policy("TPM2_PolicyPCR", why))?;
                }
                Step::Authorise(authorization) => {
                    self.authorised(policy_session, authorization)?;
                }
            }
        }
        Ok(())
    }

    /// `TPM2_PolicyAuthorize` of `authorization` in `session`: its key loaded
    /// as a public key of the owner's hierarchy -- whose ticket a policy
    /// takes, where the null hierarchy's is no ticket --, its signature
    /// checked over the approved policy with the empty `policyRef`, and the
    /// key let go of.
    fn authorised(
        &mut self,
        session: PolicySession,
        authorization: &Authorization,
    ) -> Result<(), Error> {
        let public = checking_key(&authorization.modulus)
            .map_err(|_| Error::Unfit("the approved policy's key is no RSA-2048 key".to_owned()))?;
        let key = self
            .context
            .execute_without_session(|context| {
                context.load_external_public(public, Hierarchy::Owner)
            })
            .map_err(|why| refused("TPM2_LoadExternal", why))?;
        let result = self.ticketed(key, session, authorization);
        self.flushed(key.into());
        result
    }

    /// The rest of [`Self::authorized`], `key` loaded.
    fn ticketed(
        &mut self,
        key: KeyHandle,
        session: PolicySession,
        authorization: &Authorization,
    ) -> Result<(), Error> {
        let name = self
            .context
            .tr_get_name(key.into())
            .map_err(|why| refused("TPM2_LoadExternal", why))?;
        // aHash = SHA-256(approvedPolicy || policyRef), the reference empty.
        let checked = Digest::try_from(a_hash(&authorization.approved))
            .map_err(|why| refused("TPM2_VerifySignature", why))?;
        let signature = PublicKeyRsa::try_from(authorization.signature.clone())
            .and_then(|bytes| RsaSignature::create(HashingAlgorithm::Sha256, bytes))
            .map_err(|_| {
                Error::Unfit("the approved policy's signature is no RSA-2048 signature".to_owned())
            })?;
        let ticket = self
            .context
            .execute_without_session(|context| {
                context.verify_signature(key, checked, Signature::RsaSsa(signature))
            })
            .map_err(|why| refused_in_policy("TPM2_VerifySignature", why))?;
        let approved = Digest::try_from(authorization.approved.to_vec())
            .map_err(|why| refused("TPM2_PolicyAuthorize", why))?;
        self.context
            .execute_without_session(|context| {
                context.policy_authorize(session, approved, Nonce::default(), &name, ticket)
            })
            .map_err(|why| refused_in_policy("TPM2_PolicyAuthorize", why))
    }

    /// `TPM2_Sign` of `digest` by `key`, authorised by `session`.
    fn signed(
        &mut self,
        key: KeyHandle,
        session: AuthSession,
        curve: Curve,
        digest: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let digest = Digest::try_from(digest.to_vec()).map_err(|why| refused("TPM2_Sign", why))?;
        let hashing = super::object::hashing(curve);
        // An unrestricted key signs a digest it did not make: the null ticket.
        let validation = HashcheckTicket::try_from(tss_esapi::tss2_esys::TPMT_TK_HASHCHECK {
            tag: tss_esapi::constants::tss::TPM2_ST_HASHCHECK,
            hierarchy: tss_esapi::constants::tss::TPM2_RH_NULL,
            digest: tss_esapi::tss2_esys::TPM2B_DIGEST::default(),
        })
        .map_err(|why| refused("TPM2_Sign", why))?;
        let signature = self
            .context
            .execute_with_session(Some(session), |context| {
                context.sign(
                    key,
                    digest,
                    SignatureScheme::EcDsa {
                        hash_scheme: HashScheme::new(hashing),
                    },
                    validation,
                )
            })
            .map_err(|why| refused_in_policy("TPM2_Sign", why))?;
        match signature {
            Signature::EcDsa(signature) => Ok((
                signature.signature_r().value().to_vec(),
                signature.signature_s().value().to_vec(),
            )),
            other => Err(Error::Refused {
                command: "TPM2_Sign",
                answer: format!("a signature by {:?}, not ECDSA", other.algorithm()),
            }),
        }
    }
}

/// `TPM2_PolicyAuthorize`'s aHash of the `approved` policy: SHA-256 of it and
/// its policy reference, which is empty (TPM 2.0 Part 3, 23.16).
fn a_hash(approved: &[u8]) -> Vec<u8> {
    crate::digest::standard(crate::digest::Standard::TpmPolicy, approved).to_vec()
}
