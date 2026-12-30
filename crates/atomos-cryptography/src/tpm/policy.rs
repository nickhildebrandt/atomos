// SPDX-License-Identifier: Apache-2.0

//! A policy session walked step by step, a digest signed under it, and a
//! policy's digest as the TPM works it out in a trial session.

use tss_esapi::constants::SessionType;
use tss_esapi::handles::KeyHandle;
use tss_esapi::handles::SessionHandle;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Digest, DigestList, HashScheme, HashcheckTicket, Name, Nonce, PcrSelectionListBuilder, Public,
    PublicBuilder, PublicKeyRsa, PublicRsaParametersBuilder, RsaExponent, RsaScheme, RsaSignature,
    Signature, SignatureScheme, SymmetricDefinitionObject, VerifiedTicket,
};

use super::{Error, KeyPair, Tpm, refused, refused_in_policy};
use crate::public_key::Curve;

/// An approved policy's authorization: the policy, the reference it is
/// approved under, and a signature over both by an RSA key outside the TPM,
/// which the TPM checks (`TPM2_VerifySignature`) before it takes it
/// (`TPM2_PolicyAuthorize`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    /// The approved policy digest, SHA-256.
    pub approved: [u8; 32],
    /// The `policyRef` it is approved under: empty for what systemd-measure
    /// signs (`.pcrsig`).
    pub reference: Vec<u8>,
    /// The signing key's modulus, big-endian; its exponent is 65537.
    pub modulus: Vec<u8>,
    /// RSASSA-PKCS1-v1_5 over SHA-256 of the approved policy followed by
    /// the reference (TPM 2.0 Part 3, §23.16's `aHash`), by that key.
    pub signature: Vec<u8>,
}

/// One step of a policy as a trial session takes it ([`Tpm::trial`]): each
/// value given, none read from the TPM's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trial {
    /// `TPM2_PolicyPCR` over `pcrs` in the SHA-256 bank, holding `values`
    /// in the order of the selection: the explicit `pcrDigest`, their
    /// SHA-256.
    Pcrs {
        /// The PCRs, lowest first.
        pcrs: Vec<u8>,
        /// What each holds.
        values: Vec<[u8; 32]>,
    },
    /// `TPM2_PolicyAuthorize` by the RSA-2048 key of `modulus`, under
    /// `reference`, with no ticket: a trial session checks none, and the
    /// TPM takes the key's name as it loads the key.
    Authorise {
        /// The key's modulus, big-endian; its exponent is 65537.
        modulus: Vec<u8>,
        /// The `policyRef`.
        reference: Vec<u8>,
    },
    /// `TPM2_PolicyOR` of these branches, as [`Step::Or`]: a trial session
    /// checks no branch against the digest so far.
    Or(Vec<[u8; 32]>),
    /// `TPM2_PolicyAuthValue`, as [`Step::AuthValue`].
    AuthValue,
}

/// One step of a policy, in the order a session is walked through it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// `TPM2_PolicyPCR` over `pcrs` in the SHA-256 bank, as they are now.
    Pcrs(Vec<u8>),
    /// `TPM2_PolicyAuthorize`: the session's digest so far replaced by the
    /// key's name, where it is the approved policy the key signed.
    Authorise(Authorization),
    /// `TPM2_PolicyOR` of two to eight branches, each a SHA-256 policy
    /// digest: the session's digest so far, where it is one of them,
    /// replaced by the digest of them all.
    Or(Vec<[u8; 32]>),
    /// `TPM2_PolicyAuthValue`: the object's authorization value asked for
    /// beside the policy, proved by the session's HMAC -- the value itself
    /// never sent -- and a wrong one counted against the TPM's
    /// dictionary-attack protection where the object is not `noDA`.
    AuthValue,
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

/// How many sessions a signature, an opening or an NV write under a policy
/// is asked in: a PCR measured while a session is open fails it
/// (`TPM_RC_PCR_CHANGED`), as systemd's units or the kernel loading a module
/// measure beside the caller -- systemd 257 opens again up to 30 times.
const ATTEMPTS: usize = 30;

/// `once` asked of `state` until no PCR measured fails it, [`ATTEMPTS`]
/// times at most: [`Error::PcrsChanged`] with its command and that count.
pub(super) fn attempted<S, T>(
    state: &mut S,
    mut once: impl FnMut(&mut S) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut answered = once(state);
    for _ in 1..ATTEMPTS {
        if !matches!(answered, Err(Error::PcrsChanged(..))) {
            break;
        }
        answered = once(state);
    }
    match answered {
        Err(Error::PcrsChanged(command, _)) => Err(Error::PcrsChanged(command, ATTEMPTS)),
        answered => answered,
    }
}

/// `session` as the policy session it was started as.
fn policy_session(session: AuthSession) -> Result<PolicySession, Error> {
    PolicySession::try_from(session).map_err(|why| refused("TPM2_StartAuthSession", why))
}

/// `reference` as the `policyRef` a `TPM2_PolicyAuthorize` takes: a digest's
/// length at most.
fn policy_reference(reference: &[u8]) -> Result<Nonce, Error> {
    Nonce::try_from(reference.to_vec())
        .map_err(|_| Error::Unfit("a policy reference of more than 64 bytes".to_owned()))
}

/// The SHA-256 of `bytes` a policy takes (TPM 2.0 Part 3, section 23:
/// [`crate::digest::Standard::TpmPolicy`]) as the digest `command` takes.
fn sha256_digest(bytes: &[u8], command: &'static str) -> Result<Digest, Error> {
    Digest::try_from(crate::digest::standard(crate::digest::Standard::TpmPolicy, bytes).to_vec())
        .map_err(|why| refused(command, why))
}

/// The ticket a trial session's `TPM2_PolicyAuthorize` is given: the null
/// hierarchy's, which a trial session does not check.
fn null_ticket() -> Result<VerifiedTicket, Error> {
    VerifiedTicket::try_from(tss_esapi::tss2_esys::TPMT_TK_VERIFIED {
        tag: tss_esapi::constants::tss::TPM2_ST_VERIFIED,
        hierarchy: tss_esapi::constants::tss::TPM2_RH_NULL,
        digest: tss_esapi::tss2_esys::TPM2B_DIGEST::default(),
    })
    .map_err(|why| refused("TPM2_PolicyAuthorize", why))
}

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
        let signed = attempted(self, |tpm| {
            tpm.signed_once(parent_handle, key, curve, policy, digest)
        });
        self.flushed(key.into());
        signed
    }

    /// `digest` signed by the key `pair`, loaded under the persistent
    /// `parent`, its USER role by its empty authorization in an HMAC
    /// session salted by the parent: a key with `userWithAuth` and no
    /// policy, whose one gate is who may open the TPM. ECDSA on `curve`, the
    /// signature as its two integers, big-endian.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a digest of another length than `curve` signs;
    /// [`Error::Refused`] where the TPM refuses -- among it a key whose
    /// USER role asks a policy: no policy is walked, so no refusal is said
    /// as a policy's.
    pub fn sign_with_empty_authorization(
        &mut self,
        parent: u32,
        pair: &KeyPair,
        curve: Curve,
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
        let signed = self
            .session(parent_handle, SessionType::Hmac)
            .and_then(|session| {
                let signed = self.signed(key, session, curve, digest, refused);
                self.flushed(SessionHandle::from(session).into());
                signed
            });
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
            .and_then(|()| self.signed(key, session, curve, digest, refused_in_policy));
        self.flushed(SessionHandle::from(session).into());
        signed
    }

    /// `session` walked through `policy`.
    pub(super) fn walked(&mut self, session: AuthSession, policy: &[Step]) -> Result<(), Error> {
        let session = policy_session(session)?;
        for step in policy {
            match step {
                Step::Pcrs(pcrs) => self.policy_pcrs(session, pcrs, Digest::default())?,
                Step::Authorise(authorization) => self.authorised(session, authorization)?,
                Step::Or(branches) => self.policy_or(session, branches)?,
                Step::AuthValue => self.auth_value(session)?,
            }
        }
        Ok(())
    }

    /// `TPM2_PolicyAuthValue` in `session`.
    fn auth_value(&mut self, session: PolicySession) -> Result<(), Error> {
        self.context
            .execute_without_session(|context| context.policy_auth_value(session))
            .map_err(|why| refused_in_policy("TPM2_PolicyAuthValue", why))
    }

    /// `TPM2_PolicyPCR` over `pcrs` in the SHA-256 bank in `session`, `held`
    /// its `pcrDigest`: empty for what the PCRs hold now, which a policy
    /// session checks, or the values a trial session is given.
    fn policy_pcrs(
        &mut self,
        session: PolicySession,
        pcrs: &[u8],
        held: Digest,
    ) -> Result<(), Error> {
        let slots = pcrs
            .iter()
            .map(|&pcr| super::context::slot(pcr))
            .collect::<Result<Vec<_>, _>>()?;
        let selection = PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &slots)
            .build()
            .map_err(|why| refused("TPM2_PolicyPCR", why))?;
        self.context
            .execute_without_session(|context| context.policy_pcr(session, held, selection))
            .map_err(|why| refused_in_policy("TPM2_PolicyPCR", why))
    }

    /// `TPM2_PolicyAuthorize` of `authorization` in `session`: its key loaded
    /// as a public key of the owner's hierarchy -- whose ticket a policy
    /// takes, where the null hierarchy's is no ticket --, its signature
    /// checked over the approved policy and its `policyRef`, and the key let
    /// go of.
    fn authorised(
        &mut self,
        session: PolicySession,
        authorization: &Authorization,
    ) -> Result<(), Error> {
        let reference = policy_reference(&authorization.reference)?;
        self.with_checking_key(&authorization.modulus, |tpm, key, name| {
            let ticket = tpm.verified(key, authorization)?;
            tpm.policy_authorised(session, &authorization.approved, reference, name, ticket)
        })
    }

    /// `then` asked with the RSA-2048 key of `modulus` loaded as a public
    /// key of the owner's hierarchy, and with its name, which the TPM works
    /// out as it loads it; the key let go of after.
    fn with_checking_key<T>(
        &mut self,
        modulus: &[u8],
        then: impl FnOnce(&mut Self, KeyHandle, &Name) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let public = checking_key(modulus)
            .map_err(|_| Error::Unfit("the approved policy's key is no RSA-2048 key".to_owned()))?;
        let key = self
            .context
            .execute_without_session(|context| {
                context.load_external_public(public, Hierarchy::Owner)
            })
            .map_err(|why| refused("TPM2_LoadExternal", why))?;
        let result = self
            .context
            .tr_get_name(key.into())
            .map_err(|why| refused("Esys_TR_GetName", why))
            .and_then(|name| then(self, key, &name));
        self.flushed(key.into());
        result
    }

    /// The ticket `TPM2_VerifySignature` gives where `authorization`'s
    /// signature is `key`'s over its `aHash`.
    fn verified(
        &mut self,
        key: KeyHandle,
        authorization: &Authorization,
    ) -> Result<VerifiedTicket, Error> {
        // aHash = SHA-256(approvedPolicy || policyRef).
        let checked = sha256_digest(
            &[
                authorization.approved.as_slice(),
                authorization.reference.as_slice(),
            ]
            .concat(),
            "TPM2_VerifySignature",
        )?;
        let signature = PublicKeyRsa::try_from(authorization.signature.clone())
            .and_then(|bytes| RsaSignature::create(HashingAlgorithm::Sha256, bytes))
            .map_err(|_| {
                Error::Unfit("the approved policy's signature is no RSA-2048 signature".to_owned())
            })?;
        self.context
            .execute_without_session(|context| {
                context.verify_signature(key, checked, Signature::RsaSsa(signature))
            })
            .map_err(|why| refused_in_policy("TPM2_VerifySignature", why))
    }

    /// `TPM2_PolicyAuthorize` in `session`: `approved` taken for the
    /// session's policy, as the key of `name` approved it under `reference`
    /// -- which `ticket` says it signed.
    fn policy_authorised(
        &mut self,
        session: PolicySession,
        approved: &[u8; 32],
        reference: Nonce,
        name: &Name,
        ticket: VerifiedTicket,
    ) -> Result<(), Error> {
        let approved = Digest::try_from(approved.to_vec())
            .map_err(|why| refused("TPM2_PolicyAuthorize", why))?;
        self.context
            .execute_without_session(|context| {
                context.policy_authorize(session, approved, reference, name, ticket)
            })
            .map_err(|why| refused_in_policy("TPM2_PolicyAuthorize", why))
    }

    /// `TPM2_PolicyOR` of `branches` in `session`.
    fn policy_or(&mut self, session: PolicySession, branches: &[[u8; 32]]) -> Result<(), Error> {
        if !(2..=8).contains(&branches.len()) {
            return Err(Error::Unfit(format!(
                "a PolicyOR of {} branches, where it takes two to eight",
                branches.len()
            )));
        }
        let mut list = DigestList::new();
        for branch in branches {
            Digest::try_from(branch.to_vec())
                .and_then(|digest| list.add(digest))
                .map_err(|why| refused("TPM2_PolicyOR", why))?;
        }
        self.context
            .execute_without_session(|context| context.policy_or(session, list))
            .map_err(|why| refused_in_policy("TPM2_PolicyOR", why))
    }

    /// The digest of the policy `steps` make, as the TPM works it out
    /// (`TPM2_PolicyGetDigest`) in a trial session (`TPM_SE_TRIAL`) walked
    /// through them: the TPM's own reckoning of a policy, which checks no
    /// PCR, signature or ticket. What a policy worked out without a TPM is
    /// held to before anything is bound to it.
    ///
    /// The session is salted by the persistent `parent` and bound to it,
    /// as every session of this module is.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a PCR beyond 23, a value missing for a PCR, a
    /// key that is no RSA-2048 key or a reference longer than a digest;
    /// [`Error::Empty`] where nothing is kept at `parent`;
    /// [`Error::Refused`] where the TPM refused a step.
    pub fn trial(&mut self, parent: u32, steps: &[Trial]) -> Result<[u8; 32], Error> {
        let parent = self.kept(parent)?;
        let session = self.session(parent, SessionType::Trial)?;
        let digest = self.tried(session, steps);
        self.flushed(SessionHandle::from(session).into());
        digest
    }

    /// The rest of [`Self::trial`], `session` started: walked as a policy
    /// session is, each step given what it would check.
    fn tried(&mut self, session: AuthSession, steps: &[Trial]) -> Result<[u8; 32], Error> {
        let trial = policy_session(session)?;
        for step in steps {
            match step {
                Trial::Pcrs { pcrs, values } => {
                    if pcrs.len() != values.len() {
                        return Err(Error::Unfit(format!(
                            "{} values for {} PCRs",
                            values.len(),
                            pcrs.len()
                        )));
                    }
                    let held = sha256_digest(&values.concat(), "TPM2_PolicyPCR")?;
                    self.policy_pcrs(trial, pcrs, held)?;
                }
                Trial::AuthValue => self.auth_value(trial)?,
                Trial::Authorise { modulus, reference } => {
                    // The approved policy noughts, and the null ticket.
                    let reference = policy_reference(reference)?;
                    self.with_checking_key(modulus, |tpm, _, name| {
                        tpm.policy_authorised(trial, &[0; 32], reference, name, null_ticket()?)
                    })?;
                }
                Trial::Or(branches) => self.policy_or(trial, branches)?,
            }
        }
        let digest = self
            .context
            .execute_without_session(|context| context.policy_get_digest(trial))
            .map_err(|why| refused("TPM2_PolicyGetDigest", why))?;
        <[u8; 32]>::try_from(digest.value()).map_err(|_| Error::Unmarshalled("a SHA-256 digest"))
    }

    /// `TPM2_Sign` of `digest` by `key`, authorised by `session`, the TPM's
    /// refusal said by `answered`: as a policy's where a policy authorises
    /// the key ([`refused_in_policy`]), as any command's where its empty
    /// authorization does ([`refused`]).
    fn signed(
        &mut self,
        key: KeyHandle,
        session: AuthSession,
        curve: Curve,
        digest: &[u8],
        answered: fn(&'static str, tss_esapi::Error) -> Error,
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
            .map_err(|why| answered("TPM2_Sign", why))?;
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

#[cfg(test)]
mod tests {
    use super::{ATTEMPTS, Error, attempted};

    /// Verifies: REQ-TPM-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_session_a_measurement_breaks_each_time_is_asked_thirty_times_and_said_with_the_count() {
        let mut asked = 0;
        let answered = attempted(&mut asked, |asked| {
            *asked += 1;
            Err::<(), _>(Error::PcrsChanged("TPM2_NV_Write", 1))
        });
        assert_eq!(asked, ATTEMPTS);
        assert_eq!(answered, Err(Error::PcrsChanged("TPM2_NV_Write", 30)));
    }

    /// Verifies: REQ-TPM-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_session_is_asked_again_only_while_a_measurement_breaks_it() {
        // Broken twice, then answered: asked three times, the answer kept.
        let mut asked = 0;
        let answered = attempted(&mut asked, |asked| {
            *asked += 1;
            if *asked < 3 {
                Err(Error::PcrsChanged("TPM2_Sign", 1))
            } else {
                Ok(*asked)
            }
        });
        assert_eq!((asked, answered.ok()), (3, Some(3)));
        // Any other refusal ends it at once.
        let mut asked = 0;
        let answered = attempted(&mut asked, |asked| {
            *asked += 1;
            Err::<(), _>(Error::Unfit("refused".to_owned()))
        });
        assert_eq!(asked, 1);
        assert!(matches!(answered, Err(Error::Unfit(said)) if said == "refused"));
    }
}
