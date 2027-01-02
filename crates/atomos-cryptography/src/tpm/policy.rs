// SPDX-License-Identifier: Apache-2.0

//! A policy session walked step by step, a digest signed under it, and a
//! policy's digest as the TPM works it out in a trial session. The steps
//! of the seal's root (`crate::tpm_policy::root`) are walked here as its
//! reckoner works them out: an approval by an ECDSA P-256 key, an NV
//! index compared, the policy an index holds, whether it was written, the
//! command and its parameters.

use std::collections::BTreeMap;

use atomos_tss2::{
    Auth, Context, Entity, Hierarchy, Object, Parameters, Public, RsaSignature, Scheme,
    SessionKind, Signature, Verified,
};

use super::context::{kept, salted};
use super::nv::{esys, nv_named};
use super::object::load;
use super::{Error, KeyPair, Tpm, refused, refused_in_policy};
use crate::public_key::Curve;
use crate::tpm_policy::nv::NvIndex;
use crate::tpm_policy::root::CheckingKey;
use crate::tpm_policy::{Operand, Operation, Pcr, SHA256};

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

/// An approval by an ECDSA P-256 key outside the TPM, as the TPM takes it:
/// the policy and reference the key approved -- an approval of the seal's
/// root (`crate::tpm_policy::root::Approval`), or an image signer's of an
/// image's policy --, the key's public half, and its signature over the
/// approval's `aHash` (`crate::tpm_policy::approval`), which the TPM
/// checks (`TPM2_VerifySignature`) before it takes the approval
/// (`TPM2_PolicyAuthorize`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The approved policy digest, SHA-256.
    pub approved: [u8; 32],
    /// The `policyRef` it is approved under.
    pub reference: Vec<u8>,
    /// The key that approved it, its public half.
    pub signer: CheckingKey,
    /// The signature's `r`, big-endian.
    pub r: Vec<u8>,
    /// The signature's `s`, big-endian.
    pub s: Vec<u8>,
}

/// One step of a policy as a trial session takes it ([`Tpm::trial`]): each
/// value given, none read from the TPM's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trial {
    /// `TPM2_PolicyPCR` in the SHA-256 bank over each PCR given, holding
    /// its value: the explicit `pcrDigest`, the SHA-256 of the values in
    /// the order of the selection (`crate::tpm_policy::pcr_values`).
    Pcrs(BTreeMap<Pcr, [u8; 32]>),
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
    /// `TPM2_PolicyAuthorize` of an approval by an ECDSA P-256 key: the
    /// session's digest so far replaced by the key's Name and the
    /// reference, where it is the policy the key approved. The key is
    /// loaded as [`CheckingKey::loaded`] says.
    Signed(Signed),
    /// `TPM2_PolicyNV`: atomos's index `index`, held to its Name `name`
    /// and read by its own empty authorization value, compared from
    /// `offset` with `operand` by `operation`.
    Nv {
        /// The index.
        index: NvIndex,
        /// Its Name.
        name: [u8; 34],
        /// What it is compared with.
        operand: Operand,
        /// The byte it is compared from.
        offset: u16,
        /// How.
        operation: Operation,
    },
    /// `TPM2_PolicyAuthorizeNV`: the session's digest so far, where it is
    /// the policy atomos's index `index` holds -- held to its Name `name`
    /// and read by its own empty authorization value --, replaced by the
    /// digest naming the index.
    AuthoriseNv {
        /// The index.
        index: NvIndex,
        /// Its Name.
        name: [u8; 34],
    },
    /// `TPM2_PolicyNvWritten`: the index the command names written, or
    /// never written.
    NvWritten(bool),
    /// `TPM2_PolicyCommandCode`: the one command the session authorises.
    CommandCode(u32),
    /// `TPM2_PolicyCpHash`: the one set of parameters -- the handles'
    /// Names among them -- the command is authorised with
    /// (`crate::tpm_policy::nv_write_hash`, `nv_increment_hash`). A
    /// session walked through it sends the command's first parameter
    /// unencrypted, as the TPM takes the `cpHash` over it as it crosses
    /// (TPM 2.0 Part 1, §18.7 and §21): never a secret's command, only one
    /// whose parameters its approval names, signed before it is sent.
    CpHash([u8; 32]),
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
/// [`Error::Unfit`] for a modulus longer than a TPM's RSA key holds; one
/// of another length than its 2048 bits is the TPM's to refuse
/// (`TPM_RC_KEY`), as it loads it.
fn checking_key(modulus: &[u8]) -> Result<Vec<u8>, Error> {
    let unfit = || Error::Unfit("the approved policy's key is no RSA-2048 key".to_owned());
    Public {
        name_algorithm: SHA256,
        attributes: super::attribute::DECRYPT
            | super::attribute::SIGN
            | super::attribute::USER_WITH_AUTH,
        policy: Vec::new(),
        parameters: Parameters::Rsa {
            scheme: Scheme::NULL,
            bits: 2048,
            exponent: 65_537,
            modulus: modulus.to_vec(),
        },
    }
    .marshal()
    .map_err(|_| unfit())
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

/// `reference` as the `policyRef` a `TPM2_PolicyAuthorize` takes: a digest's
/// length at most.
fn policy_reference(reference: &[u8]) -> Result<&[u8], Error> {
    if reference.len() > 64 {
        return Err(Error::Unfit(
            "a policy reference of more than 64 bytes".to_owned(),
        ));
    }
    Ok(reference)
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
        let context = &self.context;
        let parent = kept(context, parent)?;
        let key = load(context, &parent, pair)?;
        attempted(&mut (), |()| {
            signed_once(context, &parent, &key, curve, policy, digest)
        })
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
        let context = &self.context;
        let parent = kept(context, parent)?;
        let key = load(context, &parent, pair)?;
        let session = salted(context, &parent, SessionKind::Hmac)?;
        signed(context, &key, &session, curve, digest, refused)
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
    /// [`Error::Unfit`] for a key that is no RSA-2048 key or a reference
    /// longer than a digest;
    /// [`Error::Empty`] where nothing is kept at `parent`;
    /// [`Error::Refused`] where the TPM refused a step.
    pub fn trial(&mut self, parent: u32, steps: &[Trial]) -> Result<[u8; 32], Error> {
        let context = &self.context;
        let parent = kept(context, parent)?;
        let session = salted(context, &parent, SessionKind::Trial)?;
        tried(context, &session, steps)
    }
}

/// One attempt of [`Tpm::sign`]: a session started, walked through
/// `policy`, and `digest` signed in it.
fn signed_once(
    context: &Context,
    parent: &Object<'_>,
    key: &Object<'_>,
    curve: Curve,
    policy: &[Step],
    digest: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let session = salted(context, parent, SessionKind::Policy)?;
    walked(context, &session, policy)?;
    signed(context, key, &session, curve, digest, refused_in_policy)
}

/// `session` walked through `policy`. A policy that binds the command's
/// parameters ([`Step::CpHash`]) has the command's first parameter cross
/// unencrypted: the TPM takes the `cpHash` over the parameters as the
/// command carries them, an encrypted one encrypted (TPM 2.0 Part 1,
/// §18.7 and §21), so an encrypted one matches no approval. What such a command
/// carries is what its approval names, signed before it is sent -- the
/// seal's contents and counts, no secret.
pub(super) fn walked(
    context: &Context,
    session: &Object<'_>,
    policy: &[Step],
) -> Result<(), Error> {
    if parameters_bound(policy) {
        esys(
            "Esys_TRSess_SetAttributes",
            context.trsess_set_attributes(session, 0, atomos_tss2::session::DECRYPT),
        )?;
    }
    for step in policy {
        match step {
            Step::Pcrs(pcrs) => policy_pcrs(context, session, pcrs, &[])?,
            Step::Authorise(authorization) => authorised(context, session, authorization)?,
            Step::Or(branches) => policy_or(context, session, branches)?,
            Step::AuthValue => auth_value(context, session)?,
            Step::Signed(signed) => approved(context, session, signed)?,
            Step::Nv {
                index,
                name,
                operand,
                offset,
                operation,
            } => {
                let held = nv_named(context, index.handle(), name)?;
                context
                    .policy_nv(
                        Entity::Object(&held),
                        &held,
                        session,
                        &[Auth::Password],
                        operand.bytes(),
                        *offset,
                        operation.code(),
                    )
                    .map_err(|why| refused_in_policy("TPM2_PolicyNV", &why))?;
            }
            Step::AuthoriseNv { index, name } => {
                let held = nv_named(context, index.handle(), name)?;
                context
                    .policy_authorize_nv(Entity::Object(&held), &held, session, &[Auth::Password])
                    .map_err(|why| refused_in_policy("TPM2_PolicyAuthorizeNV", &why))?;
            }
            Step::NvWritten(written) => context
                .policy_nv_written(session, *written)
                .map_err(|why| refused_in_policy("TPM2_PolicyNvWritten", &why))?,
            Step::CommandCode(code) => context
                .policy_command_code(session, *code)
                .map_err(|why| refused_in_policy("TPM2_PolicyCommandCode", &why))?,
            Step::CpHash(digest) => context
                .policy_cp_hash(session, digest)
                .map_err(|why| refused_in_policy("TPM2_PolicyCpHash", &why))?,
        }
    }
    Ok(())
}

/// Whether `policy` binds the command's parameters ([`Step::CpHash`]), so
/// that they cross unencrypted.
pub(super) fn parameters_bound(policy: &[Step]) -> bool {
    policy.iter().any(|step| matches!(step, Step::CpHash(_)))
}

/// `TPM2_PolicyAuthorize` of `signed` in `session`: its key loaded as a
/// public key of the owner's hierarchy, as [`CheckingKey::loaded`] says;
/// its signature checked over the approval's `aHash`; the approval taken
/// under the Name the TPM gives the key -- which the seal's policies,
/// worked out by [`CheckingKey::name`], name only where the two are one,
/// as the plays on a TPM hold them (`atomos-tpm`'s `tests/seal.rs`); the
/// key let go of.
fn approved(context: &Context, session: &Object<'_>, signed: &Signed) -> Result<(), Error> {
    let reference = policy_reference(&signed.reference)?;
    let key = esys(
        "TPM2_LoadExternal",
        context.load_external(&signed.signer.loaded(), Entity::Hierarchy(Hierarchy::Owner)),
    )?;
    let name = esys("Esys_TR_GetName", context.tr_get_name(&key))?;
    let ticket = context
        .verify_signature(
            &key,
            &crate::tpm_policy::approval(&signed.approved, reference),
            &Signature::Ecdsa {
                hash: SHA256,
                r: signed.r.clone(),
                s: signed.s.clone(),
            },
        )
        .map_err(|why| refused_in_policy("TPM2_VerifySignature", &why))?;
    policy_authorised(
        context,
        session,
        &signed.approved,
        reference,
        &name,
        Some(&ticket),
    )
}

/// `TPM2_PolicyPCR` over `pcrs` in the SHA-256 bank in `session`, `held`
/// its `pcrDigest`: empty for what the PCRs hold now, which a policy
/// session checks, or the values a trial session is given.
fn policy_pcrs(
    context: &Context,
    session: &Object<'_>,
    pcrs: &[u8],
    held: &[u8],
) -> Result<(), Error> {
    for &pcr in pcrs {
        super::context::slot(pcr)?;
    }
    context
        .policy_pcr(session, held, SHA256, pcrs)
        .map_err(|why| refused_in_policy("TPM2_PolicyPCR", &why))
}

/// `TPM2_PolicyAuthorize` of `authorization` in `session`: its key loaded
/// as a public key of the owner's hierarchy -- whose ticket a policy
/// takes, where the null hierarchy's is no ticket --, its signature
/// checked over the approved policy and its `policyRef`, and the key let
/// go of.
fn authorised(
    context: &Context,
    session: &Object<'_>,
    authorization: &Authorization,
) -> Result<(), Error> {
    let reference = policy_reference(&authorization.reference)?;
    with_checking_key(context, &authorization.modulus, |key, name| {
        let ticket = verified(context, key, authorization)?;
        policy_authorised(
            context,
            session,
            &authorization.approved,
            reference,
            name,
            Some(&ticket),
        )
    })
}

/// `then` asked with the RSA-2048 key of `modulus` loaded as a public key
/// of the owner's hierarchy, and with its name, which the TPM works out as
/// it loads it; the key let go of after.
fn with_checking_key<T>(
    context: &Context,
    modulus: &[u8],
    then: impl FnOnce(&Object<'_>, &[u8]) -> Result<T, Error>,
) -> Result<T, Error> {
    let area = checking_key(modulus)?;
    let key = context
        .load_external(&area, Entity::Hierarchy(Hierarchy::Owner))
        .map_err(|why| refused("TPM2_LoadExternal", &why))?;
    let name = context
        .tr_get_name(&key)
        .map_err(|why| refused("Esys_TR_GetName", &why))?;
    then(&key, &name)
}

/// The ticket `TPM2_VerifySignature` gives where `authorization`'s
/// signature is `key`'s over its `aHash`.
fn verified(
    context: &Context,
    key: &Object<'_>,
    authorization: &Authorization,
) -> Result<Verified, Error> {
    // aHash, the one form of the approval (`crate::tpm_policy::approval`).
    let checked = crate::tpm_policy::approval(&authorization.approved, &authorization.reference);
    if authorization.signature.len() != 256 {
        return Err(Error::Unfit(
            "the approved policy's signature is no RSA-2048 signature".to_owned(),
        ));
    }
    context
        .verify_signature(
            key,
            &checked,
            &Signature::Rsassa(RsaSignature {
                hash: SHA256,
                signature: authorization.signature.clone(),
            }),
        )
        .map_err(|why| refused_in_policy("TPM2_VerifySignature", &why))
}

/// `TPM2_PolicyAuthorize` in `session`: `approved` taken for the session's
/// policy, as the key of `name` approved it under `reference` -- which
/// `ticket` says it signed; the null ticket, which a trial session takes,
/// where none is given.
fn policy_authorised(
    context: &Context,
    session: &Object<'_>,
    approved: &[u8; 32],
    reference: &[u8],
    name: &[u8],
    ticket: Option<&Verified>,
) -> Result<(), Error> {
    context
        .policy_authorize(session, approved, reference, name, ticket)
        .map_err(|why| refused_in_policy("TPM2_PolicyAuthorize", &why))
}

/// `TPM2_PolicyOR` of `branches` in `session`.
fn policy_or(context: &Context, session: &Object<'_>, branches: &[[u8; 32]]) -> Result<(), Error> {
    if !(2..=8).contains(&branches.len()) {
        return Err(Error::Unfit(format!(
            "a PolicyOR of {} branches, where it takes two to eight",
            branches.len()
        )));
    }
    let branches: Vec<&[u8]> = branches.iter().map(<[u8; 32]>::as_slice).collect();
    context
        .policy_or(session, &branches)
        .map_err(|why| refused_in_policy("TPM2_PolicyOR", &why))
}

/// `TPM2_PolicyAuthValue` in `session`.
fn auth_value(context: &Context, session: &Object<'_>) -> Result<(), Error> {
    context
        .policy_auth_value(session)
        .map_err(|why| refused_in_policy("TPM2_PolicyAuthValue", &why))
}

/// The rest of [`Tpm::trial`], `session` started: walked as a policy
/// session is, each step given what it would check.
fn tried(context: &Context, session: &Object<'_>, steps: &[Trial]) -> Result<[u8; 32], Error> {
    for step in steps {
        match step {
            Trial::Pcrs(values) => {
                let pcrs: Vec<u8> = values.keys().map(|pcr| pcr.index()).collect();
                let held = crate::tpm_policy::pcr_values(values);
                policy_pcrs(context, session, &pcrs, &held)?;
            }
            Trial::Authorise { modulus, reference } => {
                // The approved policy noughts, and the null ticket.
                let reference = policy_reference(reference)?;
                with_checking_key(context, modulus, |_, name| {
                    policy_authorised(context, session, &[0; 32], reference, name, None)
                })?;
            }
            Trial::Or(branches) => policy_or(context, session, branches)?,
            Trial::AuthValue => auth_value(context, session)?,
        }
    }
    let digest = context
        .policy_get_digest(session)
        .map_err(|why| refused("TPM2_PolicyGetDigest", &why))?;
    <[u8; 32]>::try_from(digest).map_err(|_| Error::Unmarshalled("a SHA-256 digest"))
}

/// `TPM2_Sign` of `digest` by `key`, authorised by `session`, the TPM's
/// refusal said by `answered`: as a policy's where a policy authorises the
/// key ([`refused_in_policy`]), as any command's where its empty
/// authorization does ([`refused`]).
fn signed(
    context: &Context,
    key: &Object<'_>,
    session: &Object<'_>,
    curve: Curve,
    digest: &[u8],
    answered: fn(&'static str, &atomos_tss2::Error) -> Error,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let scheme = Scheme {
        algorithm: 0x0018,
        hash: super::object::hashing(curve),
    };
    match context
        .sign(key, &[Auth::Session(session)], digest, scheme)
        .map_err(|why| answered("TPM2_Sign", &why))?
    {
        atomos_tss2::Signature::Ecdsa { r, s, .. } => Ok((r, s)),
        atomos_tss2::Signature::Rsassa(_) => Err(Error::Refused {
            command: "TPM2_Sign",
            answer: "a signature by RSASSA, not ECDSA".to_owned(),
        }),
        atomos_tss2::Signature::Other(algorithm) => Err(Error::Refused {
            command: "TPM2_Sign",
            answer: format!("a signature by {algorithm:#06x}, not ECDSA"),
        }),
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
