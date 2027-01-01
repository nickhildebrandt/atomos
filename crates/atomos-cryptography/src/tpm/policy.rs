// SPDX-License-Identifier: Apache-2.0

//! A policy session walked step by step, a digest signed under it, and a
//! policy's digest as the TPM works it out in a trial session.

use std::collections::BTreeMap;

use atomos_tss2::{
    Auth, Context, Entity, Hierarchy, Object, Parameters, Public, RsaSignature, Scheme,
    SessionKind, Signature, Verified,
};

use super::context::{kept, salted};
use super::object::{load, owners_primary};
use super::{Error, KeyPair, Primary, Tpm, refused, refused_in_policy};
use crate::public_key::Curve;
use crate::tpm_policy::{Pcr, SHA256};

/// The key a digest is signed by under a policy ([`Tpm::sign`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningKey<'a> {
    /// A key kept outside the TPM as its halves, loaded under the parent.
    Kept(&'a KeyPair),
    /// A primary of the owner hierarchy, made again from its template, and
    /// asked to sign only where the TPM names what it made `name`.
    Primary {
        /// Its template.
        primary: &'a Primary,
        /// The name the caller holds it to: its name algorithm's
        /// identifier, then the digest of its public area.
        name: &'a [u8],
    },
}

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
    /// `digest` signed by `key` -- loaded under the persistent `parent`, or
    /// made again from its template in a session salted by it --, in a
    /// policy session salted by the parent and walked through `policy`
    /// first: the key's own `authPolicy` decides whether the TPM signs.
    /// ECDSA on `curve`, the signature as its two integers, big-endian.
    ///
    /// # Errors
    ///
    /// [`Error::PolicyRefused`] where the TPM's state is not what the policy
    /// binds, or the approved policy's signature is not its key's;
    /// [`Error::Unfit`] for a digest of another length than `curve` signs;
    /// [`Error::OtherPrimary`] where a primary's template makes a key of
    /// another name than the one it is held to, which is asked nothing;
    /// [`Error::PcrsChanged`] where a PCR was measured during each of
    /// 30 sessions; [`Error::Refused`] for any other refusal.
    pub fn sign(
        &mut self,
        parent: u32,
        key: SigningKey<'_>,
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
        let key = match key {
            SigningKey::Kept(pair) => load(context, &parent, pair)?,
            SigningKey::Primary { primary, name } => {
                named_primary(context, &parent, primary, name)?
            }
        };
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

/// The key `primary` makes in the owner hierarchy, in a session salted by
/// the persistent `parent`, flushed when it is dropped, where the TPM names
/// it `name`; let go of at once where it names it otherwise.
fn named_primary<'c>(
    context: &'c Context,
    parent: &Object<'_>,
    primary: &Primary,
    name: &[u8],
) -> Result<Object<'c>, Error> {
    let (key, _) = owners_primary(context, parent, primary)?;
    let found = context
        .tr_get_name(&key)
        .map_err(|why| refused("Esys_TR_GetName", &why))?;
    if found == name {
        Ok(key)
    } else {
        Err(Error::OtherPrimary {
            found,
            expected: name.to_vec(),
        })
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

/// `session` walked through `policy`.
pub(super) fn walked(
    context: &Context,
    session: &Object<'_>,
    policy: &[Step],
) -> Result<(), Error> {
    for step in policy {
        match step {
            Step::Pcrs(pcrs) => policy_pcrs(context, session, pcrs, &[])?,
            Step::Authorise(authorization) => authorised(context, session, authorization)?,
            Step::Or(branches) => policy_or(context, session, branches)?,
            Step::AuthValue => auth_value(context, session)?,
        }
    }
    Ok(())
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
