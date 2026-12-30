// SPDX-License-Identifier: Apache-2.0

//! Objects: a persistent one's public area, and a signing key made, kept as
//! its marshalled halves, loaded and described; a sealed data object's are
//! kept the same way ([`super::sealed`]).

use atomos_tss2::{Auth, Context, Object, Parameters, Public, Scheme, SessionKind};

use super::context::{kept, salted};
use super::{Error, Tpm, refused, response};
use crate::public_key::Curve;

/// `TPM_ALG_SHA256`.
const SHA256: u16 = 0x000b;
/// `TPM_ALG_SHA384`.
const SHA384: u16 = 0x000c;
/// `TPM_ALG_ECDSA`.
const ECDSA: u16 = 0x0018;

/// The TCG's identifier of `curve` (`TPM_ECC_CURVE`).
fn tcg(curve: Curve) -> u16 {
    match curve {
        Curve::P256 => 0x0003,
        Curve::P384 => 0x0004,
    }
}

/// The digest signed on `curve`: SHA-256 on P-256, SHA-384 on P-384, each
/// the curve's strength, by its TCG identifier.
pub(super) fn hashing(curve: Curve) -> u16 {
    match curve {
        Curve::P256 => SHA256,
        Curve::P384 => SHA384,
    }
}

/// What kind of object a public area describes, with its public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// An RSA key.
    Rsa,
    /// An ECC key: its curve, by the TCG's identifier, and its point.
    Ecc {
        /// The curve, by the TCG's identifier.
        curve: u16,
        /// The point's x, big-endian.
        x: Vec<u8>,
        /// The point's y, big-endian.
        y: Vec<u8>,
        /// The digest its ECDSA scheme signs with, by the TCG's identifier
        /// (`TPM_ALG_ID`); none where its scheme is not ECDSA. What a
        /// signature of the key is over is its scheme's to say, never
        /// derived from the curve where it is read.
        signs_with: Option<u16>,
    },
    /// Another object -- a sealed secret, a symmetric key -- by its type's
    /// TCG identifier.
    Other(u16),
}

/// An object's public area as the TPM holds it, and the name it is known by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectPublic {
    /// What it is.
    pub kind: Kind,
    /// Its `TPMA_OBJECT` ([`super::attribute`]).
    pub attributes: u32,
    /// Its `authPolicy`: the policy digest that authorises it, empty for
    /// none.
    pub policy: Vec<u8>,
    /// Its name: the name algorithm's identifier, then the digest of the
    /// public area.
    pub name: Vec<u8>,
}

impl ObjectPublic {
    /// `public` named `name`.
    pub(super) fn of(public: Public, name: Vec<u8>) -> Self {
        let kind = match public.parameters {
            Parameters::Rsa { .. } => Kind::Rsa,
            Parameters::Ecc {
                scheme,
                curve,
                x,
                y,
            } => Kind::Ecc {
                curve,
                x,
                y,
                signs_with: (scheme.algorithm == ECDSA).then_some(scheme.hash),
            },
            Parameters::KeyedHash { .. } => Kind::Other(0x0008),
            Parameters::Other(algorithm) => Kind::Other(algorithm),
        };
        Self {
            kind,
            attributes: public.attributes,
            policy: public.policy,
            name,
        }
    }
}

/// What a signing key is made to: its attributes, its curve, and the policy
/// that alone authorises it. A key whose attributes say `restricted` signs
/// only what the TPM made or hashed itself -- an attestation key --, one
/// without signs any digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    /// Its `TPMA_OBJECT`.
    pub attributes: u32,
    /// Its curve; it signs by ECDSA over the curve's digest.
    pub curve: Curve,
    /// Its `authPolicy`, a SHA-256 policy digest; none for a key its
    /// authorization value alone opens.
    pub policy: Option<[u8; 32]>,
}

/// A key the TPM made, as it is kept outside it: its public area as a
/// `TPM2B_PUBLIC` and its private part, wrapped by its parent, as a
/// `TPM2B_PRIVATE` -- what `tpm2_create` writes as `-u` and `-r`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPair {
    /// The marshalled `TPM2B_PUBLIC`.
    pub public: Vec<u8>,
    /// The marshalled `TPM2B_PRIVATE`.
    pub wrapped: Vec<u8>,
}

impl KeyPair {
    /// The two halves held to what they say they are before a TPM is
    /// handed them: the public area read whole by libtss2-mu through
    /// atomos's own binding (`Tss2_MU_TPM2B_PUBLIC_Unmarshal`, decision
    /// 0422), the private part a size and as many bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Unmarshalled`] naming the half that is not.
    pub fn checked(&self) -> Result<(), Error> {
        Public::unmarshal(&self.public).map_err(|_| Error::Unmarshalled("TPM2B_PUBLIC"))?;
        self.wrapped
            .split_first_chunk::<2>()
            .filter(|(size, rest)| usize::from(u16::from_be_bytes(**size)) == rest.len())
            .ok_or(Error::Unmarshalled("TPM2B_PRIVATE"))?;
        Ok(())
    }
}

impl Tpm {
    /// The public area of the object kept at the persistent `handle`, as
    /// `TPM2_ReadPublic` answers.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where nothing is kept there; [`Error::Refused`]
    /// where the TPM did not answer.
    pub fn persistent(&mut self, handle: u32) -> Result<ObjectPublic, Error> {
        let object = kept(&self.context, handle)?;
        described(&self.context, &object)
    }

    /// Whether the TPM makes ECDSA signing keys on `curve`
    /// (`TPM2_TestParms`): a TPM without the curve, or without its digest
    /// or ECDSA with it, answers that it does not.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the TPM did not answer at all.
    pub fn offers(&mut self, curve: Curve) -> Result<bool, Error> {
        let area = public_of(&Template {
            attributes: super::attribute::SIGN,
            curve,
            policy: None,
        })
        .marshal()
        .map_err(|why| refused("TPM2_TestParms", &why))?;
        match self.context.test_parms(&area) {
            Ok(()) => Ok(true),
            Err(why)
                if matches!(
                    why.response(),
                    Some(
                        response::CURVE
                            | response::VALUE
                            | response::ASYMMETRIC
                            | response::HASH
                            | response::SCHEME
                    )
                ) =>
            {
                Ok(false)
            }
            Err(why) => Err(refused("TPM2_TestParms", &why)),
        }
    }

    /// A signing key made by the TPM under the persistent `parent`, as
    /// `template` says (`TPM2_Create`), in a session salted by the parent.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where nothing is kept at `parent`; [`Error::Refused`]
    /// where the TPM did not make it.
    pub fn create(&mut self, parent: u32, template: &Template) -> Result<KeyPair, Error> {
        let area = public_of(template)
            .marshal()
            .map_err(|why| refused("TPM2_Create", &why))?;
        created(&self.context, parent, &area, &[], &[])
    }

    /// `pair` loaded under the persistent `parent` (`TPM2_Load`) and its
    /// public area read back from the TPM, then let go of. A pair that loads
    /// was made by this TPM under this parent, where it is `fixedTPM` and
    /// `fixedParent`: no other TPM's wrapping opens.
    ///
    /// # Errors
    ///
    /// [`Error::Unmarshalled`] for halves that are no `TPM2B_PUBLIC` or
    /// `TPM2B_PRIVATE`; [`Error::Refused`] where the TPM does not load it.
    pub fn loaded(&mut self, parent: u32, pair: &KeyPair) -> Result<ObjectPublic, Error> {
        let parent = kept(&self.context, parent)?;
        let key = load(&self.context, &parent, pair)?;
        described(&self.context, &key)
    }
}

/// `object`'s public area and name as the TPM answers them
/// (`TPM2_ReadPublic`).
fn described(context: &Context, object: &Object<'_>) -> Result<ObjectPublic, Error> {
    let (area, name) = context
        .read_public(object)
        .map_err(|why| refused("TPM2_ReadPublic", &why))?;
    let public = Public::unmarshal(&area).map_err(|why| refused("TPM2_ReadPublic", &why))?;
    Ok(ObjectPublic::of(public, name))
}

/// The object of the marshalled template `area` made under the persistent
/// `parent`, holding `data` where it is a sealed data object, its
/// authorization value `auth` (none where empty), in a session salted by
/// the parent and bound to it.
pub(super) fn created(
    context: &Context,
    parent: u32,
    area: &[u8],
    data: &[u8],
    auth: &[u8],
) -> Result<KeyPair, Error> {
    let parent = kept(context, parent)?;
    let session = salted(context, &parent, SessionKind::Hmac)?;
    let (wrapped, public) = context
        .create(&parent, &[Auth::Session(&session)], area, data, auth)
        .map_err(|why| refused("TPM2_Create", &why))?;
    Ok(KeyPair { public, wrapped })
}

/// `pair` loaded under `parent` in a session salted by it, flushed when it
/// is dropped.
pub(super) fn load<'c>(
    context: &'c Context,
    parent: &Object<'_>,
    pair: &KeyPair,
) -> Result<Object<'c>, Error> {
    pair.checked()?;
    let session = salted(context, parent, SessionKind::Hmac)?;
    context
        .load(
            parent,
            &[Auth::Session(&session)],
            &pair.wrapped,
            &pair.public,
        )
        .map_err(|why| super::refused_to_load(&why))
}

/// The public area of an ECDSA signing key `template` describes: its name
/// taken in SHA-256, its `authPolicy` empty where the template names none,
/// its scheme ECDSA over the curve's digest.
pub(super) fn public_of(template: &Template) -> Public {
    Public {
        name_algorithm: SHA256,
        attributes: template.attributes,
        policy: template.policy.map_or_else(Vec::new, Vec::from),
        parameters: Parameters::Ecc {
            scheme: Scheme {
                algorithm: ECDSA,
                hash: hashing(template.curve),
            },
            curve: tcg(template.curve),
            x: Vec::new(),
            y: Vec::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{Curve, Template, public_of};
    use crate::tpm::attribute;

    /// Verifies: REQ-TPM-4. Technique: exhaustive. Oracle: specification
    /// (TPM 2.0 Part 2, §6.3: `TPM_ALG_SHA256` 0x000B, `TPM_ALG_SHA384`
    /// 0x000C).
    #[test]
    fn a_curve_signs_its_strength_s_digest() {
        assert_eq!(super::hashing(Curve::P256), 0x000b);
        assert_eq!(super::hashing(Curve::P384), 0x000c);
    }

    /// Verifies: REQ-TPM-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_template_is_built_with_exactly_its_attributes_and_policy() {
        let attributes = attribute::FIXED_TPM | attribute::SIGN;
        let public = public_of(&Template {
            attributes,
            curve: Curve::P384,
            policy: Some([7; 32]),
        });
        assert_eq!(public.attributes, attributes);
        assert_eq!(public.policy, [7; 32]);
        assert!(matches!(
            public.parameters,
            atomos_tss2::Parameters::Ecc { curve: 0x0004, scheme, .. }
                if scheme == atomos_tss2::Scheme { algorithm: 0x0018, hash: 0x000c }
        ));
        assert!(public.marshal().is_ok());
    }

    /// Verifies: REQ-TPM-25. Technique: partition. Oracle: specification
    /// (TPM 2.0 Part 2, §12.2.3.6: a restricted signing key's parameters say
    /// restricted; an empty `authPolicy` is none).
    #[test]
    fn a_restricted_template_is_built_restricted_and_without_a_policy_where_it_names_none() {
        let attributes = attribute::FIXED_TPM | attribute::RESTRICTED | attribute::SIGN;
        let public = public_of(&Template {
            attributes,
            curve: Curve::P256,
            policy: None,
        });
        assert_eq!(public.attributes, attributes);
        assert_eq!(public.policy, [] as [u8; 0]);
    }
}
