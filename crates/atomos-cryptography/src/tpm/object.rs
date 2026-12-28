// SPDX-License-Identifier: Apache-2.0

//! Objects: a persistent one's public area, and a signing key made, kept as
//! its marshalled halves, loaded and described; a sealed data object's are
//! kept the same way ([`super::sealed`]).

use tss_esapi::attributes::ObjectAttributes;
use tss_esapi::constants::SessionType;
use tss_esapi::handles::SessionHandle;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::structures::{
    Digest, EccPoint, EccScheme, HashScheme, KeyDerivationFunctionScheme, Private, Public,
    PublicBuffer, PublicBuilder, PublicEccParametersBuilder, PublicParameters,
    SymmetricDefinitionObject,
};
use tss_esapi::traits::{Marshall as _, UnMarshall as _};

use super::{Error, Tpm, refused};
use crate::public_key::Curve;

/// The binding's curve for `curve`.
fn tcg(curve: Curve) -> EccCurve {
    match curve {
        Curve::P256 => EccCurve::NistP256,
        Curve::P384 => EccCurve::NistP384,
    }
}

/// The digest signed on `curve`: SHA-256 on P-256, SHA-384 on P-384, each
/// the curve's strength.
pub(super) fn hashing(curve: Curve) -> HashingAlgorithm {
    match curve {
        Curve::P256 => HashingAlgorithm::Sha256,
        Curve::P384 => HashingAlgorithm::Sha384,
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
    fn of(public: &Public, name: &[u8]) -> Self {
        let (kind, attributes, policy) = match public {
            Public::Rsa {
                object_attributes,
                auth_policy,
                ..
            } => (Kind::Rsa, *object_attributes, auth_policy),
            Public::Ecc {
                object_attributes,
                auth_policy,
                parameters,
                unique,
                ..
            } => (
                Kind::Ecc {
                    curve: parameters.ecc_curve().into(),
                    x: unique.x().value().to_vec(),
                    y: unique.y().value().to_vec(),
                    signs_with: match parameters.ecc_scheme() {
                        EccScheme::EcDsa(scheme) => Some(scheme.hashing_algorithm().into()),
                        _ => None,
                    },
                },
                *object_attributes,
                auth_policy,
            ),
            Public::KeyedHash {
                object_attributes,
                auth_policy,
                ..
            } => (Kind::Other(0x0008), *object_attributes, auth_policy),
            Public::SymCipher {
                object_attributes,
                auth_policy,
                ..
            } => (Kind::Other(0x0025), *object_attributes, auth_policy),
        };
        Self {
            kind,
            attributes: attributes.into(),
            policy: policy.value().to_vec(),
            name: name.to_vec(),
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

impl Tpm {
    /// The public area of the object kept at the persistent `handle`, as
    /// `TPM2_ReadPublic` answers.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where nothing is kept there; [`Error::Refused`]
    /// where the TPM did not answer.
    pub fn persistent(&mut self, handle: u32) -> Result<ObjectPublic, Error> {
        let object = self.kept(handle)?;
        let (public, name, _) = self
            .context
            .execute_without_session(|context| context.read_public(object))
            .map_err(|why| refused("TPM2_ReadPublic", why))?;
        Ok(ObjectPublic::of(&public, name.value()))
    }

    /// Whether the TPM makes ECDSA signing keys on `curve`
    /// (`TPM2_TestParms`): a TPM without the curve, or without its digest
    /// or ECDSA with it, answers that it does not.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the TPM did not answer at all.
    pub fn offers(&mut self, curve: Curve) -> Result<bool, Error> {
        let parameters = signing(curve, false).map_err(|why| refused("TPM2_TestParms", why))?;
        match self.context.execute_without_session(|context| {
            context.test_parms(PublicParameters::Ecc(parameters))
        }) {
            Ok(()) => Ok(true),
            Err(tss_esapi::Error::Tss2Error(code))
                if matches!(
                    code.kind(),
                    Some(
                        tss_esapi::constants::response_code::Tss2ResponseCodeKind::Curve
                            | tss_esapi::constants::response_code::Tss2ResponseCodeKind::Value
                            | tss_esapi::constants::response_code::Tss2ResponseCodeKind::Asymmetric
                            | tss_esapi::constants::response_code::Tss2ResponseCodeKind::Hash
                            | tss_esapi::constants::response_code::Tss2ResponseCodeKind::Scheme
                    )
                ) =>
            {
                Ok(false)
            }
            Err(why) => Err(refused("TPM2_TestParms", why)),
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
        let parent = self.kept(parent)?;
        let public = public_of(template).map_err(|why| refused("TPM2_Create", why))?;
        let session = self.session(parent, SessionType::Hmac)?;
        let created = self.context.execute_with_session(Some(session), |context| {
            context.create(parent, public, None, None, None, None)
        });
        self.flushed(SessionHandle::from(session).into());
        let created = created.map_err(|why| refused("TPM2_Create", why))?;
        kept_pair(created.out_public, &created.out_private, "TPM2_Create")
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
        let key = self.load(parent, pair)?;
        let read = self
            .context
            .execute_without_session(|context| context.read_public(key));
        self.flushed(key.into());
        let (public, name, _) = read.map_err(|why| refused("TPM2_ReadPublic", why))?;
        Ok(ObjectPublic::of(&public, name.value()))
    }

    /// `pair` loaded under `parent` in a session salted by it, as a handle
    /// the caller lets go of.
    pub(super) fn load(
        &mut self,
        parent: u32,
        pair: &KeyPair,
    ) -> Result<tss_esapi::handles::KeyHandle, Error> {
        let parent = self.kept(parent)?;
        let public = PublicBuffer::unmarshall(&pair.public)
            .and_then(Public::try_from)
            .map_err(|_| Error::Unmarshalled("TPM2B_PUBLIC"))?;
        let private = pair
            .wrapped
            .split_first_chunk::<2>()
            .filter(|(size, rest)| usize::from(u16::from_be_bytes(**size)) == rest.len())
            .and_then(|(_, rest)| Private::try_from(rest.to_vec()).ok())
            .ok_or(Error::Unmarshalled("TPM2B_PRIVATE"))?;
        let session = self.session(parent, SessionType::Hmac)?;
        let loaded = self.context.execute_with_session(Some(session), |context| {
            context.load(parent, private, public)
        });
        self.flushed(SessionHandle::from(session).into());
        loaded.map_err(|why| refused("TPM2_Load", why))
    }
}

/// An object the TPM made, as it is kept outside it: `public` marshalled
/// as a `TPM2B_PUBLIC`, `private` as a `TPM2B_PRIVATE` -- `command`'s
/// answer.
pub(super) fn kept_pair(
    public: Public,
    private: &Private,
    command: &'static str,
) -> Result<KeyPair, Error> {
    let public = PublicBuffer::try_from(public)
        .and_then(|buffer| buffer.marshall())
        .map_err(|why| refused(command, why))?;
    let private = private.value();
    let mut wrapped = Vec::with_capacity(2 + private.len());
    wrapped.extend_from_slice(
        &u16::try_from(private.len())
            .map_err(|_| Error::Unmarshalled("TPM2B_PRIVATE"))?
            .to_be_bytes(),
    );
    wrapped.extend_from_slice(private);
    Ok(KeyPair { public, wrapped })
}

/// The parameters of an ECDSA signing key on `curve`, `restricted` or not.
fn signing(
    curve: Curve,
    restricted: bool,
) -> Result<tss_esapi::structures::PublicEccParameters, tss_esapi::Error> {
    PublicEccParametersBuilder::new()
        .with_ecc_scheme(EccScheme::EcDsa(HashScheme::new(hashing(curve))))
        .with_curve(tcg(curve))
        .with_is_signing_key(true)
        .with_is_decryption_key(false)
        .with_restricted(restricted)
        .with_key_derivation_function_scheme(KeyDerivationFunctionScheme::Null)
        .with_symmetric(SymmetricDefinitionObject::Null)
        .build()
}

/// The public area `template` describes: its name taken in SHA-256, its
/// `authPolicy` empty where the template names none.
fn public_of(template: &Template) -> Result<Public, tss_esapi::Error> {
    let policy = match template.policy {
        Some(policy) => Digest::try_from(policy.to_vec())?,
        None => Digest::default(),
    };
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(ObjectAttributes::from(template.attributes))
        .with_auth_policy(policy)
        .with_ecc_parameters(signing(
            template.curve,
            template.attributes & super::attribute::RESTRICTED != 0,
        )?)
        .with_ecc_unique_identifier(EccPoint::default())
        .build()
}

#[cfg(test)]
mod tests {
    use super::{Curve, Template, public_of};
    use crate::tpm::attribute;

    /// Verifies: REQ-TPM-4. Technique: exhaustive. Oracle: specification.
    #[test]
    fn a_curve_signs_its_strength_s_digest() {
        use tss_esapi::interface_types::algorithm::HashingAlgorithm;
        assert_eq!(super::hashing(Curve::P256), HashingAlgorithm::Sha256);
        assert_eq!(super::hashing(Curve::P384), HashingAlgorithm::Sha384);
    }

    /// Verifies: REQ-TPM-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_template_is_built_with_exactly_its_attributes_and_policy() {
        let attributes = attribute::FIXED_TPM | attribute::SIGN;
        let public = public_of(&Template {
            attributes,
            curve: Curve::P384,
            policy: Some([7; 32]),
        })
        .expect("a public area");
        assert_eq!(u32::from(public.object_attributes()), attributes);
        assert_eq!(public.auth_policy().value(), [7; 32]);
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
        })
        .expect("a public area");
        assert_eq!(u32::from(public.object_attributes()), attributes);
        assert_eq!(public.auth_policy().value(), [] as [u8; 0]);
    }
}
