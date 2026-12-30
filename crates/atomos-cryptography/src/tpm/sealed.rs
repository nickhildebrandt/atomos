// SPDX-License-Identifier: Apache-2.0

//! Sealed data objects: a secret the caller hands the TPM, kept by it under
//! a parent as a `keyedHash` object of no scheme (TPM 2.0 Part 1, §27.2.4,
//! "sealed data object"), made (`TPM2_Create` with the secret as its
//! sensitive data) and opened (`TPM2_Unseal`) in a policy session walked
//! through the object's policy.

use atomos_tss2::{Auth, Context, Object, Parameters, Public, Scheme, SessionKind};

use super::context::{kept, salted};
use super::object::{created, load};
use super::policy::{attempted, walked};
use super::{Error, KeyPair, Step, Tpm, refused, refused_in_policy};

/// The most a sealed data object holds, in bytes: `MAX_SYM_DATA` of the PC
/// Client profile (TPM 2.0 Part 2, §10.4.4).
pub const LARGEST_SECRET: usize = 128;

/// What a sealed data object is made to: its attributes and the policy
/// that alone authorises its opening. Its name is taken in SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealing {
    /// Its `TPMA_OBJECT` ([`super::attribute`]): neither `sign` nor
    /// `decrypt`, nor `sensitiveDataOrigin`, which the TPM refuses for a
    /// secret it was handed.
    pub attributes: u32,
    /// Its `authPolicy`, a SHA-256 policy digest.
    pub policy: [u8; 32],
}

impl Tpm {
    /// `secret` sealed by the TPM under the persistent `parent`, as
    /// `sealing` says (`TPM2_Create`), in a session salted by the parent and
    /// bound to it, so that the secret crosses to the TPM encrypted.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for an empty secret or one larger than
    /// [`LARGEST_SECRET`]; [`Error::Empty`] where nothing is kept at
    /// `parent`; [`Error::Refused`] where the TPM did not make it -- for
    /// attributes a sealed data object cannot have among others.
    pub fn seal(
        &mut self,
        parent: u32,
        sealing: &Sealing,
        secret: &[u8],
    ) -> Result<KeyPair, Error> {
        if secret.is_empty() || secret.len() > LARGEST_SECRET {
            return Err(Error::Unfit(format!(
                "a secret of {} bytes, where a sealed object holds 1 to {LARGEST_SECRET}",
                secret.len()
            )));
        }
        let area = sealed_public(sealing)
            .marshal()
            .map_err(|why| refused("TPM2_Create", &why))?;
        created(&self.context, parent, &area, secret)
    }

    /// The secret `pair` holds, loaded under the persistent `parent` and
    /// opened (`TPM2_Unseal`) in a policy session salted by the parent and
    /// walked through `policy` first -- the object's own `authPolicy`
    /// decides whether the TPM opens it --, the answer encrypted. A PCR
    /// measured while a session is open fails it, and a new session is
    /// started, as [`Self::sign`] does.
    ///
    /// # Errors
    ///
    /// [`Error::PolicyRefused`] where the TPM's state is not what the
    /// policy binds, or the approved policy's signature is not its key's;
    /// [`Error::PcrsChanged`] where a PCR was measured during each of the
    /// sessions; [`Error::Unmarshalled`] and [`Error::Refused`] as
    /// [`Self::loaded`] says, and for any other refusal.
    pub fn unseal(
        &mut self,
        parent: u32,
        pair: &KeyPair,
        policy: &[Step],
    ) -> Result<atomos_secret::Bytes, Error> {
        let context = &self.context;
        let parent = kept(context, parent)?;
        let object = load(context, &parent, pair)?;
        attempted(&mut (), |()| {
            unsealed_once(context, &parent, &object, policy)
        })
    }
}

/// One attempt of [`Tpm::unseal`]: a policy session salted by `parent`,
/// walked through `policy`, and `object` opened in it, the answer
/// encrypted.
fn unsealed_once(
    context: &Context,
    parent: &Object<'_>,
    object: &Object<'_>,
    policy: &[Step],
) -> Result<atomos_secret::Bytes, Error> {
    let session = salted(context, parent, SessionKind::Policy)?;
    walked(context, &session, policy)?;
    context
        .unseal(object, &[Auth::Session(&session)])
        .map_err(|why| refused_in_policy("TPM2_Unseal", &why))
}

/// The public area of a sealed data object `sealing` describes: a
/// `keyedHash` of no scheme, named in SHA-256, its unique field empty for
/// the TPM to fill.
fn sealed_public(sealing: &Sealing) -> Public {
    Public {
        name_algorithm: 0x000b,
        attributes: sealing.attributes,
        policy: sealing.policy.to_vec(),
        parameters: Parameters::KeyedHash {
            scheme: Scheme::NULL,
            unique: Vec::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{Sealing, sealed_public};
    use crate::tpm::attribute;

    /// Verifies: REQ-TPM-17. Technique: partition. Oracle: specification.
    #[test]
    fn a_sealed_object_is_built_with_exactly_its_attributes_and_policy_and_no_scheme() {
        let attributes = attribute::FIXED_TPM | attribute::FIXED_PARENT | attribute::NO_DA;
        let public = sealed_public(&Sealing {
            attributes,
            policy: [9; 32],
        });
        assert_eq!(public.attributes, attributes);
        assert_eq!(public.policy, [9; 32]);
        assert_eq!(
            public.parameters,
            atomos_tss2::Parameters::KeyedHash {
                scheme: atomos_tss2::Scheme::NULL,
                unique: Vec::new()
            }
        );
        assert!(public.marshal().is_ok());
    }
}
