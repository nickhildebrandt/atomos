// SPDX-License-Identifier: Apache-2.0

//! X25519 key agreement (RFC 7748, section 6.1): a private scalar on the
//! Montgomery form of Curve25519, its public point, and the secret it
//! agrees with another party's point.
//!
//! Inside this crate alone: what agrees is the construction that uses it
//! -- [`crate::age`]'s wrapping of a key to an administrator -- never a
//! caller with raw points of its own. Moved here from the vault (decision
//! 0074) with its calls unchanged, so that every secret agreed is the one
//! agreed before.

use atomos_openssl::derive::Deriver;
use atomos_openssl::pkey::{Id, PKey, Private};
use atomos_secret::SecretBox;

use crate::Refused;

/// How long an X25519 scalar, a point and an agreed secret are, in bytes.
pub(crate) const X25519: usize = 32;

/// An X25519 private key: OpenSSL's, which wipes it when it goes.
pub(crate) struct Agreeing {
    /// The scalar, held by OpenSSL.
    key: PKey<Private>,
}

impl std::fmt::Debug for Agreeing {
    /// Nothing of the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Agreeing").finish_non_exhaustive()
    }
}

impl Agreeing {
    /// A key from the machine's randomness, for one agreement: the
    /// ephemeral key of a wrapping.
    pub(crate) fn ephemeral() -> Result<Self, Refused> {
        Ok(Self {
            key: PKey::generate_x25519()?,
        })
    }

    /// The key whose scalar is `scalar`, clamped as X25519 clamps it when it
    /// is used (RFC 7748, section 5).
    pub(crate) fn from_scalar(scalar: &[u8]) -> Result<Self, Refused> {
        Ok(Self {
            key: PKey::private_key_from_raw_bytes(scalar, Id::X25519)?,
        })
    }

    /// Its public point, the `u` coordinate's 32 bytes, little-endian.
    pub(crate) fn public(&self) -> Result<Vec<u8>, Refused> {
        Ok(self.key.raw_public_key()?)
    }

    /// The secret it agrees with the point `theirs`, its 32 bytes derived
    /// straight into secret memory. OpenSSL refuses a point that is no 32
    /// bytes, and one of small order, whose secret would be all zeros (RFC
    /// 7748, section 6.1).
    pub(crate) fn agreed(&self, theirs: &[u8]) -> Result<SecretBox<[u8; X25519]>, Refused> {
        let theirs = PKey::public_key_from_raw_bytes(theirs, Id::X25519)?;
        let mut deriver = Deriver::new(&self.key)?;
        deriver.set_peer(&theirs)?;
        let mut agreed = SecretBox::<[u8; X25519]>::default();
        // X25519's secret is 32 bytes, whatever the points (RFC 7748,
        // section 6.1): OpenSSL writes them all, and refuses a shorter room.
        deriver.derive(agreed.expose_secret_mut())?;
        Ok(agreed)
    }
}

#[cfg(test)]
mod tests {
    use super::{Agreeing, X25519};

    /// RFC 7748, section 6.1: Alice's and Bob's scalars, their points, and
    /// the secret they agree.
    const ALICE: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    const ALICE_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    const BOB: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

    fn bytes(text: &str) -> Vec<u8> {
        atomos_hexadecimal::decode::<Vec<u8>>(text).expect("hexadecimal")
    }

    #[test]
    fn rfc_7748_s_parties_have_its_points_and_agree_its_secret() {
        let alice = Agreeing::from_scalar(&bytes(ALICE)).expect("Alice's key");
        let bob = Agreeing::from_scalar(&bytes(BOB)).expect("Bob's key");
        assert_eq!(
            atomos_hexadecimal::encode(alice.public().expect("public")),
            ALICE_PUBLIC
        );
        assert_eq!(
            atomos_hexadecimal::encode(bob.public().expect("public")),
            BOB_PUBLIC
        );
        let one = alice.agreed(&bytes(BOB_PUBLIC)).expect("agreed");
        let other = bob.agreed(&bytes(ALICE_PUBLIC)).expect("agreed");
        assert_eq!(atomos_hexadecimal::encode(one.expose_secret()), SHARED);
        assert_eq!(one.expose_secret(), other.expose_secret());
    }

    #[test]
    fn an_ephemeral_key_is_a_new_one_each_time_and_agrees_with_its_peer() {
        let one = Agreeing::ephemeral().expect("a key");
        let other = Agreeing::ephemeral().expect("another");
        let (mine, theirs) = (
            one.public().expect("public"),
            other.public().expect("public"),
        );
        assert_eq!(mine.len(), X25519);
        assert_ne!(mine, theirs);
        assert_eq!(
            one.agreed(&theirs).expect("agreed").expose_secret(),
            other.agreed(&mine).expect("agreed").expose_secret()
        );
        assert_eq!(format!("{one:?}"), "Agreeing { .. }");
    }

    #[test]
    fn a_scalar_or_a_point_of_another_length_and_a_point_of_small_order_are_refused() {
        assert!(Agreeing::from_scalar(&[1; 31]).is_err());
        let key = Agreeing::ephemeral().expect("a key");
        assert!(key.agreed(&[9; 31]).is_err());
        // u = 0, of order 4: every scalar agrees the zero secret with it.
        assert!(key.agreed(&[0; X25519]).is_err());
    }
}
