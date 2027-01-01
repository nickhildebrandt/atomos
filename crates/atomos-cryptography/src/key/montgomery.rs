// SPDX-License-Identifier: Apache-2.0

//! An Ed25519 key's counterpart on the Montgomery form of the curve, an
//! X25519 key: what a key is wrapped to for an administrator who holds an
//! Ed25519 key alone ([`crate::age`]).
//!
//! The public side is the birational map RFC 7748 (section 4.1) gives,
//! `u = (1 + y) / (1 - y)` modulo `p = 2^255 - 19`, over public values
//! alone, with OpenSSL's arithmetic; the private side is the scalar Ed25519
//! itself signs with, the first half of SHA-512 over the seed (RFC 8032,
//! section 5.1.5), whose X25519 point is the one the map gives -- so that a
//! key wrapped to the public half opens with the private. age makes the
//! same of an SSH key. Moved here from the vault (decision 0074) unchanged;
//! roadmap M4.18 removes the map, when the wrapping no longer needs it.

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use std::cmp::Ordering;

use atomos_openssl::bn::{BigNum, BigNumContext};
use atomos_openssl::error::ErrorStack;
use atomos_openssl::pkey::Id;
use atomos_secret::SecretBox;

use super::agreement::{Agreeing, X25519};
use super::{PrivateKey, PublicKey};
use crate::Refused;
use crate::age::Error;

/// The field's prime, `2^255 - 19`, in hexadecimal.
const PRIME: &str = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed";

impl PublicKey {
    /// The X25519 point of this Ed25519 key: the map of RFC 7748 (section
    /// 4.1) over its `y`, the encoding's sign bit of `x` left off.
    ///
    /// # Errors
    ///
    /// [`Error::NotEd25519`] for a key of another kind; [`Error::NoPoint`]
    /// for bytes that are no point -- `y` the field's prime or above, or 1,
    /// the neutral point, which has no counterpart; [`Error::Refused`] where
    /// OpenSSL refuses.
    pub(crate) fn montgomery(&self) -> Result<[u8; X25519], Error> {
        if self.key.id() != Id::ED25519 {
            return Err(Error::NotEd25519);
        }
        let mapped = (|| {
            let mut big_endian = self.key.raw_public_key()?;
            big_endian[X25519 - 1] &= 0x7f;
            big_endian.reverse();
            let mut context = BigNumContext::new()?;
            let prime = BigNum::from_hex_str(PRIME)?;
            let y = BigNum::from_slice(&big_endian)?;
            if y.ucmp(&prime) != Ordering::Less {
                return Ok(None);
            }
            let one = BigNum::from_u32(1)?;
            let mut numerator = BigNum::new()?;
            numerator.mod_add(&one, &y, &prime, &mut context)?;
            let mut denominator = BigNum::new()?;
            denominator.mod_sub(&one, &y, &prime, &mut context)?;
            if denominator.num_bits() == 0 {
                return Ok(None);
            }
            let mut inverse = BigNum::new()?;
            inverse.mod_inverse(&denominator, &prime, &mut context)?;
            let mut u = BigNum::new()?;
            u.mod_mul(&numerator, &inverse, &prime, &mut context)?;
            let mut little_endian = u.to_vec_padded(32)?;
            little_endian.reverse();
            Ok::<_, ErrorStack>(Some(little_endian))
        })();
        mapped
            .map_err(Refused::from)?
            .and_then(|bytes| <[u8; X25519]>::try_from(bytes).ok())
            .ok_or(Error::NoPoint)
    }
}

impl PrivateKey {
    /// The X25519 key of this Ed25519 key: the first half of SHA-512 over
    /// its seed as the scalar, which is the scalar Ed25519 signs with, and
    /// so the secret of the point [`PublicKey::montgomery`] maps the public
    /// half to.
    ///
    /// # Errors
    ///
    /// [`Error::NotEd25519`] for a key of another kind; [`Error::Refused`]
    /// where OpenSSL refuses.
    pub(crate) fn montgomery(&self) -> Result<Agreeing, Error> {
        if self.key.id() != Id::ED25519 {
            return Err(Error::NotEd25519);
        }
        let seed = self.key.raw_private_key().map_err(Refused::from)?;
        let digest = SecretBox::new(Box::new(atomos_openssl::sha::sha512(seed.expose_secret())));
        Ok(Agreeing::from_scalar(&digest.expose_secret()[..X25519])?)
    }
}

#[cfg(test)]
mod tests {
    use atomos_openssl::ec::EcGroup;
    use atomos_openssl::nid::Nid;
    use atomos_openssl::pkey::{Id, PKey};

    use super::{PrivateKey, PublicKey};
    use crate::age::Error;
    use crate::key::agreement::Agreeing;

    /// An Ed25519 public key of these 32 bytes, unchecked, as OpenSSL takes
    /// them.
    fn public(raw: &[u8]) -> PublicKey {
        PublicKey {
            key: PKey::public_key_from_raw_bytes(raw, Id::ED25519).expect("a key"),
        }
    }

    fn private(seed: &str) -> PrivateKey {
        PrivateKey {
            key: PKey::private_key_from_raw_bytes(
                &atomos_hexadecimal::decode::<Vec<u8>>(seed).expect("hex"),
                Id::ED25519,
            )
            .expect("a key"),
        }
    }

    #[test]
    fn the_base_point_maps_to_u_9() {
        // RFC 7748, section 4.1: Ed25519's base point, y = 4/5, is
        // Curve25519's u = 9.
        let base = atomos_hexadecimal::decode::<Vec<u8>>(
            "5866666666666666666666666666666666666666666666666666666666666666",
        )
        .expect("hex");
        let mut nine = [0u8; 32];
        nine[0] = 9;
        assert_eq!(public(&base).montgomery().expect("mapped"), nine);
    }

    #[test]
    fn rfc_8032_s_keys_map_to_the_x25519_points_of_their_scalars() {
        // RFC 8032, section 7.1, tests 1 and 2: the seed and its public
        // key; the points an independent implementation (Python's
        // `cryptography`, and the map in integers) gave.
        for (seed, ed25519, x25519) in [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "25c704c594b88afc00a76b69d1ed2b984d7e22550f3ed0802d04fbcd07d38d47",
            ),
        ] {
            let key = private(seed);
            let half = PublicKey {
                key: PKey::public_key_from_raw_bytes(
                    &key.key.raw_public_key().expect("raw"),
                    Id::ED25519,
                )
                .expect("a key"),
            };
            assert_eq!(
                atomos_hexadecimal::encode(half.key.raw_public_key().expect("raw")),
                ed25519
            );
            assert_eq!(
                atomos_hexadecimal::encode(half.montgomery().expect("mapped")),
                x25519
            );
            let own = key.montgomery().expect("its X25519 key");
            assert_eq!(
                atomos_hexadecimal::encode(own.public().expect("public")),
                x25519
            );
        }
    }

    #[test]
    fn a_new_key_s_two_halves_agree_with_a_third_party_alike() {
        // OpenSSL itself the oracle: a secret agreed with the mapped point
        // is the one the private half's X25519 key agrees.
        for _ in 0..16 {
            let key = PrivateKey {
                key: PKey::generate_ed25519().expect("a key"),
            };
            let half = public(&key.key.raw_public_key().expect("raw"));
            let mapped = half.montgomery().expect("mapped");
            let own = key.montgomery().expect("its own");
            assert_eq!(own.public().expect("public").as_slice(), mapped.as_slice());
            let other = Agreeing::ephemeral().expect("another");
            assert_eq!(
                other.agreed(&mapped).expect("one").expose_secret(),
                own.agreed(&other.public().expect("public"))
                    .expect("two")
                    .expose_secret()
            );
        }
    }

    #[test]
    fn bytes_that_are_no_point_map_to_nothing() {
        // y = 1, the neutral point, has no counterpart; y = p does not
        // exist, nor does anything above it.
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(matches!(public(&one).montgomery(), Err(Error::NoPoint)));
        let mut prime = [0xffu8; 32];
        prime[0] = 0xed;
        prime[31] = 0x7f;
        assert!(matches!(public(&prime).montgomery(), Err(Error::NoPoint)));
        assert!(matches!(
            public(&[0xff; 32]).montgomery(),
            Err(Error::NoPoint)
        ));
    }

    #[test]
    fn a_key_of_another_kind_has_no_x25519_counterpart() {
        let x25519 = PKey::generate_x25519().expect("a key");
        let p384 = EcGroup::from_curve_name(Nid::SECP384R1)
            .and_then(|group| PKey::generate_ec(&group))
            .expect("a P-384 key");
        assert!(matches!(
            PrivateKey {
                key: x25519.clone()
            }
            .montgomery(),
            Err(Error::NotEd25519)
        ));
        assert!(matches!(
            PrivateKey { key: p384 }.montgomery(),
            Err(Error::NotEd25519)
        ));
        let public =
            PKey::public_key_from_raw_bytes(&x25519.raw_public_key().expect("raw"), Id::X25519)
                .expect("a key");
        assert!(matches!(
            PublicKey { key: public }.montgomery(),
            Err(Error::NotEd25519)
        ));
    }
}
