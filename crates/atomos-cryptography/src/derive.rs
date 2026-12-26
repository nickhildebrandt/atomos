// SPDX-License-Identifier: Apache-2.0

//! A key from another key: HKDF-SHA-256 (RFC 5869), the policy's
//! ([`crate::policy::KEY_DERIVATION`]), extract and expand,
//! with no salt and a label of its own for every use -- `atomos pool
//! <name>`, `atomos runtime vault` -- so that no two uses of one key ever
//! give the same bytes (the standard's section 3.1). A P-384 private
//! scalar comes from a seed here too, by the one function every P-384 key
//! made from a seed is made by (roadmap M4.31): HKDF-SHA-384's bytes under
//! the key's label, reduced as FIPS 186-5 A.2.1 asks, on OpenSSL's
//! constant-time path (`p384_scalar`; [`crate::signature`]'s composite key
//! takes its ECDSA half from it).
//!
//! Moved here from the vault and the engine (decision 0074), byte for byte:
//! a key derives what it derived.

/// The derivation refused: OpenSSL's HKDF refuses no output of the lengths
/// atomos asks for, and says why where it does.
#[derive(Debug, thiserror::Error)]
#[error("HKDF refused: {why}")]
pub struct Underived {
    /// What OpenSSL said.
    pub why: crate::Refused,
}

/// `into` filled with the key `from` gives under `label`: the same bytes
/// for the same key and label, every time, and bytes nobody without `from`
/// can foresee for any other.
///
/// # Errors
///
/// [`Underived`], where OpenSSL refused.
pub fn subkey(from: &[u8], label: &[u8], into: &mut [u8]) -> Result<(), Underived> {
    hkdf(crate::policy::KEY_DERIVATION.digest, from, label, into)
        .map_err(|why| Underived { why: why.into() })
}

/// [`subkey`] over `digest`: the policy's SHA-256 for every key, and
/// SHA-384 for the bytes a P-384 scalar is reduced from, so that they carry
/// the curve's 192 bits of strength and more (the standard's section 3.3,
/// [`crate::signature`]).
pub(crate) fn hkdf(
    digest: crate::policy::Digest,
    from: &[u8],
    label: &[u8],
    into: &mut [u8],
) -> Result<(), atomos_openssl::error::ErrorStack> {
    // RFC 5869's both steps, with no salt -- which is a hash's length of
    // zeros, as the key was derived from the first.
    atomos_openssl::kdf::hkdf(digest.md(), from, None, Some(label), into)
}

/// How many bytes a P-384 scalar is reduced from: its 48 and 64 bits more
/// (FIPS 186-5 A.2.1), so that the reduction's bias is below 2^-64.
const SCALAR_WIDE: usize = 48 + 8;

/// The P-384 private scalar `seed` gives under `label` (roadmap M4.31, the
/// standard's section 3.3): 56 bytes of HKDF-SHA-384, reduced as FIPS 186-5
/// A.2.1 asks into 1 to n - 1, n P-384's order -- the same scalar for the
/// same seed and label, every time. Every P-384 key atomos makes from a
/// seed is made by this function, and no other reduction is written.
///
/// The 56 bytes, the number they make, the scalar and the division's own
/// numbers live on OpenSSL's secure heap -- the division's in a context of
/// this function's own -- and are wiped when they go; the numbers are
/// flagged `BN_FLG_CONSTTIME`, and OpenSSL's division (`bn_div_fixed_top`,
/// under `BN_nnmod`) does not branch on its operands' values, given their
/// lengths. What the arithmetic's time can tell is lengths and carries:
/// `BN_bin2bn` skips the 56 bytes' leading zero bytes (one in 256 begins
/// with one), the remainder's length in limbs is trimmed (one in 2^64 is a
/// limb shorter), and adding the one stops at the first limb that does not
/// carry (one in 2^64 carries). None of them says anything of the scalar
/// but that it is, in one case in 2^64 or fewer, of that form; 64 bits
/// beyond the order separate the 56 bytes from it.
///
/// The curve is P-384's alone, made here, so that no caller reduces under
/// this name by another curve's order.
pub(crate) fn p384_scalar(
    seed: &[u8],
    label: &[u8],
) -> Result<atomos_openssl::bn::BigNum, atomos_openssl::error::ErrorStack> {
    let mut wide = atomos_secret::SecretBox::new(Box::new([0u8; SCALAR_WIDE]));
    hkdf(
        crate::policy::KEY_DERIVATION.scalar,
        seed,
        label,
        wide.expose_secret_mut(),
    )?;
    reduced(wide.expose_secret())
}

/// P-384's order n, of the group OpenSSL knows by the curve's name: the
/// one curve [`p384_scalar`] reduces by.
fn p384_order(
    context: &mut atomos_openssl::bn::BigNumContextRef,
) -> Result<atomos_openssl::bn::BigNum, atomos_openssl::error::ErrorStack> {
    let group = atomos_openssl::ec::EcGroup::from_curve_name(atomos_openssl::nid::Nid::SECP384R1)?;
    let mut order = atomos_openssl::bn::BigNum::new()?;
    group.order(&mut order, context)?;
    Ok(order)
}

/// FIPS 186-5 A.2.1's scalar of `wide`, of P-384's order n: `wide` mod
/// (n - 1) + 1, from 1 to n - 1, reduced in a context on the secure heap.
fn reduced(wide: &[u8]) -> Result<atomos_openssl::bn::BigNum, atomos_openssl::error::ErrorStack> {
    use atomos_openssl::bn::{BigNum, BigNumContext};
    let mut context = BigNumContext::new_secure()?;
    let mut whole = BigNum::new_secure()?;
    whole.set_const_time();
    whole.copy_from_slice(wide)?;
    let order = p384_order(&mut context)?;
    let mut less_one = BigNum::new()?;
    let one = BigNum::from_u32(1)?;
    less_one.checked_sub(&order, &one)?;
    let mut scalar = BigNum::new_secure()?;
    scalar.set_const_time();
    scalar.nnmod(&whole, &less_one, &mut context)?;
    scalar.add_word(1)?;
    Ok(scalar)
}

#[cfg(test)]
mod tests {
    use atomos_openssl::bn::{BigNum, BigNumContext};
    use proptest::prelude::*;

    use super::{SCALAR_WIDE, hkdf, p384_order, p384_scalar, reduced, subkey};
    use crate::policy::Digest;

    #[test]
    fn rfc_5869_s_case_without_salt_or_label_comes_out() {
        // Appendix A.3: SHA-256, 22 bytes of 0x0b, no salt, no info.
        let mut okm = [0u8; 42];
        subkey(&[0x0b; 22], b"", &mut okm).expect("derived");
        assert_eq!(
            hex::encode(okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
             9d201395faa4b61a96c8"
        );
    }

    #[test]
    fn a_label_is_the_key_openssl_s_own_command_derives_and_another_label_another() {
        // `openssl kdf -keylen 16 -kdfopt digest:SHA256 -kdfopt
        // hexkey:<32 bytes of 0x02> -kdfopt hexinfo:6777303100706f6f6c -kdfopt
        // mode:EXTRACT_AND_EXPAND HKDF`: the library's command line.
        let mut guid = [0u8; 16];
        subkey(&[2; 32], b"gw01\0pool", &mut guid).expect("derived");
        assert_eq!(hex::encode(guid), "6bd13667434279012dd367839d0c33a7");
        let mut other = [0u8; 16];
        subkey(&[2; 32], b"gw01\0pooL", &mut other).expect("derived");
        assert_ne!(guid, other);
    }

    #[test]
    fn sha_384_s_key_is_the_one_openssl_s_own_command_derives_and_not_sha_256_s() {
        // `openssl kdf -keylen 56 -kdfopt digest:SHA384 -kdfopt hexkey:<32
        // bytes of 0x02> -kdfopt info:"atomos composite ecdsa-p384 v1"
        // -kdfopt mode:EXTRACT_AND_EXPAND HKDF`: the library's command line.
        let mut wide = [0u8; 56];
        hkdf(
            Digest::Sha384,
            &[2; 32],
            b"atomos composite ecdsa-p384 v1",
            &mut wide,
        )
        .expect("derived");
        assert_eq!(
            hex::encode(wide),
            "95bf0b44a8414dbcc429b7f6e5ffdf806d4ed330e58fa4ee13d97b526cafac6b\
             5da67d1239884c5658e331aa4a120aff393f90ea84507078"
        );
        let mut narrow = [0u8; 56];
        subkey(&[2; 32], b"atomos composite ecdsa-p384 v1", &mut narrow).expect("derived");
        assert_ne!(wide, narrow);
        // RFC 5869: at most 255 of SHA-384's blocks.
        assert!(hkdf(Digest::Sha384, &[2; 32], b"label", &mut vec![0; 255 * 48]).is_ok());
        assert!(
            hkdf(
                Digest::Sha384,
                &[2; 32],
                b"label",
                &mut vec![0; 255 * 48 + 1]
            )
            .is_err()
        );
    }

    #[test]
    fn a_length_hkdf_cannot_give_is_refused_with_what_openssl_said() {
        // RFC 5869: at most 255 times the hash's length.
        let mut far = vec![0u8; 255 * 32 + 1];
        let said = subkey(&[2; 32], b"label", &mut far)
            .expect_err("refused")
            .to_string();
        assert!(said.starts_with("HKDF refused: "), "{said}");
    }

    /// The order n the reduction takes, and n - 1.
    fn p384() -> (BigNum, BigNum) {
        let mut context = BigNumContext::new().expect("a context");
        let order = p384_order(&mut context).expect("the order");
        let mut less_one = BigNum::new().expect("a number");
        less_one
            .checked_sub(&order, &BigNum::from_u32(1).expect("one"))
            .expect("n - 1");
        (order, less_one)
    }

    /// A number of hexadecimal digits.
    fn number(hex: &str) -> BigNum {
        BigNum::from_hex_str(hex).expect("a number")
    }

    #[test]
    fn the_order_is_fips_186_5_s_and_the_wide_bytes_64_bits_beyond_it() {
        // P-384's n (SP 800-186, 3.2.1.4), written out: the oracle the
        // reduction's own order is held to.
        let (order, _) = p384();
        assert_eq!(
            order.to_vec(),
            number(
                "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
                 581a0db248b0a77aecec196accc52973"
            )
            .to_vec()
        );
        assert_eq!(order.num_bits(), 384);
        assert_eq!(SCALAR_WIDE * 8, 384 + 64);
    }

    #[test]
    fn the_scalar_is_reduced_into_one_to_the_order_less_one_at_its_boundaries() {
        let (order, less_one) = p384();
        let reduce = |number: &BigNum| {
            let scalar = reduced(&number.to_vec_padded(56).expect("56 bytes")).expect("reduced");
            assert!(scalar.is_const_time());
            scalar.to_vec()
        };
        let one = BigNum::from_u32(1).expect("one");
        let mut less_two = BigNum::new().expect("a number");
        less_two.checked_sub(&less_one, &one).expect("n - 2");
        // Nought and n - 1 are 1; n - 2 is n - 1, the greatest; n and 1 are
        // 2.
        assert_eq!(reduce(&BigNum::new().expect("nought")), one.to_vec());
        assert_eq!(reduce(&less_one), one.to_vec());
        assert_eq!(reduce(&less_two), less_one.to_vec());
        assert_eq!(reduce(&order), [2]);
        assert_eq!(reduce(&one), [2]);
        // The widest, 2^448 - 1: (2^448 - 1) mod (n - 1) + 1 as Python's
        // integers compute it.
        assert_eq!(
            reduce(&BigNum::from_slice(&[0xff; 56]).expect("a number")),
            number("389cb27e0bc8d220a7e5f24db74f58851313e695333ad68e0000000000000000").to_vec()
        );
    }

    #[test]
    fn a_seed_s_scalar_is_its_hkdf_sha_384_bytes_reduced_and_another_label_another() {
        // HKDF-SHA-384's bytes of the seed of twos under the composite's
        // label, as `openssl kdf` gives them (the test above), reduced as
        // Python's integers reduce them.
        let scalar = p384_scalar(&[2; 32], b"atomos composite ecdsa-p384 v1").expect("a scalar");
        assert!(scalar.is_const_time());
        assert_eq!(
            scalar.to_vec(),
            number(
                "c429b7f6e5ffdf806d4ed330e58fa4ee34f6ee9ce01673a6a69b958b8eda9d74\
                 eeef2c55609a1b718a837d5a801cb6c1"
            )
            .to_vec()
        );
        let other = p384_scalar(&[2; 32], b"atomos composite ecdsa-p384 v2").expect("a scalar");
        assert_ne!(scalar.to_vec(), other.to_vec());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Any number k (n - 1) + j, j below n - 1 and k of 64 bits, reduces
        /// to j + 1: the specification, by multiplication and addition
        /// alone, held to OpenSSL's constant-time division. Both are taken
        /// modulo 2^448, which no such number reaches -- k (n - 1) is below
        /// 2^448 - 2^384 and j below 2^376 -- so the modulus never cuts one.
        #[test]
        fn a_multiple_of_the_order_less_one_and_a_rest_reduce_to_the_rest_and_one(
            k in any::<u64>(),
            j in proptest::collection::vec(any::<u8>(), 47),
        ) {
            let (order, less_one) = p384();
            let mut context = BigNumContext::new().expect("a context");
            let mut above = [0u8; SCALAR_WIDE + 1];
            above[0] = 1;
            let above = BigNum::from_slice(&above).expect("2^448");
            let k = BigNum::from_slice(&k.to_be_bytes()).expect("a number");
            let mut expected = BigNum::from_slice(&j).expect("a number");
            let j = BigNum::from_slice(&j).expect("a number");
            let mut multiple = BigNum::new().expect("a number");
            multiple.mod_mul(&k, &less_one, &above, &mut context).expect("multiplied");
            let mut wide = BigNum::new().expect("a number");
            wide.mod_add(&multiple, &j, &above, &mut context).expect("added");
            let scalar = reduced(&wide.to_vec_padded(56).expect("56 bytes"))
                .expect("reduced");
            expected.add_word(1).expect("added");
            prop_assert_eq!(scalar.to_vec(), expected.to_vec());
            prop_assert_eq!(scalar.ucmp(&order), std::cmp::Ordering::Less);
        }
    }
}
