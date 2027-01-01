// SPDX-License-Identifier: Apache-2.0

//! A key from another key: HKDF-SHA-256 (RFC 5869), the policy's
//! ([`crate::policy::KEY_DERIVATION`]), extract and expand, with no salt
//! and a label of its own for every use -- `atomos pool <name>`, `atomos
//! device vault` -- so that no two uses of one key ever give the same
//! bytes (the standard's section 3.1); with a salt drawn for each use where
//! one key gives a key for each of many uses ([`crate::one_seal`]). A
//! P-384 private scalar comes from a seed here too, by one of two
//! functions, each with its scope (roadmap M4.31, the coordinator's ruling
//! of 2026-12-25):
//!
//! - `p384_scalar` for every P-384 key whose derivation atomos chooses --
//!   HKDF-SHA-384's bytes under the key's label, reduced as FIPS 186-5
//!   A.2.1 asks, on OpenSSL's constant-time path ([`crate::signature`]'s
//!   composite key takes its ECDSA half from it, a CA key from a seed
//!   will);
//! - `p384_sampled_scalar` only where a specification fixes rejection
//!   sampling -- the HPKE suite MLKEM1024-P384's ([`crate::hpke`]), whose
//!   keys are the specification's byte for byte. Its scalar is a
//!   `SampledScalar`, the one type the suite's key is made of, so that the
//!   reduction's plain number cannot be taken for it.
//!
//! Moved here from the vault and the engine (decision 0074), byte for byte:
//! a key derives what it derived.

atomos_error::error! {
    /// The derivation refused: OpenSSL's HKDF refuses no output of the lengths
    /// atomos asks for, and says why where it does.
    #[error("HKDF refused: {why}")]
    #[derive(Debug)]
    pub struct Underived {
        /// What OpenSSL said.
        pub why: crate::Refused,
    }
}

impl From<Underived> for crate::Refused {
    /// What OpenSSL said, for a caller whose refusals are the crate's.
    fn from(underived: Underived) -> Self {
        underived.why
    }
}

/// `into` filled with the key `from` gives under `label`: the same bytes
/// for the same key and label, every time, and bytes nobody without `from`
/// can foresee for any other.
///
/// # Errors
///
/// [`Underived`], where OpenSSL refused.
pub fn subkey(from: &[u8], label: &[u8], into: &mut [u8]) -> Result<(), Underived> {
    hkdf(
        crate::policy::KEY_DERIVATION.digest,
        from,
        None,
        label,
        into,
    )
    .map_err(|why| Underived { why: why.into() })
}

/// [`subkey`] over `digest`, the one HKDF of the crate: the policy's
/// SHA-256 for every key, and SHA-384 for the bytes a P-384 scalar is
/// reduced from, so that they carry the curve's 192 bits of strength and
/// more (the standard's section 3.3, [`crate::signature`]). RFC 5869's
/// both steps: extracted under `salt`, where there is one -- a key derived
/// once for each of many uses of one key, each use's salt drawn for it
/// alone, so that no two uses give the same bytes whatever their labels
/// share ([`crate::one_seal`]) -- and under none otherwise, which is a
/// hash's length of zeros, as the key was derived from the first; then
/// expanded under `label`.
pub(crate) fn hkdf(
    digest: crate::policy::Digest,
    from: &[u8],
    salt: Option<&[u8]>,
    label: &[u8],
    into: &mut [u8],
) -> Result<(), atomos_openssl::error::ErrorStack> {
    atomos_openssl::kdf::hkdf(digest.md(), from, salt, Some(label), into)
}

/// How many bytes a P-384 scalar is reduced from: its 48 and 64 bits more
/// (FIPS 186-5 A.2.1), so that the reduction's bias is below 2^-64.
const SCALAR_WIDE: usize = 48 + 8;

/// The P-384 private scalar `seed` gives under `label` (roadmap M4.31, the
/// standard's section 3.3): 56 bytes of HKDF-SHA-384, reduced as FIPS 186-5
/// A.2.1 asks into 1 to n - 1, n P-384's order -- the same scalar for the
/// same seed and label, every time. Every P-384 key whose derivation
/// atomos chooses is made by this function, and no other reduction is
/// written; a key whose specification fixes rejection sampling -- the HPKE
/// suite's -- is never made by it, but by [`p384_sampled_scalar`] (roadmap
/// M4.31, the coordinator's ruling of 2026-12-25).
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
        None,
        label,
        wide.expose_secret_mut(),
    )?;
    reduced(wide.expose_secret())
}

/// P-384's order n, of the group OpenSSL knows by the curve's name: the
/// one curve [`p384_scalar`] reduces by. The same order in its 48 bytes is
/// [`P384_ORDER`], which the branch-free range check reads; a test holds
/// the two to each other.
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

/// How many bytes a P-384 scalar is written in: its order's 384 bits.
pub(crate) const P384_SCALAR: usize = 48;

/// P-384's order n, big-endian, as draft-irtf-cfrg-concrete-hybrid-kems-04
/// section 3.1.1 reproduces it from SP 800-186 section 3.2.1.4 -- the bound
/// [`p384_sampled_scalar`] samples below, held by a test to the order
/// OpenSSL's group has.
const P384_ORDER: [u8; P384_SCALAR] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// The P-384 scalar draft-irtf-cfrg-concrete-hybrid-kems-04 section 3.1.1's
/// `RandomScalar` samples from `seed` -- its 48 bytes read as a big-endian
/// number, taken where it is in 1 to n - 1, n P-384's order, and refused
/// where it is not, as are bytes of another length: P-384's `Nseed` is its
/// `Nscalar`, so the sampling has one try, which fails for fewer than one
/// seed in 2^192 (the draft's section 3.1.1). Only where a specification
/// fixes rejection sampling is a key made by this function -- the HPKE
/// suite MLKEM1024-P384's ([`crate::hpke`]) -- and never a key whose
/// derivation atomos chooses: that is [`p384_scalar`]'s (roadmap M4.31,
/// the coordinator's ruling of 2026-12-25). Its scalar comes as a
/// [`SampledScalar`], the one type the suite's key is made of.
///
/// Whether the number is in range is computed over all 48 bytes without a
/// branch on any of them (`in_scalar_range`); only the answer is branched
/// on, which the draft's own algorithm makes public, as a refusal. The
/// scalar is a number on OpenSSL's secure heap, flagged `BN_FLG_CONSTTIME`
/// -- `BN_bin2bn` skips the seed's leading zero bytes, which says of one
/// scalar in 256 that it is that much shorter, as `p384_scalar`'s does.
///
/// # Errors
///
/// [`crate::Refused`] by the policy where the seed is not 48 bytes or its
/// number is nought or n or above, and where OpenSSL refuses.
pub(crate) fn p384_sampled_scalar(seed: &[u8]) -> Result<SampledScalar, crate::Refused> {
    if !in_scalar_range(seed, &P384_ORDER) {
        return Err(crate::Refused::policy(
            "the seed's P-384 scalar is not in 1 to the order less one: the hybrid KEM's \
             rejection sampling failed (draft-irtf-cfrg-concrete-hybrid-kems-04, section 3.1.1)",
        ));
    }
    let mut scalar = atomos_openssl::bn::BigNum::new_secure()?;
    scalar.set_const_time();
    scalar.copy_from_slice(seed)?;
    Ok(SampledScalar(scalar))
}

/// A P-384 scalar sampled by rejection from a seed, as a specification
/// fixes it: made only by [`p384_sampled_scalar`], and the one kind of
/// scalar the HPKE suite's key takes ([`crate::hpke`]), so that
/// [`p384_scalar`]'s reduction -- a plain number -- cannot be handed to it.
pub(crate) struct SampledScalar(atomos_openssl::bn::BigNum);

impl SampledScalar {
    /// The scalar, a number on OpenSSL's secure heap flagged
    /// `BN_FLG_CONSTTIME`.
    pub(crate) fn number(&self) -> &atomos_openssl::bn::BigNumRef {
        &self.0
    }
}

/// The name alone: the scalar is a private key's.
impl std::fmt::Debug for SampledScalar {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SampledScalar(..)")
    }
}

/// Whether the big-endian `candidate` is in 1 to `order` - 1, `order` of
/// the same length, by a subtraction with borrow over every byte and an OR
/// of them all: no step branches on a byte's value, so the time it takes
/// says nothing of the candidate.
fn in_scalar_range(candidate: &[u8], order: &[u8]) -> bool {
    let mut borrow = 0u16;
    let mut any = 0u8;
    for (byte, limit) in candidate.iter().zip(order).rev() {
        // The difference's ninth bit is the borrow: set where the byte and
        // the borrow in are more than the limit's byte.
        let difference = u16::from(*byte)
            .wrapping_sub(u16::from(*limit))
            .wrapping_sub(borrow);
        borrow = (difference >> 8) & 1;
        any |= *byte;
    }
    // A borrow out of the top: below the order. Any byte set: above
    // nought.
    let nonzero = (u16::from(any) + 0xff) >> 8;
    candidate.len() == order.len() && borrow & nonzero == 1
}

#[cfg(test)]
mod tests {
    use atomos_openssl::bn::{BigNum, BigNumContext};
    use proptest::prelude::*;

    use super::{
        P384_ORDER, P384_SCALAR, SCALAR_WIDE, hkdf, in_scalar_range, p384_order,
        p384_sampled_scalar, p384_scalar, reduced, subkey,
    };
    use crate::policy::Digest;

    #[test]
    fn rfc_5869_s_case_without_salt_or_label_comes_out() {
        // Appendix A.3: SHA-256, 22 bytes of 0x0b, no salt, no info.
        let mut okm = [0u8; 42];
        subkey(&[0x0b; 22], b"", &mut okm).expect("derived");
        assert_eq!(
            atomos_hexadecimal::encode(okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
             9d201395faa4b61a96c8"
        );
    }

    #[test]
    fn rfc_5869_s_case_with_its_salt_comes_out() {
        // Appendix A.1: SHA-256, 22 bytes of 0x0b, the salt 0x00 to 0x0c,
        // the info 0xf0 to 0xf9.
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let mut okm = [0u8; 42];
        hkdf(
            Digest::Sha256,
            &[0x0b; 22],
            Some(salt.as_slice()),
            &info,
            &mut okm,
        )
        .expect("derived");
        assert_eq!(
            atomos_hexadecimal::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865"
        );
    }

    #[test]
    fn a_label_is_the_key_openssl_s_own_command_derives_and_another_label_another() {
        // `openssl kdf -keylen 16 -kdfopt digest:SHA256 -kdfopt
        // hexkey:<32 bytes of 0x02> -kdfopt hexinfo:6777303100706f6f6c -kdfopt
        // mode:EXTRACT_AND_EXPAND HKDF`: the library's command line.
        let mut guid = [0u8; 16];
        subkey(&[2; 32], b"gw01\0pool", &mut guid).expect("derived");
        assert_eq!(
            atomos_hexadecimal::encode(guid),
            "6bd13667434279012dd367839d0c33a7"
        );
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
            None,
            b"atomos composite ecdsa-p384 v1",
            &mut wide,
        )
        .expect("derived");
        assert_eq!(
            atomos_hexadecimal::encode(wide),
            "95bf0b44a8414dbcc429b7f6e5ffdf806d4ed330e58fa4ee13d97b526cafac6b\
             5da67d1239884c5658e331aa4a120aff393f90ea84507078"
        );
        let mut narrow = [0u8; 56];
        subkey(&[2; 32], b"atomos composite ecdsa-p384 v1", &mut narrow).expect("derived");
        assert_ne!(wide, narrow);
        // RFC 5869: at most 255 of SHA-384's blocks.
        assert!(
            hkdf(
                Digest::Sha384,
                &[2; 32],
                None,
                b"label",
                &mut vec![0; 255 * 48]
            )
            .is_ok()
        );
        assert!(
            hkdf(
                Digest::Sha384,
                &[2; 32],
                None,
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
        let underived = subkey(&[2; 32], b"label", &mut far).expect_err("refused");
        let said = underived.to_string();
        assert!(said.starts_with("HKDF refused: "), "{said}");
        // As the crate's refusal, OpenSSL's words alone.
        let refused = crate::Refused::from(underived).to_string();
        assert_eq!(said, format!("HKDF refused: {refused}"));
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

    #[test]
    fn the_sampled_scalar_s_bound_is_the_order_of_openssl_s_group() {
        // Technique: known answer; oracle: the order OpenSSL's P-384 group
        // has, which the reduction above takes too.
        let (order, _) = p384();
        assert_eq!(order.to_vec(), P384_ORDER);
    }

    #[test]
    fn a_seed_s_sampled_scalar_is_its_number_inside_the_range_and_refused_at_its_boundaries() {
        // Technique: boundary value; oracle: draft-irtf-cfrg-concrete-
        // hybrid-kems-04 section 3.1.1's RandomScalar -- nought and n and
        // above rejected, 1 and n - 1 taken as they are; bytes of another
        // length than Nscalar's 48 rejected.
        let order = P384_ORDER;
        let mut less_one = order;
        less_one[47] -= 1;
        let mut one = [0u8; P384_SCALAR];
        one[47] = 1;
        for taken in [one, less_one] {
            let scalar = p384_sampled_scalar(&taken).expect("in range");
            assert!(scalar.number().is_const_time());
            assert_eq!(scalar.number().to_vec_padded(48).expect("48 bytes"), taken);
            // A private key's scalar: its name printed, none of its digits.
            assert_eq!(format!("{scalar:?}"), "SampledScalar(..)");
        }
        let mut above = order;
        above[47] += 1;
        let longer = [&less_one[..], &[0]].concat();
        for refused in [
            &[0u8; P384_SCALAR][..],
            &order[..],
            &above[..],
            &[0xff; P384_SCALAR][..],
            &less_one[1..],
            &longer[..],
        ] {
            let refusal = p384_sampled_scalar(refused).expect_err("refused");
            let said = atomos_error::said(&refusal);
            assert!(said.contains("rejection sampling failed"), "{said}");
        }
    }

    #[test]
    fn the_range_is_judged_over_the_whole_number_and_only_of_its_order_s_length() {
        // Technique: partition by the byte that decides; oracle: big-endian
        // order, the first differing byte from the top deciding.
        let order = P384_ORDER;
        // The first byte that differs from the order's, its 25th, below
        // it, and every byte after it above.
        let mut low_top = [0xff; P384_SCALAR];
        low_top[24] = 0xc6;
        assert!(in_scalar_range(&low_top, &order));
        // A byte above the order's, after the same bytes to there.
        let mut high_late = order;
        high_late[30] += 1;
        high_late[47] = 0;
        assert!(!in_scalar_range(&high_late, &order));
        // A candidate of another length than the order's.
        assert!(!in_scalar_range(&order[1..], &order));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// The range judged byte by byte is OpenSSL's comparison of the
        /// numbers: in range exactly where 0 < k < n -- over numbers that
        /// agree with the order down to a byte drawn at random, so that
        /// both sides of it are met as often as each other.
        #[test]
        fn the_range_check_is_the_numbers_comparison(
            at in 0..P384_SCALAR,
            byte in any::<u8>(),
            rest in proptest::collection::vec(any::<u8>(), P384_SCALAR),
        ) {
            let mut candidate = P384_ORDER;
            candidate[at] = byte;
            candidate[at + 1..].copy_from_slice(&rest[at + 1..]);
            let (order, _) = p384();
            let number = BigNum::from_slice(&candidate).expect("a number");
            let expected = number.num_bits() > 0
                && number.ucmp(&order) == std::cmp::Ordering::Less;
            prop_assert_eq!(in_scalar_range(&candidate, &P384_ORDER), expected);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Any number k (n - 1) + j, j below n - 1 and k of 64 bits, reduces
        /// to j + 1: the specification, by multiplication and addition
        /// alone, held to OpenSSL's constant-time division.
        #[test]
        fn a_multiple_of_the_order_less_one_and_a_rest_reduce_to_the_rest_and_one(
            k in any::<u64>(),
            j in proptest::collection::vec(any::<u8>(), 47),
        ) {
            let (order, less_one) = p384();
            let mut context = BigNumContext::new().expect("a context");
            let k = BigNum::from_slice(&k.to_be_bytes()).expect("a number");
            let j = BigNum::from_slice(&j).expect("a number");
            let mut multiple = BigNum::new().expect("a number");
            multiple.checked_mul(&k, &less_one, &mut context).expect("multiplied");
            let mut wide = BigNum::new().expect("a number");
            wide.checked_add(&multiple, &j).expect("added");
            prop_assert!(wide.num_bits() <= 448);
            let scalar = reduced(&wide.to_vec_padded(56).expect("56 bytes"))
                .expect("reduced");
            let mut expected = BigNum::new().expect("a number");
            expected.checked_add(&j, &BigNum::from_u32(1).expect("one")).expect("added");
            prop_assert_eq!(scalar.to_vec(), expected.to_vec());
            prop_assert_eq!(scalar.ucmp(&order), std::cmp::Ordering::Less);
        }
    }
}
