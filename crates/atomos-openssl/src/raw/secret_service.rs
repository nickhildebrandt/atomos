// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The two primitives of the Secret Service API's transfer algorithm,
//! `dh-ietf1024-sha256-aes128-cbc-pkcs7` (decision 0242; the policy's
//! standing exception EX-5, a protocol whose peer dictates), bound to that
//! one protocol by this module's name and offered nowhere else in the
//! binding (decision 0261):
//!
//! - Diffie-Hellman in RFC 2409's second Oakley group, the 1024-bit MODP
//!   group, and its generator 2: the group is OpenSSL's own copy of the
//!   RFC's prime (`BN_get_rfc2409_prime_1024`), so no group of a caller's
//!   own is read;
//! - AES-128-CBC with PKCS 7 padding: the cipher is fixed, so no other
//!   unauthenticated mode is run.
//!
//! The key between them, HKDF-SHA-256 over the shared secret, is
//! `atomos-cryptography`'s, as is the transfer itself.
//!
//! ```compile_fail,E0599
//! use atomos_openssl::secret_service::Exchange;
//!
//! // A group of the caller's own is no constructor of the exchange.
//! let custom = Exchange::from_group(b"p", b"g");
//! ```

use core::ffi::c_int;
use std::cmp::Ordering;
use std::ffi::CStr;
use std::fmt;
use std::ptr;

use crate::bn::{BigNum, BigNumContext, BigNumRef};
use crate::derive::Deriver;
use crate::error::ErrorStack;
use crate::ossl_param::OsslParamBuilder;
use crate::pkey::{PKey, Params, Private, Public, from_data};
use crate::pkey_ctx::PkeyCtx;
use crate::raw::foreign::ForeignType;
use crate::raw::sys as ffi;
use crate::symm::{Cipher, Direction, context};
use crate::{cvt, cvt_p};

/// How long the group's prime is, in bytes, as OpenSSL counts a padded
/// number's length.
const GROUP_BYTES: u8 = 128;

/// How long the group's prime is, in bytes: what a public value and the
/// shared secret are written as.
pub const GROUP: usize = GROUP_BYTES as usize;

/// How long the transfer key is, in bytes: AES-128's.
pub const KEY: usize = 16;

/// How long an IV is, in bytes: AES's block.
pub const IV: usize = 16;

/// The group's generator.
const GENERATOR: u32 = 2;

/// The algorithm OpenSSL's providers make the keys of.
const ALGORITHM: &CStr = c"DH";

/// The group's prime, RFC 2409's second Oakley group's.
fn prime() -> Result<BigNum, ErrorStack> {
    crate::init();
    // SAFETY: OS-2: initialised above. OS-4: a null argument asks OpenSSL
    // for a new number, which `cvt_p` checks for null.
    let made = cvt_p(unsafe { ffi::BN_get_rfc2409_prime_1024(ptr::null_mut()) })?;
    // SAFETY: OS-4, OS-5: `made` is the new number OpenSSL just handed
    // over, owned at once by the one owner that frees it.
    Ok(unsafe { BigNum::from_ptr(made) })
}

/// A key of the group, of the parts `selection` names, the public value
/// `public` among them where one is given.
fn group_key<T>(selection: c_int, public: &[&BigNumRef]) -> Result<PKey<T>, ErrorStack> {
    let prime = prime()?;
    let generator = BigNum::from_u32(GENERATOR)?;
    let mut builder = OsslParamBuilder::new()?;
    builder.add_bn(c"p", &prime)?;
    builder.add_bn(c"g", &generator)?;
    for value in public {
        builder.add_bn(c"pub", value)?;
    }
    let params = builder.finish()?;
    from_data(ALGORITHM, selection, &params)
}

/// One side's key pair of one exchange, in the group: made for one session
/// and dropped with it.
pub struct Exchange {
    pair: PKey<Private>,
}

impl fmt::Debug for Exchange {
    /// Nothing of the key.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Exchange(withheld)")
    }
}

impl Exchange {
    /// `BN_get_rfc2409_prime_1024()` (`openssl/bn.h`), `EVP_PKEY_fromdata()`
    /// and `EVP_PKEY_keygen()` (`openssl/evp.h`): a fresh key pair
    /// (`EVP_PKEY_keygen` over the group's parameters).
    ///
    /// # Errors
    ///
    /// Where OpenSSL could not make one.
    #[doc(alias = "BN_get_rfc2409_prime_1024")]
    #[doc(alias = "EVP_PKEY_fromdata")]
    #[doc(alias = "EVP_PKEY_keygen")]
    pub fn new() -> Result<Self, ErrorStack> {
        let group: PKey<Params> = group_key(ffi::EVP_PKEY_KEY_PARAMETERS, &[])?;
        let mut context = PkeyCtx::new(&group)?;
        context.keygen_init()?;
        Ok(Self {
            pair: context.keygen()?,
        })
    }

    /// `BN_get_rfc2409_prime_1024()`, `BN_mod_exp()` (`openssl/bn.h`) and
    /// `EVP_PKEY_fromdata()` (`openssl/evp.h`): the key pair of the private
    /// exponent `private`, most significant byte first, its public value
    /// `2^private mod p`: an exchange whose answers are known, as the
    /// protocol's known answers are computed.
    ///
    /// # Errors
    ///
    /// Where OpenSSL could not compute or take it.
    #[doc(alias = "BN_get_rfc2409_prime_1024")]
    #[doc(alias = "BN_mod_exp")]
    #[doc(alias = "EVP_PKEY_fromdata")]
    pub fn of_private(private: &[u8]) -> Result<Self, ErrorStack> {
        let exponent = BigNum::from_slice(private)?;
        let prime = prime()?;
        let generator = BigNum::from_u32(GENERATOR)?;
        let mut public = BigNum::new()?;
        public.mod_exp(&generator, &exponent, &prime, &mut *BigNumContext::new()?)?;
        let mut builder = OsslParamBuilder::new()?;
        builder.add_bn(c"p", &prime)?;
        builder.add_bn(c"g", &generator)?;
        builder.add_bn(c"pub", &public)?;
        builder.add_bn(c"priv", &exponent)?;
        let params = builder.finish()?;
        Ok(Self {
            pair: from_data(ALGORITHM, ffi::EVP_PKEY_KEYPAIR, &params)?,
        })
    }

    /// `EVP_PKEY_get_bn_param()` (`openssl/evp.h`): this side's public value,
    /// written as the group's 128 bytes (`EVP_PKEY_get_bn_param` of `pub`).
    ///
    /// # Errors
    ///
    /// Where OpenSSL could not say or write it.
    #[doc(alias = "EVP_PKEY_get_bn_param")]
    pub fn public(&self) -> Result<Vec<u8>, ErrorStack> {
        let mut value: *mut ffi::BIGNUM = ptr::null_mut();
        // SAFETY: OS-3: the key is live for the call. OS-7: the name is a
        // C string. OpenSSL writes a new number to `value`.
        cvt(unsafe {
            ffi::EVP_PKEY_get_bn_param(self.pair.as_ptr(), c"pub".as_ptr(), &raw mut value)
        })?;
        // SAFETY: OS-4: the pointer is checked for null, and the call hands
        // its one reference over.
        let value = unsafe { BigNum::from_ptr(cvt_p(value)?) };
        value.to_vec_padded(c_int::from(GROUP_BYTES))
    }

    /// `EVP_PKEY_derive_set_peer()`, `EVP_PKEY_CTX_set_params()` and
    /// `EVP_PKEY_derive()` (`openssl/evp.h`): writes the secret agreed with the
    /// peer whose public value is `peer` into `shared`, as the group's 128
    /// bytes, leading zeros kept (the exchange's parameter `pad`), and answers
    /// whether it was agreed: not for a value longer than the group's prime or
    /// outside `2..=p-2` -- 0, 1 and `p-1` put the secret in a group of at most
    /// two elements, which anybody watching knows.
    ///
    /// # Errors
    ///
    /// Where OpenSSL refused.
    #[doc(alias = "EVP_PKEY_derive_set_peer")]
    #[doc(alias = "EVP_PKEY_CTX_set_params")]
    #[doc(alias = "EVP_PKEY_derive")]
    pub fn agree(&self, peer: &[u8], shared: &mut [u8; GROUP]) -> Result<bool, ErrorStack> {
        let value = BigNum::from_slice(peer)?;
        let one = BigNum::from_u32(1)?;
        let mut highest = BigNum::new()?;
        highest.checked_sub(&*prime()?, &one)?;
        if peer.len() > GROUP
            || value.ucmp(&one) != Ordering::Greater
            || value.ucmp(&highest) != Ordering::Less
        {
            return Ok(false);
        }
        let theirs: PKey<Public> = group_key(ffi::EVP_PKEY_PUBLIC_KEY, &[&value])?;
        let mut deriver = Deriver::new(&self.pair)?;
        deriver.set_peer(&theirs)?;
        deriver.set_dh_pad()?;
        Ok(deriver.derive(shared)? == GROUP)
    }
}

/// `EVP_EncryptInit_ex()`, `EVP_CipherUpdate()` and `EVP_CipherFinal()`
/// (`openssl/evp.h`): `plain` encrypted with AES-128-CBC under `key` and `iv`,
/// padded by PKCS 7.
///
/// # Errors
///
/// Where OpenSSL refuses.
#[doc(alias = "EVP_EncryptInit_ex")]
#[doc(alias = "EVP_CipherUpdate")]
#[doc(alias = "EVP_CipherFinal")]
pub fn encrypt(key: &[u8; KEY], iv: &[u8; IV], plain: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let mut context = context(Cipher::aes_128_cbc()?, Direction::Encrypt, key, Some(iv))?;
    let mut out = Vec::with_capacity(plain.len() + IV);
    context.cipher_update_vec(plain, &mut out)?;
    context.cipher_final_vec(&mut out)?;
    Ok(out)
}

/// `EVP_DecryptInit_ex()`, `EVP_CipherUpdate()` and `EVP_CipherFinal()`
/// (`openssl/evp.h`): what `sealed` was, decrypted with AES-128-CBC under `key`
/// and `iv` and its PKCS 7 padding taken off, written at the start of `out`
/// -- the caller's memory, at least `sealed`'s length and a block, so that the
/// secret is written nowhere else -- and the count of its bytes.
///
/// # Errors
///
/// Where `sealed` is no ciphertext of the key: its padding is none; or
/// `out` is shorter than `sealed` and a block.
#[doc(alias = "EVP_DecryptInit_ex")]
#[doc(alias = "EVP_CipherUpdate")]
#[doc(alias = "EVP_CipherFinal")]
pub fn decrypt(
    key: &[u8; KEY],
    iv: &[u8; IV],
    sealed: &[u8],
    out: &mut [u8],
) -> Result<usize, ErrorStack> {
    let mut context = context(Cipher::aes_128_cbc()?, Direction::Decrypt, key, Some(iv))?;
    let updated = context.cipher_update(sealed, Some(out))?;
    let finished = context.cipher_final(&mut out[updated..])?;
    Ok(updated + finished)
}

#[cfg(test)]
mod tests {
    use super::{Exchange, GROUP, IV, KEY, decrypt, encrypt, prime};

    /// Verifies: REQ-CRYPTO-268. Technique: scenario. Oracle: relation.
    #[test]
    fn two_sides_agree_on_one_secret_of_the_group_s_length() {
        let one = Exchange::new().expect("a pair");
        let other = Exchange::new().expect("a pair");
        let (mut ours, mut theirs) = ([0; GROUP], [0; GROUP]);
        let public = other.public().expect("public");
        assert_eq!(public.len(), GROUP);
        assert!(one.agree(&public, &mut ours).expect("agreed"));
        assert!(
            other
                .agree(&one.public().expect("public"), &mut theirs)
                .expect("agreed")
        );
        assert_eq!(ours, theirs);
        assert_eq!(format!("{one:?}"), "Exchange(withheld)");
    }

    /// Verifies: REQ-CRYPTO-268. Technique: boundary. Oracle: specification.
    #[test]
    fn a_known_private_exponent_has_its_known_public_value() {
        // 2^1 mod p is 2, written as the group's 128 bytes.
        let two = Exchange::of_private(&[1]).expect("a pair");
        let mut expected = [0; GROUP];
        expected[GROUP - 1] = 2;
        assert_eq!(two.public().expect("public"), expected);
    }

    /// RFC 2409's second Oakley group's prime, `2^1024 - 2^960 - 1 +
    /// 2^64 * (floor(2^894 pi) + 129093)`, as the RFC writes it.
    const PRIME: &str = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74\
                         020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437\
                         4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed\
                         ee386bfb5a899fa5ae9f24117c4b1fe649286651ece65381ffffffffffffffff";

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn the_group_is_rfc_2409_s_second_oakley_group() {
        assert_eq!(
            atomos_hexadecimal::encode(prime().expect("the prime").to_vec()),
            PRIME
        );
    }

    /// Verifies: REQ-CRYPTO-268. Technique: boundary. Oracle: specification.
    #[test]
    fn a_value_outside_two_to_p_minus_two_or_longer_than_the_prime_is_no_key() {
        let one = Exchange::new().expect("a pair");
        let prime = atomos_hexadecimal::decode::<Vec<u8>>(PRIME).expect("hexadecimal");
        let mut minus_one = prime.clone();
        minus_one[GROUP - 1] -= 1;
        let mut minus_two = prime.clone();
        minus_two[GROUP - 1] -= 2;
        let mut shared = [0; GROUP];
        for refused in [
            vec![],
            vec![0],
            vec![1],
            minus_one,
            prime,
            vec![2; GROUP + 1],
        ] {
            assert!(
                !one.agree(&refused, &mut shared).expect("judged"),
                "{refused:?}"
            );
        }
        assert!(one.agree(&[2], &mut shared).expect("agreed"));
        assert!(one.agree(&minus_two, &mut shared).expect("agreed"));
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: reference.
    #[test]
    fn aes_128_cbc_encrypts_a_known_answer_and_decrypts_it_again() {
        // OpenSSL's `enc` as the oracle: `printf 'correct horse battery
        // staple' | openssl enc -aes-128-cbc -K 842d85c514fe5802b90b58a2ce477f61
        // -iv 000102030405060708090a0b0c0d0e0f | od -An -tx1`.
        let key: [u8; KEY] = atomos_hexadecimal::decode("842d85c514fe5802b90b58a2ce477f61")
            .expect("16 bytes in hexadecimal");
        let iv: [u8; IV] = std::array::from_fn(|at| u8::try_from(at).expect("small"));
        let sealed = encrypt(&key, &iv, b"correct horse battery staple").expect("encrypted");
        assert_eq!(
            atomos_hexadecimal::encode(&sealed),
            "c87febc949ae3d3c36911673115b22c6d93c1962b6a7fe0d725197dedae615fd"
        );
        let mut plain = vec![0; sealed.len() + IV];
        let length = decrypt(&key, &iv, &sealed, &mut plain).expect("decrypted");
        assert_eq!(&plain[..length], b"correct horse battery staple");
        // The zero block decrypts under the key to bytes whose last, 0xff,
        // is no padding.
        assert!(decrypt(&key, &iv, &[0; IV], &mut [0; 2 * IV]).is_err());
        // Room for the input alone, and not a block more: refused before
        // anything is written (boundary value of the output's length).
        let mut short = vec![0; sealed.len() + IV - 1];
        assert!(decrypt(&key, &iv, &sealed, &mut short).is_err());
        assert!(short.iter().all(|byte| *byte == 0));
    }
}
