// SPDX-License-Identifier: Apache-2.0

//! The Secret Service API's encrypted transfer of a secret,
//! `dh-ietf1024-sha256-aes128-cbc-pkcs7`: the one way a secret crosses a
//! bus that other processes may watch (decision 0242). A standing
//! exception of the policy (EX-5, a protocol whose peer dictates): every
//! client of the API -- libsecret, GNOME's and KDE's own -- speaks this
//! algorithm or none, and nothing stronger is specified.
//!
//! What the specification fixes, and what is held here:
//!
//! - **The key agreement**: Diffie-Hellman in the 1024-bit MODP group of
//!   RFC 2409 (its second Oakley group), the generator 2. Each side's
//!   public value is an unsigned integer, most significant byte first; this
//!   side writes it as the group's 128 bytes, as gnome-keyring does, and
//!   reads one of any length up to that. A peer's value outside
//!   `2..=p-2` is refused: 0, 1 and `p-1` put the shared secret in a group
//!   of at most two elements, which anybody watching knows -- gnome-keyring
//!   48 takes 0 and 1 (recorded in decision 0242).
//! - **The key**: HKDF-SHA-256 (RFC 5869) over the shared secret written
//!   as the group's 128 bytes, leading zeros kept, no salt and no label,
//!   16 bytes long ([`crate::derive::subkey`]).
//! - **The cipher**: AES-128-CBC with PKCS #7 padding, a fresh random IV
//!   of 16 bytes for every secret, sent beside it as the secret's
//!   parameters.
//!
//! The construction has no integrity of its own: CBC is malleable. What it
//! protects against is a reader of the bus -- any unconfined process of
//! the person can become a monitor -- who sees the two public values and
//! the ciphertext and would have to take a discrete logarithm in a
//! 1024-bit group to read the secret. A writer of the bus is the bus's to
//! keep out: it routes every message by the sender's unique name, which no
//! client chooses.

use atomos_secret::SecretBox;
use atomos_secret::Zeroize;
use openssl::bn::BigNum;
use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use openssl::derive::Deriver;
use openssl::dh::Dh;
use openssl::pkey::{PKey, Private};

use crate::{derive, random};

/// The algorithm's name, as a client asks for it in `OpenSession`.
pub const ALGORITHM: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// How long the group's prime is, in bytes: what a public value and the
/// shared secret are written as.
pub const GROUP: usize = 128;

/// How long an IV is, in bytes: AES's block.
pub const IV: usize = 16;

/// How long the transfer key is, in bytes: AES-128's.
const KEY: usize = 16;

/// The group's length as OpenSSL takes it.
const GROUP_I32: i32 = 128;

/// Why no key was agreed, or no secret encrypted.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The peer's public value is no element of the group's large
    /// subgroup: longer than the prime, or outside `2..=p-2`.
    #[error("the peer's public value is no key of the group: {length} bytes, outside 2 to p-2")]
    Public {
        /// Its length, in bytes.
        length: usize,
    },
    /// No IV could be made.
    #[error(transparent)]
    Unrandom(#[from] random::Unavailable),
    /// OpenSSL refused.
    #[error("OpenSSL refused the transfer: {why}")]
    Library {
        /// What OpenSSL said.
        why: crate::Refused,
    },
}

impl From<openssl::error::ErrorStack> for Error {
    fn from(stack: openssl::error::ErrorStack) -> Self {
        Self::Library { why: stack.into() }
    }
}

impl From<derive::Underived> for Error {
    fn from(underived: derive::Underived) -> Self {
        Self::Library { why: underived.why }
    }
}

/// Why a secret did not decrypt: deliberately nothing more -- a padding
/// oracle is told nothing but that it failed.
#[derive(Debug, thiserror::Error)]
#[error("the secret did not decrypt")]
pub struct Undecrypted;

/// One side's key pair of one exchange: made for one session and dropped
/// with it.
pub struct Exchange {
    pair: PKey<Private>,
}

impl std::fmt::Debug for Exchange {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Exchange(withheld)")
    }
}

/// The key a session's secrets are encrypted under, wiped when it goes and
/// never printed.
#[derive(Debug)]
pub struct TransferKey {
    key: SecretBox<[u8; KEY]>,
}

/// The group: RFC 2409's second Oakley group and its generator, 2.
fn group() -> Result<Dh<openssl::pkey::Params>, Error> {
    let prime = BigNum::get_rfc2409_prime_1024()?;
    let generator = BigNum::from_u32(2)?;
    Ok(Dh::from_pqg(prime, None, generator)?)
}

impl Exchange {
    /// A fresh key pair.
    ///
    /// # Errors
    ///
    /// [`Error::Library`] where OpenSSL could not make one.
    pub fn new() -> Result<Self, Error> {
        Ok(Self {
            pair: PKey::from_dh(group()?.generate_key()?)?,
        })
    }

    /// This side's public value, written as the group's 128 bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Library`] where OpenSSL could not write it.
    pub fn public(&self) -> Result<Vec<u8>, Error> {
        Ok(self.pair.dh()?.public_key().to_vec_padded(GROUP_I32)?)
    }

    /// The transfer key agreed with the peer whose public value is `peer`.
    ///
    /// # Errors
    ///
    /// [`Error::Public`] for a value that is no key of the group, and
    /// [`Error::Library`] where OpenSSL refused.
    pub fn agree(&self, peer: &[u8]) -> Result<TransferKey, Error> {
        let refused = || Error::Public { length: peer.len() };
        if peer.len() > GROUP {
            return Err(refused());
        }
        let value = BigNum::from_slice(peer)?;
        let mut highest = BigNum::get_rfc2409_prime_1024()?;
        highest.sub_word(1)?;
        // 2 <= value <= p - 2: below p - 1, and above 1.
        if value <= BigNum::from_u32(1)? || value >= highest {
            return Err(refused());
        }
        let theirs = PKey::from_dh(group()?.set_public_key(value)?)?;
        let mut deriver = Deriver::new(&self.pair)?;
        deriver.set_peer(&theirs)?;
        // OpenSSL derives the shared secret without its leading zeros, and
        // says how long it is -- `Dh::compute_key` of the `openssl` crate
        // does not, and hands a shorter secret on with zeros after it; the
        // specification derives from the group's 128 bytes.
        let mut shared = deriver.derive_to_vec()?;
        let mut padded = SecretBox::new(Box::new([0_u8; GROUP]));
        // No longer than the group's prime, which OpenSSL holds it to.
        let length = shared.len().min(GROUP);
        padded.expose_secret_mut()[GROUP - length..].copy_from_slice(&shared[..length]);
        shared.zeroize();
        let mut key = SecretBox::new(Box::new([0_u8; KEY]));
        derive::subkey(padded.expose_secret(), b"", key.expose_secret_mut())?;
        Ok(TransferKey { key })
    }
}

impl TransferKey {
    /// `plain` encrypted under a fresh IV: the IV, which goes as the
    /// secret's parameters, and the ciphertext.
    ///
    /// # Errors
    ///
    /// [`Error::Unrandom`] where no IV could be made, [`Error::Library`]
    /// where OpenSSL refused.
    pub fn encrypt(&self, plain: &[u8]) -> Result<([u8; IV], Vec<u8>), Error> {
        let iv = random::public_array::<IV>()?;
        Ok((iv, self.encrypted(&iv, plain)?))
    }

    /// `plain` encrypted under `iv`.
    fn encrypted(&self, iv: &[u8; IV], plain: &[u8]) -> Result<Vec<u8>, Error> {
        let mut context = CipherCtx::new()?;
        context.encrypt_init(
            Some(Cipher::aes_128_cbc()),
            Some(self.key.expose_secret()),
            Some(iv),
        )?;
        let mut out = Vec::with_capacity(plain.len() + IV);
        context.cipher_update_vec(plain, &mut out)?;
        context.cipher_final_vec(&mut out)?;
        Ok(out)
    }

    /// What `sealed` was, encrypted under `iv`.
    ///
    /// # Errors
    ///
    /// [`Undecrypted`], whatever kept it so: an IV that is not 16 bytes, a
    /// length that is no whole number of blocks, a padding that is none.
    pub fn decrypt(&self, iv: &[u8], sealed: &[u8]) -> Result<SecretBox<Vec<u8>>, Undecrypted> {
        let sealed = Ciphertext::try_from((iv, sealed))?;
        let blocks = sealed.blocks.as_flattened();
        // Opened into the box it is kept in, room made first, so that no
        // grown vector leaves a copy behind.
        let mut plain = SecretBox::new(Box::new(Vec::with_capacity(blocks.len() + IV)));
        let opened = (|| {
            let mut context = CipherCtx::new()?;
            context.decrypt_init(
                Some(Cipher::aes_128_cbc()),
                Some(self.key.expose_secret()),
                Some(sealed.iv),
            )?;
            let out = plain.expose_secret_mut();
            context.cipher_update_vec(blocks, out)?;
            context.cipher_final_vec(out)?;
            Ok::<_, openssl::error::ErrorStack>(())
        })();
        opened.map_err(|_| Undecrypted)?;
        Ok(plain)
    }
}

/// A ciphertext of the transfer in the one form it takes: an IV of one
/// block, and one whole block of AES-128-CBC or more -- what PKCS #7's
/// padding makes of any secret, an empty one too. Any other is refused
/// before a key is used: a defence of its own, beside OpenSSL's refusal of
/// a final block that is not one.
struct Ciphertext<'a> {
    /// Its IV.
    iv: &'a [u8; IV],
    /// Its blocks, one at the least.
    blocks: &'a [[u8; IV]],
}

impl<'a> TryFrom<(&'a [u8], &'a [u8])> for Ciphertext<'a> {
    type Error = Undecrypted;

    /// A ciphertext `sealed` under the IV `iv`, where they have its form.
    fn try_from((iv, sealed): (&'a [u8], &'a [u8])) -> Result<Self, Undecrypted> {
        let iv = iv.try_into().map_err(|_| Undecrypted)?;
        let (blocks, rest) = sealed.as_chunks::<IV>();
        if blocks.is_empty() || !rest.is_empty() {
            return Err(Undecrypted);
        }
        Ok(Self { iv, blocks })
    }
}

#[cfg(test)]
mod tests {
    use openssl::pkey::PKey;

    use super::{Ciphertext, Error, Exchange, GROUP, IV, Undecrypted, group};

    /// The provider's private exponent of the known answers, computed once
    /// with Python's own integers, `hmac` and the `cryptography` package's
    /// AES, independent of OpenSSL's DH -- the computation is decision
    /// 0242's appendix.
    const PRIVATE: &str = "004bb3c37db1ae65891ef7302728b6ff26ecb01ca5eb571c1f97dc3500a82bc6\
                           004bb3c37db1ae65891ef7302728b6ff26ecb01ca5eb571c1f97dc3500a82bc6\
                           004bb3c37db1ae65891ef7302728b6ff26ecb01ca5eb571c1f97dc3500a82bc6\
                           004bb3c37db1ae65891ef7302728b6ff26ecb01ca5eb571c1f97dc3500a82bc6";

    /// Its public value.
    const PUBLIC: &str = "5ce1ce67fa1ce1c57a0d045821711f6deae8b86fc4bb3c19d46738759b6bb5d0\
                          181e2edb42b895ba559898c552f882025a19e9c626cd9071962241b86de66133\
                          c083646728cf1673d3b2439caaf3a2339b70a2eb20b2c4baa7d5058042df2103\
                          73c0a67d9de6c0cf733247ffe60d2145923b773546113683908c4e918035e2e8";

    /// A client's public value.
    const CLIENT: &str = "2c053fc2c6ebbb65352ad524d4f83fdc960b806c3feb96ef6fc3665c632078ab\
                          4763a262479512104e8c73bbf0865c6a9e0eb9ac43b6cfda09669917b2c5122e\
                          ce0ad9e444c59d95d6fd1b4f040f38c0b6c9b25c6bbb028bf497d436ee56535a\
                          62f01889fdac5d6818f895bb8d889555724893f16bec69d8d666e75a5c96ae87";

    /// Another client's, whose shared secret with the provider begins with
    /// a zero byte: the padding the specification derives from.
    const CLIENT_LEADING_ZERO: &str = "4c2ee74d5575a243db3a788e64f90aaeeea6341e34ae4926823217b24bc3afb3\
         27ec24a3d2120e70a134d870af366486a69bf2570fc35e9b4a83fe2e9e1e69b8\
         082219eb025bdcf900fa614dc3dd3fa3629fdfcd5e206e971e314d28181bad5c\
         f704241df427c327a077718b480cf982947b6762e5ae3d7f49271d585e70eb03";

    /// The group's prime and a private exponent's public value, for the known
    /// answers: `2^private mod p`.
    fn exchange_of(private: &[u8]) -> Exchange {
        let prime = openssl::bn::BigNum::get_rfc2409_prime_1024().expect("the prime");
        let exponent = openssl::bn::BigNum::from_slice(private).expect("the exponent");
        let mut public = openssl::bn::BigNum::new().expect("a number");
        let mut context = openssl::bn::BigNumContext::new().expect("a context");
        public
            .mod_exp(
                &openssl::bn::BigNum::from_u32(2).expect("two"),
                &exponent,
                &prime,
                &mut context,
            )
            .expect("the public value");
        Exchange {
            pair: PKey::from_dh(
                group()
                    .expect("the group")
                    .set_key(public, exponent)
                    .expect("the pair"),
            )
            .expect("a key"),
        }
    }

    fn bytes(text: &str) -> Vec<u8> {
        hex::decode(text).expect("hexadecimal")
    }

    #[test]
    fn the_known_answer_comes_out_as_python_computed_it() {
        let provider = exchange_of(&bytes(PRIVATE));
        assert_eq!(hex::encode(provider.public().expect("public")), PUBLIC);
        let key = provider.agree(&bytes(CLIENT)).expect("agreed");
        assert_eq!(
            hex::encode(key.key.expose_secret()),
            "842d85c514fe5802b90b58a2ce477f61"
        );
        let iv: [u8; IV] = std::array::from_fn(|at| u8::try_from(at).expect("small"));
        let sealed = key
            .encrypted(&iv, b"correct horse battery staple")
            .expect("encrypted");
        assert_eq!(
            hex::encode(&sealed),
            "c87febc949ae3d3c36911673115b22c6d93c1962b6a7fe0d725197dedae615fd"
        );
        let plain = key.decrypt(&iv, &sealed).expect("decrypted");
        assert_eq!(plain.expose_secret(), b"correct horse battery staple");
    }

    #[test]
    fn a_shared_secret_with_a_leading_zero_is_derived_from_all_its_bytes() {
        let provider = exchange_of(&bytes(PRIVATE));
        let key = provider.agree(&bytes(CLIENT_LEADING_ZERO)).expect("agreed");
        assert_eq!(
            hex::encode(key.key.expose_secret()),
            "adfdf33621bd244cc5de32f975ff4aba"
        );
    }

    #[test]
    fn two_sides_agree_and_what_one_encrypts_the_other_decrypts() {
        let provider = Exchange::new().expect("a pair");
        let client = Exchange::new().expect("a pair");
        let theirs = client.public().expect("public");
        assert_eq!(theirs.len(), GROUP);
        let ours = provider.agree(&theirs).expect("agreed");
        let mine = client
            .agree(&provider.public().expect("public"))
            .expect("agreed");
        let (iv, sealed) = ours.encrypt(b"a password").expect("encrypted");
        assert_eq!(
            mine.decrypt(&iv, &sealed)
                .expect("decrypted")
                .expose_secret(),
            b"a password"
        );
        // A value written without its leading zeros reads the same.
        let short: Vec<u8> = theirs
            .iter()
            .copied()
            .skip_while(|byte| *byte == 0)
            .collect();
        let again = provider.agree(&short).expect("agreed");
        assert_eq!(again.key.expose_secret(), ours.key.expose_secret());
        // Nothing encrypted twice is the same bytes: a fresh IV each time.
        let (other_iv, other) = ours.encrypt(b"a password").expect("encrypted");
        assert_ne!((iv, sealed), (other_iv, other));
        assert_eq!(format!("{provider:?}"), "Exchange(withheld)");
    }

    #[test]
    fn a_public_value_outside_the_group_s_large_subgroup_is_refused() {
        let provider = Exchange::new().expect("a pair");
        let mut prime = openssl::bn::BigNum::get_rfc2409_prime_1024()
            .expect("prime")
            .to_vec();
        let mut minus_one = prime.clone();
        minus_one[GROUP - 1] -= 1;
        let mut minus_two = prime.clone();
        minus_two[GROUP - 1] -= 2;
        prime.push(0);
        for refused in [
            Vec::new(),
            vec![0],
            vec![1],
            vec![0, 0, 1],
            minus_one,
            prime,
            vec![2; GROUP + 1],
        ] {
            let error = provider.agree(&refused).expect_err("refused");
            assert!(matches!(error, Error::Public { .. }), "{refused:?}");
            let said = atomos_error::said(&error);
            assert!(
                said.starts_with(&format!(
                    "the peer's public value is no key of the group: {} bytes",
                    refused.len()
                )),
                "{said}"
            );
        }
        // Its edges inside are keys.
        assert!(provider.agree(&[2]).is_ok());
        assert!(provider.agree(&minus_two).is_ok());
    }

    /// Verifies: REQ-SECRETS-1. Technique: partition. Oracle: specification.
    /// Through the transfer's decryption: a known answer decrypts; a short
    /// IV, no block and a part of one are refused; a whole block that is no
    /// ciphertext of the key, and another key's, are refused as well, each
    /// as undecrypted and no more (decision 0242).
    #[test]
    fn what_is_no_ciphertext_of_the_key_does_not_decrypt_and_says_no_more() {
        // The known answer's key and IV, so that every case is decided by
        // the bytes, not by a random key's padding (one random block in
        // 256 ends in valid PKCS #7 padding).
        let key = exchange_of(&bytes(PRIVATE))
            .agree(&bytes(CLIENT))
            .expect("agreed");
        let iv: [u8; IV] = std::array::from_fn(|at| u8::try_from(at).expect("small"));
        let sealed = bytes("c87febc949ae3d3c36911673115b22c6d93c1962b6a7fe0d725197dedae615fd");
        assert_eq!(
            key.decrypt(&iv, &sealed)
                .expect("decrypted")
                .expose_secret(),
            b"correct horse battery staple"
        );
        // Refused for its lengths, before any key is used: a short IV, no
        // block, a part of one.
        for (iv, sealed) in [
            (&iv[..8], sealed.clone()),
            (&iv[..], Vec::new()),
            (&iv[..], sealed[..IV - 1].to_vec()),
        ] {
            assert!(key.decrypt(iv, &sealed).is_err(), "{iv:?} {sealed:?}");
        }
        // A whole block that is no ciphertext of the key: the zero block
        // decrypts under it to 5697ae3dfeeb98532996764c62982aff, whose last
        // byte, 0xff, is no padding (computed with `openssl enc
        // -aes-128-cbc -d -nopad`).
        assert!(key.decrypt(&iv, &[0; IV]).is_err());
        // Another key's: the leading-zero answer's key decrypts the secret's
        // last block to bytes that end in 0xed, no padding either.
        let other = exchange_of(&bytes(PRIVATE))
            .agree(&bytes(CLIENT_LEADING_ZERO))
            .expect("agreed");
        assert!(other.decrypt(&iv, &sealed).is_err());
        assert_eq!(Undecrypted.to_string(), "the secret did not decrypt");
    }

    /// Verifies: REQ-SECRETS-1. Technique: boundary, decision-table. Oracle: specification.
    /// The IV one byte below, at and one above a block; the ciphertext none,
    /// one byte below, at and one above a block, and two blocks. Decision
    /// 0242, AES-128-CBC with PKCS #7 and a fresh IV per secret: an IV is one
    /// block, and a padded secret one whole block or more; no key is asked, as
    /// none is given.
    #[test]
    fn only_an_iv_of_a_block_and_whole_blocks_are_a_ciphertext() {
        let iv = [7_u8; 17];
        let sealed = [9_u8; 33];
        for (iv, sealed, held) in [
            (&iv[..15], &sealed[..16], false),
            (&iv[..16], &sealed[..16], true),
            (&iv[..17], &sealed[..16], false),
            (&iv[..16], &sealed[..0], false),
            (&iv[..16], &sealed[..15], false),
            (&iv[..16], &sealed[..17], false),
            (&iv[..16], &sealed[..32], true),
        ] {
            let read = Ciphertext::try_from((iv, sealed));
            if held {
                let ciphertext = read.expect("a ciphertext");
                assert_eq!(
                    (&ciphertext.iv[..], ciphertext.blocks.as_flattened()),
                    (iv, sealed),
                    "{} {}",
                    iv.len(),
                    sealed.len()
                );
            } else {
                assert!(
                    matches!(read, Err(Undecrypted)),
                    "{} {}",
                    iv.len(),
                    sealed.len()
                );
            }
        }
    }

    #[test]
    fn every_refusal_says_what_refused() {
        let library = Error::from(openssl::error::ErrorStack::get()).to_string();
        assert!(
            library.starts_with("OpenSSL refused the transfer: "),
            "{library}"
        );
        let underived = Error::from(crate::derive::Underived {
            why: openssl::error::ErrorStack::get().into(),
        })
        .to_string();
        assert!(
            underived.starts_with("OpenSSL refused the transfer: "),
            "{underived}"
        );
    }
}
