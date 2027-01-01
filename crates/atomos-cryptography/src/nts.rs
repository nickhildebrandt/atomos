// SPDX-License-Identifier: Apache-2.0

//! The authenticated cipher of Network Time Security (RFC 8915): AES-SIV
//! (RFC 5297) as `AEAD_AES_SIV_CMAC_256` and `AEAD_AES_SIV_CMAC_512`, the
//! algorithms NTS's key exchange agrees and its time packets are sealed
//! under, through OpenSSL's `AES-128-SIV` and `AES-256-SIV`.
//!
//! The peer dictates them -- RFC 8915 section 5.1 makes the first mandatory,
//! and a time server of the world offers nothing else -- so they are a
//! standing exception of the policy's (EX-5, [`crate::policy::NTS`]),
//! never a seal of atomos's own. What is sealed is a packet's
//! authenticator: the tag, the synthetic IV of RFC 5297, in front of the
//! ciphertext, the packet's bytes before the authenticator as the
//! associated data, and the nonce the associated data's last component, as
//! RFC 5297 section 3 makes a nonce of SIV's and RFC 8915 section 5.6 asks.
//!
//! A key of NTS is a key of one session, exported from the key exchange's
//! TLS ([`crate::tls::Stream::exported`]) or made at random, and lives in a
//! box of [`atomos_secret`]'s that wipes it and prints nothing of it.

use std::fmt;

use atomos_openssl::cipher::Cipher;
use atomos_openssl::cipher_ctx::CipherCtx;

use crate::random;

/// How long the tag is, in bytes, in front of what is sealed: AES-SIV's
/// synthetic IV, a block of AES (RFC 5297 section 2.6).
pub const TAG: usize = 16;

/// An authenticated cipher of NTS's, as IANA's registry of AEAD algorithms
/// numbers it (RFC 5116 section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Algorithm {
    /// `AEAD_AES_SIV_CMAC_256`, number 15: AES-SIV with two keys of 128
    /// bits, which every implementation of NTS has (RFC 8915 section 5.1).
    SivCmac256,
    /// `AEAD_AES_SIV_CMAC_512`, number 17: AES-SIV with two keys of 256
    /// bits.
    SivCmac512,
}

impl Algorithm {
    /// Its number in IANA's registry, as NTS's key exchange writes it.
    #[must_use]
    pub const fn identifier(self) -> u16 {
        match self {
            Self::SivCmac256 => 15,
            Self::SivCmac512 => 17,
        }
    }

    /// The algorithm IANA's registry numbers `identifier`, where it is one
    /// of NTS's here: none for any other.
    #[must_use]
    pub const fn of(identifier: u16) -> Option<Self> {
        match identifier {
            15 => Some(Self::SivCmac256),
            17 => Some(Self::SivCmac512),
            _ => None,
        }
    }

    /// How long its key is, in bytes: the two keys of RFC 5297 together,
    /// the MAC's first and the cipher's after it.
    #[must_use]
    pub const fn key_length(self) -> usize {
        match self {
            Self::SivCmac256 => 32,
            Self::SivCmac512 => 64,
        }
    }

    /// Its name, as IANA's registry writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::SivCmac256 => "AEAD_AES_SIV_CMAC_256",
            Self::SivCmac512 => "AEAD_AES_SIV_CMAC_512",
        }
    }

    /// OpenSSL's name for it, which names the cipher's keys alone.
    const fn cipher(self) -> &'static str {
        match self {
            Self::SivCmac256 => "AES-128-SIV",
            Self::SivCmac512 => "AES-256-SIV",
        }
    }

    /// OpenSSL's cipher.
    fn fetched(self) -> Result<Cipher, Error> {
        match self {
            Self::SivCmac256 => Cipher::aes_128_siv(),
            Self::SivCmac512 => Cipher::aes_256_siv(),
        }
        .map_err(|why| Error::Uncipherable {
            cipher: self.cipher(),
            why: why.into(),
        })
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

atomos_error::error! {
    /// Why nothing was sealed or opened, or no key made.
    #[derive(Debug)]
    pub enum Error {
        /// A key of another length than its algorithm's.
        #[error("a key of {algorithm} is {expected} bytes long, not {found}")]
        Length {
            /// The algorithm.
            algorithm: Algorithm,
            /// Its key's length.
            expected: usize,
            /// The length given.
            found: usize,
        },
        /// The OpenSSL linked has no such cipher.
        #[error("this OpenSSL has no {cipher}, which 3.0 and later have: {why}")]
        Uncipherable {
            /// OpenSSL's name of the cipher.
            cipher: &'static str,
            /// What OpenSSL said.
            why: crate::Refused,
        },
        /// No key could be made.
        #[error(transparent)]
        Unrandom(#[from] random::Unavailable),
        /// The cipher refused to seal.
        #[error("OpenSSL would not seal: {why}")]
        Unsealed {
            /// What OpenSSL said.
            why: crate::Refused,
        },
        /// What was given to open did not: changed, cut short, or sealed under
        /// another key, nonce or associated data. Deliberately nothing more,
        /// which an attacker would read as an oracle.
        #[error(
            "the sealed bytes did not open: changed, cut short, or sealed under another key, nonce \
             or associated data"
        )]
        Unopened,
    }
}

/// A key of NTS: an [`Algorithm`] and its key's bytes, wiped when it goes
/// and never printed.
pub struct Key {
    /// The algorithm it is a key of.
    algorithm: Algorithm,
    /// Its bytes, of the algorithm's length.
    secret: atomos_secret::Bytes,
}

impl fmt::Debug for Key {
    /// Its algorithm, and nothing of the secret.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Key")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl Key {
    /// The key of `algorithm` whose bytes `secret` holds, taken as it is:
    /// what the key exchange's TLS exported ([`crate::tls::Stream::exported`]).
    ///
    /// # Errors
    ///
    /// [`Error::Length`] where `secret` is not the algorithm's length.
    pub fn new(algorithm: Algorithm, secret: atomos_secret::Bytes) -> Result<Self, Error> {
        let found = secret.expose_secret().len();
        if found != algorithm.key_length() {
            return Err(Error::Length {
                algorithm,
                expected: algorithm.key_length(),
                found,
            });
        }
        Ok(Self { algorithm, secret })
    }

    /// A key of `algorithm` made at random, from OpenSSL's private
    /// generator, in its box.
    ///
    /// # Errors
    ///
    /// [`Error::Unrandom`] where the machine produced no randomness.
    pub fn generated(algorithm: Algorithm) -> Result<Self, Error> {
        let mut bytes = vec![0u8; algorithm.key_length()].into_boxed_slice();
        let filled = random::private(&mut bytes);
        // Boxed before anything can return: the box wipes what was drawn.
        let secret = atomos_secret::Bytes::from(bytes);
        filled?;
        Ok(Self { algorithm, secret })
    }

    /// The algorithm it is a key of.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// `plaintext` sealed under this key, bound to `associated` and
    /// `nonce`: the tag, [`TAG`] bytes, then the ciphertext, as long as the
    /// plaintext -- what NTS's authenticator carries (RFC 8915 section
    /// 5.6). The nonce is the associated data's last component (RFC 5297
    /// section 3).
    ///
    /// # Errors
    ///
    /// [`Error::Uncipherable`] or [`Error::Unsealed`], where OpenSSL has no
    /// such cipher or would not seal.
    pub fn seal(
        &self,
        nonce: &[u8],
        associated: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.sealed(&[associated, nonce], plaintext)
    }

    /// What [`Key::seal`] sealed under this key, bound to `associated` and
    /// `nonce`: the plaintext, where nothing of the tag, the ciphertext,
    /// the associated data or the nonce changed.
    ///
    /// # Errors
    ///
    /// [`Error::Unopened`], whatever kept it shut, and
    /// [`Error::Uncipherable`] where OpenSSL has no such cipher.
    pub fn open(&self, nonce: &[u8], associated: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
        self.opened(&[associated, nonce], sealed)
    }

    /// `plaintext` sealed under the associated data's `components`, in
    /// their order, the nonce among them where there is one: RFC 5297's
    /// S2V over the vector of strings.
    fn sealed(&self, components: &[&[u8]], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let cipher = self.algorithm.fetched()?;
        let made = (|| {
            let mut context = CipherCtx::new()?;
            context.encrypt_init(Some(&cipher), Some(self.secret.expose_secret()), None)?;
            // Each component on its own: OpenSSL takes every update without
            // output as one string of the vector.
            for component in components {
                context.cipher_update(component, None)?;
            }
            let mut out = vec![0u8; TAG];
            out.reserve(plaintext.len());
            context.cipher_update_vec(plaintext, &mut out)?;
            context.cipher_final_vec(&mut out)?;
            context.tag(&mut out[..TAG])?;
            Ok::<_, atomos_openssl::error::ErrorStack>(out)
        })();
        made.map_err(|why| Error::Unsealed { why: why.into() })
    }

    /// What [`Key::sealed`] sealed under `components`.
    fn opened(&self, components: &[&[u8]], sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let (tag, ciphertext) = sealed.split_at_checked(TAG).ok_or(Error::Unopened)?;
        let cipher = self.algorithm.fetched()?;
        let opened = (|| {
            let mut context = CipherCtx::new()?;
            context.decrypt_init(Some(&cipher), Some(self.secret.expose_secret()), None)?;
            // The tag before anything else: the synthetic IV it is starts
            // the counter the ciphertext is opened with, and is checked
            // against the one the opened bytes give.
            context.set_tag(tag)?;
            for component in components {
                context.cipher_update(component, None)?;
            }
            let mut out = Vec::with_capacity(ciphertext.len() + TAG);
            context.cipher_update_vec(ciphertext, &mut out)?;
            context.cipher_final_vec(&mut out)?;
            Ok::<_, atomos_openssl::error::ErrorStack>(out)
        })();
        opened.map_err(|_| Error::Unopened)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Algorithm, Error, Key, TAG};
    use crate::policy;

    /// `text`, hexadecimal, as RFC 5297 and Wycheproof write it, spaces
    /// between its groups.
    fn bytes(text: &str) -> Vec<u8> {
        atomos_hexadecimal::decode::<Vec<u8>>(text.replace(' ', "")).expect("hexadecimal")
    }

    /// The key of `algorithm` that `text` writes.
    fn key(algorithm: Algorithm, text: &str) -> Key {
        Key::new(algorithm, atomos_secret::bytes(&bytes(text))).expect("a key")
    }

    #[test]
    fn each_algorithm_is_iana_s_number_its_name_and_its_key_length() {
        for (algorithm, identifier, word, length) in [
            (Algorithm::SivCmac256, 15, "AEAD_AES_SIV_CMAC_256", 32),
            (Algorithm::SivCmac512, 17, "AEAD_AES_SIV_CMAC_512", 64),
        ] {
            assert_eq!(algorithm.identifier(), identifier);
            assert_eq!(Algorithm::of(identifier), Some(algorithm));
            assert_eq!(algorithm.word(), word);
            assert_eq!(algorithm.to_string(), word);
            assert_eq!(algorithm.key_length(), length);
        }
        // The policy offers the stronger first, and the one every server
        // has (RFC 8915 section 5.1).
        assert_eq!(
            policy::NTS.algorithms,
            [Algorithm::SivCmac512, Algorithm::SivCmac256]
        );
        // AEAD_AES_128_GCM (1), AEAD_AES_128_GCM_SIV (30) and AES-SIV-CMAC-384
        // (16) are no algorithm of NTS's here.
        for identifier in [0, 1, 16, 30, u16::MAX] {
            assert_eq!(Algorithm::of(identifier), None);
        }
    }

    #[test]
    fn rfc_5297_s_deterministic_example_is_sealed_and_opened_as_it_says() {
        // Appendix A.1: one string of associated data, no nonce.
        let key = key(
            Algorithm::SivCmac256,
            "fffefdfc fbfaf9f8 f7f6f5f4 f3f2f1f0 f0f1f2f3 f4f5f6f7 f8f9fafb fcfdfeff",
        );
        let associated = bytes("10111213 14151617 18191a1b 1c1d1e1f 20212223 24252627");
        let plaintext = bytes("11223344 55667788 99aabbcc ddee");
        let sealed = key.sealed(&[&associated], &plaintext).expect("sealed");
        assert_eq!(
            sealed,
            bytes("85632d07 c6e8f37f 950acd32 0a2ecc93 40c02b96 90c4dc04 daef7f6a fe5c")
        );
        assert_eq!(
            key.opened(&[&associated], &sealed).expect("opened"),
            plaintext
        );
    }

    #[test]
    fn rfc_5297_s_nonce_based_example_is_sealed_and_opened_as_it_says() {
        // Appendix A.2: two strings of associated data, then the nonce as the
        // vector's last -- the form `seal` gives NTS's one string and nonce.
        let key = key(
            Algorithm::SivCmac256,
            "7f7e7d7c 7b7a7978 77767574 73727170 40414243 44454647 48494a4b 4c4d4e4f",
        );
        let first = bytes(
            "00112233 44556677 8899aabb ccddeeff deaddada deaddada ffeeddcc bbaa9988 77665544 \
             33221100",
        );
        let second = bytes("10203040 50607080 90a0");
        let nonce = bytes("09f91102 9d74e35b d84156c5 635688c0");
        let plaintext = bytes(
            "74686973 20697320 736f6d65 20706c61 696e7465 78742074 6f20656e 63727970 74207573 \
             696e6720 5349562d 414553",
        );
        let sealed = key
            .sealed(&[&first, &second, &nonce], &plaintext)
            .expect("sealed");
        assert_eq!(
            sealed,
            bytes(
                "7bdb6e3b 432667eb 06f4d14b ff2fbd0f cb900f2f ddbe4043 26601965 c889bf17 \
                 dba77ceb 094fa663 b7a3f748 ba8af829 ea64ad54 4a272e9c 485b62a3 fd5c0d"
            )
        );
        assert_eq!(
            key.opened(&[&first, &second, &nonce], &sealed)
                .expect("opened"),
            plaintext
        );
        // The same vector's other order is another seal: the nonce is a
        // component of its own, in its place.
        assert!(matches!(
            key.opened(&[&second, &first, &nonce], &sealed),
            Err(Error::Unopened)
        ));
    }

    #[test]
    fn wycheproof_s_examples_of_the_512_bit_key_are_sealed_and_opened_as_they_say() {
        // C2SP's Wycheproof, testvectors_v1/aes_siv_cmac_test.json, the group
        // of 512-bit keys: test 302 (one string of associated data and a
        // message of a block), and test 335, a tag with its bit 0 flipped,
        // which is to be refused.
        let key = key(
            Algorithm::SivCmac512,
            "c25cafc6018b98dfbb79a40ec89c575a4f88c4116489bba27707479800c0130235334a45dbe8d8da\
             e3da8dcb45bbe5dce031b0f68ded544fda7eca30d6749442",
        );
        let associated = bytes("deeb0ccf3aef47a296ed1ca8f4ae5907");
        let plaintext = bytes("beec61030fa3d670337196beade6aeaa");
        let sealed = key.sealed(&[&associated], &plaintext).expect("sealed");
        assert_eq!(
            sealed,
            bytes("5865208eab9163db85cab9f96d846234a2626aae22f5c17c9aad4b501f4416e4")
        );
        assert_eq!(
            key.opened(&[&associated], &sealed).expect("opened"),
            plaintext
        );
        let key = key_of_counting_bytes();
        let flipped = bytes("6ef5b8ef53fc365606cd3ea047374885");
        assert!(matches!(key.opened(&[b""], &flipped), Err(Error::Unopened)));
    }

    /// Verifies: an empty message's tag is AES-SIV's for both key sizes,
    /// its one string of associated data empty or not -- NTS's request seals no
    /// plaintext, and OpenSSL before 3.5.7 got the tag of an empty
    /// message wrong (CVE-2026-45446). Technique: specification-based,
    /// regression. Oracle: C2SP's Wycheproof,
    /// `testvectors_v1/aes_siv_cmac_test.json` at commit e0df04e0c033
    /// (2025-10-07): its valid "empty message" tests 2 and 3 of the 256-bit
    /// keys and 296 and 297 of the 512-bit ones, each one string of
    /// associated data (the empty string in 2 and 296, which S2V counts as
    /// a string).
    #[test]
    fn wycheproof_s_empty_messages_are_sealed_to_their_tags_and_opened_to_nothing() {
        for (algorithm, secret, associated, tag) in [
            (
                Algorithm::SivCmac256,
                "2b27e429fb6c02678e589ccc4437c5adfb44b331ab6d21ea321727e6ec03d354",
                "",
                "b2b2354e3724dcdaa85ecf029b49a90c",
            ),
            (
                Algorithm::SivCmac256,
                "e40992eb4f649e5d49134652aecc24bafa6b45ce8dd9e9d371ede7d5de84fa72",
                "8268c5194a71aed0fc1dafe3",
                "92bc07ee200fbd488b7f70a10da26a21",
            ),
            (
                Algorithm::SivCmac512,
                "bc7635c1fd566aa8357fd103714bfaee1c9e5b3c578b3980401a981030254a54b1756a8c96e600b7\
                 252fd0aab12f39d115d256b3f3e7c2c41a7fece72ba7c3c4",
                "",
                "44b1c6fe8a8c07dee5377b161f283c31",
            ),
            (
                Algorithm::SivCmac512,
                "aff6388fdd2908e0c3b610e3dcd410c8146a268d6befd5c45ffdd23508b5b311cc3a9d8f838f4564\
                 36b289018682151dd57d8d65d1a823c06eca8ab8ee01da01",
                "d0bb2949a411e22d32964526",
                "e288d802a0e56ed7544a2e5775459389",
            ),
        ] {
            let key = key(algorithm, secret);
            let associated = bytes(associated);
            let sealed = key.sealed(&[&associated], b"").expect("sealed");
            assert_eq!(atomos_hexadecimal::encode(&sealed), tag, "{algorithm}");
            assert_eq!(
                key.opened(&[&associated], &sealed).expect("opened"),
                b"",
                "{algorithm}"
            );
            assert!(
                matches!(key.opened(&[b"other"], &sealed), Err(Error::Unopened)),
                "{algorithm}: other associated data"
            );
        }
    }

    /// The 512-bit key of Wycheproof's test 335: its bytes count from 0.
    fn key_of_counting_bytes() -> Key {
        let counting: Vec<u8> = (0..64).collect();
        Key::new(Algorithm::SivCmac512, atomos_secret::bytes(&counting)).expect("a key")
    }

    #[test]
    fn the_key_s_second_half_is_the_counter_mode_s_key_as_rfc_5297_splits_it() {
        // RFC 5297 section 2.6: the first half of the key is S2V's, the
        // second the counter mode's, which starts at the tag with bits 31 and
        // 63 of it cleared. So the ciphertext is the plaintext under AES-CTR
        // of the second half, whatever the first -- for both lengths, the
        // 512-bit key's included, which no RFC gives an example of. AES-CTR
        // is no cipher the binding offers (decision 0261): OpenSSL's own
        // command is the reference.
        for (algorithm, counter) in [
            (Algorithm::SivCmac256, "-aes-128-ctr"),
            (Algorithm::SivCmac512, "-aes-256-ctr"),
        ] {
            let key = Key::generated(algorithm).expect("a key");
            let plaintext = b"what the server says of the time, sealed".to_vec();
            let sealed = key
                .seal(b"a nonce", b"a header", &plaintext)
                .expect("sealed");
            let (tag, ciphertext) = sealed.split_at(TAG);
            let mut start = tag.to_vec();
            start[8] &= 0x7f;
            start[12] &= 0x7f;
            let half = algorithm.key_length() / 2;
            let secret = key.secret.expose_secret();
            let counted = atomos_testkit::run::Run::new("openssl")
                .args(["enc", counter, "-nosalt", "-K"])
                .args([
                    atomos_hexadecimal::encode(&secret[half..]),
                    "-iv".to_owned(),
                    atomos_hexadecimal::encode(&start),
                ])
                .stdin(plaintext.clone())
                .timeout(atomos_testkit::timeout::Timeout::Answer)
                .output()
                .expect("openssl enc ran");
            assert_eq!(counted.stdout, ciphertext, "{algorithm}");
        }
    }

    #[test]
    fn nothing_sealed_is_still_a_tag_that_opens_to_nothing() {
        // NTS's request seals no plaintext: its authenticator is the tag
        // alone.
        for algorithm in [Algorithm::SivCmac256, Algorithm::SivCmac512] {
            let key = Key::generated(algorithm).expect("a key");
            let sealed = key.seal(b"a nonce", b"a header", b"").expect("sealed");
            assert_eq!(sealed.len(), TAG);
            assert_eq!(
                key.open(b"a nonce", b"a header", &sealed).expect("opened"),
                b""
            );
            assert!(key.open(b"a nonce", b"a header!", &sealed).is_err());
        }
        // Wycheproof's test 296: no associated data and no message, under a
        // 512-bit key.
        let key = key(
            Algorithm::SivCmac512,
            "bc7635c1fd566aa8357fd103714bfaee1c9e5b3c578b3980401a981030254a54b1756a8c96e600b7\
             252fd0aab12f39d115d256b3f3e7c2c41a7fece72ba7c3c4",
        );
        assert_eq!(
            key.sealed(&[b""], b"").expect("sealed"),
            bytes("44b1c6fe8a8c07dee5377b161f283c31")
        );
    }

    #[test]
    fn a_key_of_another_length_is_refused_and_no_key_says_its_bytes() {
        for (algorithm, length) in [(Algorithm::SivCmac256, 64), (Algorithm::SivCmac512, 32)] {
            let error =
                Key::new(algorithm, atomos_secret::bytes(&vec![7; length])).expect_err("refused");
            assert!(matches!(error, Error::Length { found, .. } if found == length));
            assert_eq!(
                error.to_string(),
                format!(
                    "a key of {algorithm} is {} bytes long, not {length}",
                    algorithm.key_length()
                )
            );
        }
        let key = Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[7; 32])).expect("a key");
        assert_eq!(key.algorithm(), Algorithm::SivCmac256);
        let printed = format!("{key:?}");
        assert_eq!(printed, "Key { algorithm: SivCmac256, .. }");
        let generated = Key::generated(Algorithm::SivCmac512).expect("a key");
        assert_eq!(generated.algorithm(), Algorithm::SivCmac512);
        let secret = generated.secret.expose_secret();
        assert_eq!(secret.len(), 64);
        assert!(secret.iter().any(|byte| *byte != 0));
    }

    #[test]
    fn what_is_too_short_to_hold_a_tag_does_not_open_and_says_nothing_more() {
        let key = Key::generated(Algorithm::SivCmac256).expect("a key");
        let error = key
            .open(b"a nonce", b"a header", &[0; TAG - 1])
            .expect_err("refused");
        assert_eq!(
            error.to_string(),
            "the sealed bytes did not open: changed, cut short, or sealed under another key, \
             nonce or associated data"
        );
    }

    #[test]
    fn a_cipher_openssl_lacks_and_a_refusal_are_said_with_what_openssl_said() {
        let refused = || crate::Refused::from(atomos_openssl::error::ErrorStack::get());
        let said = Error::Uncipherable {
            cipher: "AES-128-SIV",
            why: refused(),
        }
        .to_string();
        assert!(
            said.starts_with("this OpenSSL has no AES-128-SIV, which 3.0 and later have: "),
            "{said}"
        );
        let said = Error::Unsealed { why: refused() }.to_string();
        assert!(said.starts_with("OpenSSL would not seal: "), "{said}");
    }

    /// Set in the test run again under an OpenSSL of the base provider
    /// alone.
    const AGAIN: &str = "ATOMOS_CRYPTOGRAPHY_NTS_AGAIN";

    #[test]
    fn an_openssl_without_aes_siv_seals_and_opens_nothing_and_names_the_cipher() {
        // An OpenSSL whose configuration loads its base provider alone --
        // encoders, no cipher -- has no AES-SIV to fetch: said by the
        // cipher's name, for each length of key, and nothing opens. The
        // configuration is read once per process, so the test runs itself
        // again under it.
        if std::env::var_os(AGAIN).is_some() {
            for (algorithm, named) in [
                (Algorithm::SivCmac256, "AES-128-SIV"),
                (Algorithm::SivCmac512, "AES-256-SIV"),
            ] {
                let secret = atomos_secret::bytes(&vec![1; algorithm.key_length()]);
                let key = Key::new(algorithm, secret).expect("a key");
                let said = key
                    .seal(b"a nonce", b"a header", b"")
                    .expect_err("no cipher")
                    .to_string();
                assert!(
                    said.starts_with(&format!(
                        "this OpenSSL has no {named}, which 3.0 and later have: "
                    )),
                    "{said}"
                );
                let error = key
                    .open(b"a nonce", b"a header", &[0; TAG])
                    .expect_err("no cipher");
                assert!(
                    matches!(&error, Error::Uncipherable { cipher, .. } if *cipher == named),
                    "{}",
                    atomos_error::said(&error)
                );
            }
            return;
        }
        let temporary = crate::tls::tests::directory("base-provider");
        let configuration = temporary.path().join("openssl.cnf");
        std::fs::write(
            &configuration,
            "openssl_conf = openssl_init\n[openssl_init]\nproviders = providers\n\
             [providers]\nbase = base\n[base]\nactivate = 1\n",
        )
        .expect("a configuration");
        crate::tls::tests::again(
            "nts::tests::an_openssl_without_aes_siv_seals_and_opens_nothing_and_names_the_cipher",
            &[
                (AGAIN, "1".as_ref()),
                ("OPENSSL_CONF", configuration.as_os_str()),
            ],
            &[],
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn what_is_sealed_opens_to_itself_and_nothing_changed_by_a_bit_opens(
            nonce in proptest::collection::vec(any::<u8>(), 1..32),
            associated in proptest::collection::vec(any::<u8>(), 0..96),
            plaintext in proptest::collection::vec(any::<u8>(), 0..96),
            wide in any::<bool>(),
            flipped in any::<prop::sample::Index>(),
            bit in 0u8..8,
        ) {
            let algorithm = if wide { Algorithm::SivCmac512 } else { Algorithm::SivCmac256 };
            let key = Key::generated(algorithm).expect("a key");
            let sealed = key.seal(&nonce, &associated, &plaintext).expect("sealed");
            prop_assert_eq!(sealed.len(), TAG + plaintext.len());
            prop_assert_eq!(&key.open(&nonce, &associated, &sealed).expect("opened"), &plaintext);
            let mask = 1u8 << bit;
            // A bit of the sealed bytes, of the nonce, or of the associated
            // data, where there is one.
            let mut changed = sealed.clone();
            let at = flipped.index(changed.len());
            changed[at] ^= mask;
            prop_assert!(matches!(key.open(&nonce, &associated, &changed), Err(Error::Unopened)));
            let mut other = nonce.clone();
            let at = flipped.index(other.len());
            other[at] ^= mask;
            prop_assert!(key.open(&other, &associated, &sealed).is_err());
            if !associated.is_empty() {
                let mut other = associated.clone();
                let at = flipped.index(other.len());
                other[at] ^= mask;
                prop_assert!(key.open(&nonce, &other, &sealed).is_err());
            }
            // Under another key, it does not open.
            let another = Key::generated(algorithm).expect("a key");
            prop_assert!(another.open(&nonce, &associated, &sealed).is_err());
        }
    }
}
