// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/symm.rs`; `encrypt_pbes2`.
//!
//! Whole encryptions in one call, over ciphers fetched once and kept:
//! AES-256-CBC for PBES2's encrypted private keys (RFC 8018), and
//! ChaCha20-Poly1305 for age's key wrapping (RFC 8439). No other cipher is
//! offered, and AES-256-CBC, which authenticates nothing, only through
//! PBES2's own call: no encryption of a cipher the caller chooses without a
//! tag (decision 0261).
//!
//! ```compile_fail,E0425
//! use atomos_openssl::symm::{Cipher, encrypt};
//!
//! let bare = encrypt(Cipher::aes_256_cbc(), &[0; 32], Some(&[0; 16]), b"data");
//! ```

use std::ffi::CStr;
use std::fmt;
use std::sync::OnceLock;

use crate::cipher::CipherRef;
use crate::cipher_ctx::{CipherCtx, OTHER_IV, OTHER_KEY};
use crate::error::{ErrorStack, Refusal};
use crate::raw::foreign::ForeignTypeRef;
use crate::raw::sys as ffi;

/// A cipher: an `EVP_CIPHER` fetched once and kept for the program, never
/// freed and never changed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cipher(*const ffi::EVP_CIPHER);

// SAFETY: OS-9: the object is a fetched `EVP_CIPHER` kept for the program,
// never changed, which any thread may read, and several at once.
unsafe impl Send for Cipher {}
// SAFETY: OS-9: as for `Send`: a kept object only ever read.
unsafe impl Sync for Cipher {}

/// The cipher `slot` keeps for the program, fetched by `name` where it holds
/// none yet ([`crate::cipher::Cipher::kept`]).
fn kept(slot: &'static OnceLock<crate::cipher::Cipher>, name: &CStr) -> Result<Cipher, ErrorStack> {
    crate::cipher::Cipher::kept(slot, name).map(|kept| Cipher(kept.as_ptr().cast_const()))
}

impl Cipher {
    /// `EVP_CIPHER_fetch()` (`openssl/evp.h`): AES-256 in CBC mode with
    /// PKCS 7 padding, fetched once (`AES-256-CBC`): only inside a standard
    /// construction that authenticates it, PBES2's.
    ///
    /// # Errors
    ///
    /// Where no provider has the cipher.
    #[doc(alias = "EVP_CIPHER_fetch")]
    pub fn aes_256_cbc() -> Result<Cipher, ErrorStack> {
        static FETCHED: OnceLock<crate::cipher::Cipher> = OnceLock::new();
        kept(&FETCHED, c"AES-256-CBC")
    }

    /// AES-128 in CBC mode with PKCS 7 padding, fetched once
    /// (`EVP_CIPHER_fetch` of `AES-128-CBC`): the crate's own, for the Secret
    /// Service's transfer alone ([`crate::secret_service`]), and no caller's.
    pub(crate) fn aes_128_cbc() -> Result<Cipher, ErrorStack> {
        static FETCHED: OnceLock<crate::cipher::Cipher> = OnceLock::new();
        kept(&FETCHED, c"AES-128-CBC")
    }

    /// `EVP_CIPHER_fetch()` (`openssl/evp.h`): ChaCha20-Poly1305, RFC 8439's
    /// AEAD, fetched once (`ChaCha20-Poly1305`).
    ///
    /// # Errors
    ///
    /// Where no provider has the cipher.
    #[doc(alias = "EVP_CIPHER_fetch")]
    pub fn chacha20_poly1305() -> Result<Cipher, ErrorStack> {
        static FETCHED: OnceLock<crate::cipher::Cipher> = OnceLock::new();
        kept(&FETCHED, c"ChaCha20-Poly1305")
    }

    /// The object, for a call that takes the cipher.
    #[must_use]
    pub(crate) fn as_ptr(self) -> *const ffi::EVP_CIPHER {
        self.0
    }

    /// `EVP_CIPHER_get_block_size()` (`openssl/evp.h`): the cipher's block
    /// size in bytes, 1 for a stream cipher.
    #[doc(alias = "EVP_CIPHER_get_block_size")]
    #[must_use]
    pub fn block_size(self) -> usize {
        // SAFETY: OS-3: the object is kept, live for the program.
        let size = unsafe { ffi::EVP_CIPHER_block_size(self.0) };
        // A block size is never negative; were it, it is 1, a stream's.
        usize::try_from(size).unwrap_or(1)
    }

    /// The object as the cipher context's borrowed form.
    fn borrowed(self) -> &'static CipherRef {
        // SAFETY: OS-3: the object is kept, live for the program and not
        // null (OS-4), and the borrowed form is shared, so only reads it.
        unsafe { CipherRef::from_ptr(self.0.cast_mut()) }
    }
}

impl fmt::Debug for Cipher {
    /// As its borrowed form: by the lengths of its key and IV.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.borrowed(), formatter)
    }
}

/// Which way a context runs.
#[derive(Clone, Copy)]
pub(crate) enum Direction {
    /// Encrypting.
    Encrypt,
    /// Decrypting.
    Decrypt,
}

/// A context of `cipher` readied to run in `direction` under `key` and
/// `iv`, each of the cipher's own length.
pub(crate) fn context(
    cipher: Cipher,
    direction: Direction,
    key: &[u8],
    iv: Option<&[u8]>,
) -> Result<CipherCtx, ErrorStack> {
    let borrowed = cipher.borrowed();
    if key.len() != borrowed.key_length() {
        return Err(ErrorStack::refused(OTHER_KEY));
    }
    if iv.map_or(0, <[u8]>::len) != borrowed.iv_length() {
        return Err(ErrorStack::refused(OTHER_IV));
    }
    let mut context = CipherCtx::new()?;
    match direction {
        Direction::Encrypt => context.encrypt_init(Some(borrowed), Some(key), iv)?,
        Direction::Decrypt => context.decrypt_init(Some(borrowed), Some(key), iv)?,
    }
    Ok(context)
}

/// `EVP_EncryptInit_ex()`, `EVP_CipherUpdate()` and `EVP_CipherFinal()`
/// (`openssl/evp.h`): `data` encrypted with AES-256-CBC under `key` and `iv`,
/// padded by PKCS 7: PBES2's encryption scheme (RFC 8018, section 6.2), whose
/// key a password-based derivation makes. The cipher is fixed: no other
/// encryption without an authentication tag is offered (decision 0261).
///
/// # Errors
///
/// Where OpenSSL refuses.
#[doc(alias = "EVP_EncryptInit_ex")]
#[doc(alias = "EVP_CipherUpdate")]
#[doc(alias = "EVP_CipherFinal")]
pub fn encrypt_pbes2(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let cipher = Cipher::aes_256_cbc()?;
    let mut context = context(cipher, Direction::Encrypt, key, Some(iv))?;
    let mut out = Vec::with_capacity(data.len() + cipher.block_size());
    context.cipher_update_vec(data, &mut out)?;
    context.cipher_final_vec(&mut out)?;
    Ok(out)
}

/// The length of an authentication tag, the whole of Poly1305's: a shorter
/// one would be checked on as many bytes alone, a forgery the likelier for
/// each byte left out.
const TAG: usize = 16;

/// `tag`'s length, refused where it is not [`TAG`].
fn whole(tag: usize) -> Result<(), ErrorStack> {
    if tag == TAG {
        Ok(())
    } else {
        Err(ErrorStack::refused(Refusal::WrongLength(
            "an authentication tag of another length than 16 bytes",
        )))
    }
}

/// `EVP_EncryptInit_ex()`, `EVP_CipherUpdate()`, `EVP_CipherFinal()` and
/// `EVP_CIPHER_CTX_ctrl()` (`openssl/evp.h`): `data` encrypted under an AEAD
/// `cipher`, `key` and `iv`, bound to `aad`; the authentication tag, 16 bytes,
/// is written into `tag`.
///
/// # Errors
///
/// Where the key or the IV is not of a length the cipher takes, `tag` is
/// not 16 bytes long, the cipher is no AEAD cipher, or OpenSSL refuses.
#[doc(alias = "EVP_EncryptInit_ex")]
#[doc(alias = "EVP_CipherUpdate")]
#[doc(alias = "EVP_CipherFinal")]
#[doc(alias = "EVP_CIPHER_CTX_ctrl")]
pub fn encrypt_aead(
    cipher: Cipher,
    key: &[u8],
    iv: Option<&[u8]>,
    aad: &[u8],
    data: &[u8],
    tag: &mut [u8],
) -> Result<Vec<u8>, ErrorStack> {
    whole(tag.len())?;
    let mut context = context(cipher, Direction::Encrypt, key, iv)?;
    let mut out = Vec::with_capacity(data.len() + cipher.block_size());
    context.cipher_update(aad, None)?;
    context.cipher_update_vec(data, &mut out)?;
    context.cipher_final_vec(&mut out)?;
    context.tag(tag)?;
    Ok(out)
}

/// `EVP_DecryptInit_ex()`, `EVP_CipherUpdate()`, `EVP_CIPHER_CTX_ctrl()` and
/// `EVP_CipherFinal()` (`openssl/evp.h`): `data` decrypted under an AEAD
/// `cipher`, `key` and `iv`, checked against `aad` and `tag`, written at the
/// start of `out` -- the caller's memory, at least `data`'s length and the
/// cipher's block, so that what is opened is written nowhere else -- and the
/// count of its bytes.
///
/// # Errors
///
/// Where the data, the bound data or the tag were changed or are another
/// key's, the tag is not 16 bytes long, the key or the IV is not of a
/// length the cipher takes, `out` is too short, or OpenSSL refuses.
#[doc(alias = "EVP_DecryptInit_ex")]
#[doc(alias = "EVP_CipherUpdate")]
#[doc(alias = "EVP_CIPHER_CTX_ctrl")]
#[doc(alias = "EVP_CipherFinal")]
pub fn decrypt_aead(
    cipher: Cipher,
    key: &[u8],
    iv: Option<&[u8]>,
    aad: &[u8],
    data: &[u8],
    tag: &[u8],
    out: &mut [u8],
) -> Result<usize, ErrorStack> {
    whole(tag.len())?;
    let mut context = context(cipher, Direction::Decrypt, key, iv)?;
    context.cipher_update(aad, None)?;
    // The data is written into `out` before the tag is checked: where the
    // tag refuses it -- or anything fails after the first byte is written
    // -- what was written is no plaintext anyone vouched for, and `out` is
    // wiped, so that a caller that tries again with `out` holds none of it
    // (the review of 2026-12-27, finding 6).
    let opened = opened_into(&mut context, data, tag, out);
    if opened.is_err() {
        out.fill(0);
    }
    opened
}

/// `data` decrypted into `out` and `tag` checked: how many bytes were
/// written, or why not.
fn opened_into(
    context: &mut CipherCtx,
    data: &[u8],
    tag: &[u8],
    out: &mut [u8],
) -> Result<usize, ErrorStack> {
    let updated = context.cipher_update(data, Some(&mut *out))?;
    context.set_tag(tag)?;
    let finished = context.cipher_final(&mut out[updated..])?;
    Ok(updated + finished)
}

#[cfg(test)]
mod tests {
    use super::{Cipher, Direction, context, encrypt_aead, encrypt_pbes2};
    use crate::cipher_ctx::{OTHER_IV, OTHER_KEY};
    use crate::error::{ErrorStack, Refusal};

    /// What `data` opens to, as [`super::decrypt_aead`] writes it into room
    /// of `data`'s length and a block.
    fn decrypt_aead(
        cipher: Cipher,
        key: &[u8],
        iv: Option<&[u8]>,
        aad: &[u8],
        data: &[u8],
        tag: &[u8],
    ) -> Result<Vec<u8>, ErrorStack> {
        let mut out = vec![0; data.len() + cipher.block_size()];
        let length = super::decrypt_aead(cipher, key, iv, aad, data, tag, &mut out)?;
        out.truncate(length);
        Ok(out)
    }

    fn bytes(text: &str) -> Vec<u8> {
        atomos_hexadecimal::decode::<Vec<u8>>(text).expect("hexadecimal")
    }

    /// RFC 8439's 2.8.2: the key, the nonce, the additional data, the
    /// plaintext ("Ladies and Gentlemen of the class of '99: ..."), the
    /// ciphertext and the tag, in hexadecimal.
    const RFC_8439: [&str; 6] = [
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        "070000004041424344454647",
        "50515253c0c1c2c3c4c5c6c7",
        "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393\
         a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f722074\
         6865206675747572652c2073756e73637265656e20776f756c642062652069742e",
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca967128\
         2fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fa\
         b324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
        "1ae10b594f09e26a7e902ecbd0600691",
    ];

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn chacha20_poly1305_seals_and_opens_rfc_8439_s_example() {
        let [key, nonce, aad, plain, sealed, tag] = RFC_8439.map(bytes);
        let cipher = Cipher::chacha20_poly1305().expect("ChaCha20-Poly1305");
        let mut written = [0; 16];
        let out =
            encrypt_aead(cipher, &key, Some(&nonce), &aad, &plain, &mut written).expect("sealed");
        assert_eq!(out, sealed);
        assert_eq!(written.to_vec(), tag);
        let opened = decrypt_aead(cipher, &key, Some(&nonce), &aad, &sealed, &tag).expect("opened");
        assert_eq!(opened, plain);
    }

    /// Verifies: ChaCha20-Poly1305's associated data is one string, given
    /// in one update or in several, pieces of nothing among them (RFC 8439
    /// section 2.8: it is authenticated as one string, padded once).
    /// Technique: specification-based, the associated data cut three ways.
    /// Oracle: RFC 8439 section 2.8.2.
    #[test]
    fn chacha20_poly1305_answers_rfc_8439_with_its_associated_data_in_pieces() {
        let [key, nonce, aad, plain, sealed, tag] = RFC_8439.map(bytes);
        let cipher = Cipher::chacha20_poly1305().expect("ChaCha20-Poly1305");
        for pieces in [
            vec![&aad[..4], &aad[4..]],
            vec![&[][..], &aad[..4], &[], &aad[4..], &[]],
            vec![&aad[..1], &aad[1..2], &aad[2..7], &aad[7..]],
        ] {
            let mut sealing =
                context(cipher, Direction::Encrypt, &key, Some(&nonce)).expect("ready");
            for piece in &pieces {
                sealing.cipher_update(piece, None).expect("associated data");
            }
            let mut out = vec![];
            sealing
                .cipher_update_vec(&plain, &mut out)
                .expect("the data");
            sealing.cipher_final_vec(&mut out).expect("finished");
            let mut written = [0; 16];
            sealing.tag(&mut written).expect("the tag");
            assert_eq!(
                (out, written.to_vec()),
                (sealed.clone(), tag.clone()),
                "{pieces:?}"
            );
            let mut opening =
                context(cipher, Direction::Decrypt, &key, Some(&nonce)).expect("ready");
            opening.set_tag(&tag).expect("the tag set");
            for piece in &pieces {
                opening.cipher_update(piece, None).expect("associated data");
            }
            let mut opened = vec![];
            opening
                .cipher_update_vec(&sealed, &mut opened)
                .expect("the data");
            opening
                .cipher_final_vec(&mut opened)
                .expect("the tag holds");
            assert_eq!(opened, plain, "{pieces:?}");
        }
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn chacha20_poly1305_refuses_what_was_changed() {
        let [key, nonce, aad, _, sealed, tag] = RFC_8439.map(bytes);
        let cipher = Cipher::chacha20_poly1305().expect("ChaCha20-Poly1305");
        let mut changed = sealed.clone();
        changed[0] ^= 1;
        assert!(decrypt_aead(cipher, &key, Some(&nonce), &aad, &changed, &tag).is_err());
        assert!(decrypt_aead(cipher, &key, Some(&nonce), b"other", &sealed, &tag).is_err());
        assert!(decrypt_aead(cipher, &[0; 32], Some(&nonce), &aad, &sealed, &tag).is_err());
    }

    /// Verifies: REQ-CRYPTO-274. Technique: partition. Oracle: invariant.
    ///
    /// A refused tag leaves nothing of the data's plaintext in the room it
    /// was opened into (the review of 2026-12-27, finding 6). The class: the
    /// true data under a changed tag, which the cipher decrypts before the
    /// tag is checked. The invariant: the room all zero, and RFC 8439's
    /// plaintext nowhere in it.
    #[test]
    fn a_refused_tag_leaves_no_plaintext_in_the_room_it_was_opened_into() {
        let [key, nonce, aad, plain, sealed, mut tag] = RFC_8439.map(bytes);
        tag[0] ^= 1;
        let cipher = Cipher::chacha20_poly1305().expect("ChaCha20-Poly1305");
        let mut out = vec![0; sealed.len() + cipher.block_size()];
        assert!(
            super::decrypt_aead(cipher, &key, Some(&nonce), &aad, &sealed, &tag, &mut out).is_err()
        );
        assert!(out.iter().all(|byte| *byte == 0));
        assert!(!out.windows(16).any(|window| plain.starts_with(window)));
    }

    /// Verifies: REQ-CRYPTO-271. Technique: boundary. Oracle: specification.
    ///
    /// A tag cut short is refused, though its bytes are the true tag's:
    /// OpenSSL would check it on as many bytes alone.
    #[test]
    fn a_tag_of_another_length_than_16_bytes_is_refused() {
        let [key, nonce, aad, plain, sealed, tag] = RFC_8439.map(bytes);
        let cipher = Cipher::chacha20_poly1305().expect("ChaCha20-Poly1305");
        for short in [1, 15] {
            let refused = decrypt_aead(cipher, &key, Some(&nonce), &aad, &sealed, &tag[..short])
                .expect_err("refused");
            assert!(
                matches!(refused.refusal(), Some(Refusal::WrongLength(_))),
                "{}",
                atomos_error::said(&refused)
            );
            let mut written = vec![0; short];
            assert!(encrypt_aead(cipher, &key, Some(&nonce), &aad, &plain, &mut written).is_err());
        }
        let mut longer = [0; 17];
        assert!(encrypt_aead(cipher, &key, Some(&nonce), &aad, &plain, &mut longer).is_err());
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: reference.
    #[test]
    fn pbes2_s_aes_256_cbc_encrypts_a_known_answer_with_its_padding() {
        // OpenSSL's `enc` as the oracle: `printf 'I love turtles.' |
        // openssl enc -aes-256-cbc -K <key> -iv <iv> | od -An -tx1`.
        let key = bytes("8fd24b3fd6b39bf1f21f9a38c691c04002f5a7dc3777e9888b1b47f277af41cf");
        let iv = bytes("04df99db1c8eea44e345626bd00eec3c");
        let sealed = encrypt_pbes2(
            &key.try_into().expect("32 bytes"),
            &iv.try_into().expect("16 bytes"),
            b"I love turtles.",
        )
        .expect("encrypted");
        assert_eq!(
            atomos_hexadecimal::encode(sealed),
            "4a2ee506bfcff2d7ea2db1856c93656f"
        );
    }

    /// Verifies: REQ-CRYPTO-271. Technique: partition. Oracle: specification.
    ///
    /// AES-256-CBC through the AEAD calls: no tag is made or checked, so
    /// nothing is answered -- CBC without a MAC is reached by no call but
    /// PBES2's.
    #[test]
    fn a_cipher_without_a_tag_is_refused_by_the_aead_calls() {
        let cbc = Cipher::aes_256_cbc().expect("AES-256-CBC");
        let (key, iv) = ([7; 32], [9; 16]);
        let mut tag = [0; 16];
        assert!(encrypt_aead(cbc, &key, Some(&iv), b"", b"plain", &mut tag).is_err());
        let sealed = encrypt_pbes2(&key, &iv, b"plain").expect("encrypted");
        assert!(decrypt_aead(cbc, &key, Some(&iv), b"", &sealed, &tag).is_err());
    }

    /// Verifies: REQ-CRYPTO-271. Technique: boundary. Oracle: specification.
    #[test]
    fn a_key_or_iv_of_a_length_the_cipher_does_not_take_is_refused() {
        let cipher = Cipher::chacha20_poly1305().expect("ChaCha20-Poly1305");
        let mut tag = [0; 16];
        for (key, iv, refusal) in [
            (&[0; 16][..], Some(&[0; 12][..]), OTHER_KEY),
            (&[0; 33][..], Some(&[0; 12][..]), OTHER_KEY),
            (&[0; 32][..], None, OTHER_IV),
            (&[0; 32][..], Some(&[0; 8][..]), OTHER_IV),
            (&[0; 32][..], Some(&[0; 13][..]), OTHER_IV),
        ] {
            let refused =
                encrypt_aead(cipher, key, iv, b"", b"data", &mut tag).expect_err("refused");
            assert!(
                refused.refusal() == Some(refusal),
                "{}",
                atomos_error::said(&refused)
            );
            let refused = decrypt_aead(cipher, key, iv, b"", b"data", &tag).expect_err("refused");
            assert!(
                refused.refusal() == Some(refusal),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn a_cipher_says_its_lengths() {
        let cbc = Cipher::aes_256_cbc().expect("AES-256-CBC");
        assert_eq!(cbc.borrowed().iv_length(), 16);
        assert_eq!(cbc.block_size(), 16);
        let chacha = Cipher::chacha20_poly1305().expect("ChaCha20-Poly1305");
        assert_eq!(chacha.block_size(), 1);
        assert_ne!(cbc, chacha);
        assert!(!cbc.as_ptr().is_null());
        assert_eq!(
            format!("{cbc:?}"),
            "CipherRef { key_length: 32, iv_length: 16 }"
        );
    }
}
