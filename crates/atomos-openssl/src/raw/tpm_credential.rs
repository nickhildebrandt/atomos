// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The symmetric primitive of TPM 2.0's credential protection, bound to
//! that one construction by this module's name and offered nowhere else in
//! the binding (decision 0261): AES in CFB mode with a full block of
//! feedback and an IV of noughts, as the TPM's `TPM2_ActivateCredential`
//! decrypts a credential's `encIdentity` (TPM 2.0 Part 1, §24.4, and its
//! §11.4.10's symmetric encryption of a protected object).
//!
//! CFB authenticates nothing; the construction does, by an HMAC over the
//! ciphertext and the protected object's Name that the TPM checks before it
//! decrypts (Part 1, §24.5), worked out by `atomos-cryptography` with the
//! KDF that gives both keys. The cipher and the IV are fixed here, so no
//! other unauthenticated mode, and no IV of a caller's own, is run.
//!
//! ```compile_fail,E0425
//! use atomos_openssl::tpm_credential::encrypt_with_iv;
//!
//! // An IV of the caller's own is no argument of the construction.
//! let bare = encrypt_with_iv(&[0; 16], &[1; 16], b"data");
//! ```

use crate::cipher::Cipher;
use crate::cipher_ctx::CipherCtx;
use crate::error::ErrorStack;

/// The key of the symmetric algorithm a TPM's storage key names in its
/// `TPMT_SYM_DEF_OBJECT`: AES of 128 or of 256 bits, the two every
/// endorsement key template of the TCG names.
#[derive(Clone, Copy)]
pub enum Key<'a> {
    /// AES-128.
    Aes128(&'a [u8; 16]),
    /// AES-256.
    Aes256(&'a [u8; 32]),
}

impl std::fmt::Debug for Key<'_> {
    /// Nothing of the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Aes128(_) => "Aes128(..)",
            Self::Aes256(_) => "Aes256(..)",
        })
    }
}

/// `plain` encrypted with AES in CFB mode, 128 bits of feedback, under
/// `key` and an IV of noughts: a stream, as long as `plain`.
///
/// # Errors
///
/// Where OpenSSL refuses.
pub fn encrypt(key: Key<'_>, plain: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let (cipher, key): (Cipher, &[u8]) = match key {
        Key::Aes128(key) => (Cipher::fetch(c"AES-128-CFB")?, key),
        Key::Aes256(key) => (Cipher::fetch(c"AES-256-CFB")?, key),
    };
    let mut context = CipherCtx::new()?;
    context.encrypt_init(Some(&cipher), Some(key), Some(&[0; 16]))?;
    let mut out = Vec::with_capacity(plain.len());
    context.cipher_update_vec(plain, &mut out)?;
    context.cipher_final_vec(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{Key, encrypt};

    /// The first two blocks of AES's key stream under the zero key and the
    /// zero IV are AES of the zero block and AES of that (FIPS 197's
    /// cipher, its known answers for the zero key): CFB's ciphertext of
    /// noughts is the stream itself, and a stream cut short is its prefix.
    #[test]
    fn noughts_encrypt_to_the_key_stream_of_the_zero_key_and_iv() {
        let stream = encrypt(Key::Aes128(&[0; 16]), &[0; 32]).expect("encrypted");
        assert_eq!(
            atomos_hexadecimal::encode(&stream),
            "66e94bd4ef8a2c3b884cfa59ca342b2ef795bd4a52e29ed713d313fa20e98dbc"
        );
        let cut = encrypt(Key::Aes128(&[0; 16]), &[0; 20]).expect("encrypted");
        assert_eq!(cut, stream[..20]);
        let wide = encrypt(Key::Aes256(&[0; 32]), &[0; 16]).expect("encrypted");
        assert_eq!(
            atomos_hexadecimal::encode(&wide),
            "dc95c078a2408989ad48a21492842087"
        );
    }

    /// A ciphertext is the plaintext added to the stream, block by block.
    #[test]
    fn a_plaintext_is_added_to_the_stream_of_its_ciphertext() {
        let plain: Vec<u8> = (0..16).collect();
        let sealed = encrypt(Key::Aes128(&[0; 16]), &plain).expect("encrypted");
        let stream = encrypt(Key::Aes128(&[0; 16]), &[0; 16]).expect("encrypted");
        let added: Vec<u8> = plain.iter().zip(&stream).map(|(p, k)| p ^ k).collect();
        assert_eq!(sealed, added);
        assert_eq!(
            encrypt(Key::Aes128(&[0; 16]), &[]).expect("empty"),
            [] as [u8; 0]
        );
    }

    #[test]
    fn a_key_says_its_size_and_nothing_of_itself() {
        assert_eq!(format!("{:?}", Key::Aes128(&[7; 16])), "Aes128(..)");
        assert_eq!(format!("{:?}", Key::Aes256(&[7; 32])), "Aes256(..)");
    }
}
