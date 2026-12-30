// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The two primitives of TPM 2.0's credential protection, bound to that one
//! construction by this module's name and offered nowhere else in the
//! binding (decision 0261):
//!
//! - **The seed for an RSA endorsement key** ([`encrypt_seed`]): RSAES-OAEP
//!   (RFC 8017, section 7.1) to the key, OAEP's digest and its MGF1's the
//!   key's name algorithm, under a label the TPM names with its terminating
//!   nought (TPM 2.0 Part 1, Annex B.10.3; `IDENTITY` for a credential,
//!   §24.4) -- the secret a TPM's RSA storage key decrypts, as an ECC one
//!   agrees it by a Diffie-Hellman exchange. RSA is below atomos's standard
//!   and reached here because the TPM dictates it (EX-3: keys inside a
//!   TPM, the EK Credential Profile's L-1, H-6 and H-7); the binding offers
//!   no other RSA encryption, of OAEP or of any padding, and no decryption.
//! - **The credential's encryption** ([`encrypt`]): AES in CFB mode with a
//!   full block of feedback and an IV of noughts, as the TPM's
//!   `TPM2_ActivateCredential` decrypts a credential's `encIdentity` (Part 1,
//!   §24.4, and its §11.4.10's symmetric encryption of a protected object).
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
//!
//! ```compile_fail,E0624
//! use atomos_openssl::pkey::PKey;
//! use atomos_openssl::pkey_ctx::PkeyCtx;
//!
//! # fn main() -> Result<(), atomos_openssl::error::ErrorStack> {
//! // An encryption to a key under a padding of the caller's own is no call
//! // of the binding's: a context encrypts for the seed alone.
//! let key = PKey::generate_rsa(2048)?;
//! let mut context = PkeyCtx::new(&key)?;
//! context.encrypt_init()?;
//! # Ok(()) }
//! ```

use std::ffi::CStr;

use crate::cipher::Cipher;
use crate::cipher_ctx::CipherCtx;
use crate::error::{ErrorStack, Refusal};
use crate::hash::MessageDigest;
use crate::ossl_param::OsslParamBuilder;
use crate::pkey::{HasPublic, Id, PKeyRef};
use crate::pkey_ctx::PkeyCtx;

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

/// The name algorithm of a TPM's RSA storage key: OAEP's digest and its
/// MGF1's when a secret is encrypted to the key (Part 1, Annex B.10.3) --
/// SHA-256, SHA-384 or SHA-512, the digests atomos names a TPM's object by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameAlgorithm {
    /// SHA-256 (the low range's templates, L-1).
    Sha256,
    /// SHA-384 (H-6 and H-7).
    Sha384,
    /// SHA-512.
    Sha512,
}

impl NameAlgorithm {
    /// The digest, fetched once for the program.
    fn digest(self) -> MessageDigest {
        match self {
            Self::Sha256 => MessageDigest::sha256(),
            Self::Sha384 => MessageDigest::sha384(),
            Self::Sha512 => MessageDigest::sha512(),
        }
    }

    /// How long a digest of it is, in bytes: how long a seed shared with a
    /// key of it is (Part 1, Annex B.10.3).
    fn length(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// What a seed shared with a TPM's key is for, said by the label TPM 2.0
/// gives it (Part 1, Annex B.10.3; the label is a C string, its
/// terminating nought counted as part of it). One use so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    /// `IDENTITY`: a credential's seed (Part 1, §24.4), which
    /// `TPM2_ActivateCredential` decrypts; also `KDFe`'s label where the seed
    /// is agreed with an ECC key.
    Identity,
}

impl Label {
    /// The label as TPM 2.0 writes it.
    #[must_use]
    pub const fn text(self) -> &'static CStr {
        match self {
            Self::Identity => c"IDENTITY",
        }
    }
}

/// The name of OAEP's label parameter (`OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL`,
/// `openssl/core_names.h`).
const OAEP_LABEL: &CStr = c"oaep-label";

/// `EVP_PKEY_encrypt_init()`, `EVP_PKEY_CTX_set_rsa_padding()`,
/// `EVP_PKEY_CTX_set_rsa_oaep_md()`, `EVP_PKEY_CTX_set_rsa_mgf1_md()`,
/// `EVP_PKEY_CTX_set_params()` and `EVP_PKEY_encrypt()` (`openssl/evp.h`,
/// `openssl/rsa.h`): `seed` encrypted to the RSA key `key` by RSAES-OAEP
/// (RFC 8017, section 7.1), as a TPM's RSA storage key decrypts a secret
/// shared with it (TPM 2.0 Part 1, Annex B.10.3): a seed as long as a
/// digest of the key's name algorithm `name_algorithm`, which is OAEP's
/// digest and its MGF1's, under the label `label` with its terminating
/// nought, which the TPM counts as part of the label. OAEP draws its own
/// random seed, so no two encryptions are alike; the ciphertext is as long
/// as the key's modulus.
///
/// # Errors
///
/// [`Refusal::Unsupported`] where `key` is no RSA key (one restricted to
/// PSS included); [`Refusal::WrongLength`] where `seed` is not as long as
/// a digest of `name_algorithm`; OpenSSL's error where it refuses.
#[doc(alias = "EVP_PKEY_encrypt_init")]
#[doc(alias = "EVP_PKEY_CTX_set_rsa_padding")]
#[doc(alias = "EVP_PKEY_CTX_set_rsa_oaep_md")]
#[doc(alias = "EVP_PKEY_CTX_set_rsa_mgf1_md")]
#[doc(alias = "EVP_PKEY_CTX_set_params")]
#[doc(alias = "EVP_PKEY_encrypt")]
pub fn encrypt_seed<T: HasPublic>(
    key: &PKeyRef<T>,
    name_algorithm: NameAlgorithm,
    label: Label,
    seed: &[u8],
) -> Result<Vec<u8>, ErrorStack> {
    if key.id() != Id::RSA {
        return Err(ErrorStack::refused(Refusal::Unsupported(
            "RSA-OAEP encrypts a seed to an RSA key alone",
        )));
    }
    if seed.len() != name_algorithm.length() {
        return Err(ErrorStack::refused(Refusal::WrongLength(
            "a seed is as long as a digest of the key's name algorithm",
        )));
    }
    let mut context = PkeyCtx::new(key)?;
    context.encrypt_init()?;
    context.set_rsa_oaep(name_algorithm.digest())?;
    let mut builder = OsslParamBuilder::new()?;
    builder.add_octet_string(OAEP_LABEL, label.text().to_bytes_with_nul())?;
    let params = builder.finish()?;
    context.set_param(OAEP_LABEL, &params)?;
    context.encrypt(seed)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Key, Label, NameAlgorithm, encrypt, encrypt_seed};
    use crate::ec::EcGroup;
    use crate::error::Refusal;
    use crate::nid::Nid;
    use crate::pkey::{PKey, Public};
    use crate::sign::tests::openssl_run;

    /// An RSA key of `bits` made by `openssl genpkey` in `directory`, its
    /// private half kept there as `key.pem`, its public half read back.
    fn reference_key(directory: &Path, bits: usize) -> PKey<Public> {
        let size = format!("rsa_keygen_bits:{bits}");
        for arguments in [
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                &size,
                "-out",
                "key.pem",
            ][..],
            &["pkey", "-in", "key.pem", "-pubout", "-out", "public.pem"],
        ] {
            let done = openssl_run(directory, arguments);
            assert!(done.status.success(), "openssl {arguments:?}: {done:?}");
        }
        let public = std::fs::read(directory.join("public.pem")).expect("the public key");
        PKey::public_key_from_pem(&public).expect("a public key")
    }

    /// What `openssl pkeyutl` -- the reference implementation of RSA-OAEP,
    /// whose decryption is the oracle of the binding's encryption --
    /// decrypts `ciphertext` to with the private key of `directory`'s
    /// `key.pem` under OAEP of `digest` (its MGF1's too) and the label
    /// `label_hex`; `None` where it refuses.
    fn decrypted(
        directory: &Path,
        ciphertext: &[u8],
        digest: &str,
        label_hex: &str,
    ) -> Option<Vec<u8>> {
        std::fs::write(directory.join("ciphertext"), ciphertext).expect("written");
        let (md, mgf1, label) = (
            format!("rsa_oaep_md:{digest}"),
            format!("rsa_mgf1_md:{digest}"),
            format!("rsa_oaep_label:{label_hex}"),
        );
        let done = openssl_run(
            directory,
            &[
                "pkeyutl",
                "-decrypt",
                "-inkey",
                "key.pem",
                "-in",
                "ciphertext",
                "-out",
                "plain",
                "-pkeyopt",
                "rsa_padding_mode:oaep",
                "-pkeyopt",
                &md,
                "-pkeyopt",
                &mgf1,
                "-pkeyopt",
                &label,
            ],
        );
        done.status
            .success()
            .then(|| std::fs::read(directory.join("plain")).expect("the plaintext"))
    }

    /// `IDENTITY` and its terminating nought, in hexadecimal: the label of
    /// a credential's seed (TPM 2.0 Part 1, §24.4).
    const IDENTITY_HEX: &str = "4944454e5449545900";

    /// Verifies: REQ-TPM-26. Technique: differential. Oracle: reference
    /// (`openssl pkeyutl -decrypt` under OAEP, RFC 8017 section 7.1.2).
    ///
    /// A seed encrypted to each size of the EK Credential Profile's RSA keys
    /// -- L-1's 2048 bits under SHA-256, H-6's 3072 and H-7's 4096 under
    /// SHA-384, and SHA-512 beside them -- is what OpenSSL's own decryption
    /// opens under the same digest and the label `IDENTITY` with its
    /// terminating nought; each ciphertext is as long as the modulus, and no
    /// two are alike. Breakers: the reference under another label, under
    /// the label without its nought and under another digest refuses it.
    #[test]
    fn a_seed_is_opened_by_the_reference_under_its_digest_and_its_label_alone() {
        for (bits, algorithm, digest, seed_length) in [
            (2048_usize, NameAlgorithm::Sha256, "sha256", 32_u8),
            (3072, NameAlgorithm::Sha384, "sha384", 48),
            (4096, NameAlgorithm::Sha384, "sha384", 48),
            (2048, NameAlgorithm::Sha512, "sha512", 64),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let key = reference_key(directory.path(), bits);
            let seed: Vec<u8> = (0..seed_length).map(|at: u8| at ^ 0x5a).collect();
            let sealed = encrypt_seed(&key, algorithm, Label::Identity, &seed).expect("encrypted");
            assert_eq!(sealed.len(), bits / 8, "{bits}");
            assert_eq!(
                decrypted(directory.path(), &sealed, digest, IDENTITY_HEX),
                Some(seed.clone()),
                "{bits} bits, {digest}"
            );
            let again = encrypt_seed(&key, algorithm, Label::Identity, &seed).expect("encrypted");
            assert_ne!(again, sealed, "OAEP's own seed is drawn anew");
            // `DUPLICATE` and its nought: another of TPM 2.0's labels.
            assert_eq!(
                decrypted(directory.path(), &sealed, digest, "4455504c494341544500"),
                None,
                "another label"
            );
            assert_eq!(
                decrypted(directory.path(), &sealed, digest, "4944454e54495459"),
                None,
                "the label without its nought"
            );
            let other_digest = if algorithm == NameAlgorithm::Sha256 {
                "sha384"
            } else {
                "sha256"
            };
            assert_eq!(
                decrypted(directory.path(), &sealed, other_digest, IDENTITY_HEX),
                None,
                "another digest"
            );
        }
        assert_eq!(Label::Identity.text(), c"IDENTITY");
    }

    /// Verifies: REQ-TPM-26. Technique: boundary. Oracle: specification
    /// (TPM 2.0 Part 1, Annex B.10.3: the seed is as long as a digest of
    /// the key's name algorithm).
    ///
    /// For each name algorithm a seed of a digest's length is encrypted,
    /// one a byte shorter and one a byte longer refused before OpenSSL is
    /// asked; a key of another kind than RSA is refused.
    #[test]
    fn a_seed_is_encrypted_at_its_digest_s_length_and_to_an_rsa_key_alone() {
        let key = PKey::generate_rsa(2048).expect("a key");
        for (algorithm, length) in [
            (NameAlgorithm::Sha256, 32),
            (NameAlgorithm::Sha384, 48),
            (NameAlgorithm::Sha512, 64),
        ] {
            let sealed = encrypt_seed(&key, algorithm, Label::Identity, &vec![1; length]);
            assert_eq!(sealed.expect("encrypted").len(), 256);
            for wrong in [length - 1, length + 1] {
                let refused = encrypt_seed(&key, algorithm, Label::Identity, &vec![1; wrong])
                    .expect_err("refused");
                assert_eq!(
                    refused.refusal(),
                    Some(Refusal::WrongLength(
                        "a seed is as long as a digest of the key's name algorithm"
                    )),
                    "{algorithm:?}, {wrong}"
                );
            }
        }
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        let p256 = PKey::generate_ec(&group).expect("a key");
        let refused = encrypt_seed(&p256, NameAlgorithm::Sha256, Label::Identity, &[1; 32])
            .expect_err("refused");
        assert_eq!(
            refused.refusal(),
            Some(Refusal::Unsupported(
                "RSA-OAEP encrypts a seed to an RSA key alone"
            ))
        );
    }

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
