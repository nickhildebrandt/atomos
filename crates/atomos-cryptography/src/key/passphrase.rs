// SPDX-License-Identifier: Apache-2.0

//! A private key kept under a person's passphrase: encrypted PKCS #8
//! (RFC 5958) under PBES2 (RFC 8018), scrypt (RFC 7914) deriving the key
//! from the passphrase and AES-256-CBC encrypting with it -- what an
//! administrator's key file is (decision 0060), and what OpenSSL, and so
//! `ssh-keygen`, `ssh` and Git's signing, read as they read their own.
//!
//! One operation each way, writing under a passphrase and reading with
//! one; the cipher inside is the standard's and no caller's to choose.
//! OpenSSH's own format for a private key derives its key with
//! `bcrypt_pbkdf`, which OpenSSL does not have; OpenSSL's own writer of
//! PKCS #8 offers PBKDF2 alone, so the structure around what OpenSSL
//! encrypts is DER written here field by field -- a structure, not
//! cryptography -- and OpenSSL reads it back. Moved here from the vault
//! (decision 0074) with its calls unchanged: a key file written before
//! opens as it did, and the same salt and IV write the same bytes.

use atomos_secret::{SecretBox, SecretString};

use super::PrivateKey;
use crate::Refused;

/// What scrypt costs to open the key with (RFC 7914): `N` 2^14 and `r` 8,
/// sixteen mebibytes, the most OpenSSL's reader of PKCS #8 -- and so
/// `ssh-keygen` -- lets a file ask for; and `p` 64 passes over it, a second
/// and a half on the machine this was measured on, as long as the vault's
/// passphrase took before it (decision 0060).
const SCRYPT_N: u64 = 16_384;
const SCRYPT_R: u64 = 8;
const SCRYPT_P: u64 = 64;

/// The memory scrypt is allowed, above what the parameters need.
const SCRYPT_MEMORY: u64 = 64 * 1024 * 1024;

/// How long scrypt's salt and AES-256-CBC's IV are, in bytes.
const SALT: usize = 16;

/// The PEM label of an encrypted PKCS #8 key, the one form read.
const LABEL: &str = "ENCRYPTED PRIVATE KEY";

/// Why a key under a passphrase did not open.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unopened {
    /// It is no key kept under a passphrase -- one in the clear among them,
    /// which is never read where one under a passphrase is asked for.
    #[error("the key is not kept encrypted under a passphrase, `{LABEL}`")]
    Clear,
    /// The passphrase does not open it, or what is under the label is no
    /// key: the two are one answer, as OpenSSL gives them.
    #[error("the passphrase does not open the key")]
    Passphrase,
}

impl PrivateKey {
    /// The key in `written`, PEM of an encrypted PKCS #8 key, opened with
    /// `passphrase`; of whichever kind it is, which the caller holds to its
    /// own.
    ///
    /// # Errors
    ///
    /// [`Unopened::Clear`] for text that is no encrypted key;
    /// [`Unopened::Passphrase`] where the passphrase does not open it.
    pub fn read_encrypted_pem(
        written: &str,
        passphrase: &SecretBox<str>,
    ) -> Result<Self, Unopened> {
        if !written
            .trim_start()
            .starts_with(&format!("-----BEGIN {LABEL}-----"))
        {
            return Err(Unopened::Clear);
        }
        let key = atomos_openssl::pkey::PKey::private_key_from_pem_passphrase(
            written.as_bytes(),
            passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| Unopened::Passphrase)?;
        Ok(Self { key })
    }

    /// The key as a file keeps it under `passphrase`: encrypted PKCS #8 in
    /// PEM, a new salt and IV from the policy's public generator each time.
    ///
    /// # Errors
    ///
    /// [`Refused`] where randomness, the derivation or the cipher fails.
    pub fn encrypted_pem(&self, passphrase: &SecretBox<str>) -> Result<SecretString, Refused> {
        let mut salt = [0u8; SALT];
        let mut iv = [0u8; SALT];
        // Public values, from the policy's public generator.
        crate::random::public(&mut salt).map_err(|unavailable| unavailable.why)?;
        crate::random::public(&mut iv).map_err(|unavailable| unavailable.why)?;
        self.encrypted_with(passphrase, &salt, &iv)
    }

    /// [`Self::encrypted_pem`] under the given `salt` and `iv`: the same
    /// bytes for the same key, passphrase, salt and IV.
    fn encrypted_with(
        &self,
        passphrase: &SecretBox<str>,
        salt: &[u8; SALT],
        iv: &[u8; SALT],
    ) -> Result<SecretString, Refused> {
        let mut derived = SecretBox::new(Box::new([0u8; 32]));
        atomos_openssl::pkcs5::scrypt(
            passphrase.expose_secret().as_bytes(),
            salt,
            SCRYPT_N,
            SCRYPT_R,
            SCRYPT_P,
            SCRYPT_MEMORY,
            derived.expose_secret_mut(),
        )?;
        let plain = SecretBox::new(Box::new(self.key.private_key_to_pkcs8()?));
        let encrypted = atomos_openssl::symm::encrypt_pbes2(
            derived.expose_secret(),
            iv,
            plain.expose_secret(),
        )?;
        let der = der::encrypted_key_info(salt, iv, &encrypted);
        let encoded = crate::base64::encode(&der);
        let lines: Vec<&str> = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap_or_default())
            .collect();
        Ok(SecretString::from(format!(
            "-----BEGIN {LABEL}-----\n{}\n-----END {LABEL}-----\n",
            lines.join("\n")
        )))
    }
}

/// The DER of an `EncryptedPrivateKeyInfo` (RFC 5958, RFC 8018, RFC 7914):
/// the structure around what OpenSSL encrypted, written field by field.
mod der {
    use super::{SCRYPT_N, SCRYPT_P, SCRYPT_R};

    /// PBES2, 1.2.840.113549.1.5.13.
    const PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
    /// scrypt, 1.3.6.1.4.1.11591.4.11.
    const SCRYPT: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x04, 0x0b];
    /// AES-256-CBC, 2.16.840.1.101.3.4.1.42.
    const AES_256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

    /// One element: its tag, its length, its content.
    pub(super) fn element(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let length = content.len();
        if length < 0x80 {
            out.push(u8::try_from(length).unwrap_or(0));
        } else {
            let bytes = length.to_be_bytes();
            let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(0);
            let significant = &bytes[first..];
            out.push(0x80 | u8::try_from(significant.len()).unwrap_or(0));
            out.extend_from_slice(significant);
        }
        out.extend_from_slice(content);
        out
    }

    fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
        element(0x30, &parts.concat())
    }

    /// A non-negative INTEGER, in as few bytes as it takes, a zero byte in
    /// front of one whose highest bit is set.
    pub(super) fn integer(value: u64) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len() - 1);
        let mut content = Vec::with_capacity(9);
        if bytes[first] & 0x80 != 0 {
            content.push(0);
        }
        content.extend_from_slice(&bytes[first..]);
        element(0x02, &content)
    }

    /// The whole structure, for `encrypted` under a key scrypt derived with
    /// `salt`, and AES-256-CBC's `iv`.
    pub(super) fn encrypted_key_info(salt: &[u8], iv: &[u8], encrypted: &[u8]) -> Vec<u8> {
        let scrypt = sequence(&[
            element(0x06, SCRYPT),
            sequence(&[
                element(0x04, salt),
                integer(SCRYPT_N),
                integer(SCRYPT_R),
                integer(SCRYPT_P),
            ]),
        ]);
        let aes = sequence(&[element(0x06, AES_256_CBC), element(0x04, iv)]);
        sequence(&[
            sequence(&[element(0x06, PBES2), sequence(&[scrypt, aes])]),
            element(0x04, encrypted),
        ])
    }
}

#[cfg(test)]
mod tests {
    use atomos_openssl::pkey::{Id, PKey};
    use atomos_secret::SecretBox;

    use super::der::{element, integer};
    use super::{PrivateKey, Unopened};

    /// The vault's pinned administrator's key
    /// (`atomos-vault/tests/fixtures/known/administrator.key`), written by
    /// the vault before the move, with its passphrase; and what OpenSSL's
    /// `openssl pkey -text` and `openssl asn1parse` read of it: the seed,
    /// scrypt's salt and AES-256-CBC's IV.
    const PINNED: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGbMFcGCSqGSIb3DQEFDTBKMCkGCSsGAQQB2kcECzAcBBCS2ZMbeY0UJcnZ8nTo
jDh6AgJAAAIBCAIBQDAdBglghkgBZQMEASoEENNYde+xump2MVpnprTLTbAEQPxg
oUA6UC0156EDZgEy3q/Iwi1hnjt/Nb9i+zsCyI9jzzFpL796WfE2L7OWchUSYr9m
Kn2u5pFSV5LdgA5hqWQ=
-----END ENCRYPTED PRIVATE KEY-----
";
    const PINNED_PASSPHRASE: &str = "the administrator's passphrase before the move";
    const PINNED_SEED: &str = "951f8a9e600a5fc5af976c42e4ec974b9ad27c15bd290d049b838bfbd9ed0dfc";
    const PINNED_SALT: &str = "92d9931b798d1425c9d9f274e88c387a";
    const PINNED_IV: &str = "d35875efb1ba6a76315a67a6b4cb4db0";

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(Box::from(text))
    }

    fn sixteen(text: &str) -> [u8; 16] {
        <[u8; 16]>::try_from(atomos_hexadecimal::decode::<Vec<u8>>(text).expect("hex"))
            .expect("16 bytes")
    }

    #[test]
    fn the_pinned_key_file_opens_and_is_written_again_byte_for_byte() {
        let key =
            PrivateKey::read_encrypted_pem(PINNED, &phrase(PINNED_PASSPHRASE)).expect("it opens");
        assert_eq!(
            atomos_hexadecimal::encode(key.key.raw_private_key().expect("the seed")),
            PINNED_SEED
        );
        let written = key
            .encrypted_with(
                &phrase(PINNED_PASSPHRASE),
                &sixteen(PINNED_SALT),
                &sixteen(PINNED_IV),
            )
            .expect("written");
        assert_eq!(written.expose_secret(), PINNED);
    }

    #[test]
    fn a_key_is_written_under_its_passphrase_and_opens_with_it_alone() {
        let key = PrivateKey {
            key: PKey::generate_ed25519().expect("a key"),
        };
        let written = key
            .encrypted_pem(&phrase("a long passphrase"))
            .expect("written");
        assert!(
            written
                .expose_secret()
                .starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n")
        );
        // A blank line before it, as an editor may leave one.
        let read = PrivateKey::read_encrypted_pem(
            &format!("\n\n{}", written.expose_secret()),
            &phrase("a long passphrase"),
        )
        .expect("it opens");
        assert_eq!(
            read.key.raw_private_key().expect("seed"),
            key.key.raw_private_key().expect("seed")
        );
        let refused = PrivateKey::read_encrypted_pem(written.expose_secret(), &phrase("another"))
            .expect_err("refused");
        assert_eq!(refused, Unopened::Passphrase);
        assert_eq!(refused.to_string(), "the passphrase does not open the key");
        // Twice written, a new salt and IV each time.
        assert_ne!(
            key.encrypted_pem(&phrase("a long passphrase"))
                .expect("again")
                .expose_secret(),
            written.expose_secret()
        );
    }

    #[test]
    fn a_key_in_the_clear_or_no_key_under_the_label_is_refused_as_such() {
        let clear = PKey::generate_ed25519()
            .and_then(|key| key.private_key_to_pem_pkcs8())
            .expect("a key in the clear");
        let refused = PrivateKey::read_encrypted_pem(
            &String::from_utf8(clear).expect("text"),
            &phrase("anything"),
        )
        .expect_err("refused");
        assert_eq!(refused, Unopened::Clear);
        assert_eq!(
            refused.to_string(),
            "the key is not kept encrypted under a passphrase, `ENCRYPTED PRIVATE KEY`"
        );
        let damaged = PINNED.replace("MIGb", "MIGc");
        assert_eq!(
            PrivateKey::read_encrypted_pem(&damaged, &phrase(PINNED_PASSPHRASE))
                .expect_err("refused"),
            Unopened::Passphrase
        );
    }

    #[test]
    fn a_key_of_another_kind_opens_as_that_kind() {
        // The kind is the caller's to hold it to: an X25519 key, which
        // OpenSSL's own writer encrypted, opens as one.
        let x25519 = PKey::generate_x25519()
            .and_then(|key| {
                key.private_key_to_pem_pkcs8_passphrase(
                    atomos_openssl::symm::Cipher::aes_256_cbc(),
                    b"a passphrase",
                )
            })
            .expect("an X25519 key");
        let read = PrivateKey::read_encrypted_pem(
            &String::from_utf8(x25519).expect("text"),
            &phrase("a passphrase"),
        )
        .expect("it opens");
        assert_eq!(read.key.id(), Id::X25519);
    }

    #[test]
    fn a_length_and_an_integer_are_written_as_der_writes_them() {
        assert_eq!(element(0x04, &[1, 2]), [0x04, 2, 1, 2]);
        let long = element(0x04, &[0; 300]);
        assert_eq!(&long[..4], &[0x04, 0x82, 0x01, 0x2c]);
        assert_eq!(long.len(), 304);
        assert_eq!(element(0x04, &[0; 128])[..3], [0x04, 0x81, 0x80]);
        assert_eq!(integer(0), [0x02, 1, 0]);
        assert_eq!(integer(8), [0x02, 1, 8]);
        assert_eq!(integer(0x80), [0x02, 2, 0, 0x80]);
        assert_eq!(integer(16_384), [0x02, 2, 0x40, 0]);
    }
}
