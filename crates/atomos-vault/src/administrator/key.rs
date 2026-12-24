// SPDX-License-Identifier: Apache-2.0

//! An administrator's key: Ed25519, its public half written as OpenSSH
//! writes it -- `ssh-ed25519 AAAA...` -- and its private half kept under the
//! person's passphrase as an encrypted PKCS#8 file, which OpenSSH reads too
//! ([decision 0060](../../../../docs/decisions/0060-the-administrators-keys.md)).
//!
//! OpenSSH's own format for a private key derives the key that encrypts it
//! with `bcrypt_pbkdf`, which OpenSSL does not have and §4 does not let
//! this project write. PKCS#8 with PBES2 is the standard OpenSSL writes and
//! reads, and `ssh-keygen`, `ssh` and Git's signing read it as they read
//! their own: scrypt derives the key from the passphrase, AES-256-CBC
//! encrypts with it. The structure is DER written here field by field --
//! OpenSSL's own writer offers PBKDF2 alone -- and OpenSSL reads it back.

use atomos_secret::{SecretBox, SecretString};
use openssl::bn::{BigNum, BigNumContext};
use openssl::pkey::{Id, PKey, Private};
use openssl::sign::{Signer, Verifier};
use openssl::symm::Cipher;

use super::{Error, unusable};
use crate::wire::{Reader, put_string};

/// The one kind of key an administrator holds.
pub(crate) const KIND: &str = "ssh-ed25519";

/// How long an Ed25519 key -- either half -- is, in bytes.
pub(crate) const ED25519: usize = 32;

/// How long an Ed25519 signature is, in bytes: what an SSH signature of an
/// administrator's and one of the SSH host authority's certificates hold.
pub(crate) const ED25519_SIGNATURE: usize = 64;

/// What scrypt costs to open the key with (RFC 7914): `N` 2^14 and `r` 8,
/// sixteen mebibytes, the most OpenSSL's reader of PKCS#8 -- and so
/// `ssh-keygen` -- lets a file ask for; and `p` 64 passes over it, a second
/// and a half on the machine this was measured on, as long as the vault's
/// passphrase took before it (decision 0060).
const SCRYPT_N: u64 = 16_384;
const SCRYPT_R: u64 = 8;
const SCRYPT_P: u64 = 64;

/// The memory scrypt is allowed, above what the parameters need.
const SCRYPT_MEMORY: u64 = 64 * 1024 * 1024;

/// The PEM label of an encrypted PKCS#8 key, the one form read.
const LABEL: &str = "ENCRYPTED PRIVATE KEY";

/// An administrator's public key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    /// The 32 bytes of the Ed25519 point.
    raw: [u8; ED25519],
}

impl PublicKey {
    /// A key as OpenSSH writes it on a line, `ssh-ed25519 <base64>`, and a
    /// comment after it if there is one -- which is not part of the key and
    /// is dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Key`], saying what about the line is not a key: another
    /// kind, base64 that is not, a blob of another shape.
    pub fn read(line: &str) -> Result<Self, Error> {
        let mut words = line.split_ascii_whitespace();
        let (Some(kind), Some(encoded)) = (words.next(), words.next()) else {
            return Err(Error::Key {
                why: "a key is written `ssh-ed25519 <base64>`, and this is not two words"
                    .to_owned(),
            });
        };
        if kind != KIND {
            return Err(Error::Key {
                why: format!(
                    "it is {kind:?}, and an administrator's key is Ed25519, `{KIND}`, as `atomos \
                     admin init` makes it"
                ),
            });
        }
        let blob = atomos_cryptography::base64::decode(encoded)
            .ok()
            .filter(|blob| atomos_cryptography::base64::encode(blob) == encoded)
            .ok_or_else(|| Error::Key {
                why: "what follows `ssh-ed25519` is not base64".to_owned(),
            })?;
        Self::from_blob(&blob)
    }

    /// A key in the wire encoding, as a signature carries it.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] where it is not an Ed25519 key's.
    pub fn from_blob(blob: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(blob);
        let kind = reader.string();
        let raw = reader.string();
        match (kind, raw) {
            (Some(kind), Some(raw)) if kind == KIND.as_bytes() && reader.is_done() => {
                let raw: [u8; ED25519] = raw.try_into().map_err(|_| Error::Key {
                    why: format!(
                        "an Ed25519 key is {ED25519} bytes, and this is {}",
                        raw.len()
                    ),
                })?;
                Ok(Self { raw })
            }
            _ => Err(Error::Key {
                why: "the key's bytes are not an Ed25519 key's, `ssh-ed25519` and 32 bytes"
                    .to_owned(),
            }),
        }
    }

    /// Its 32 bytes: what a machine judges an administrator's admission
    /// certificate by (decision 0098).
    #[must_use]
    pub fn raw(&self) -> &[u8; ED25519] {
        &self.raw
    }

    /// The key in the wire encoding: what a signature carries and what its
    /// fingerprint is the digest of.
    #[must_use]
    pub fn blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(51);
        put_string(&mut out, KIND.as_bytes());
        put_string(&mut out, &self.raw);
        out
    }

    /// Its fingerprint as `ssh-keygen -l` says it: `SHA256:` and the digest
    /// of its blob in base64, the padding left off.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let digest =
            atomos_cryptography::base64::encode(&atomos_cryptography::digest::sha256(&self.blob()));
        format!("SHA256:{}", digest.trim_end_matches('='))
    }

    /// Whether `signature` is this key's over `message`.
    pub(crate) fn verifies(&self, signature: &[u8], message: &[u8]) -> bool {
        let checked = (|| {
            let key = PKey::public_key_from_raw_bytes(&self.raw, Id::ED25519)?;
            Verifier::new_without_digest(&key)?.verify_oneshot(signature, message)
        })();
        signature.len() == ED25519_SIGNATURE && checked.unwrap_or(false)
    }

    /// The X25519 key the vault is encrypted to for this key: the same point
    /// on the curve's Montgomery form, by the map RFC 7748 (section 4.1)
    /// gives -- `u = (1 + y) / (1 - y)` -- over public values alone, with
    /// OpenSSL's arithmetic. What the private half's own X25519 key is, as
    /// [`PrivateKey::recipient`] makes it; age makes the same of an SSH key.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] for bytes that are no point: `y` the field's prime or
    /// above, or 1, which has no counterpart.
    pub(crate) fn recipient(&self) -> Result<[u8; ED25519], Error> {
        let mut big_endian = self.raw;
        big_endian[ED25519 - 1] &= 0x7f;
        big_endian.reverse();
        let mapped = (|| {
            let mut context = BigNumContext::new()?;
            // 2^255 - 19.
            let prime = BigNum::from_hex_str(
                "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
            )?;
            let y = BigNum::from_slice(&big_endian)?;
            if y.ucmp(&prime) != std::cmp::Ordering::Less {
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
            Ok::<_, openssl::error::ErrorStack>(Some(little_endian))
        })();
        mapped
            .ok()
            .flatten()
            .and_then(|bytes| <[u8; ED25519]>::try_from(bytes).ok())
            .ok_or_else(|| Error::Key {
                why: "its bytes are no point of the curve".to_owned(),
            })
    }
}

impl std::fmt::Display for PublicKey {
    /// `ssh-ed25519 <base64>`, as an `authorized_keys` line or a `.pub` file
    /// has it.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{KIND} {}",
            atomos_cryptography::base64::encode(&self.blob())
        )
    }
}

/// An administrator's private key, open: what signs and opens the vault.
#[derive(Clone)]
pub struct PrivateKey {
    /// OpenSSL's, which wipes it when it goes.
    key: PKey<Private>,
}

impl std::fmt::Debug for PrivateKey {
    /// Its public half's fingerprint, and nothing of the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PrivateKey")
            .field(
                "public",
                &self.public().map_or(String::new(), |key| key.fingerprint()),
            )
            .finish()
    }
}

impl PrivateKey {
    /// A new key, from the machine's randomness.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where OpenSSL cannot make one.
    pub fn generate() -> Result<Self, Error> {
        let key = PKey::generate_ed25519().map_err(unusable("no Ed25519 key could be made"))?;
        Ok(Self { key })
    }

    /// The key whose 32-byte seed is `seed` (RFC 8032, section 5.1.5): what
    /// the recovery engine derives from the project's recovery key's words.
    pub(super) fn from_seed(seed: &[u8; ED25519]) -> Result<Self, Error> {
        let key = PKey::private_key_from_raw_bytes(seed, Id::ED25519)
            .map_err(unusable("no Ed25519 key could be made of the seed"))?;
        Ok(Self { key })
    }

    /// Its 32-byte seed, in a box that wipes it: what a recovery key's
    /// printed form writes, and what issues an admission certificate.
    pub(super) fn seed(&self) -> Result<SecretBox<[u8; ED25519]>, Error> {
        let raw = SecretBox::new(Box::new(
            self.key
                .raw_private_key()
                .map_err(unusable("the key's seed could not be read"))?,
        ));
        let held = <&[u8; ED25519]>::try_from(raw.expose_secret().as_slice())
            .ok()
            .ok_or(Error::Unusable {
                what: "the key's seed is not an Ed25519 seed's length".to_owned(),
            })?;
        let mut seed = SecretBox::new(Box::new([0u8; ED25519]));
        seed.expose_secret_mut().copy_from_slice(held);
        Ok(seed)
    }

    /// The key in `written`, an encrypted PKCS#8 file, opened with
    /// `passphrase`.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] for a file that is no encrypted key -- one in the
    /// clear among them, which a key of an administrator never is -- or one
    /// of another kind; [`Error::Passphrase`] where the passphrase does not
    /// open it.
    pub fn read(written: &str, passphrase: &SecretBox<str>) -> Result<Self, Error> {
        if !written
            .trim_start()
            .starts_with(&format!("-----BEGIN {LABEL}-----"))
        {
            return Err(Error::Key {
                why: format!(
                    "an administrator's key is kept encrypted under a passphrase, `{LABEL}`, \
                     and this file is not"
                ),
            });
        }
        let key = PKey::private_key_from_pem_passphrase(
            written.as_bytes(),
            passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| Error::Passphrase)?;
        if key.id() != Id::ED25519 {
            return Err(Error::Key {
                why: "it is not an Ed25519 key".to_owned(),
            });
        }
        Ok(Self { key })
    }

    /// The key as its file holds it: encrypted PKCS#8 under `passphrase`,
    /// in PEM, as OpenSSH reads it.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where randomness, the derivation or the cipher
    /// fails.
    pub fn written(&self, passphrase: &SecretBox<str>) -> Result<SecretString, Error> {
        let mut salt = [0u8; 16];
        let mut iv = [0u8; 16];
        // Public values, from the policy's public generator.
        atomos_cryptography::random::public(&mut salt).map_err(unsalted)?;
        atomos_cryptography::random::public(&mut iv).map_err(unsalted)?;
        let mut derived = SecretBox::new(Box::new([0u8; 32]));
        openssl::pkcs5::scrypt(
            passphrase.expose_secret().as_bytes(),
            &salt,
            SCRYPT_N,
            SCRYPT_R,
            SCRYPT_P,
            SCRYPT_MEMORY,
            derived.expose_secret_mut(),
        )
        .map_err(unusable("the key could not be derived from the passphrase"))?;
        let plain = SecretBox::new(Box::new(
            self.key
                .private_key_to_pkcs8()
                .map_err(unusable("the key could not be written"))?,
        ));
        let encrypted = openssl::symm::encrypt(
            Cipher::aes_256_cbc(),
            derived.expose_secret(),
            Some(&iv),
            plain.expose_secret(),
        )
        .map_err(unusable("the key could not be encrypted"))?;
        let der = der::encrypted_key_info(&salt, &iv, &encrypted);
        let encoded = atomos_cryptography::base64::encode(&der);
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

    /// Its public half.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where OpenSSL cannot say it.
    pub fn public(&self) -> Result<PublicKey, Error> {
        let raw = self
            .key
            .raw_public_key()
            .map_err(unusable("the key's public half could not be read"))?;
        let raw = <[u8; ED25519]>::try_from(raw).ok().ok_or(Error::Unusable {
            what: "the key's public half is not an Ed25519 key's length".to_owned(),
        })?;
        Ok(PublicKey { raw })
    }

    /// Its Ed25519 signature over `message`.
    pub(super) fn signed(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Signer::new_without_digest(&self.key)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(message))
            .map_err(unusable("the key could not sign"))
    }

    /// The X25519 key the vault is opened with for this key: the first half
    /// of SHA-512 over its seed, which is the scalar Ed25519 itself signs
    /// with (RFC 8032, section 5.1.5) -- and so the secret of the point
    /// [`PublicKey::recipient`] maps the public half to.
    pub(crate) fn recipient(&self) -> Result<PKey<Private>, Error> {
        let seed = self
            .key
            .raw_private_key()
            .map_err(unusable("the key's seed could not be read"))?;
        let seed = SecretBox::new(Box::new(seed));
        let digest = SecretBox::new(Box::new(openssl::sha::sha512(seed.expose_secret())));
        PKey::private_key_from_raw_bytes(&digest.expose_secret()[..32], Id::X25519)
            .map_err(unusable("the key's X25519 half could not be made"))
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

/// No randomness for a salt or an IV, said as the key's other failures are.
fn unsalted(error: atomos_cryptography::random::Unavailable) -> Error {
    let atomos_cryptography::random::Unavailable { why } = error;
    Error::Unusable {
        what: format!("the key could not be salted: {why}"),
    }
}

#[cfg(test)]
mod tests {
    use atomos_secret::SecretBox;
    use openssl::derive::Deriver;
    use openssl::pkey::{Id, PKey};

    use super::{PrivateKey, PublicKey, unsalted};
    use crate::administrator::Error;

    #[test]
    fn a_machine_without_randomness_is_said_as_an_unusable_key() {
        let said = unsalted(atomos_cryptography::random::Unavailable {
            why: openssl::error::ErrorStack::get().into(),
        });
        assert!(
            matches!(&said, Error::Unusable { what } if what.starts_with("the key could not be salted: ")),
            "{said:?}"
        );
    }

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(Box::from(text))
    }

    #[test]
    fn a_public_key_is_read_as_openssh_writes_it_and_written_back() {
        let line =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk";
        let key = PublicKey::read(&format!("{line} nick@laptop")).expect("a key");
        assert_eq!(key.to_string(), line);
        // ssh-keygen -l said this of the same key.
        assert_eq!(
            key.fingerprint(),
            "SHA256:08lqAB+AvvpQgj1Y+zzYkfiN9L8mrn/GOW6d5mvArj8"
        );
        assert_eq!(PublicKey::from_blob(&key.blob()).expect("a blob"), key);
    }

    #[test]
    fn a_line_that_is_no_administrator_s_key_says_what_it_is_instead() {
        for (line, said) in [
            ("", "two words"),
            ("ssh-ed25519", "two words"),
            ("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ", "Ed25519"),
            ("ssh-ed25519 not-base64!", "not base64"),
            ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5", "not an Ed25519 key's"),
            (
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAAT4=",
                "32 bytes, and this is 1",
            ),
        ] {
            let refused = PublicKey::read(line).expect_err(line);
            assert!(
                matches!(&refused, Error::Key { why } if why.contains(said)),
                "{line:?}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    #[test]
    fn a_private_key_is_written_under_its_passphrase_and_read_back() {
        let key = PrivateKey::generate().expect("a key");
        let written = key.written(&phrase("a long passphrase")).expect("written");
        assert!(
            written
                .expose_secret()
                .starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n")
        );
        let read = PrivateKey::read(written.expose_secret(), &phrase("a long passphrase"))
            .expect("it opens");
        assert_eq!(
            read.public().expect("public"),
            key.public().expect("public")
        );
        assert!(matches!(
            PrivateKey::read(written.expose_secret(), &phrase("another")),
            Err(Error::Passphrase)
        ));
        assert!(format!("{read:?}").contains("SHA256:"));
    }

    #[test]
    fn a_key_in_the_clear_or_of_another_kind_is_refused() {
        let clear = PKey::generate_ed25519()
            .and_then(|key| key.private_key_to_pem_pkcs8())
            .expect("a key in the clear");
        let refused = PrivateKey::read(
            &String::from_utf8(clear).expect("text"),
            &phrase("anything"),
        )
        .expect_err("refused");
        assert!(matches!(&refused, Error::Key { why } if why.contains("encrypted")));
        let x25519 = PKey::generate_x25519()
            .and_then(|key| {
                key.private_key_to_pem_pkcs8_passphrase(
                    openssl::symm::Cipher::aes_256_cbc(),
                    b"a passphrase",
                )
            })
            .expect("an X25519 key");
        let refused = PrivateKey::read(
            &String::from_utf8(x25519).expect("text"),
            &phrase("a passphrase"),
        )
        .expect_err("refused");
        assert!(matches!(&refused, Error::Key { why } if why.contains("not an Ed25519")));
    }

    #[test]
    fn the_x25519_point_mapped_from_the_public_half_is_the_private_half_s() {
        // OpenSSL itself the oracle: the X25519 key made from the seed's
        // digest has the public point the map gives of the Ed25519 one, so
        // that a vault encrypted to the public key opens with the private.
        for _ in 0..32 {
            let key = PrivateKey::generate().expect("a key");
            let mapped = key.public().expect("public").recipient().expect("mapped");
            let own = key
                .recipient()
                .expect("its own")
                .raw_public_key()
                .expect("raw");
            assert_eq!(mapped.as_slice(), own.as_slice());
            // And the two agree on a secret, as the vault needs them to.
            let other = PKey::generate_x25519().expect("another");
            let mapped = PKey::public_key_from_raw_bytes(&mapped, Id::X25519).expect("a key");
            let mut one = Deriver::new(&other).expect("derive");
            one.set_peer(&mapped).expect("peer");
            let own = key.recipient().expect("own");
            let theirs =
                PKey::public_key_from_raw_bytes(&other.raw_public_key().expect("raw"), Id::X25519)
                    .expect("a key");
            let mut two = Deriver::new(&own).expect("derive");
            two.set_peer(&theirs).expect("peer");
            assert_eq!(
                one.derive_to_vec().expect("one"),
                two.derive_to_vec().expect("two")
            );
        }
    }

    #[test]
    fn bytes_that_are_no_point_have_no_recipient() {
        // y = 1, the neutral point, maps to nothing; y = p does not exist.
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(PublicKey { raw: one }.recipient().is_err());
        let mut prime = [0xffu8; 32];
        prime[0] = 0xed;
        prime[31] = 0x7f;
        assert!(PublicKey { raw: prime }.recipient().is_err());
    }

    #[test]
    fn a_signature_of_another_length_never_verifies() {
        let key = PrivateKey::generate().expect("a key");
        let public = key.public().expect("public");
        let signature = key.signed(b"message").expect("signed");
        assert!(public.verifies(&signature, b"message"));
        assert!(!public.verifies(&signature, b"another"));
        assert!(!public.verifies(&signature[..63], b"message"));
    }

    mod der {
        //! The DER the key's container is written in.

        use super::super::der::{element, integer};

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
}
