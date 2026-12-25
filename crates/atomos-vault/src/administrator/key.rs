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
//! encrypts with it -- one operation of `atomos-cryptography`'s
//! ([`atomos_cryptography::key::PrivateKey::encrypted_pem`]), as are the
//! key, its signatures and the wrapping of the vault's key to it (decision
//! 0074).

use atomos_cryptography::key::{self, Kind, Unopened};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::ssh::wire::{self, ED25519_TEXT, KeyBlob};
use atomos_secret::{SecretBox, SecretString};

use super::{Error, unusable};

/// How long an Ed25519 signature is, in bytes: what an SSH signature of an
/// administrator's and one of the SSH host authority's certificates hold.
pub(crate) const ED25519_SIGNATURE: usize = 64;

/// The PEM label of an encrypted PKCS#8 key, the one form read.
const LABEL: &str = "ENCRYPTED PRIVATE KEY";

/// An administrator's public key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    /// The 32 bytes of the Ed25519 point.
    raw: [u8; wire::POINT],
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
        if kind != ED25519_TEXT {
            return Err(Error::Key {
                why: format!(
                    "it is {kind:?}, and an administrator's key is Ed25519, `{ED25519_TEXT}`, as \
                     `atomos admin init` makes it"
                ),
            });
        }
        let blob = atomos_cryptography::base64::decode(encoded).map_err(|_| Error::Key {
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
        match KeyBlob::read(blob) {
            Ok(KeyBlob::Ed25519(raw)) => Ok(Self::from_point(raw)),
            Err(error @ wire::Error::Point { .. }) => Err(Error::Key {
                why: error.to_string(),
            }),
            _ => Err(Error::Key {
                why: "the key's bytes are not an Ed25519 key's, `ssh-ed25519` and 32 bytes"
                    .to_owned(),
            }),
        }
    }

    /// The key whose point is `raw`: an Ed25519 public half, which every 32
    /// bytes are as SSH carries one.
    pub(crate) fn from_point(raw: [u8; wire::POINT]) -> Self {
        Self { raw }
    }

    /// Its 32 bytes: what a machine judges an administrator's admission
    /// certificate by (decision 0098).
    #[must_use]
    pub fn raw(&self) -> &[u8; wire::POINT] {
        &self.raw
    }

    /// The key in the wire encoding: what a signature carries and what its
    /// fingerprint is the digest of.
    #[must_use]
    pub fn blob(&self) -> Vec<u8> {
        wire::ed25519_blob(&self.raw)
    }

    /// Its fingerprint as `ssh-keygen -l` says it: `SHA256:` and the digest
    /// of its blob in base64, the padding left off.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let digest = atomos_cryptography::digest::standard(
            atomos_cryptography::digest::Standard::OpenSshFingerprint,
            &self.blob(),
        );
        format!(
            "SHA256:{}",
            atomos_cryptography::base64::encode_unpadded(&digest)
        )
    }

    /// Whether `signature` is this key's over `message`.
    pub(crate) fn verifies(&self, signature: &[u8], message: &[u8]) -> bool {
        signature.len() == ED25519_SIGNATURE
            && key::PublicKey::ed25519(&self.raw).is_ok_and(|key| key.verify(message, signature))
    }
}

impl std::fmt::Display for PublicKey {
    /// `ssh-ed25519 <base64>`, as an `authorized_keys` line or a `.pub` file
    /// has it.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{ED25519_TEXT} {}",
            atomos_cryptography::base64::encode(&self.blob())
        )
    }
}

/// An administrator's private key, open: what signs and opens the vault.
#[derive(Clone)]
pub struct PrivateKey {
    /// The cryptography's, which OpenSSL wipes when it goes.
    key: key::PrivateKey,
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
    /// A new administrator's key, from the machine's randomness: the
    /// register's [`KeyKind::Administrator`].
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where OpenSSL cannot make one.
    pub fn generate() -> Result<Self, Error> {
        Self::made(KeyKind::Administrator)
    }

    /// A new key of `kind`, an administrator's, of the purpose of every
    /// signature: Ed25519.
    pub(super) fn made(kind: KeyKind) -> Result<Self, Error> {
        let key = key::PrivateKey::made(kind).map_err(unusable("no Ed25519 key could be made"))?;
        Ok(Self { key })
    }

    /// The key whose 32-byte seed is `seed` (RFC 8032, section 5.1.5): what
    /// the recovery engine derives from the project's recovery key's words.
    pub(super) fn from_seed(seed: &[u8; key::SEED]) -> Result<Self, Error> {
        let key = key::PrivateKey::ed25519_from_seed(seed)
            .map_err(unusable("no Ed25519 key could be made of the seed"))?;
        Ok(Self { key })
    }

    /// The cryptography's key: what issues an admission certificate, by
    /// `atomos-pki`'s profile.
    pub(super) fn signing(&self) -> &key::PrivateKey {
        &self.key
    }

    /// Its 32-byte seed, in a box that wipes it: what a recovery key's
    /// printed form writes, read back by the key's own tests alone since
    /// the admission is issued by `atomos-pki`'s profile.
    #[cfg(test)]
    pub(super) fn seed(&self) -> Result<SecretBox<[u8; key::SEED]>, Error> {
        self.key
            .ed25519_seed()
            .map_err(unusable("the key's seed could not be read"))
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
        let key = key::PrivateKey::read_encrypted_pem(written, passphrase).map_err(|unopened| {
            match unopened {
                Unopened::Clear => Error::Key {
                    why: format!(
                        "an administrator's key is kept encrypted under a passphrase, \
                         `{LABEL}`, and this file is not"
                    ),
                },
                Unopened::Passphrase => Error::Passphrase,
            }
        })?;
        if key.kind() != Some(Kind::Ed25519) {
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
        self.key.encrypted_pem(passphrase).map_err(unusable(
            "the key could not be written under its passphrase",
        ))
    }

    /// Its public half.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where OpenSSL cannot say it.
    pub fn public(&self) -> Result<PublicKey, Error> {
        let raw = self
            .key
            .public()
            .and_then(|public| public.raw())
            .map_err(unusable("the key's public half could not be read"))?;
        let raw = <[u8; wire::POINT]>::try_from(raw)
            .ok()
            .ok_or(Error::Unusable {
                what: "the key's public half is not an Ed25519 key's length".to_owned(),
            })?;
        Ok(PublicKey { raw })
    }

    /// Its Ed25519 signature over `message`.
    pub(super) fn signed(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.key
            .sign(message)
            .map_err(unusable("the key could not sign"))
    }

    /// The key itself: what the vault's key is unwrapped with.
    pub(super) fn key(&self) -> &key::PrivateKey {
        &self.key
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::key;
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_secret::SecretBox;

    use super::{PrivateKey, PublicKey};
    use crate::administrator::Error;

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(Box::from(text))
    }

    /// Verifies: REQ-VAULT-193. Technique: partition. Oracle: reference (ssh-keygen -l's
    /// fingerprint of the same key).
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

    /// Verifies: REQ-VAULT-193. Technique: syntax. Oracle: specification.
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

    /// Verifies: REQ-VAULT-193. Technique: partition. Oracle: relation.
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

    /// Verifies: REQ-VAULT-193. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_in_the_clear_or_of_another_kind_is_refused() {
        let clear = key::PrivateKey::made(KeyKind::Administrator)
            .and_then(|key| key.pem())
            .expect("a key in the clear");
        let refused =
            PrivateKey::read(clear.expose_secret(), &phrase("anything")).expect_err("refused");
        assert!(matches!(&refused, Error::Key { why } if why.contains("encrypted")));
        let p384 = key::PrivateKey::made(KeyKind::probe(key::Kind::EcdsaP384))
            .and_then(|key| key.encrypted_pem(&phrase("a passphrase")))
            .expect("a P-384 key under a passphrase");
        let refused =
            PrivateKey::read(p384.expose_secret(), &phrase("a passphrase")).expect_err("refused");
        assert!(matches!(&refused, Error::Key { why } if why.contains("not an Ed25519")));
    }

    /// Verifies: REQ-VAULT-193. Technique: partition. Oracle: reference (RFC 8032, 7.1, test 1).
    #[test]
    fn a_seed_makes_the_key_it_is_the_seed_of() {
        // RFC 8032, section 7.1, test 1: the seed and its public key.
        let seed: [u8; 32] = atomos_hexadecimal::decode(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
        .expect("hex");
        let key = PrivateKey::from_seed(&seed).expect("a key");
        assert_eq!(
            atomos_hexadecimal::encode(key.public().expect("public").raw()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        assert_eq!(key.seed().expect("its seed").expose_secret(), &seed);
    }

    /// Verifies: REQ-SIGN-123. Technique: partition. Oracle: specification.
    #[test]
    fn a_signature_of_another_length_never_verifies() {
        let key = PrivateKey::generate().expect("a key");
        let public = key.public().expect("public");
        let signature = key.signed(b"message").expect("signed");
        assert!(public.verifies(&signature, b"message"));
        assert!(!public.verifies(&signature, b"another"));
        assert!(!public.verifies(&signature[..63], b"message"));
    }
}
