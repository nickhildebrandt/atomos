// SPDX-License-Identifier: Apache-2.0

//! The PCR policy key, and the signed policy every image carries (roadmap
//! M8.13, [decision 0065](../../../docs/decisions/0065-the-signed-pcr-policy.md)).
//!
//! What systemd's stub will measure of an image, and the policy it is signed
//! for, are the image format's
//! ([`atomos_image::pcr`]); this is the key and the signature, as
//! [`crate::secure_boot`] is for Authenticode.
//!
//! What is decided here:
//!
//! - **A machine's own key**, never the db key, which every machine of a
//!   project shares: an image another machine of the project signed would
//!   open what this one sealed.
//! - **RSA-2048 with the exponent 65537, PKCS #1 v1.5 over SHA-256** of the
//!   policy: systemd 257 hands the TPM an RSASSA signature over SHA-256 and
//!   no other kind (`tpm2_policy_authorize`), so no elliptic curve; and
//!   RSA-2048 with that exponent is the one RSA key the PC Client TPM profile
//!   has every TPM load -- 3072 bits is optional there, and a machine whose
//!   TPM does not load the key opens nothing. Q-202's exception, with this
//!   reason. The scheme is deterministic too, so the same image is signed
//!   into the same bytes (§13).
//! - **The image names the key it was signed with** (`.pcrpkey`), and a
//!   signature is made only over an image that names this key.

use atomos_cryptography::Refused;
use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
use atomos_image::pcr;
use atomos_image::uki::{self, Section};

use crate::der;

/// How large the key is, in bits.
pub const KEY_BITS: u32 = 2048;

/// The key's public exponent, `2^16 + 1`: the one every TPM loads, which
/// TPM2 also writes as nought.
pub const EXPONENT: u32 = 65_537;

/// What could not be signed, or signed with.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The key is not one a TPM loads.
    #[error("the PCR policy key is not usable: {why}")]
    Unusable {
        /// What is wrong with it.
        why: String,
    },

    /// The image names another key, or none.
    #[error(
        "the image's .pcrpkey is not the public half of the PCR policy key it is signed with: a \
         policy no machine would check"
    )]
    Mismatched,

    /// The image could not be read, or measured.
    #[error(transparent)]
    Measured(#[from] pcr::Error),

    /// OpenSSL could not make, write or use the key: what it said, as
    /// words (decision 0074), never an object of its own that could say
    /// more.
    #[error("the PCR policy key could not be made, written or used")]
    Unmade(#[from] Refused),
}

impl From<uki::Error> for Error {
    fn from(error: uki::Error) -> Self {
        Self::Measured(pcr::Error::Uki(error))
    }
}

/// The key a machine's images sign their PCR policy with: RSA-2048, its
/// exponent 65537.
pub struct PolicyKey {
    key: PrivateKey,
    /// What systemd names it by: [`PolicyKey::fingerprint`].
    fingerprint: [u8; 32],
}

impl std::fmt::Debug for PolicyKey {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("PolicyKey").finish_non_exhaustive()
    }
}

impl PolicyKey {
    /// The key, as PKCS #8 in PEM.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for what is no private key, a key of another
    /// kind, or an RSA key of another size or exponent: every TPM loads
    /// RSA-2048 with the exponent 65537.
    pub fn new(pem: &str) -> Result<Self, Error> {
        let key = PrivateKey::read_pem(pem.as_bytes()).map_err(|error| Error::Unusable {
            why: format!(
                "it is not a private key in PEM: {}",
                atomos_error::said(&error)
            ),
        })?;
        Self::checked(key)
    }

    /// `key`, where it is RSA-2048 with the exponent 65537, with what
    /// systemd names it by.
    fn checked(key: PrivateKey) -> Result<Self, Error> {
        let public = key.public()?;
        let Some((modulus, exponent)) = public.rsa_components() else {
            return Err(Error::Unusable {
                why: format!("it is not an RSA key; a TPM loads RSA-{KEY_BITS}"),
            });
        };
        let bits = public.bits();
        if bits != KEY_BITS {
            return Err(Error::Unusable {
                why: format!("it is RSA-{bits}; a TPM loads RSA-{KEY_BITS}"),
            });
        }
        if exponent != EXPONENT.to_be_bytes()[1..] {
            return Err(Error::Unusable {
                why: format!(
                    "its exponent is 0x{}; every TPM loads the exponent {EXPONENT}, and not \
                     every TPM another",
                    hex::encode(&exponent)
                ),
            });
        }
        // The public half as PKCS #1 writes it: a SEQUENCE of the modulus
        // and the exponent, each an unsigned INTEGER.
        let pkcs1 = der::sequence(&[&der::unsigned(&modulus), &der::unsigned(&exponent)]);
        Ok(Self {
            key,
            fingerprint: atomos_cryptography::digest::sha256(&pkcs1),
        })
    }

    /// A key nobody has seen: what a machine's first build makes.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL cannot make one.
    pub fn generate() -> Result<Self, Error> {
        Self::checked(PrivateKey::generate(Kind::Rsa(RsaBits::B2048))?)
    }

    /// The key as PKCS #8 in PEM: what is kept, and [`Self::new`] reads.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL cannot write it.
    pub fn private_pem(&self) -> Result<atomos_secret::SecretString, Error> {
        Ok(self.key.pem()?)
    }

    /// The public half, as `SubjectPublicKeyInfo` in PEM: what `.pcrpkey`
    /// carries, and a machine seals its secrets to.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL cannot write it.
    pub fn public_pem(&self) -> Result<Vec<u8>, Error> {
        Ok(self.key.public()?.pem()?.into_bytes())
    }

    /// What systemd names the key by: SHA-256 of its public half as PKCS #1
    /// writes it.
    ///
    /// # Errors
    ///
    /// None: the digest is taken when the key is read or made.
    pub fn fingerprint(&self) -> Result<[u8; 32], Error> {
        Ok(self.fingerprint)
    }

    /// What `.pcrsig` carries for `image`, a whole UKI whose `.pcrpkey` is
    /// this key's: its policy, signed.
    ///
    /// # Errors
    ///
    /// [`Error::Mismatched`] for an image that names another key, or none;
    /// [`Error::Measured`] for one that cannot be measured.
    pub fn signed(&self, image: &[u8]) -> Result<Vec<u8>, Error> {
        let named = match uki::carried(image, Section::PcrPublicKey) {
            Ok(named) => named,
            Err(uki::Error::Missing(_)) => return Err(Error::Mismatched),
            Err(error) => return Err(error.into()),
        };
        if named != self.public_pem()?.as_slice() {
            return Err(Error::Mismatched);
        }
        let policy = pcr::policy_of(image)?;
        // RSA PKCS #1 v1.5 over SHA-256, the scheme of the key's kind.
        let signature = self.key.sign(&policy)?;
        let signed = pcr::Signed { policy, signature };
        Ok(pcr::written(&self.fingerprint()?, &signed))
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::key::{Kind, PrivateKey, PublicKey, RsaBits};

    use super::{EXPONENT, Error, KEY_BITS, PolicyKey};

    /// Decision 0074: an OpenSSL refusal leaves the error as OpenSSL's
    /// words, held as `atomos_cryptography::Refused`, beneath what failed
    /// (the oracle is OpenSSL's own words for the refusal).
    #[test]
    fn an_openssl_refusal_is_said_as_its_words_beneath_the_failure() {
        let refused = PrivateKey::read_pem(b"not a key").expect_err("refused");
        let words = atomos_error::said(&refused);
        let error = Error::from(refused);
        assert!(matches!(error, Error::Unmade(_)));
        assert_eq!(
            atomos_error::said(&error),
            format!("the PCR policy key could not be made, written or used: {words}")
        );
    }

    /// Verifies: REQ-SIGN-83. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_is_rsa_2048_kept_as_pkcs_8_and_read_back_the_same() {
        let key = PolicyKey::generate().expect("a key");
        let kept = key.private_pem().expect("written");
        let kept = kept.expose_secret();
        assert!(kept.starts_with("-----BEGIN PRIVATE KEY-----"), "PKCS #8");
        let read = PolicyKey::new(kept).expect("read back");
        assert_eq!(
            read.fingerprint().expect("a print"),
            key.fingerprint().expect("a print")
        );
        let public = key.public_pem().expect("public");
        assert_eq!(read.public_pem().expect("public"), public);
        assert!(public.starts_with(b"-----BEGIN PUBLIC KEY-----"));
        let public = PublicKey::read_pem(&public).expect("SPKI");
        assert_eq!(public.bits(), KEY_BITS);
        assert_eq!(public.kind(), Some(Kind::Rsa(RsaBits::B2048)));
        let (_, exponent) = public.rsa_components().expect("RSA");
        assert_eq!(exponent, EXPONENT.to_be_bytes()[1..]);
        // Printed, nothing of the key.
        assert_eq!(format!("{key:?}"), "PolicyKey { .. }");
        // Two keys made are two.
        assert_ne!(
            PolicyKey::generate()
                .expect("a key")
                .fingerprint()
                .expect("a print"),
            key.fingerprint().expect("a print")
        );
    }

    /// Verifies: REQ-SIGN-138. Technique: differential. Oracle: reference (the `openssl` command).
    #[test]
    fn the_fingerprint_is_the_sha_256_of_the_public_half_as_pkcs_1_writes_it() {
        // systemd's `pkfp`, which names the key a signature is by: held to
        // the `openssl` command's PKCS #1 of the same key.
        let key = PolicyKey::generate().expect("a key");
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("public.pem");
        std::fs::write(&path, key.public_pem().expect("public")).expect("written");
        let written = atomos_testkit::run::command("openssl")
            .args([
                "rsa",
                "-pubin",
                "-RSAPublicKey_out",
                "-outform",
                "DER",
                "-in",
            ])
            .arg(&path)
            .output()
            .expect("openssl runs");
        assert!(written.status.success());
        assert_eq!(
            key.fingerprint().expect("a print"),
            atomos_cryptography::digest::sha256(&written.stdout)
        );
    }

    /// A key the `openssl` command makes with `options` to `genpkey`, as
    /// PKCS #8 in PEM: a key atomos-cryptography makes none of.
    fn made_by_openssl(options: &[&str]) -> Vec<u8> {
        let made = atomos_testkit::run::command("openssl")
            .arg("genpkey")
            .args(options)
            .output()
            .expect("openssl runs");
        assert!(made.status.success());
        made.stdout
    }

    /// Verifies: REQ-SIGN-83. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn what_is_no_rsa_2048_key_of_the_exponent_65537_is_refused_naming_why() {
        let refused = |pem: &[u8]| match PolicyKey::new(std::str::from_utf8(pem).expect("text")) {
            Err(Error::Unusable { why }) => why,
            other => panic!("taken: {other:?}"),
        };
        assert!(refused(b"not a key").contains("not a private key"));
        let pem = PrivateKey::generate(Kind::Rsa(RsaBits::B3072))
            .expect("a key")
            .pem()
            .expect("written");
        assert!(refused(pem.expose_secret().as_bytes()).contains("RSA-3072"));
        let pem = made_by_openssl(&["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]);
        assert!(refused(&pem).contains("not an RSA key"));
        // RSA-2048 with the exponent 3, which a TPM may refuse to load.
        let pem = made_by_openssl(&[
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-pkeyopt",
            "rsa_keygen_pubexp:3",
        ]);
        let why = refused(&pem);
        assert!(
            why.contains("its exponent is 0x03") && why.contains("65537"),
            "{why}"
        );
    }
}
