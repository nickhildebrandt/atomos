// SPDX-License-Identifier: Apache-2.0

//! Asymmetric keys: a private key and its public half, of the kinds the
//! policy names, each with the one signature scheme it is used with -- so
//! that no caller chooses a digest or a padding.
//!
//! A [`Kind`] is a key and its scheme at once: Ed25519 signs the message
//! itself (RFC 8032, pure), ECDSA over P-384 signs its SHA-384, and RSA --
//! only where a constraint outside atomos dictates it, Secure Boot's
//! firmware (EX-1) and the TPM's PCR policy (EX-3b) -- signs its SHA-256
//! with PKCS #1 v1.5's padding. A key of another kind can be read, to be
//! refused by name (a P-256 key, RSA with the exponent 3, DSA): its
//! [`PrivateKey::kind`] is `None`, and it signs nothing.
//!
//! Two verifications are a format's rather than a kind's, and say so by
//! their names: [`PublicKey::verify_rsa_with`], RSA PKCS #1 v1.5 over the
//! SHA-2 digest an OpenPGP signature packet names (EX-5), and
//! [`PublicKey::verify_rsa_revocation`], the same over the two digests an
//! OpenPGP revocation alone is honoured over ([decision 0024]). Neither
//! makes a signature.
//!
//! [decision 0024]: ../../../../docs/decisions/0024-a-verifier-of-our-own.md

pub(crate) mod agreement;
mod montgomery;
mod passphrase;

use atomos_openssl::bn::BigNum;
use atomos_openssl::ec::{EcGroup, EcKey};
use atomos_openssl::hash::MessageDigest;
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::{HasPublic, Id, PKey, PKeyRef, Private, Public};
use atomos_openssl::pkey_ctx::PkeyCtx;
use atomos_openssl::rsa::Padding;
use atomos_openssl::sign::{Signer, Verifier};
use atomos_secret::Zeroize as _;
use atomos_secret::{SecretBox, SecretString};

use crate::Refused;
use crate::digest::{Digested, Revoking, Sha2, SignatureDigest, message_digest};
use crate::policy::Digest;
use crate::policy::keys::{Algorithm, KeyKind};

pub use passphrase::Unopened;

/// A private key, OpenSSL's from the moment it is made or read, never
/// copied out and never printed: OpenSSL wipes it when it goes.
#[derive(Clone)]
pub struct PrivateKey {
    pub(crate) key: PKey<Private>,
}

/// A public key.
#[derive(Clone)]
pub struct PublicKey {
    pub(crate) key: PKey<Public>,
}

/// What a key is, and so which scheme it signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Ed25519, pure (RFC 8032): signs the message itself.
    Ed25519,
    /// ECDSA over P-384 with SHA-384, the signature DER-encoded (the
    /// policy's one classical curve).
    EcdsaP384,
    /// RSA, exponent 65537, signing with PKCS #1 v1.5 over SHA-256 -- only
    /// where a constraint outside atomos dictates RSA (EX-1 Secure Boot,
    /// EX-3b the PCR policy).
    Rsa(RsaBits),
}

/// The sizes of RSA key a [`Kind`] names, in bits of the modulus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RsaBits {
    /// 2048 bits: what the PC Client TPM profile has every TPM load, and
    /// what every firmware verifies.
    B2048,
    /// 3072 bits.
    B3072,
    /// 4096 bits.
    B4096,
}

impl RsaBits {
    /// The size in bits.
    #[must_use]
    pub fn bits(self) -> u32 {
        match self {
            Self::B2048 => 2048,
            Self::B3072 => 3072,
            Self::B4096 => 4096,
        }
    }

    /// The size of `bits`, where a [`Kind`] names it.
    fn of(bits: u32) -> Option<Self> {
        [Self::B2048, Self::B3072, Self::B4096]
            .into_iter()
            .find(|size| size.bits() == bits)
    }
}

/// The one public exponent an RSA key of a [`Kind`] has, `2^16 + 1`,
/// big-endian.
const EXPONENT: [u8; 3] = [1, 0, 1];

/// The kind of `key`, where the policy names it.
fn kind_of<T: HasPublic>(key: &PKeyRef<T>) -> Option<Kind> {
    match key.id() {
        Id::ED25519 => Some(Kind::Ed25519),
        Id::EC => key
            .ec_key()
            .ok()
            .filter(|ec| ec.group().curve_name() == Some(Nid::SECP384R1))
            .map(|_| Kind::EcdsaP384),
        Id::RSA => key
            .rsa()
            .ok()
            .filter(|rsa| rsa.public_exponent().to_vec() == EXPONENT)
            .and_then(|_| RsaBits::of(key.bits()))
            .map(Kind::Rsa),
        _ => None,
    }
}

/// The digest `kind` signs over; Ed25519, which hashes nothing first, none.
fn digest_of(kind: Kind) -> Option<MessageDigest> {
    match kind {
        Kind::Ed25519 => None,
        Kind::EcdsaP384 => Some(Digest::Sha384.message_digest()),
        Kind::Rsa(_) => Some(Digest::Sha256.message_digest()),
    }
}

/// The digest a certificate signed by a key of `kind` names: OpenSSL's
/// null digest for Ed25519, which hashes nothing first.
pub(crate) fn certificate_digest(kind: Kind) -> MessageDigest {
    digest_of(kind).unwrap_or_else(MessageDigest::null)
}

/// What a generator says of a kind whose keys are derived from another's or
/// made by a program that holds them ([`KeyKind::is_made`]).
pub(crate) const UNMADE: &str = "a kind of key derived from another, or made by a program that holds it, is not made by \
     atomos's generators";

impl PrivateKey {
    /// A key nobody has seen, of the kind of the register `kind` is
    /// ([`crate::policy::keys`]): of the algorithm its purpose's row of the
    /// standard says, from the machine's randomness. The one way to a new
    /// private key of a [`Kind`] outside this crate, so that no key is made
    /// that the register does not name.
    ///
    /// # Errors
    ///
    /// [`Refused`] for a kind whose keys are derived from another's or made
    /// by a program that holds them ([`KeyKind::is_made`]), for one whose
    /// keys are of no [`Kind`] -- an X25519 key, a symmetric one -- and
    /// where OpenSSL would not make one.
    pub fn made(kind: KeyKind) -> Result<Self, Refused> {
        if !kind.is_made() {
            return Err(Refused::policy(UNMADE));
        }
        match kind.algorithm() {
            Some(Algorithm::Key(algorithm)) => Self::generated(algorithm),
            _ => Err(Refused::policy(
                "a kind of key of no signing algorithm is not made as a private key",
            )),
        }
    }

    /// A key nobody has seen, of `kind`, from the machine's randomness; an
    /// RSA key with the exponent 65537.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not make one.
    pub(crate) fn generated(kind: Kind) -> Result<Self, Refused> {
        let key = match kind {
            Kind::Ed25519 => PKey::generate_ed25519()?,
            Kind::EcdsaP384 => PKey::from_ec_key(EcKey::generate(&*EcGroup::from_curve_name(
                Nid::SECP384R1,
            )?)?)?,
            Kind::Rsa(bits) => PKey::from_rsa(rsa::Rsa::generate(bits.bits())?)?,
        };
        Ok(Self { key })
    }

    /// The Ed25519 key `seed` is (RFC 8032, 5.1.5): the same key from the
    /// same seed at every run.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not take it.
    pub fn ed25519_from_seed(seed: &[u8; 32]) -> Result<Self, Refused> {
        let key = PKey::private_key_from_raw_bytes(seed, Id::ED25519)?;
        Ok(Self { key })
    }

    /// The seed of an Ed25519 key, in a box that wipes it: what a format
    /// that keeps the key as its seed writes (OpenSSH's key file).
    ///
    /// # Errors
    ///
    /// [`Refused`] for a key of another kind, which has no seed.
    pub fn ed25519_seed(&self) -> Result<SecretBox<[u8; 32]>, Refused> {
        if self.kind() != Some(Kind::Ed25519) {
            return Err(Refused::policy("only an Ed25519 key has a seed"));
        }
        let mut raw = self.key.raw_private_key()?;
        let seed = SecretBox::init_with_mut(|seed: &mut [u8; 32]| {
            for (to, from) in seed.iter_mut().zip(&raw) {
                *to = *from;
            }
        });
        raw.zeroize();
        Ok(seed)
    }

    /// The key PEM holds: unencrypted PKCS #8, or a traditional PEM key.
    /// An encrypted key is refused, never asked a passphrase for: no
    /// terminal is prompted ([`crate::key`]'s passphrase reader opens one).
    ///
    /// # Errors
    ///
    /// [`Refused`] for what is no key OpenSSL reads without a passphrase.
    pub fn read_pem(pem: &[u8]) -> Result<Self, Refused> {
        let key = PKey::private_key_from_pem(pem)?;
        Ok(Self { key })
    }

    /// The key as PKCS #8, PEM, in a box that wipes it.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not write it.
    pub fn pem(&self) -> Result<SecretString, Refused> {
        let mut written = self.key.private_key_to_pem_pkcs8()?;
        let pem = SecretString::from(String::from_utf8_lossy(&written).into_owned());
        written.zeroize();
        Ok(pem)
    }

    /// A P-384 key in SEC 1's form (`ECPrivateKey`, its curve named), PEM
    /// under `-----BEGIN EC PRIVATE KEY-----`, in a box that wipes it: what
    /// a reader that takes an EC key in no other form reads -- Kubernetes'
    /// of its service accounts' key, say.
    ///
    /// # Errors
    ///
    /// [`Refused`] for a key of another kind, and where OpenSSL would not
    /// write it.
    pub fn sec1_pem(&self) -> Result<SecretString, Refused> {
        if self.kind() != Some(Kind::EcdsaP384) {
            return Err(Refused::policy(
                "only a P-384 key is written in SEC 1's form",
            ));
        }
        let mut written = self.key.private_key_to_pem_traditional()?;
        let pem = SecretString::from(String::from_utf8_lossy(&written).into_owned());
        written.zeroize();
        Ok(pem)
    }

    /// What the key is, where the policy names its kind; `None` for one it
    /// does not (a P-256 key, RSA with another exponent or size, DSA).
    #[must_use]
    pub fn kind(&self) -> Option<Kind> {
        kind_of(&self.key)
    }

    /// The public half.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not write or read it.
    pub fn public(&self) -> Result<PublicKey, Refused> {
        let key = PKey::public_key_from_der(&self.key.public_key_to_der()?)?;
        Ok(PublicKey { key })
    }

    /// The signature of the key's kind over `message`: Ed25519 over the
    /// message itself, ECDSA P-384 over its SHA-384 (DER), RSA PKCS #1 v1.5
    /// over its SHA-256. Each but ECDSA is deterministic: the same message
    /// is signed into the same bytes.
    ///
    /// # Errors
    ///
    /// [`Refused`] for a key of no [`Kind`], and where OpenSSL would not
    /// sign.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Refused> {
        let kind = self.kind().ok_or_else(|| {
            Refused::policy("a key of a kind the policy does not name signs nothing")
        })?;
        let signature = match digest_of(kind) {
            None => Signer::new_without_digest(&self.key)?.sign_oneshot_to_vec(message)?,
            Some(digest) => {
                let mut signer = Signer::new(digest, &self.key)?;
                if matches!(kind, Kind::Rsa(_)) {
                    signer.set_rsa_padding(Padding::PKCS1)?;
                }
                signer.update(message)?;
                signer.sign_to_vec()?
            }
        };
        Ok(signature)
    }
}

impl std::fmt::Debug for PrivateKey {
    /// The kind, and nothing of the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("PrivateKey")
            .field(&self.kind())
            .finish()
    }
}

impl std::fmt::Debug for PublicKey {
    /// The kind and the size.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PublicKey")
            .field("kind", &self.kind())
            .field("bits", &self.bits())
            .finish()
    }
}

impl PublicKey {
    /// The key a `SubjectPublicKeyInfo` in PEM holds (`PUBLIC KEY`).
    ///
    /// # Errors
    ///
    /// [`Refused`] for what is no public key OpenSSL reads.
    pub fn read_pem(pem: &[u8]) -> Result<Self, Refused> {
        Ok(Self {
            key: PKey::public_key_from_pem(pem)?,
        })
    }

    /// The key as a `SubjectPublicKeyInfo` in PEM.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not write it.
    pub fn pem(&self) -> Result<String, Refused> {
        Ok(String::from_utf8_lossy(&self.key.public_key_to_pem()?).into_owned())
    }

    /// The key as a `SubjectPublicKeyInfo` in DER.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not write it.
    pub fn der(&self) -> Result<Vec<u8>, Refused> {
        Ok(self.key.public_key_to_der()?)
    }

    /// The Ed25519 key whose public bytes are `raw` (RFC 8032, 5.1.5).
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not take them.
    pub fn ed25519(raw: &[u8; 32]) -> Result<Self, Refused> {
        Ok(Self {
            key: PKey::public_key_from_raw_bytes(raw, Id::ED25519)?,
        })
    }

    /// The raw public bytes of an Ed25519 or X25519 key.
    ///
    /// # Errors
    ///
    /// [`Refused`] for a key of another kind, which OpenSSL has no raw
    /// form of.
    pub fn raw(&self) -> Result<Vec<u8>, Refused> {
        Ok(self.key.raw_public_key()?)
    }

    /// An RSA public key from its modulus and exponent, big-endian
    /// (OpenPGP's MPIs). Of any size and exponent: what it may verify is
    /// for its [`Self::kind`] or the format's verifier to say.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not make one of the two.
    pub fn rsa(modulus: &[u8], exponent: &[u8]) -> Result<Self, Refused> {
        let (modulus, exponent) = (BigNum::from_slice(modulus)?, BigNum::from_slice(exponent)?);
        let rsa = rsa::Rsa::from_public_components(modulus, exponent)?;
        Ok(Self {
            key: PKey::from_rsa(rsa)?,
        })
    }

    /// The modulus and the exponent, big-endian and without leading zeros,
    /// of an RSA key; `None` for a key of another kind.
    #[must_use]
    pub fn rsa_components(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let rsa = self.key.rsa().ok()?;
        Some((rsa.modulus().to_vec(), rsa.public_exponent().to_vec()))
    }

    /// What the key is, where the policy names its kind.
    #[must_use]
    pub fn kind(&self) -> Option<Kind> {
        kind_of(&self.key)
    }

    /// The key's size in bits, as OpenSSL counts it: an RSA key's modulus,
    /// a curve's order.
    #[must_use]
    pub fn bits(&self) -> u32 {
        self.key.bits()
    }

    /// The strength of the key that signs with it, in bits of security, as
    /// NIST SP 800-57 Part 1 Rev. 5, Table 2 counts it: an RSA modulus --
    /// a key bound to RSASSA-PSS's alike -- of 2048 bits 112, of 3072 128, of 7680 192, of 15360 256; a curve's
    /// order of 224 bits 112, of 256 128, of 384 192, of 512 or more 256;
    /// Ed25519 128 and Ed448 224 (RFC 8032, 1). A key of any other kind
    /// -- DSA, or one that signs nothing -- none: 0.
    #[must_use]
    pub fn security_bits(&self) -> u32 {
        let bits = self.key.bits();
        match self.key.id() {
            // A key bound to RSASSA-PSS is the same modulus (RFC 4055, 3.1).
            Id::RSA | Id::RSA_PSS => [
                (15_360, 256),
                (7680, 192),
                (3072, 128),
                (2048, 112),
                (1024, 80),
            ]
            .into_iter()
            .find_map(|(modulus, strength)| (bits >= modulus).then_some(strength))
            .unwrap_or(0),
            Id::EC => [(512, 256), (384, 192), (256, 128), (224, 112), (160, 80)]
                .into_iter()
                .find_map(|(order, strength)| (bits >= order).then_some(strength))
                .unwrap_or(0),
            Id::ED25519 => 128,
            Id::ED448 => 224,
            _ => 0,
        }
    }

    /// Whether `signature` is this key's, in its kind's scheme, over
    /// `message`. False for a key of no [`Kind`], and for what OpenSSL
    /// cannot even read as a signature.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let Some(kind) = self.kind() else {
            return false;
        };
        match digest_of(kind) {
            None => Verifier::new_without_digest(&self.key)
                .and_then(|mut verifier| verifier.verify_oneshot(signature, message)),
            Some(digest) => self.verified(digest, message, signature),
        }
        .unwrap_or(false)
    }

    /// Whether `signature` is this RSA key's, PKCS #1 v1.5 over `digest`,
    /// of any size and exponent: OpenPGP's signature packets, which name
    /// their digest (EX-5), the digest computed piece by piece over what
    /// they sign. False for a key of any other kind.
    #[must_use]
    pub fn verify_rsa_with(&self, digest: &Digested<Sha2>, signature: &[u8]) -> bool {
        self.verified_digest(digest, signature)
    }

    /// Whether `signature` is this RSA key's, PKCS #1 v1.5 over `digest`,
    /// where what it digests is an OpenPGP revocation of a key or a
    /// subkey: the one signature honoured over SHA-1 or SHA-224
    /// ([decision 0024], *Later*). It may only ever end trust -- a caller
    /// that finds it true refuses a key, and admits nothing by it -- which
    /// a collision cannot turn into a forgery anybody gains by. False for a
    /// key of any other kind. Nothing signs with these digests.
    ///
    /// [decision 0024]: ../../../../docs/decisions/0024-a-verifier-of-our-own.md
    #[must_use]
    pub fn verify_rsa_revocation(&self, digest: &Digested<Revoking>, signature: &[u8]) -> bool {
        self.verified_digest(digest, signature)
    }

    /// Whether `signature` is this RSA key's, PKCS #1 v1.5 over the
    /// digest `digest` -- its `DigestInfo` naming the digest's algorithm --
    /// checked by OpenSSL over the digest itself.
    fn verified_digest<D: SignatureDigest>(&self, digest: &Digested<D>, signature: &[u8]) -> bool {
        self.key.id() == Id::RSA
            && PkeyCtx::new(&self.key)
                .and_then(|mut context| {
                    context.verify_init()?;
                    context.set_signature_md(message_digest(digest.algorithm()))?;
                    context.verify(digest.as_bytes(), signature)
                })
                .unwrap_or(false)
    }

    /// Whether `signature` is this key's over `digest` of `message`, PKCS
    /// #1 v1.5 where the key is RSA's.
    fn verified(
        &self,
        digest: MessageDigest,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, atomos_openssl::error::ErrorStack> {
        let mut verifier = Verifier::new(digest, &self.key)?;
        if self.key.id() == Id::RSA {
            verifier.set_rsa_padding(Padding::PKCS1)?;
        }
        verifier.update(message)?;
        verifier.verify(signature)
    }

    /// Whether this is the public half of `private`.
    #[must_use]
    pub fn is_public_half_of(&self, private: &PrivateKey) -> bool {
        self.key.public_eq(&private.key)
    }
}

/// An X25519 private key nobody has seen, of the kind of the register
/// `kind` is: 32 bytes of the private generator's, clamped as RFC 7748
/// (section 5) decodes a scalar and `wg genkey` writes one.
///
/// # Errors
///
/// [`crate::random::Unmade::Origin`] for a kind whose keys are derived or
/// a program's, [`crate::random::Unmade::Kind`] for a kind whose keys are
/// no X25519 keys, [`crate::random::Unmade::Unavailable`] where the machine
/// produced no randomness.
pub fn x25519_made(kind: KeyKind) -> Result<atomos_secret::Key, crate::random::Unmade> {
    let mut key = crate::random::drawn(kind, Algorithm::X25519, "an X25519 key")?;
    x25519_clamped(key.expose_secret_mut());
    Ok(key)
}

/// `scalar` clamped as RFC 7748 (section 5) decodes an X25519 scalar: the
/// three low bits cleared, the high bit cleared and the next set.
pub fn x25519_clamped(scalar: &mut [u8; 32]) {
    scalar[0] &= 0b1111_1000;
    scalar[31] &= 0b0111_1111;
    scalar[31] |= 0b0100_0000;
}

/// The X25519 public key of a raw private scalar (RFC 7748, 6.1):
/// the keys of a `WireGuard` tunnel.
///
/// # Errors
///
/// [`Refused`] where OpenSSL would not take the scalar.
pub fn x25519_public(private: &[u8; 32]) -> Result<[u8; 32], Refused> {
    let key = PKey::private_key_from_raw_bytes(private, Id::X25519)?;
    let mut public = [0; 32];
    public.copy_from_slice(&key.raw_public_key()?);
    Ok(public)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use super::{Kind, PrivateKey, PublicKey, RsaBits, x25519_public};
    use crate::digest::{Digested, Digesting, Revoking, Sha2, SignatureDigest, SignatureFormat};

    /// Every kind the policy names.
    const KINDS: [Kind; 5] = [
        Kind::Ed25519,
        Kind::EcdsaP384,
        Kind::Rsa(RsaBits::B2048),
        Kind::Rsa(RsaBits::B3072),
        Kind::Rsa(RsaBits::B4096),
    ];

    /// The `openssl` command in `directory` with `arguments`: the
    /// reference a key or signature made here is held to, and the maker of
    /// keys this API refuses to make. Its output.
    pub(crate) fn openssl(directory: &Path, arguments: &[&str]) -> String {
        let done = atomos_testkit::run::command("openssl")
            .args(arguments)
            .current_dir(directory)
            .output()
            .expect("openssl runs");
        assert!(
            done.status.success(),
            "openssl {arguments:?}: {}",
            String::from_utf8_lossy(&done.stderr)
        );
        String::from_utf8_lossy(&done.stdout).into_owned()
    }

    /// A key of no [`Kind`], made by the `openssl` command with `options`
    /// to `genpkey`.
    pub(crate) fn foreign(directory: &Path, options: &[&str]) -> PrivateKey {
        let mut arguments = vec!["genpkey", "-out", "foreign.pem"];
        arguments.extend_from_slice(options);
        openssl(directory, &arguments);
        let pem = std::fs::read(directory.join("foreign.pem")).expect("written");
        PrivateKey::read_pem(&pem).expect("read")
    }

    #[test]
    fn a_key_of_each_kind_is_made_signs_in_its_scheme_and_is_read_back() {
        for kind in KINDS {
            let key = PrivateKey::generated(kind).expect("made");
            assert_eq!(key.kind(), Some(kind));
            let public = key.public().expect("its public half");
            assert_eq!(public.kind(), Some(kind));
            assert!(public.is_public_half_of(&key));
            let signature = key.sign(b"a message").expect("signed");
            assert!(public.verify(b"a message", &signature), "{kind:?}");
            assert!(!public.verify(b"another message", &signature), "{kind:?}");
            assert!(!public.verify(b"a message", b"no signature"), "{kind:?}");
            let other = PrivateKey::generated(kind).expect("made");
            assert!(
                !other
                    .public()
                    .expect("public")
                    .verify(b"a message", &signature)
            );
            assert!(!other.public().expect("public").is_public_half_of(&key));

            // PKCS #8, read back the same key; the public half as SPKI.
            let pem = key.pem().expect("written");
            assert!(
                pem.expose_secret()
                    .starts_with("-----BEGIN PRIVATE KEY-----")
            );
            let read = PrivateKey::read_pem(pem.expose_secret().as_bytes()).expect("read");
            assert!(public.is_public_half_of(&read));
            let written = public.pem().expect("written");
            assert!(written.starts_with("-----BEGIN PUBLIC KEY-----"));
            let again = PublicKey::read_pem(written.as_bytes()).expect("read");
            assert_eq!(again.der().expect("DER"), public.der().expect("DER"));
            // Printed, the kind and nothing of the key.
            assert_eq!(format!("{key:?}"), format!("PrivateKey(Some({kind:?}))"));
            assert_eq!(
                format!("{public:?}"),
                format!(
                    "PublicKey {{ kind: Some({kind:?}), bits: {} }}",
                    public.bits()
                )
            );
        }
    }

    #[test]
    fn a_p384_key_alone_is_written_in_sec_1_s_form_and_read_back() {
        let key = PrivateKey::generated(Kind::EcdsaP384).expect("made");
        let pem = key.sec1_pem().expect("written");
        assert!(
            pem.expose_secret()
                .starts_with("-----BEGIN EC PRIVATE KEY-----\n")
        );
        let read = PrivateKey::read_pem(pem.expose_secret().as_bytes()).expect("read");
        assert_eq!(read.kind(), Some(Kind::EcdsaP384));
        assert!(key.public().expect("public").is_public_half_of(&read));
        for kind in [Kind::Ed25519, Kind::Rsa(RsaBits::B2048)] {
            let other = PrivateKey::generated(kind).expect("made");
            let refused = other.sec1_pem().map(|_| ()).expect_err("refused");
            assert_eq!(
                refused.to_string(),
                "only a P-384 key is written in SEC 1's form"
            );
        }
    }

    /// Verifies: a key's strength is NIST SP 800-57's for its kind and
    /// size, a key of no signing kind none. Technique: boundary values of
    /// each kind's table -- the sizes on either side of a step -- made by
    /// the `openssl` command where this API makes none. Oracle: NIST SP
    /// 800-57 Part 1 Rev. 5, Table 2.
    #[test]
    fn a_key_s_strength_is_nist_s_for_its_kind_and_size() {
        let directory = tempfile::tempdir().expect("a directory");
        let strength = |options: &[&str]| {
            foreign(directory.path(), options)
                .public()
                .expect("public")
                .security_bits()
        };
        for (curve, bits) in [
            ("P-256", 128),
            ("P-384", 192),
            ("P-521", 256),
            ("P-224", 112),
        ] {
            let option = format!("ec_paramgen_curve:{curve}");
            assert_eq!(
                strength(&["-algorithm", "EC", "-pkeyopt", &option]),
                bits,
                "{curve}"
            );
        }
        for (modulus, bits) in [("1024", 80), ("2048", 112), ("3072", 128), ("3071", 112)] {
            let option = format!("rsa_keygen_bits:{modulus}");
            assert_eq!(
                strength(&["-algorithm", "RSA", "-pkeyopt", &option]),
                bits,
                "{modulus}"
            );
        }
        for (modulus, bits) in [("3072", 128), ("4096", 128), ("2048", 112)] {
            let option = format!("rsa_keygen_bits:{modulus}");
            assert_eq!(
                strength(&["-algorithm", "RSA-PSS", "-pkeyopt", &option]),
                bits,
                "RSA-PSS {modulus}"
            );
        }
        assert_eq!(strength(&["-algorithm", "ED25519"]), 128);
        assert_eq!(strength(&["-algorithm", "ED448"]), 224);
        assert_eq!(strength(&["-algorithm", "X25519"]), 0);
        assert_eq!(
            strength(&["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:512"]),
            0
        );
    }

    #[test]
    fn the_sizes_of_rsa_are_their_bits_and_a_key_says_its_own() {
        for (size, bits) in [
            (RsaBits::B2048, 2048),
            (RsaBits::B3072, 3072),
            (RsaBits::B4096, 4096),
        ] {
            assert_eq!(size.bits(), bits);
        }
        let key = PrivateKey::generated(Kind::Rsa(RsaBits::B2048)).expect("made");
        let public = key.public().expect("public");
        assert_eq!(public.bits(), 2048);
        let (modulus, exponent) = public.rsa_components().expect("RSA");
        assert_eq!((modulus.len(), exponent.as_slice()), (256, &[1, 0, 1][..]));
        let rebuilt = PublicKey::rsa(&modulus, &exponent).expect("rebuilt");
        assert!(rebuilt.is_public_half_of(&key));
        assert_eq!(rebuilt.kind(), Some(Kind::Rsa(RsaBits::B2048)));
        let ed25519 = PrivateKey::generated(Kind::Ed25519).expect("made");
        assert_eq!(ed25519.public().expect("public").rsa_components(), None);
    }

    #[test]
    fn rfc_8032_s_first_vector_is_its_seed_its_public_key_and_its_signature() {
        let seed: [u8; 32] =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .expect("hex")
                .try_into()
                .expect("32 bytes");
        let raw = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let signature = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
        let key = PrivateKey::ed25519_from_seed(&seed).expect("the key");
        assert_eq!(key.ed25519_seed().expect("its seed").expose_secret(), &seed);
        let public = key.public().expect("public");
        assert_eq!(hex::encode(public.raw().expect("raw")), raw);
        assert_eq!(hex::encode(key.sign(b"").expect("signed")), signature);
        let point: [u8; 32] = hex::decode(raw).expect("hex").try_into().expect("32");
        let from_raw = PublicKey::ed25519(&point).expect("the public key");
        assert!(from_raw.verify(b"", &hex::decode(signature).expect("hex")));
        assert!(from_raw.is_public_half_of(&key));
    }

    #[test]
    fn rfc_7748_s_x25519_vector_gives_alice_s_public_key() {
        let private: [u8; 32] =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .expect("hex")
                .try_into()
                .expect("32 bytes");
        assert_eq!(
            hex::encode(x25519_public(&private).expect("its public key")),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
    }

    #[test]
    fn what_a_kind_has_not_is_refused_in_the_policy_s_words_or_openssl_s() {
        let p384 = PrivateKey::generated(Kind::EcdsaP384).expect("made");
        let refused = p384.ed25519_seed().map(|_| ()).expect_err("no seed");
        assert_eq!(refused.to_string(), "only an Ed25519 key has a seed");
        // OpenSSL has no raw form of a P-384 key, and says so.
        let refused = p384
            .public()
            .expect("public")
            .raw()
            .expect_err("no raw form");
        assert_ne!(refused.to_string(), "");
        // Not PEM, not a key: OpenSSL's words.
        for pem in [
            &b"not PEM"[..],
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        ] {
            let refused = PrivateKey::read_pem(pem).map(|_| ()).expect_err("no key");
            assert_ne!(refused.to_string(), "");
            let refused = PublicKey::read_pem(pem).map(|_| ()).expect_err("no key");
            assert_ne!(refused.to_string(), "");
        }
    }

    #[test]
    fn an_encrypted_key_is_refused_without_a_passphrase_asked_for() {
        let directory = tempfile::tempdir().expect("a directory");
        openssl(
            directory.path(),
            &[
                "genpkey",
                "-algorithm",
                "ED25519",
                "-aes-256-cbc",
                "-pass",
                "pass:secret",
                "-out",
                "encrypted.pem",
            ],
        );
        let pem = std::fs::read(directory.path().join("encrypted.pem")).expect("written");
        assert!(pem.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        let refused = PrivateKey::read_pem(&pem).map(|_| ()).expect_err("refused");
        assert_ne!(refused.to_string(), "");
    }

    #[test]
    fn a_traditional_pem_key_is_read_as_its_kind() {
        let directory = tempfile::tempdir().expect("a directory");
        openssl(
            directory.path(),
            &["genrsa", "-traditional", "-out", "rsa.pem", "2048"],
        );
        let pem = std::fs::read(directory.path().join("rsa.pem")).expect("written");
        assert!(pem.starts_with(b"-----BEGIN RSA PRIVATE KEY-----"));
        let key = PrivateKey::read_pem(&pem).expect("read");
        assert_eq!(key.kind(), Some(Kind::Rsa(RsaBits::B2048)));
    }

    #[test]
    fn a_key_of_a_kind_the_policy_does_not_name_is_read_but_signs_and_verifies_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        for options in [
            &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"][..],
            &["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_pubexp:3"],
            &["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024"],
            &["-algorithm", "X25519"],
        ] {
            let key = foreign(directory.path(), options);
            assert_eq!(key.kind(), None, "{options:?}");
            let public = key.public().expect("public");
            assert_eq!(public.kind(), None, "{options:?}");
            let refused = key.sign(b"a message").map(|_| ()).expect_err("refused");
            assert_eq!(
                refused.to_string(),
                "a key of a kind the policy does not name signs nothing"
            );
            assert!(!public.verify(b"a message", b"anything"), "{options:?}");
        }
    }

    #[test]
    fn signatures_made_here_are_the_ones_the_openssl_command_verifies() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path();
        std::fs::write(path.join("message"), b"a message").expect("written");
        for (kind, verifying) in [
            (
                Kind::Ed25519,
                &[
                    "pkeyutl",
                    "-verify",
                    "-rawin",
                    "-pubin",
                    "-inkey",
                    "public.pem",
                    "-in",
                    "message",
                    "-sigfile",
                    "signature",
                ][..],
            ),
            (
                Kind::EcdsaP384,
                &[
                    "dgst",
                    "-sha384",
                    "-verify",
                    "public.pem",
                    "-signature",
                    "signature",
                    "message",
                ],
            ),
            (
                Kind::Rsa(RsaBits::B2048),
                &[
                    "dgst",
                    "-sha256",
                    "-verify",
                    "public.pem",
                    "-signature",
                    "signature",
                    "message",
                ],
            ),
        ] {
            let key = PrivateKey::generated(kind).expect("made");
            let public = key.public().expect("public");
            std::fs::write(path.join("public.pem"), public.pem().expect("PEM")).expect("written");
            std::fs::write(
                path.join("signature"),
                key.sign(b"a message").expect("signed"),
            )
            .expect("written");
            let said = openssl(path, verifying);
            assert!(
                said.contains("Verified OK") || said.contains("Signature Verified Successfully"),
                "{kind:?}: {said}"
            );
        }
    }

    /// The digest of `bytes` under `algorithm`, as a verifier computes it.
    fn digested<D: SignatureDigest>(algorithm: D, bytes: &[u8]) -> Digested<D> {
        let mut digest = Digesting::new(algorithm, SignatureFormat::OpenPgp).expect("a digest");
        digest.update(bytes).expect("fed");
        digest.finish().expect("finished")
    }

    #[test]
    fn rsa_over_a_digest_a_format_names_verifies_with_that_digest_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path();
        let key = PrivateKey::generated(Kind::Rsa(RsaBits::B3072)).expect("made");
        std::fs::write(
            path.join("key.pem"),
            key.pem().expect("PEM").expose_secret(),
        )
        .expect("written");
        std::fs::write(path.join("message"), b"a packet").expect("written");
        let signed = |digest: &str| {
            openssl(
                path,
                &[
                    "dgst",
                    digest,
                    "-sign",
                    "key.pem",
                    "-out",
                    "signature",
                    "message",
                ],
            );
            std::fs::read(path.join("signature")).expect("signed")
        };
        let public = key.public().expect("public");
        let ed25519 = PrivateKey::generated(Kind::Ed25519)
            .expect("made")
            .public()
            .expect("public");
        for (word, digest) in [
            ("-sha256", Sha2::Sha256),
            ("-sha384", Sha2::Sha384),
            ("-sha512", Sha2::Sha512),
        ] {
            let signature = signed(word);
            assert!(
                public.verify_rsa_with(&digested(digest, b"a packet"), &signature),
                "{word}"
            );
            assert!(
                !public.verify_rsa_with(&digested(digest, b"another"), &signature),
                "{word}"
            );
            assert!(!ed25519.verify_rsa_with(&digested(digest, b"a packet"), &signature));
            let other = if digest == Sha2::Sha512 {
                Sha2::Sha256
            } else {
                Sha2::Sha512
            };
            assert!(
                !public.verify_rsa_with(&digested(other, b"a packet"), &signature),
                "{word}"
            );
        }
        for (word, digest, other) in [
            ("-sha1", Revoking::Sha1, Revoking::Sha224),
            ("-sha224", Revoking::Sha224, Revoking::Sha1),
        ] {
            let signature = signed(word);
            assert!(
                public.verify_rsa_revocation(&digested(digest, b"a packet"), &signature),
                "{word}"
            );
            assert!(
                !public.verify_rsa_revocation(&digested(other, b"a packet"), &signature),
                "{word}"
            );
            assert!(!ed25519.verify_rsa_revocation(&digested(digest, b"a packet"), &signature));
            // Never as a signature of the key's kind.
            assert!(!public.verify(b"a packet", &signature), "{word}");
        }
    }
}
