// SPDX-License-Identifier: Apache-2.0

//! The cryptography standard as data: what atomos uses for each purpose,
//! with its parameters and its sources, and the standing exceptions a
//! constraint outside atomos dictates -- the tables of sections 3.1 and 3.8
//! of the standard the owner accepted on 2026-12-13 (decision 0074), and
//! the rows added beside them since, each saying which of the standard's it
//! applies ([`Purpose::SealedObjects`]).
//!
//! A row says the standard, not today's code: where the code does not yet
//! meet it, the row's [`Status`] names the items of the standard's phase-2
//! plan that bring it there, where the plan has them, the roadmap row whose
//! work does, and what the code does today, so that a reader sees the gap
//! rather than a claim.
//!
//! Such a gap is a debt (decision 0279 §5): a [`Status::Planned`] row says
//! its last day and the roadmap row whose work ends it, and the owner's
//! grant where one widened it. This crate's tests write the planned rows
//! into `ci/cryptography-planned.tsv`, a list of exceptions the lists'
//! rules hold (CONTRIBUTING §10): a debt past its day, or whose roadmap row
//! is built or closed unbuilt, fails C-LISTS-1; a row the base commit's list
//! has not, a later day or another roadmap row fails C-LISTS-2 but by the
//! owner's grant -- so the gap only shrinks, and a built row ends its
//! debt.
//!
//! What this crate implements, it reads from here: the parameters are typed
//! values -- [`SEAL`], [`OBJECT_SEAL`], [`PASSWORD`], [`KEY_DERIVATION`],
//! [`MAC`], [`TLS_CLIENT`], [`TLS_SERVER`] -- that the modules take their constants
//! from, so that the table and the code cannot say two things. A row is
//! [`Status::Held`] only with the profile the code reads, and its words are
//! held to that profile's by this crate's tests.
//!
//! Beside the standard, [`keys`]: the register of every kind of key atomos
//! makes or keeps (Q-489), each kind naming its purpose here, which every
//! generator of a key takes.

pub mod keys;

use crate::key::{Kind, RsaBits};
use crate::nts::Algorithm;
use crate::password::Cost;

/// What cryptography is used for: one row of the standard each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Purpose {
    /// Every signature atomos makes.
    Signature,
    /// Every key atomos wraps to a recipient.
    KeyWrapping,
    /// The key agreement of a TLS server atomos runs.
    TlsServerKeyAgreement,
    /// The key agreement of a TLS client atomos runs.
    TlsClientKeyAgreement,
    /// TLS's protocol versions and suites, in both directions.
    TlsVersionsAndSuites,
    /// SSH's key exchange.
    SshKeyAgreement,
    /// SSH's ciphers and MACs.
    SshCiphersAndMacs,
    /// SSH's host, user and CA keys.
    SshSignatures,
    /// The key agreement of `WireGuard`.
    WireGuard,
    /// Wi-Fi's authentication.
    WiFi,
    /// RADIUS (Q-348).
    Radius,
    /// How a PPPoE session proves to the provider's access concentrator
    /// who it is (A-7).
    PppAuthentication,
    /// atomos's own seals under a long-lived key.
    LongLivedAead,
    /// A one-time key inside a standard construction.
    OneTimeAead,
    /// Objects atomos stores sealed, too large to hold at once: each under
    /// a key of its own, wrapped by a long-lived one. A row added beside
    /// the standard's on 2026-12-24 (archreview-r28 R28-10), which applies
    /// two of them: the one-time key inside a standard construction, and
    /// the seal under a long-lived key.
    SealedObjects,
    /// Pool encryption.
    DiskEncryption,
    /// The digest of everything atomos signs.
    SignedDigest,
    /// A digest a format fixes.
    FormatDigest,
    /// Identifiers: cache keys, store names, UUIDs.
    Identifiers,
    /// The hashes inside a scheme, listed so that an audit knows them.
    SchemeHashes,
    /// A key from a passphrase.
    PasswordDerivation,
    /// The passphrases atomos proposes and takes.
    Passphrases,
    /// A key from another key.
    KeyDerivation,
    /// A MAC, where a protocol asks for one.
    Mac,
    /// Randomness.
    Randomness,
    /// The certificates of the internal CA.
    InternalCertificates,
    /// A certificate a browser is shown.
    BrowserCertificates,
    /// Secure Boot's keys and signatures.
    SecureBoot,
    /// What lives inside a TPM.
    Tpm,
    /// The key that signs a PCR policy.
    PcrPolicyKey,
    /// Backup repositories.
    BackupEncryption,
    /// DNSSEC zone signing.
    DnssecSigning,
    /// The key agreement of the link attestation between two atomos
    /// devices (roadmap M4.189).
    LinkKeyAgreement,
    /// QUIC's packet protection, RFC 9001's over OpenSSL: atomos's own code
    /// by the owner's grant (D-20261224-1337).
    QuicPacketProtection,
    /// The checksums a protocol fixes over the bytes it carries, compared
    /// with the peer's: S3's.
    ProtocolChecksum,
    /// Signatures another party makes and atomos verifies, outside the
    /// composite: a JSON Web Signature by a key of one of the policy's
    /// [`SignatureScheme`]s, each with the places its row names -- ES384,
    /// and ES256 for a key inside a TPM alone (EX-3). A scheme a party
    /// dictates beyond them is a row of its own, identitycrypto2's
    /// (roadmap M6.7, decision 0280).
    VerifiedSignatures,
    /// One-time passwords: HOTP and TOTP, a code from a seed a person's
    /// authenticator and atomos Identity share (roadmap M6.7, decision 0280).
    OneTimePasswords,
}

/// Where the code stands against a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Built as the row says: the profile the code reads, whose words are
    /// the row's.
    Held(Profile),
    /// Not yet as the row says: a debt, a row of
    /// `ci/cryptography-planned.tsv`.
    Planned {
        /// The items of the standard's phase-2 plan that bring it there;
        /// none where no item of the plan does, and the roadmap row alone
        /// names the work.
        item: Option<&'static str>,
        /// What the code does today, where anything of atomos's does it
        /// through this crate.
        today: Option<Profile>,
        /// The debt's last day, `YYYY-MM-DD`: no more than 92 days ahead,
        /// and moved later only by the owner's grant.
        until: &'static str,
        /// The roadmap row whose work ends the debt, `M<milestone>.<item>`:
        /// the row of `item` -- of the last of its items in the plan's
        /// order, or the row an item's row was merged into.
        row: &'static str,
        /// The owner's grant the row stands by, a settled question,
        /// `Q-<n>`: what a row added, a later day or another roadmap row
        /// needs against the base.
        granted: Option<&'static str>,
    },
    /// Built as the row says by software atomos configures, which chooses
    /// the algorithm itself: no code of atomos's names it.
    Delegated {
        /// The software, and what it does.
        to: &'static str,
    },
    /// Nothing of atomos does this yet; what is built is built to the row.
    Unbuilt,
}

/// One row of the standard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    /// What it is for.
    pub purpose: Purpose,
    /// The algorithm, or the construction, used.
    pub primary: &'static str,
    /// Its parameters and its limits.
    pub parameters: &'static str,
    /// The documents it follows.
    pub sources: &'static [&'static str],
    /// The standing exception it is, where a constraint outside atomos
    /// dictates it.
    pub exception: Option<Exception>,
    /// Where the code stands against it.
    pub status: Status,
}

/// The parameters the code reads for a purpose: what a [`Row`] holds when
/// the code does it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// [`crate::seal`]'s.
    Seal(&'static SealProfile),
    /// [`crate::object`]'s.
    ObjectSeal(&'static ObjectSealProfile),
    /// [`crate::password`]'s.
    Password(&'static PasswordProfile),
    /// [`crate::derive`]'s.
    KeyDerivation(&'static DerivationProfile),
    /// [`crate::mac`]'s.
    Mac(&'static MacProfile),
    /// [`crate::digest`]'s, for what a format or an identifier fixes.
    Digest(Digest),
    /// [`crate::random`]'s: OpenSSL's generator, its private instance for
    /// private material and its public one for public values.
    Randomness,
    /// [`crate::tls::Client`]'s.
    TlsClient(&'static TlsClientProfile),
    /// [`crate::tls::Receiver`]'s, and the test's [`crate::tls::Server`].
    TlsServer(&'static TlsServerProfile),
    /// [`crate::chap`]'s: MD5, as CHAP fixes it, for its response alone.
    Chap,
    /// [`crate::quic::Link`]'s and [`crate::quic::Handshake`]'s.
    Link(&'static LinkProfile),
    /// [`crate::quic`]'s packet protection.
    QuicPackets(&'static QuicPacketProfile),
    /// [`crate::digest::Checksum`]'s: the digests a protocol fixes over the
    /// bytes it carries, compared with the peer's.
    Checksum,
    /// [`crate::public_key::VerificationKey`]'s, and [`crate::jose`]'s.
    Verification(&'static VerificationProfile),
    /// [`crate::one_time`]'s.
    OneTime(&'static OneTimeProfile),
    /// `atomos-pki`'s profiles: the project CA's certificates.
    Certificates(&'static CertificateProfile),
    /// [`crate::key::PrivateKey::made`]'s: the kind of private key made
    /// for the purpose, and so the one scheme it signs with.
    Key(Kind),
    /// [`crate::key::x25519_made`]'s: an X25519 private key (RFC 7748), 32
    /// bytes of the private generator's.
    X25519,
    /// [`crate::random::key`]'s: a key of so many bytes of the private
    /// generator's, as a cipher outside this crate takes it -- ZFS's
    /// `keyformat=raw`, a passphrase written as hexadecimal.
    RawKey(usize),
}

/// The packet protection row's algorithm: what [`Profile::QuicPackets`]
/// says.
const QUIC_PACKETS_PRIMARY: &str =
    "RFC 9001 section 5 over OpenSSL: the suite's AEAD, AES header protection";

/// CHAP's row's algorithm (A-7): what [`Profile::Chap`] says.
const CHAP_PRIMARY: &str = "CHAP with MD5, for its response alone";

/// CHAP's row's parameters: what [`Profile::Chap`] says.
const CHAP_PARAMETERS: &str = "MD5 over the identifier, the secret and the challenge, as \
     RFC 1994 fixes it, from OpenSSL; PAP only where the configuration acknowledges it; \
     MS-CHAP and EAP refused";

/// The protocol checksums' row's parameters: what [`Profile::Checksum`]
/// says.
const CHECKSUM_PARAMETERS: &str = "over the bytes a protocol carries, compared with the \
     checksum its peer sent: S3's ETag and Content-MD5, its x-amz-checksum headers; never a \
     signature's digest, and nothing trusted by it";
/// A signing key's algorithm, as a row says it: the curve or the modulus,
/// and the digest it signs over.
fn signing(key: Kind) -> String {
    match key {
        Kind::Ed25519 => "Ed25519".to_owned(),
        Kind::EcdsaP384 => "ECDSA P-384 with SHA-384".to_owned(),
        Kind::Rsa(bits) => format!("RSA-{}, PKCS#1 v1.5 over SHA-256", bits.bits()),
    }
}

impl Profile {
    /// The algorithm, as a row says it.
    #[must_use]
    pub fn primary(self) -> String {
        match self {
            Self::Seal(seal) => seal.aead.word().to_owned(),
            Self::ObjectSeal(object) => {
                format!(
                    "STREAM over {}, a key of its own per object",
                    object.aead.word()
                )
            }
            Self::Password(_) => "Argon2id".to_owned(),
            Self::KeyDerivation(derivation) => format!("HKDF-{}", derivation.digest.word()),
            Self::Mac(mac) => format!("HMAC-{}, where a protocol asks", mac.digest.word()),
            Self::Digest(digest) => digest.word().to_owned(),
            Self::Randomness => "OpenSSL's DRBG".to_owned(),
            Self::TlsClient(client) => {
                format!(
                    "{} alone, the groups {}",
                    client.version.word(),
                    client.groups
                )
            }
            Self::TlsServer(server) => {
                format!("TLS 1.3 alone, the groups {}", server.groups)
            }
            Self::Chap => CHAP_PRIMARY.to_owned(),
            Self::Link(link) => format!(
                "TLS 1.3, external PSK, psk_dhe_ke, the group {}",
                link.group
            ),
            Self::QuicPackets(_) => QUIC_PACKETS_PRIMARY.to_owned(),
            Self::Checksum => {
                let words: Vec<&str> = crate::digest::Checksum::ALL
                    .into_iter()
                    .map(crate::digest::Checksum::word)
                    .collect();
                format!("{}, as the protocol names each", words.join(", "))
            }
            Self::Verification(verification) => {
                let words: Vec<&str> = verification
                    .schemes
                    .iter()
                    .map(|scheme| scheme.word())
                    .collect();
                words.join("; ")
            }
            Self::OneTime(one_time) => {
                let words: Vec<String> = one_time
                    .digests
                    .iter()
                    .map(|digest| format!("HMAC-{}", digest.word()))
                    .collect();
                format!("HOTP and TOTP over {}", words.join(" or "))
            }
            Self::Certificates(certificates) => signing(certificates.key),
            Self::Key(key) => signing(key),
            Self::X25519 => "X25519".to_owned(),
            Self::RawKey(bytes) => format!("{} random bits", bytes * 8),
        }
    }

    /// Its parameters, as a row says them, where they are the profile's
    /// alone: a digest's and the generator's are where they are used.
    #[must_use]
    pub fn parameters(self) -> Option<String> {
        match self {
            Self::Seal(seal) => Some(format!(
                "{}-bit key, {}-bit random nonce, {}-bit tag",
                seal.aead.key() * 8,
                seal.nonce * 8,
                seal.tag * 8
            )),
            Self::ObjectSeal(object) => Some(format!(
                "{} KiB segments; a {}-bit nonce of the segment's number and the final-segment \
                 flag; {}-bit tags; the object's key wrapped by {} under the caller's key, bound \
                 to the object's name",
                object.segment / 1024,
                object.nonce * 8,
                object.tag * 8,
                object.wrap.aead.word()
            )),
            Self::Password(password) => Some(format!(
                "version {}; default {}; floor {}; salt {} bytes",
                password.version, password.default, password.floor, password.salt
            )),
            Self::KeyDerivation(derivation) => Some(format!(
                "extract and expand, no salt, a label per use; HKDF-{} for a P-384 scalar",
                derivation.scalar.word()
            )),
            Self::Mac(mac) => Some(format!(
                "a key of any length the protocol gives; compared in constant time; {}-bit tags",
                mac.digest.length() * 8
            )),
            Self::TlsClient(client) => {
                Some(format!("{}'s suites OpenSSL's own", client.version.word()))
            }
            Self::TlsServer(server) => Some(format!(
                "TLS 1.3's suites {}; no classical group",
                server.tls13_suites
            )),
            Self::Chap => Some(CHAP_PARAMETERS.to_owned()),
            Self::Link(link) => Some(format!(
                "{} alone; the PSK and the project's QUIC version from its contact key by \
                 HKDF-{}, a label each; no certificate, no early data, no tickets; psk_ke \
                 refused; the application protocol {}",
                link.suite,
                link.derivation.word(),
                link.protocol
            )),
            Self::QuicPackets(packets) => Some(format!(
                "Initial packets and the Retry tag {}, under the version's salt, key and nonce; \
                 Handshake and 1-RTT packets {}; keys by TLS 1.3's HKDF-Expand-Label; key update",
                packets.initial.word(),
                packets.link.word()
            )),
            Self::Checksum => Some(CHECKSUM_PARAMETERS.to_owned()),
            Self::Verification(verification) => Some(format!(
                "verification alone, by the scheme the key names, of {} schemes, each a row of \
                 its own with the places it is verified in",
                verification.schemes.len()
            )),
            Self::OneTime(one_time) => Some(format!(
                "a seed made as long as its digest, one given at least 128 bits, sealed before it \
                 is stored; {} to {} digits; a {}-second step; at most {} step either side of the present; a step taken once",
                one_time.fewest_digits, one_time.most_digits, one_time.step, one_time.window
            )),
            Self::Certificates(certificates) => Some(format!(
                "a root valid {} days, until {} at the latest; intermediates {} days; serials \
                 of {} bits; name constraints",
                certificates.root_days,
                certificates.root_latest_day,
                certificates.intermediate_days,
                certificates.serial_bits
            )),
            Self::Key(Kind::Rsa(_)) => Some("exponent 65537".to_owned()),
            Self::Digest(_) | Self::Randomness | Self::Key(_) | Self::X25519 | Self::RawKey(_) => {
                None
            }
        }
    }
}

/// A digest function of the standard's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    /// SHA-256 (FIPS 180-4).
    Sha256,
    /// SHA-384 (FIPS 180-4).
    Sha384,
    /// SHA-512 (FIPS 180-4).
    Sha512,
}

impl Digest {
    /// Its name, as the standard writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }

    /// How long a digest is, in bytes.
    #[must_use]
    pub const fn length(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// OpenSSL's for it.
    pub(crate) fn md(self) -> &'static atomos_openssl::md::MdRef {
        match self {
            Self::Sha256 => atomos_openssl::md::Md::sha256(),
            Self::Sha384 => atomos_openssl::md::Md::sha384(),
            Self::Sha512 => atomos_openssl::md::Md::sha512(),
        }
    }

    /// OpenSSL's for it, as its signing interface takes it: the one name a
    /// signature takes its digest by.
    #[expect(
        clippy::disallowed_methods,
        reason = "a signature takes its digest by the standard's name for it, policy::Digest, alone (CONTRIBUTING.md §13, decision 0159)"
    )]
    pub(crate) fn message_digest(self) -> atomos_openssl::hash::MessageDigest {
        match self {
            Self::Sha256 => atomos_openssl::hash::MessageDigest::sha256(),
            Self::Sha384 => atomos_openssl::hash::MessageDigest::sha384(),
            Self::Sha512 => atomos_openssl::hash::MessageDigest::sha512(),
        }
    }
}

/// An authenticated cipher of the standard's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aead {
    /// AES-256-GCM-SIV (RFC 8452): misuse-resistant, so a nonce that came
    /// up twice tells only that one secret was sealed twice under it.
    Aes256GcmSiv,
    /// AES-256-GCM (NIST SP 800-38D): for a key used once, whose nonces a
    /// construction numbers, so that none comes up twice.
    Aes256Gcm,
}

impl Aead {
    /// Its name, as the standard writes it and OpenSSL fetches it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Aes256GcmSiv => "AES-256-GCM-SIV",
            Self::Aes256Gcm => "AES-256-GCM",
        }
    }

    /// How long its key is, in bytes.
    #[must_use]
    pub const fn key(self) -> usize {
        match self {
            Self::Aes256GcmSiv | Self::Aes256Gcm => 32,
        }
    }
}

/// How atomos seals under a long-lived key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealProfile {
    /// The cipher.
    pub aead: Aead,
    /// How long a nonce is, in bytes: random, with no counter and no state.
    pub nonce: usize,
    /// How long the tag is, in bytes.
    pub tag: usize,
}

/// How atomos seals an object too large to hold at once: the STREAM
/// construction over an AEAD, under a key of the object's own, wrapped by
/// the long-lived seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectSealProfile {
    /// The cipher each segment is sealed with.
    pub aead: Aead,
    /// How many bytes of the object a segment holds, the last excepted.
    pub segment: usize,
    /// How long a segment's nonce is, in bytes: the segment's number, then
    /// the flag that says whether it is the last.
    pub nonce: usize,
    /// How long each segment's tag is, in bytes.
    pub tag: usize,
    /// How the object's key is wrapped under the caller's.
    pub wrap: &'static SealProfile,
}

/// How atomos derives a key from a passphrase: Argon2id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordProfile {
    /// Argon2's version, as a PHC string writes it.
    pub version: u32,
    /// What a key made today is made with.
    pub default: Cost,
    /// The least a derivation is let do, a cost read from a file included.
    pub floor: Cost,
    /// The most a cost read from a file may ask for.
    pub ceiling: Cost,
    /// How long a salt is at the least, in bytes.
    pub salt: usize,
}

/// How atomos derives a key from another key: HKDF, extract and expand,
/// no salt, a label per use as its info.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerivationProfile {
    /// The digest HKDF runs over.
    pub digest: Digest,
    /// The digest HKDF runs over for the bytes a P-384 scalar is reduced
    /// from, so that they carry the curve's 192 bits of strength and more
    /// (roadmap M4.31).
    pub scalar: Digest,
}

/// How atomos makes a MAC, where a protocol asks for one: HMAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacProfile {
    /// The digest HMAC runs over.
    pub digest: Digest,
}

/// The versions of TLS the standard lets a client of atomos's speak: TLS
/// 1.3 (RFC 8446) alone (D-20261222-2056-2). TLS 1.2 is no value of this
/// type, so no profile can say it; the exception a project acknowledges for
/// a named service is that acknowledgement's own ([`TLS_1_2_ACKNOWLEDGED`],
/// [`TLS_1_2_ALONE`]), never a version of the policy's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    /// TLS 1.3 (RFC 8446).
    Tls13,
}

impl TlsVersion {
    /// Its name, as the standard writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Tls13 => "TLS 1.3",
        }
    }
}

/// How atomos's clients speak TLS, as OpenSSL's lists say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsClientProfile {
    /// The version spoken, and no other: what every client of
    /// `atomos_cryptography::tls` reads.
    pub version: TlsVersion,
    /// The groups a key is agreed in, most wanted first, a share of each
    /// marked `*` sent at once.
    pub groups: &'static str,
}

/// How a TLS server of atomos's speaks, as OpenSSL's lists say it: TLS 1.3
/// alone, and nothing older.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsServerProfile {
    /// The groups a key is agreed in, in the server's order of preference:
    /// each its own tuple, as OpenSSL 3.5's list says one.
    pub groups: &'static str,
    /// The suites of TLS 1.3, in the server's order of preference.
    pub tls13_suites: &'static str,
}

/// How atomos seals under a long-lived key (Q-236): AES-256-GCM-SIV, its
/// 96-bit nonce random and its tag 128 bits.
pub const SEAL: SealProfile = SealProfile {
    aead: Aead::Aes256GcmSiv,
    nonce: 12,
    tag: 16,
};

/// How atomos seals an object too large to hold at once (archreview-r28
/// R28-10): the STREAM construction of Hoang, Reyhanitabar, Rogaway and
/// Vizar (CRYPTO 2015) over AES-256-GCM, each object under a key drawn for
/// it alone -- the standard's one-time key inside a standard construction,
/// whose nonces the construction numbers, so GCM-SIV's resistance to a
/// repeated nonce has nothing to resist -- in segments of 64 KiB, each
/// nonce the segment's number and the flag that marks the last, the key
/// wrapped under the caller's by [`SEAL`]. GCM against GCM-SIV, and the
/// segment's length, as measured in measurement 0335.
pub const OBJECT_SEAL: ObjectSealProfile = ObjectSealProfile {
    aead: Aead::Aes256Gcm,
    segment: 64 * 1024,
    nonce: 12,
    tag: 16,
    wrap: &SEAL,
};

/// How atomos derives a key from a passphrase (RFC 9106, decision 0001):
/// Argon2id version 0x13, OpenSSL's only one. The default is 128 MiB
/// (Q-245): the gibibyte decision 0001 started with left a machine of a
/// gibibyte unable to open its own vault at boot. The floor is RFC 9106's
/// second recommended option, held for values read from a header too,
/// because a header is an input like any other. The ceiling is four times
/// the gibibyte vaults were made with until Q-245, ten times the default's
/// passes, sixteen times its lanes: a header asking for more than any
/// vault this project wrote is damage, or somebody's attempt to hold the
/// command for hours.
pub const PASSWORD: PasswordProfile = PasswordProfile {
    version: 19,
    default: Cost::new(131_072, 3, 4),
    floor: Cost::new(65_536, 3, 4),
    ceiling: Cost::new(4_194_304, 30, 64),
    salt: 16,
};

/// How atomos derives a key from another key: HKDF over SHA-256 (RFC 5869),
/// and over SHA-384 for a P-384 scalar.
pub const KEY_DERIVATION: DerivationProfile = DerivationProfile {
    digest: Digest::Sha256,
    scalar: Digest::Sha384,
};

/// How atomos makes a MAC where a protocol asks for one: HMAC-SHA-256
/// (RFC 2104), TSIG's (RFC 8945).
pub const MAC: MacProfile = MacProfile {
    digest: Digest::Sha256,
};

/// How atomos's clients speak TLS (decision 0066; D-20261222-2056-2): TLS
/// 1.3 alone -- TLS 1.2 only with a named outside service of
/// [`TLS_1_2_ALONE`] that a project acknowledges, in the one acknowledgement
/// of its configuration, and then as [`TLS_1_2_ACKNOWLEDGED`] says. The
/// groups: the hybrid X25519MLKEM768, which a key
/// recorded today cannot be read back from by a quantum computer tomorrow,
/// and X25519 for the server that has no hybrid, a share of each sent at
/// once; then P-384 and P-256, the stronger first, at the cost of one more
/// round trip. Nothing under 128 bits: no `ffdhe2048`, which OpenSSL's own
/// list holds.
pub const TLS_CLIENT: TlsClientProfile = TlsClientProfile {
    version: TlsVersion::Tls13,
    groups: "*X25519MLKEM768:*X25519:secp384r1:secp256r1",
};

/// How a client of atomos's speaks TLS 1.2 with the one outside service a
/// project acknowledged as speaking nothing newer (D-20261222-2056-2; the
/// owner's F45 (b) and Q-412): the key agreed by ECDHE, in
/// [`TLS_CLIENT`]'s groups that TLS 1.2 has -- X25519, P-384, P-256 -- and
/// the records sealed by AES-256-GCM, under the server's ECDSA or RSA key.
/// TLS 1.3 is offered first all the same, as [`TLS_CLIENT`] speaks it, so
/// that a service that learns it is spoken to in it, and a connection
/// pushed down to TLS 1.2 by somebody between is refused (RFC 8446 section
/// 4.1.3). Its certificate is checked as every other is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcknowledgedTls12Profile {
    /// TLS 1.2's suites, as OpenSSL's list says them, and no other.
    pub suites: &'static str,
}

/// TLS 1.2 with an acknowledged outside service: ECDHE and AES-256-GCM
/// alone (RFC 5289), the suites RFC 9325 section 4.2 recommends that seal
/// with a 256-bit key.
pub const TLS_1_2_ACKNOWLEDGED: AcknowledgedTls12Profile = AcknowledgedTls12Profile {
    suites: "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
};

impl AcknowledgedTls12Profile {
    /// What it is, as a finding and a page say it.
    #[must_use]
    pub fn said(self) -> String {
        format!("TLS 1.2 by ECDHE with AES-256-GCM ({})", self.suites)
    }
}

/// An outside service atomos measured answering TLS 1.2 and refusing TLS
/// 1.3: the one kind of service a project may acknowledge TLS 1.2 for
/// (D-20261222-2056-2). Measured, never guessed: a row is added with its
/// measurement, and taken out when the service answers TLS 1.3, which
/// makes every acknowledgement of it needless.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tls12Service {
    /// Its host, as an `https://` URL names it, in lower case.
    pub host: &'static str,
    /// Whose it is, and what it is for.
    pub named: &'static str,
    /// The day it was measured, `YYYY-MM-DD`.
    pub measured: &'static str,
}

/// The outside services atomos measured speaking TLS 1.2 alone, by
/// `openssl s_client` of OpenSSL 3.5 from build VMs on 2026-12-25:
/// `-tls1_3` refused -- by a reset, by silence or by `handshake_failure` --
/// and the offer of a client of [`TLS_1_2_ACKNOWLEDGED`] -- TLS 1.3 and 1.2,
/// [`TLS_CLIENT`]'s groups and two key shares, these suites alone --
/// answered in TLS 1.2, the certificate verified for the name. The
/// providers of dynamic DNS atomos's `dyndns2` reaches, every other of
/// which speaks TLS 1.3 (decision 0066, amended 2026-12-24 and
/// 2026-12-25).
pub const TLS_1_2_ALONE: [Tls12Service; 4] = [
    Tls12Service {
        host: "dynupdate.no-ip.com",
        named: "No-IP's update host",
        measured: "2026-12-25",
    },
    Tls12Service {
        host: "www.duckdns.org",
        named: "DuckDNS",
        measured: "2026-12-25",
    },
    Tls12Service {
        host: "duckdns.org",
        named: "DuckDNS",
        measured: "2026-12-25",
    },
    Tls12Service {
        host: "carol.selfhost.de",
        named: "selfhost.de's update host",
        measured: "2026-12-25",
    },
];

/// The service of [`TLS_1_2_ALONE`] at `host`, where one is: an `https://`
/// URL's host, whatever its case.
#[must_use]
pub fn tls_1_2_alone(host: &str) -> Option<&'static Tls12Service> {
    TLS_1_2_ALONE
        .iter()
        .find(|service| service.host.eq_ignore_ascii_case(host))
}

/// What the project CA's certificates are made with (Q-202, Q-485,
/// NIST IR 8547): the key of every authority and leaf it makes, how long a
/// root and an intermediate may live, and how many random bits a serial
/// has. `atomos-pki`'s profiles read it; a certificate's algorithm and
/// lifetime are written nowhere else (decision 0346).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateProfile {
    /// The kind of every key the CA makes, its own and its intermediates'.
    pub key: Kind,
    /// How many days a root lives at the most (Q-162, Q-201).
    pub root_days: i64,
    /// The last second a root may be valid in, since 1970: the end of the
    /// day after which NIST IR 8547 disallows the key's algorithm.
    pub root_latest: i64,
    /// That day, as the standard writes it.
    pub root_latest_day: &'static str,
    /// How many days an intermediate lives at the most, never past its
    /// root.
    pub intermediate_days: i64,
    /// How many days a machine's issuing intermediate lives (Q-485, roadmap
    /// M4.59): the monthly update rhythm's, as there is no revocation list
    /// yet and its end is the one bound on a key taken off a machine --
    /// three months, issued again by a build with two left, so that every
    /// monthly build issues another; never shorter than a device's 30-day
    /// certificate issued under it (D-20261225-1325).
    pub issuing_days: i64,
    /// How many days before a machine's issuing intermediate ends a build
    /// issues another.
    pub issuing_again_days: i64,
    /// How many random bits a serial has: positive and below 2^159, as
    /// RFC 5280, 4.1.2.2 allows twenty octets.
    pub serial_bits: i32,
}

/// The project CA's certificates (the row [`Purpose::InternalCertificates`]):
/// ECDSA over P-384 with SHA-384, every TLS client's (Q-202); a root ten
/// years (Q-162, Q-201), until 2035-12-31 at the latest; intermediates a
/// year, a machine's issuing intermediate ninety days, issued again with
/// sixty left; serials of 159 bits.
pub const INTERNAL_CERTIFICATES: CertificateProfile = CertificateProfile {
    key: Kind::EcdsaP384,
    root_days: 3650,
    // 2035-12-31 23:59:59 UTC.
    root_latest: 2_082_758_399,
    root_latest_day: "2035-12-31",
    intermediate_days: 365,
    issuing_days: 90,
    issuing_again_days: 60,
    serial_bits: 159,
};

/// How a TLS server of atomos's speaks, as the standard says it: TLS 1.3
/// alone, the key agreed in a hybrid group alone -- `SecP384r1MLKEM1024`
/// first, the server's preference -- under a 256-bit suite. The receiver of
/// the versions an administrator pushes reads it ([`crate::tls::Receiver`],
/// decision 0098), and [`crate::tls::Server`], the server a test stands up
/// for atomos's clients to be asked by, so that they are tested against
/// what atomos's servers speak; the product's other servers do not yet
/// (phase 2, item 10), so its rows stay [`Status::Planned`], the receiver's
/// what is done today.
///
/// The groups are two of OpenSSL's tuples (`/`), not one list (`:`):
/// within a tuple OpenSSL 3.5 takes the group the client sent a key share
/// for over the server's order, so the list would agree `X25519MLKEM768` with
/// every client that shares a key in it first -- OpenSSL's own and
/// atomos's. Across tuples the server's order holds, at the cost of a
/// `HelloRetryRequest` where the client shared no key in the first.
pub const TLS_SERVER: TlsServerProfile = TlsServerProfile {
    groups: "SecP384r1MLKEM1024/X25519MLKEM768",
    tls13_suites: TLS13_SUITES,
};

/// The suites of TLS 1.3 the standard takes, in both directions, as
/// OpenSSL's list says them (the row [`Purpose::TlsVersionsAndSuites`]):
/// the two of 256 bits, AES-256-GCM first. What a server of atomos's
/// agrees ([`TLS_SERVER`]), and what the machine's own OpenSSL
/// configuration holds every other program to ([`crate::tls::system`]).
pub const TLS13_SUITES: &str = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";

/// How atomos speaks Network Time Security (RFC 8915), whose peer dictates
/// its cipher (EX-5): the authenticated ciphers its key exchange offers,
/// and the TLS that exchange is made over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsProfile {
    /// The authenticated ciphers offered, most wanted first; the key
    /// exchange speaks TLS 1.3 alone, as RFC 8915 section 3 requires and
    /// every client of atomos's does, its client's groups [`TLS_CLIENT`]'s.
    pub algorithms: &'static [Algorithm],
    /// The groups the key exchange's server agrees a key in, in its order
    /// of preference, each tuple of OpenSSL 3.5's list its own.
    pub server_groups: &'static str,
}

/// How atomos speaks NTS (EX-5): `AEAD_AES_SIV_CMAC_512` first, the
/// stronger, then `AEAD_AES_SIV_CMAC_256`, which every server has (RFC
/// 8915 section 5.1) -- no other cipher, since the RFC names no other and
/// the time servers of the world offer none; the key exchange over TLS 1.3
/// alone, as RFC 8915 section 3 requires, its key agreed in the client
/// profile's groups, the hybrid X25519MLKEM768 first (decision 0066).
///
/// Its server, `atomos-time serve`, agrees [`TLS_SERVER`]'s hybrid groups
/// first, each a tuple of its own so that the server's order holds, and
/// then, for the devices of a network it serves whose NTS client has no
/// hybrid -- one whose TLS library has no ML-KEM (EX-8) -- X25519, P-384 and
/// P-256 in a last tuple, the client's share deciding
/// among them: decision 0066's rule for every NTS port, a hybrid client
/// agreeing the hybrid and a classical one still served.
pub const NTS: NtsProfile = NtsProfile {
    algorithms: &[Algorithm::SivCmac512, Algorithm::SivCmac256],
    server_groups: "SecP384r1MLKEM1024/X25519MLKEM768/X25519:secp384r1:secp256r1",
};

/// How the link attestation between two atomos devices agrees its key
/// (roadmap M4.189; the owner, 2026-12-24, D-20261224-1337): a
/// profile of its own beside [`TLS_SERVER`] and [`TLS_CLIENT`], for a link
/// whose both ends are atomos's and which serves no foreign peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkProfile {
    /// The one group of its key exchange, as OpenSSL names it.
    pub group: &'static str,
    /// The one TLS 1.3 suite, as OpenSSL names it.
    pub suite: &'static str,
    /// The one application protocol (ALPN, RFC 9001 section 8.1).
    pub protocol: &'static str,
    /// The hash of HKDF, by which the pre-shared key and the project's QUIC
    /// version are derived from the contact key.
    pub derivation: Digest,
}

/// The link's profile: TLS 1.3 in its external-PSK mode with a fresh key
/// exchange alone (`psk_dhe_ke`, RFC 8446 section 4.2.9; RFC 9257 section
/// 6), the hybrid of P-384 and ML-KEM-1024 alone -- the one BSI TR-02102-2
/// recommends, ML-KEM-1024 as CNSA 2.0 requires, P-384 the one classical
/// curve atomos chooses -- under `TLS_AES_256_GCM_SHA384` alone; the
/// pre-shared key and the version derived by HKDF-SHA-384, so that the key
/// carries the suite's hash's strength.
pub const LINK: LinkProfile = LinkProfile {
    group: "SecP384r1MLKEM1024",
    suite: "TLS_AES_256_GCM_SHA384",
    protocol: "atomos-link",
    derivation: Digest::Sha384,
};

/// How QUIC's packets are protected: RFC 9001 section 5, each value fixed
/// by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicPacketProfile {
    /// Initial packets' and the Retry tag's, which RFC 9001 sections 5.2
    /// and 5.8 fix.
    pub initial: crate::quic::Suite,
    /// The link's suite's, for Handshake and 1-RTT packets.
    pub link: crate::quic::Suite,
}

/// The link's packet protection.
pub const QUIC_PACKETS: QuicPacketProfile = QuicPacketProfile {
    initial: crate::quic::Suite::Aes128GcmSha256,
    link: crate::quic::Suite::Aes256GcmSha384,
};

/// A signature scheme atomos verifies a signature another party makes with,
/// outside the composite: each one row of [`SignatureScheme::row`], with
/// the places it is verified in and the standing exception it is, where one
/// dictates it. A scheme that has no variant here cannot be named, so no
/// key, no JSON Web Signature and no caller verifies by it; a scheme is
/// added as a variant and its row, both by the policy's change
/// (identitycrypto2 adds those a peer of atomos Identity dictates, evening
/// item 15.8 Q2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureScheme {
    /// ECDSA on P-384 over SHA-384 (FIPS 186-5): the policy's one classical
    /// curve.
    EcdsaP384Sha384,
    /// ECDSA on P-256 over SHA-256 (FIPS 186-5): what a key inside a TPM
    /// signs with (EX-3).
    EcdsaP256Sha256,
}

impl SignatureScheme {
    /// Every scheme, the policy's own curve first.
    pub const ALL: [Self; 2] = [Self::EcdsaP384Sha384, Self::EcdsaP256Sha256];

    /// Its name, as a row says it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::EcdsaP384Sha384 => "ECDSA P-384 with SHA-384",
            Self::EcdsaP256Sha256 => "ECDSA P-256 with SHA-256",
        }
    }

    /// The curve its key is on.
    #[must_use]
    pub const fn curve(self) -> crate::public_key::Curve {
        match self {
            Self::EcdsaP384Sha384 => crate::public_key::Curve::P384,
            Self::EcdsaP256Sha256 => crate::public_key::Curve::P256,
        }
    }

    /// The digest the message is signed over.
    #[must_use]
    pub const fn digest(self) -> Digest {
        match self {
            Self::EcdsaP384Sha384 => Digest::Sha384,
            Self::EcdsaP256Sha256 => Digest::Sha256,
        }
    }

    /// Whether a key of it is verified in a place `under`, the standing
    /// exception the place has, if any: a scheme of no exception
    /// everywhere, one of an exception only where that exception holds.
    #[must_use]
    pub fn granted(self, under: Option<Exception>) -> bool {
        self.row()
            .exception
            .is_none_or(|exception| under == Some(exception))
    }

    /// Its row.
    #[must_use]
    pub fn row(self) -> &'static SchemeRow {
        &SIGNATURE_SCHEMES[self as usize]
    }
}

/// One signature scheme's row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemeRow {
    /// The scheme.
    pub scheme: SignatureScheme,
    /// Where atomos verifies a signature by it.
    pub places: &'static str,
    /// The documents it follows.
    pub sources: &'static [&'static str],
    /// The standing exception it is, where a constraint outside atomos
    /// dictates it.
    pub exception: Option<Exception>,
}

/// The signature schemes, in [`SignatureScheme::ALL`]'s order.
const SIGNATURE_SCHEMES: [SchemeRow; 2] = [
    SchemeRow {
        scheme: SignatureScheme::EcdsaP384Sha384,
        places: "a JSON Web Signature of ES384 (RFC 7518 section 3.4): an ACME request of an \
                 account key on P-384",
        sources: &["FIPS 186-5", "RFC 7518", "decision 0074"],
        exception: None,
    },
    SchemeRow {
        scheme: SignatureScheme::EcdsaP256Sha256,
        places: "a key inside a TPM, which signs with what the TPM offers: a JSON Web Signature \
                 of ES256 (RFC 7518 section 3.4), an ACME request of a device's account key; and \
                 an ACME account key of ES256 from any client, which RFC 8555 lets a client make \
                 and decision 0385 accepts. Another party's P-256 key is no row's until \
                 identitycrypto2's",
        sources: &[
            "FIPS 186-5",
            "RFC 7518",
            "TCG PC Client Platform TPM Profile",
        ],
        exception: Some(Exception::Ex3),
    },
];

/// How atomos verifies a signature another party makes: by a scheme of the
/// policy's, the one the key names, and no other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationProfile {
    /// The schemes, each its own row.
    pub schemes: &'static [SignatureScheme],
}

/// The schemes atomos verifies by: every [`SignatureScheme`].
pub const VERIFICATION: VerificationProfile = VerificationProfile {
    schemes: &SignatureScheme::ALL,
};

/// How atomos computes and checks a one-time password: HOTP (RFC 4226),
/// and TOTP (RFC 6238) over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OneTimeProfile {
    /// The digests HMAC runs over, the first a new seed's.
    pub digests: &'static [Digest],
    /// The fewest digits a code has.
    pub fewest_digits: u32,
    /// The most digits a code has.
    pub most_digits: u32,
    /// A time step, in seconds.
    pub step: u64,
    /// How many steps before or after the present a code is still taken
    /// from, at the most.
    pub window: u64,
}

/// One-time passwords (RFC 6238 section 1.2, which names HMAC-SHA-256 and
/// HMAC-SHA-512 beside HMAC-SHA-1): over HMAC-SHA-256 first, a seed as
/// long as the digest (RFC 4226 section 4 asks for 128 bits at the least,
/// and recommends 160); six digits at the fewest (RFC 4226 section 5.3),
/// eight at the most (RFC 6238's vectors); the 30-second step RFC 6238
/// section 5.2 recommends, and at most one step either side of it for a
/// clock's drift and the time a code takes to be typed and sent. HMAC-SHA-1,
/// which most authenticator apps compute, is no digest here: evening item
/// 15.8 Q2's (identitycrypto2).
pub const ONE_TIME: OneTimeProfile = OneTimeProfile {
    digests: &[Digest::Sha256, Digest::Sha512],
    fewest_digits: 6,
    most_digits: 8,
    step: 30,
    window: 1,
};

/// A standing exception: a constraint outside atomos dictates the algorithm
/// for every machine alike, and the exception ends when the constraint does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Exception {
    /// Secure Boot and the kernel's module signatures.
    Ex1,
    /// The internal CA's certificates, and browser-facing chains.
    Ex2,
    /// Keys inside a TPM, and the PCR bank.
    Ex3,
    /// The PCR policy key.
    Ex3b,
    /// SSH's keys.
    Ex4,
    /// Protocols and formats whose peer dictates.
    Ex5,
    /// Programs with a cryptography library of their own.
    Ex6,
    /// Git's SHA-1 object names, which a repository in Git's SHA-1 object
    /// format fixes.
    Ex7,
    /// Classical key agreement where the other side can do nothing else.
    Ex8,
    /// SHA-256 where a format fixes it.
    Ex9,
}

/// One standing exception's row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExceptionRow {
    /// The exception.
    pub exception: Exception,
    /// Where it applies.
    pub place: &'static str,
    /// The algorithm the constraint dictates.
    pub algorithm: &'static str,
    /// The constraint outside atomos.
    pub constraint: &'static str,
    /// What ends it.
    pub ends: &'static str,
}

impl Exception {
    /// Every standing exception, in the standard's order.
    pub const ALL: [Self; 10] = [
        Self::Ex1,
        Self::Ex2,
        Self::Ex3,
        Self::Ex3b,
        Self::Ex4,
        Self::Ex5,
        Self::Ex6,
        Self::Ex7,
        Self::Ex8,
        Self::Ex9,
    ];

    /// Its identifier, as the standard and the CI lists write it: `EX-1`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Ex1 => "EX-1",
            Self::Ex2 => "EX-2",
            Self::Ex3 => "EX-3",
            Self::Ex3b => "EX-3b",
            Self::Ex4 => "EX-4",
            Self::Ex5 => "EX-5",
            Self::Ex6 => "EX-6",
            Self::Ex7 => "EX-7",
            Self::Ex8 => "EX-8",
            Self::Ex9 => "EX-9",
        }
    }

    /// Its row.
    #[must_use]
    pub fn row(self) -> &'static ExceptionRow {
        &EXCEPTIONS[self as usize]
    }
}

impl Purpose {
    /// Every purpose, in the standard's order.
    pub const ALL: [Self; 37] = [
        Self::Signature,
        Self::KeyWrapping,
        Self::TlsServerKeyAgreement,
        Self::TlsClientKeyAgreement,
        Self::TlsVersionsAndSuites,
        Self::SshKeyAgreement,
        Self::SshCiphersAndMacs,
        Self::SshSignatures,
        Self::WireGuard,
        Self::WiFi,
        Self::Radius,
        Self::PppAuthentication,
        Self::LongLivedAead,
        Self::OneTimeAead,
        Self::SealedObjects,
        Self::DiskEncryption,
        Self::SignedDigest,
        Self::FormatDigest,
        Self::Identifiers,
        Self::SchemeHashes,
        Self::PasswordDerivation,
        Self::Passphrases,
        Self::KeyDerivation,
        Self::Mac,
        Self::Randomness,
        Self::InternalCertificates,
        Self::BrowserCertificates,
        Self::SecureBoot,
        Self::Tpm,
        Self::PcrPolicyKey,
        Self::BackupEncryption,
        Self::DnssecSigning,
        Self::LinkKeyAgreement,
        Self::QuicPacketProtection,
        Self::ProtocolChecksum,
        Self::VerifiedSignatures,
        Self::OneTimePasswords,
    ];

    /// Its row.
    #[must_use]
    pub fn row(self) -> &'static Row {
        &PURPOSES[self as usize]
    }
}

/// The standard, purpose by purpose (section 3.1), in [`Purpose::ALL`]'s
/// order.
const PURPOSES: [Row; 37] = [
    Row {
        purpose: Purpose::Signature,
        primary: "COMPSIG-MLDSA87-ECDSA-P384-SHA512, both components required",
        parameters: "RFC 10073 exactly: M' with a SHA-512 pre-hash; pure, hedged ML-DSA-87 with \
                     the label as its context; ECDSA P-384 with SHA-384 and RFC 6979 \
                     deterministic nonces; keys made for the composite alone",
        sources: &[
            "RFC 10073",
            "FIPS 204",
            "FIPS 186-5",
            "RFC 6979",
            "BSI TR-02102-1",
        ],
        exception: None,
        status: Status::Planned {
            item: Some("phase 2, items 5 to 8"),
            today: Some(Profile::Key(Kind::Ed25519)),
            until: "2027-03-22",
            // The plan's items 5, 7 and 8 are M4.20, M2.12 and M4.41 (item 6,
            // M4.21, was dropped): tied to M4.20, the first of them; when it
            // is built the lists' rule fires, and M2.12 and M4.41 are
            // checked then.
            row: "M4.20",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::KeyWrapping,
        primary: "HPKE with MLKEM1024-P384",
        parameters: "RFC 9180 base mode; KEM 0x0051, KDF HKDF-SHA384 (0x0002), AEAD \
                     AES-256-GCM (0x0002)",
        sources: &[
            "RFC 9180",
            "draft-ietf-hpke-pq-05",
            "draft-irtf-cfrg-hybrid-kems-12",
            "FIPS 203",
            "SP 800-227",
        ],
        exception: None,
        status: Status::Planned {
            item: Some("phase 2, item 3"),
            today: None,
            until: "2027-03-22",
            row: "M4.18",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::TlsServerKeyAgreement,
        primary: "hybrid alone: SecP384r1MLKEM1024:X25519MLKEM768, the server's preference",
        parameters: "classical groups refused; a declared classical_key_agreement adds X25519, \
                     P-384 and P-256 after them",
        sources: &["draft-ietf-tls-ecdhe-mlkem", "FIPS 203"],
        exception: None,
        status: Status::Planned {
            item: Some("phase 2, item 10"),
            today: Some(Profile::TlsServer(&TLS_SERVER)),
            until: "2027-03-22",
            row: "M4.23",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::TlsClientKeyAgreement,
        primary: "to atomos's servers SecP384r1MLKEM1024:X25519MLKEM768 alone; to the world \
                  X25519MLKEM768, then SecP384r1MLKEM1024, X25519, P-384, P-256",
        parameters: "a classical group accepted from the world only where the peer offers no \
                     hybrid",
        sources: &["draft-ietf-tls-ecdhe-mlkem", "decision 0066"],
        exception: Some(Exception::Ex8),
        status: Status::Planned {
            item: Some("phase 2, item 10"),
            today: Some(Profile::TlsClient(&TLS_CLIENT)),
            until: "2027-03-22",
            row: "M4.23",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::TlsVersionsAndSuites,
        primary: "TLS 1.3 alone, in both directions",
        parameters: "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256; TLS 1.2 only with an \
                     outside service measured speaking nothing newer that a project \
                     acknowledges (tls-1-2-alone), by ECDHE with AES-256-GCM; only a declared \
                     tls_aes_128 relaxes the suites",
        sources: &["RFC 8446", "RFC 9325", "RFC 9151"],
        exception: None,
        status: Status::Planned {
            item: Some("phase 2, item 10"),
            today: Some(Profile::TlsClient(&TLS_CLIENT)),
            until: "2027-03-22",
            row: "M4.23",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::SshKeyAgreement,
        primary: "mlkem768x25519-sha256 alone",
        parameters: "a declared ssh_sntrup761 adds sntrup761x25519-sha512 after it; a \
                     classical key exchange cannot be declared",
        sources: &["draft-ietf-sshm-mlkem-hybrid-kex"],
        exception: None,
        status: Status::Planned {
            item: Some("phase 2, item 11"),
            today: None,
            until: "2027-03-22",
            row: "M4.24",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::SshCiphersAndMacs,
        primary: "aes256-gcm@openssh.com; hmac-sha2-512-etm@openssh.com",
        parameters: "for sshd and the backup's client",
        sources: &["BSI TR-02102-4"],
        exception: None,
        status: Status::Planned {
            item: Some("phase 2, item 11"),
            today: None,
            until: "2027-03-22",
            row: "M4.24",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::SshSignatures,
        primary: "Ed25519, sk-ssh-ed25519",
        parameters: "host, user and CA keys; RSA refused",
        sources: &["RFC 8709"],
        exception: Some(Exception::Ex4),
        status: Status::Planned {
            item: Some("phase 2, item 11"),
            today: Some(Profile::Key(Kind::Ed25519)),
            until: "2027-03-22",
            row: "M4.24",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::WireGuard,
        primary: "Noise IK over X25519 with a 32-byte random preshared key per peer pair",
        parameters: "the preshared key kept in the vault and delivered through its hybrid \
                     wrapping",
        sources: &["the WireGuard paper, section 5.2"],
        exception: None,
        status: Status::Planned {
            item: Some("phase 2, item 9"),
            today: Some(Profile::X25519),
            until: "2027-03-22",
            row: "M4.22",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::WiFi,
        primary: "WPA3-Personal (SAE) alone, PMF required",
        parameters: "hash-to-element wherever the access point offers it; enterprise: EAP-TLS \
                     with device certificates",
        sources: &["IEEE 802.11-2020"],
        exception: None,
        status: Status::Planned {
            item: Some("phase 2, item 15"),
            today: None,
            until: "2027-03-22",
            row: "M4.28",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::Radius,
        primary: "RADIUS over TLS 1.3 alone, with RADIUS/1.1",
        parameters: "mutual authentication by the internal CA's certificates; UDP RADIUS not \
                     offered",
        sources: &["RFC 6614", "RFC 9765", "RFC 9190"],
        exception: None,
        status: Status::Unbuilt,
    },
    Row {
        purpose: Purpose::PppAuthentication,
        primary: CHAP_PRIMARY,
        parameters: CHAP_PARAMETERS,
        sources: &["RFC 1994", "RFC 1334", "A-7"],
        exception: Some(Exception::Ex5),
        status: Status::Held(Profile::Chap),
    },
    Row {
        purpose: Purpose::LongLivedAead,
        primary: "AES-256-GCM-SIV",
        parameters: "256-bit key, 96-bit random nonce, 128-bit tag",
        sources: &["RFC 8452", "Q-236"],
        exception: None,
        status: Status::Held(Profile::Seal(&SEAL)),
    },
    Row {
        purpose: Purpose::OneTimeAead,
        primary: "AES-256-GCM, inside HPKE, TLS and SSH",
        parameters: "ChaCha20-Poly1305 second, in TLS alone",
        sources: &["RFC 9180", "RFC 8446"],
        exception: None,
        status: Status::Planned {
            item: Some("phase 2, item 3"),
            today: None,
            until: "2027-03-22",
            row: "M4.18",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::SealedObjects,
        primary: "STREAM over AES-256-GCM, a key of its own per object",
        parameters: "64 KiB segments; a 96-bit nonce of the segment's number and the \
                     final-segment flag; 128-bit tags; the object's key wrapped by \
                     AES-256-GCM-SIV under the caller's key, bound to the object's name",
        sources: &[
            "Hoang, Reyhanitabar, Rogaway and Vizar, CRYPTO 2015",
            "NIST SP 800-38D",
            "RFC 8452",
            "measurement 0335",
        ],
        exception: None,
        status: Status::Held(Profile::ObjectSeal(&OBJECT_SEAL)),
    },
    Row {
        purpose: Purpose::DiskEncryption,
        primary: "ZFS's native aes-256-gcm, keyformat=raw",
        parameters: "the key derived from the vault's unlock key -- the device's own where the \
                     TPM opens the vault -- under `atomos pool <name>`; on by default",
        sources: &["Q-369", "Q-131"],
        exception: None,
        status: Status::Planned {
            item: None,
            today: Some(Profile::RawKey(atomos_secret::KEY)),
            until: "2027-03-22",
            row: "M8.4",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::SignedDigest,
        primary: "SHA-512",
        parameters: "SHA512SUMS, update manifests, M''s pre-hash, the names of signed records",
        sources: &["FIPS 180-4", "RFC 10073"],
        exception: None,
        status: Status::Planned {
            item: Some("phase 2, items 5, 7 and 8"),
            today: None,
            until: "2027-03-22",
            // The plan's items 5, 7 and 8 are M4.20, M2.12 and M4.41 (item 6,
            // M4.21, was dropped): tied to M4.20, the first of them; when it
            // is built the lists' rule fires, and M2.12 and M4.41 are
            // checked then.
            row: "M4.20",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::FormatDigest,
        primary: "SHA-256",
        parameters: "dm-verity, OCI, Debian's archive, the TPM bank, UEFI",
        sources: &["FIPS 180-4"],
        exception: Some(Exception::Ex9),
        status: Status::Held(Profile::Digest(Digest::Sha256)),
    },
    Row {
        purpose: Purpose::Identifiers,
        primary: "SHA-256",
        parameters: "truncated where a format asks; no security boundary",
        sources: &["FIPS 180-4"],
        exception: None,
        status: Status::Held(Profile::Digest(Digest::Sha256)),
    },
    Row {
        purpose: Purpose::SchemeHashes,
        primary: "SHA-384, SHAKE256, SHA3-256, SHA-512",
        parameters: "fixed by the scheme that holds each",
        sources: &["FIPS 180-4", "FIPS 202"],
        exception: None,
        status: Status::Planned {
            item: Some("phase 2, item 3"),
            today: None,
            until: "2027-03-22",
            row: "M4.31",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::PasswordDerivation,
        primary: "Argon2id",
        parameters: "version 19; default m=128 MiB, t=3, p=4; floor m=64 MiB, t=3, p=4; salt 16 \
                     bytes",
        sources: &["RFC 9106", "decision 0001"],
        exception: None,
        status: Status::Held(Profile::Password(&PASSWORD)),
    },
    Row {
        purpose: Purpose::Passphrases,
        primary: "10 words of the recovery engine's list of the person's language (BIP-39 \
                  English, dys2p de-2048), generated",
        parameters: "an own passphrase of at least 15 characters, not on the blocklist",
        sources: &["NIST SP 800-63B-4"],
        exception: None,
        status: Status::Planned {
            item: Some("phase 2, item 4"),
            today: Some(Profile::RawKey(atomos_secret::KEY)),
            until: "2027-03-22",
            row: "M4.19",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::KeyDerivation,
        primary: "HKDF-SHA-256",
        parameters: "extract and expand, no salt, a label per use; HKDF-SHA-384 for a P-384 \
                     scalar",
        sources: &["RFC 5869", "SP 800-56C"],
        exception: None,
        status: Status::Planned {
            item: Some("phase 2, item 3"),
            today: Some(Profile::KeyDerivation(&KEY_DERIVATION)),
            until: "2027-03-22",
            row: "M4.31",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::Mac,
        primary: "HMAC-SHA-256, where a protocol asks",
        parameters: "a key of at least 256 bits; compared in constant time",
        sources: &["RFC 2104", "RFC 8945"],
        exception: Some(Exception::Ex5),
        status: Status::Planned {
            item: Some("phase 2, item 25"),
            today: Some(Profile::Mac(&MAC)),
            until: "2027-03-22",
            row: "M4.39",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::Randomness,
        primary: "OpenSSL's DRBG",
        parameters: "a generator of its own for private material, another for public values",
        sources: &["SP 800-90A"],
        exception: None,
        status: Status::Held(Profile::Randomness),
    },
    Row {
        purpose: Purpose::InternalCertificates,
        primary: "ECDSA P-384 with SHA-384",
        parameters: "a root valid until 2035-12-31 at the latest; intermediates one year; \
                     serials of 159 bits; name constraints",
        sources: &["RFC 5480", "NIST IR 8547"],
        exception: Some(Exception::Ex2),
        status: Status::Planned {
            item: Some("phase 2, item 18"),
            today: Some(Profile::Certificates(&INTERNAL_CERTIFICATES)),
            until: "2027-03-22",
            row: "M4.31",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::BrowserCertificates,
        primary: "ECDSA P-384 with SHA-384",
        parameters: "the strongest curve browsers verify",
        sources: &["RFC 5480"],
        exception: Some(Exception::Ex2),
        status: Status::Unbuilt,
    },
    Row {
        purpose: Purpose::SecureBoot,
        primary: "RSA-4096; RSA-3072 for a machine whose firmware refuses 4096; never RSA-2048",
        parameters: "Authenticode over SHA-256, PKCS#1 v1.5; PK, KEK and db separate",
        sources: &["UEFI 2.10", "BSI TR-02102-1"],
        exception: Some(Exception::Ex1),
        status: Status::Planned {
            item: Some("phase 2, item 13"),
            today: Some(Profile::Key(Kind::Rsa(RsaBits::B2048))),
            until: "2027-03-22",
            row: "M4.26",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::Tpm,
        primary: "ECC P-256 or RSA-2048, what the TPM offers; the SHA-256 bank",
        parameters: "the storage root key the TPM makes",
        sources: &["TCG PC Client Platform TPM Profile"],
        exception: Some(Exception::Ex3),
        status: Status::Delegated {
            to: "systemd-cryptenroll and the TPM, which make the storage root key and seal to the SHA-256 bank",
        },
    },
    Row {
        purpose: Purpose::PcrPolicyKey,
        primary: "RSA-2048, PKCS#1 v1.5 over SHA-256, rotated at every update",
        parameters: "exponent 65537",
        sources: &["decision 0065"],
        exception: Some(Exception::Ex3b),
        status: Status::Planned {
            item: Some("phase 2, item 14"),
            today: Some(Profile::Key(Kind::Rsa(RsaBits::B2048))),
            until: "2027-03-22",
            row: "M4.27",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::BackupEncryption,
        primary: "the pool's own ZFS encryption, sent raw: the hub holds ciphertext alone",
        parameters: "no key of the backup's own; the pool's key, derived from the vault, \
                     never leaves the machine (Q-454)",
        sources: &["Q-454", "decision 0058"],
        exception: None,
        status: Status::Delegated {
            to: "OpenZFS, which sends each dataset's blocks as its encryption wrote them",
        },
    },
    Row {
        purpose: Purpose::DnssecSigning,
        primary: "ECDSA P-384 (algorithm 14), should atomos sign a zone",
        parameters: "DNSSEC has no post-quantum algorithm",
        sources: &["RFC 8624"],
        exception: Some(Exception::Ex5),
        status: Status::Unbuilt,
    },
    Row {
        purpose: Purpose::LinkKeyAgreement,
        primary: "TLS 1.3, external PSK, psk_dhe_ke, the group SecP384r1MLKEM1024",
        parameters: "TLS_AES_256_GCM_SHA384 alone; the PSK and the project's QUIC version from \
                     its contact key by HKDF-SHA-384, a label each; no certificate, no early \
                     data, no tickets; psk_ke refused; the application protocol atomos-link",
        sources: &[
            "RFC 8446",
            "RFC 9001",
            "RFC 9257",
            "RFC 10024",
            "BSI TR-02102-2",
            "CNSA 2.0",
            "roadmap M4.189",
        ],
        exception: None,
        status: Status::Held(Profile::Link(&LINK)),
    },
    Row {
        purpose: Purpose::QuicPacketProtection,
        primary: QUIC_PACKETS_PRIMARY,
        parameters: "Initial packets and the Retry tag AES-128-GCM with SHA-256, under the \
                     version's salt, key and nonce; Handshake and 1-RTT packets AES-256-GCM with \
                     SHA-384; keys by TLS 1.3's HKDF-Expand-Label; key update",
        sources: &["RFC 9001", "RFC 9369", "roadmap M4.189"],
        exception: None,
        status: Status::Held(Profile::QuicPackets(&QUIC_PACKETS)),
    },
    Row {
        purpose: Purpose::ProtocolChecksum,
        primary: "MD5, SHA-1, SHA-256, SHA-512, as the protocol names each",
        parameters: CHECKSUM_PARAMETERS,
        sources: &["RFC 1321", "RFC 1864", "FIPS 180-4", "S3 API Reference"],
        exception: Some(Exception::Ex5),
        status: Status::Held(Profile::Checksum),
    },
    Row {
        purpose: Purpose::VerifiedSignatures,
        primary: "ECDSA P-384 with SHA-384; ECDSA P-256 with SHA-256",
        parameters: "verification alone, by the scheme the key names, of 2 schemes, each a row of \
                     its own with the places it is verified in",
        sources: &["FIPS 186-5", "RFC 7515", "RFC 7518", "decision 0280"],
        exception: None,
        status: Status::Held(Profile::Verification(&VERIFICATION)),
    },
    Row {
        purpose: Purpose::OneTimePasswords,
        primary: "HOTP and TOTP over HMAC-SHA-256 or HMAC-SHA-512",
        parameters: "a seed made as long as its digest, one given at least 128 bits, sealed \
                     before it is stored; 6 to 8 digits; a 30-second step; at most 1 step either side of the present; a step taken once",
        sources: &["RFC 4226", "RFC 6238", "DDS-902"],
        exception: None,
        status: Status::Held(Profile::OneTime(&ONE_TIME)),
    },
];

/// The standing exceptions (section 3.8), in [`Exception::ALL`]'s order.
const EXCEPTIONS: [ExceptionRow; 10] = [
    ExceptionRow {
        exception: Exception::Ex1,
        place: "Secure Boot's PK, KEK and db; Authenticode of the UKI and systemd-boot; kernel \
                module signatures",
        algorithm: "RSA-4096, RSA-3072 per recorded machine, PKCS#1 v1.5 over SHA-256",
        constraint: "UEFI 2.10 requires RSA-2048 alone; Authenticode is PKCS#7 with RSA",
        ends: "UEFI firmware accepts ML-DSA",
    },
    ExceptionRow {
        exception: Exception::Ex2,
        place: "every certificate the internal CA issues, and browser-facing chains",
        algorithm: "ECDSA P-384 with SHA-384; a root until 2035-12-31 at the latest",
        constraint: "TLS 1.3 carries one signature per certificate; browsers and GnuTLS \
                     verify no ML-DSA",
        ends: "the clients accept composite or ML-DSA-87 certificates",
    },
    ExceptionRow {
        exception: Exception::Ex3,
        place: "keys inside a TPM; the PCR bank",
        algorithm: "ECC P-256, RSA-2048; the SHA-256 bank",
        constraint: "the TCG PC Client Platform TPM Profile",
        ends: "TPMs with post-quantum algorithms",
    },
    ExceptionRow {
        exception: Exception::Ex3b,
        place: "the PCR policy key, outside the TPM and verified by it",
        algorithm: "RSA-2048, PKCS#1 v1.5 over SHA-256, rotated at every update",
        constraint: "systemd 257's PolicyAuthorize takes RSASSA-SHA256 alone",
        ends: "systemd signs PCR policies with ECDSA",
    },
    ExceptionRow {
        exception: Exception::Ex4,
        place: "SSH's host keys, users' keys and CA certificates; the administrator's SSH \
                login key",
        algorithm: "Ed25519, sk-ssh-ed25519",
        constraint: "Debian 13's OpenSSH 10.0 has no post-quantum signature",
        ends: "Debian's OpenSSH has a hybrid signature",
    },
    ExceptionRow {
        exception: Exception::Ex5,
        place: "protocols and formats whose peer dictates: TSIG, PPPoE, WebAuthn, foreign \
                DNSSEC, Debian's OpenPGP, OCI digests, WebPKI chains of external servers, a \
                backup target's SSH host key, the Secret Service API's transfer of a secret \
                (dh-ietf1024-sha256-aes128-cbc-pkcs7: DH in RFC 2409's 1024-bit group, \
                HKDF-SHA-256, AES-128-CBC), NTS's time packets (AES-SIV-CMAC-512 and -256, keyed by TLS \
                1.3's exporter), OpenSSL's hashed certificate directory (`X509_NAME_hash`, SHA-1 as \
                the format's name for a certificate's subject), S3's checksums (MD5 and SHA-1 among \
                them)",
        algorithm: "as the peer, never below the policy's floor per format",
        constraint: "the RFCs and the peers' deployments",
        ends: "per protocol",
    },
    ExceptionRow {
        exception: Exception::Ex6,
        place: "programs with a library of their own: Chromium (BoringSSL), the cluster stack \
                (Go)",
        algorithm: "configured to the strongest each supports",
        constraint: "upstream's choice of library",
        ends: "never by itself",
    },
    ExceptionRow {
        exception: Exception::Ex7,
        place: "Git's object names: atomos's own repository, read at build time, and the \
                commits of a project's repository a push hook and `atomos publish` read",
        algorithm: "SHA-1 with collision detection, read-only",
        constraint: "Git's SHA-1 object format, in which the repositories are",
        ends: "the repositories move to Git's SHA-256 object format",
    },
    ExceptionRow {
        exception: Exception::Ex8,
        place: "classical key agreement where the other side can do nothing else: the NTS key \
                exchange's clients of a served network that offer no hybrid, the world client \
                profile's classical groups, EAP-TLS supplicants, the TLS 1.2 a project \
                acknowledges with an outside service that speaks nothing newer \
                (tls-1-2-alone)",
        algorithm: "ECDHE",
        constraint: "the peers offer no hybrid",
        ends: "the peers",
    },
    ExceptionRow {
        exception: Exception::Ex9,
        place: "dm-verity, OCI, Debian's archive, the TPM bank, UEFI",
        algorithm: "SHA-256",
        constraint: "the formats",
        ends: "the formats move",
    },
];

#[cfg(test)]
mod tests {
    use super::{Digest, Exception};

    /// Verifies: the SHA-1 that names a root in OpenSSL's hashed directory
    /// (`tls::trust::Hashed`) has its row among the standing exceptions.
    /// Technique: specification-based. Oracle: the standard's rule that
    /// every algorithm below the policy is one of the exception table's
    /// places.
    #[test]
    fn the_hashed_directory_s_sha_1_is_a_place_of_ex_5() {
        let row = Exception::Ex5.row();
        assert_eq!(row.exception, Exception::Ex5);
        assert!(
            row.place.contains(
                "OpenSSL's hashed certificate directory (`X509_NAME_hash`, SHA-1 as the \
                 format's name for a certificate's subject)"
            ),
            "{}",
            row.place
        );
    }

    #[test]
    fn the_nts_server_prefers_the_tls_server_s_hybrids_and_serves_a_classical_client_after() {
        let groups = super::NTS.server_groups;
        assert!(groups.starts_with(super::TLS_SERVER.groups), "{groups}");
        assert!(groups.ends_with("/X25519:secp384r1:secp256r1"), "{groups}");
    }

    #[test]
    fn each_digest_is_openssl_s_of_its_length() {
        for digest in [Digest::Sha256, Digest::Sha384, Digest::Sha512] {
            assert_eq!(digest.md().size(), digest.length(), "{digest:?}");
            assert_eq!(
                digest.message_digest().size(),
                digest.length(),
                "{digest:?}"
            );
        }
    }
}
