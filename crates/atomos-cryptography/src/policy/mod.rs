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
//! values -- [`SEAL`], [`OBJECT_SEAL`], [`ONE_SEAL`], [`PASSWORD`],
//! [`KEY_DERIVATION`], [`MAC`], [`SSH`], and the TLS profiles each [`Peer`]
//! chooses ([`TLS_OWN`], [`TLS_SERVING`], [`TLS_FOREIGN`] and the forms a
//! [`DeclaredException`] allows) -- that the modules take their constants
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
    /// A signature someone else made, verified and never made: an EU
    /// trusted list's, a document's. A row added beside the standard's by
    /// the owner's D-20261224-1413-3: a foreign signature is verified with
    /// every algorithm in common use, RSA-PSS and P-521 included, and
    /// atomos signs with its own standard alone ([`Purpose::Signature`]).
    ForeignSignatures,
    /// The tokens and proofs atomos's own services accept, verified and
    /// never made: a JSON Web Signature (RFC 7515) -- an ACME request, an
    /// identity token, a `DPoP` proof -- by a key of one of the policy's
    /// [`SignatureScheme`]s, each with the places its row names: ES384, and
    /// ES256 for a key inside a TPM alone (EX-3). Their protocol is
    /// atomos's to choose, so their list is closed: a further scheme is a
    /// row of its own (roadmap M6.7, decision 0280). A document's, a trust
    /// list's or a certificate's signature is [`Purpose::ForeignSignatures`]'
    /// wide list; both are verified by the one
    /// [`crate::key::PublicKey::verifies`], which the caller names the
    /// purpose to, so that a token is never judged by the wide list.
    SignedTokens,
    /// One-time passwords: HOTP and TOTP, a code from a seed a person's
    /// authenticator and atomos Identity share (roadmap M6.7, decision 0280).
    OneTimePasswords,
    /// PDF's security handlers: the key derivations and ciphers a document
    /// names, read; AES-256 written (D-20261223-0640).
    PdfSecurityHandlers,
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
    /// [`crate::one_seal`]'s, and the AEAD inside HPKE ([`crate::hpke`]),
    /// TLS and SSH.
    OneSeal(&'static OneSealProfile),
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
    /// Every TLS client's of atomos's: [`TLS_OWN`] towards atomos's
    /// machines, [`TLS_FOREIGN`] towards the world's, as [`Peer`] chooses.
    TlsClients,
    /// Every TLS server's of atomos's: [`TLS_OWN`] for atomos's machines,
    /// [`TLS_SERVING`] for the outside, as [`Peer`] chooses.
    TlsServers,
    /// Every TLS connection's version and suites, in both directions.
    TlsVersions,
    /// [`crate::chap`]'s: MD5, as CHAP fixes it, for its response alone.
    Chap,
    /// [`crate::quic::Link`]'s and [`crate::quic::Handshake`]'s.
    Link(&'static LinkProfile),
    /// [`crate::quic`]'s packet protection.
    QuicPackets(&'static QuicPacketProfile),
    /// [`crate::digest::Checksum`]'s: the digests a protocol fixes over the
    /// bytes it carries, compared with the peer's.
    Checksum,
    /// [`SshProfile`]'s key exchange, which `sshd` offers and the backup's
    /// client asks for.
    SshKeyAgreement(&'static SshProfile),
    /// [`SshProfile`]'s ciphers and MACs.
    SshCiphersAndMacs(&'static SshProfile),
    /// [`SshProfile`]'s signatures: the host keys, the persons' keys and
    /// the authorities' signatures.
    SshSignatures(&'static SshProfile),
    /// [`crate::certificate::Certificate::verifies`]'s floor.
    ForeignSignatures(&'static ForeignSignatureProfile),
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
    /// [`PASSPHRASES`]: what `atomos-recovery`'s proposal and an
    /// administrator's passphrase rules read.
    Passphrases(&'static PassphraseProfile),
    /// The closed list [`crate::key::PublicKey::verifies`] judges a
    /// token's signature by: [`crate::jose`]'s.
    SignedTokens(&'static SignedTokenProfile),
    /// [`crate::one_time`]'s.
    OneTime(&'static OneTimeProfile),
    /// [`crate::pdf`]'s: PDF's security handlers, read as a document names
    /// them, written with AES-256 alone.
    Pdf,
}

/// The packet protection row's algorithm: what [`Profile::QuicPackets`]
/// says.
const QUIC_PACKETS_PRIMARY: &str =
    "RFC 9001 section 5 over OpenSSL: the suite's AEAD, AES header protection";

/// The foreign signatures' row's algorithm: what
/// [`Profile::ForeignSignatures`] says.
const FOREIGN_SIGNATURES_PRIMARY: &str =
    "RSASSA-PKCS1-v1_5, RSASSA-PSS and ECDSA, as the signer chose, verified alone";

/// CHAP's row's algorithm (A-7): what [`Profile::Chap`] says.
const CHAP_PRIMARY: &str = "CHAP with MD5, for its response alone";

/// CHAP's row's parameters: what [`Profile::Chap`] says.
const CHAP_PARAMETERS: &str = "MD5 over the identifier, the secret and the challenge, as \
     RFC 1994 fixes it, from OpenSSL; PAP only where the configuration acknowledges it; \
     MS-CHAP and EAP refused";

/// PDF's security handlers' row's algorithm: what [`Profile::Pdf`] says.
const PDF_PRIMARY: &str = "AES-256 written, revision 6 or ISO/TS 32003's AES-256-GCM; every \
     older handler read alone";

/// PDF's security handlers' row's parameters: what [`Profile::Pdf`] says.
const PDF_PARAMETERS: &str = "revision 6's keys by ISO 32000-2's Algorithm 2.B (SHA-256, SHA-384 \
     and SHA-512 rounds, a random 256-bit file key, /Perms checked); read alone: RC4 of 40 to \
     128 bits from OpenSSL's legacy provider, AES-128, revisions 2 to 4's MD5 key derivations, \
     revision 5's one SHA-256, the public-key handlers' SHA-1 over the seed and recipients";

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

/// The SSH ciphers' and MACs' row's parameters: what
/// [`Profile::SshCiphersAndMacs`] says.
const SSH_CIPHERS_AND_MACS_PARAMETERS: &str = "sshd's, the backup endpoint's, the backup's \
     client's and the machine's own client's towards every server; the cipher authenticates what \
     it seals, so the MAC is never used beside it, and is named for a peer that would look for \
     one; a declared exception for one server over SSH, acknowledged, adds \
     aes128-gcm@openssh.com,aes256-ctr,aes128-ctr and hmac-sha2-256-etm@openssh.com for that \
     server alone: CTR only beside a MAC over what it sealed, no umac-64 and no hmac-sha1";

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
            Self::OneSeal(one_seal) => format!(
                "{}, inside HPKE, TLS, SSH and a synchronised collection's entries",
                one_seal.aead.word()
            ),
            Self::Password(_) => "Argon2id".to_owned(),
            Self::KeyDerivation(derivation) => format!("HKDF-{}", derivation.digest.word()),
            Self::Mac(mac) => format!("HMAC-{}, where a protocol asks", mac.digest.word()),
            Self::Digest(digest) => digest.word().to_owned(),
            Self::Randomness => "OpenSSL's DRBG".to_owned(),
            Self::TlsClients => format!(
                "to atomos's machines {} alone, its share sent; to the world {}, the share of \
                 the second sent",
                TLS_OWN.groups.trim_start_matches('*'),
                TLS_FOREIGN.groups.replace('*', "")
            ),
            Self::TlsServers => format!(
                "to atomos's machines {} alone; to the outside {} in one tuple, the share a \
                 visitor sent taken",
                TLS_OWN.groups.trim_start_matches('*'),
                TLS_SERVING.groups
            ),
            Self::TlsVersions => format!("{} alone, in both directions", TLS_OWN.oldest.word()),
            Self::Chap => CHAP_PRIMARY.to_owned(),
            Self::Link(link) => format!(
                "TLS 1.3, external PSK, psk_dhe_ke, the group {}",
                link.group
            ),
            Self::QuicPackets(_) => QUIC_PACKETS_PRIMARY.to_owned(),
            Self::Pdf => PDF_PRIMARY.to_owned(),
            Self::Checksum => {
                let words: Vec<&str> = crate::digest::Checksum::ALL
                    .into_iter()
                    .map(crate::digest::Checksum::word)
                    .collect();
                format!("{}, as the protocol names each", words.join(", "))
            }
            Self::SshKeyAgreement(ssh) => format!("{} alone", ssh.key_exchange),
            Self::SshCiphersAndMacs(ssh) => format!("{}; {}", ssh.ciphers, ssh.macs),
            Self::SshSignatures(ssh) => format!(
                "host keys {}; persons' keys {}; authorities {}",
                ssh.host_keys, ssh.person_keys, ssh.authorities
            ),
            Self::ForeignSignatures(_) => FOREIGN_SIGNATURES_PRIMARY.to_owned(),
            Self::Certificates(certificates) => signing(certificates.key),
            Self::Key(key) => signing(key),
            Self::X25519 => "X25519".to_owned(),
            Self::RawKey(bytes) => format!("{} random bits", bytes * 8),
            Self::Passphrases(passphrases) => format!(
                "{} words of the recovery engine's list of the person's language (BIP-39 \
                 English, dys2p de-2048), generated",
                passphrases.words
            ),
            Self::SignedTokens(tokens) => {
                let words: Vec<&str> = tokens.schemes.iter().map(|scheme| scheme.word()).collect();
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
            Self::OneSeal(one_seal) => Some(one_seal.parameters()),
            Self::Password(password) => Some(format!(
                "version {}; default {}; floor {}; salt {} bytes",
                password.version, password.default, password.floor, password.salt
            )),
            Self::KeyDerivation(derivation) => Some(format!(
                "extract and expand, no salt, a label per use; HKDF-{} for a P-384 scalar",
                derivation.scalar.word()
            )),
            Self::Mac(mac) => Some(format!(
                "a key of at least {} bits, atomos's own of {} bytes by its type; one whose \
                 length a protocol fixes taken at that length (EX-5), a TSIG secret held to {} \
                 bytes where it is read: {MAC_KEYS_A_PROTOCOL_FIXES}; compared in constant time; \
                 {}-bit tags, or HMAC-{}'s or HMAC-{}'s where a protocol names that digest; \
                 truncated where the protocol truncates them",
                mac.floor,
                atomos_secret::KEY,
                mac.floor / 8,
                mac.digest.length() * 8,
                Digest::Sha384.word(),
                Digest::Sha512.word()
            )),
            Self::TlsClients => Some(format!(
                "classical groups refused; a declared exception for one server, acknowledged, \
                 adds {CLASSICAL} after them ({}), and TLS 1.2 by ECDHE ({})",
                Allowance::ClassicalKeyAgreement.word(),
                Allowance::Tls12.word()
            )),
            Self::TlsServers => Some(format!(
                "classical groups refused; a declared exception for one site, acknowledged, adds \
                 {CLASSICAL} in a tuple after them ({}), and TLS 1.2 by ECDHE ({})",
                Allowance::ClassicalKeyAgreement.word(),
                Allowance::Tls12.word()
            )),
            Self::TlsVersions => Some(format!(
                "{TLS13_SUITES}; only a declared exception's {} for one server or site relaxes \
                 it, to TLS 1.2's {TLS12_SUITES}",
                Allowance::Tls12.word()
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
            Self::SshKeyAgreement(ssh) => Some(format!(
                "the highest key exchange the image's {} offers, the middle level as well, so \
                 one list for every peer; a declared exception for one server over SSH, \
                 acknowledged, adds {SSH_CLASSICAL} after it for the machine's own client; no \
                 other offered or taken; once the image's OpenSSH offers {}, that alone \
                 between atomos's machines and first towards every other peer",
                ssh.openssh, ssh.next
            )),
            Self::SshCiphersAndMacs(_) => Some(SSH_CIPHERS_AND_MACS_PARAMETERS.to_owned()),
            Self::SshSignatures(ssh) => Some(format!(
                "a machine's own keys {} alone, the backup's host key and its machines' keys \
                 among them; RSA, ECDSA and DSA refused",
                ssh.key
            )),
            Self::ForeignSignatures(foreign) => Some(foreign.parameters()),
            Self::Passphrases(passphrases) => Some(passphrases.parameters()),
            Self::Certificates(certificates) => Some(certificates.parameters()),
            Self::Key(Kind::Rsa(_)) => Some("exponent 65537".to_owned()),
            Self::SignedTokens(tokens) => Some(tokens.parameters()),
            Self::OneTime(one_time) => Some(one_time.parameters()),
            Self::Pdf => Some(PDF_PARAMETERS.to_owned()),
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

    /// The crate's digest of it, which computes it.
    pub(crate) const fn sha2(self) -> crate::digest::Sha2 {
        match self {
            Self::Sha256 => crate::digest::Sha2::Sha256,
            Self::Sha384 => crate::digest::Sha2::Sha384,
            Self::Sha512 => crate::digest::Sha2::Sha512,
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

/// The passphrases atomos proposes and admits: what [`Profile::Passphrases`]
/// reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassphraseProfile {
    /// How many words a proposal has.
    pub words: usize,
    /// How many words its list has: a power of two, each word as likely.
    pub list: usize,
    /// The fewest characters an own passphrase has.
    pub minimum: u16,
}

impl PassphraseProfile {
    /// Its parameters, as its row says them: the bits a proposal carries,
    /// its words and their list, and the least an own passphrase is.
    fn parameters(&self) -> String {
        format!(
            "{} bits, {} of a list of {}; an own passphrase of at least {} characters, not on \
             the blocklist",
            u32::try_from(self.words).map_or(0, |words| words * self.list.ilog2()),
            self.words,
            self.list,
            self.minimum
        )
    }
}

/// How atomos seals under a key used once: the cipher, and how a key for
/// one seal is derived from a long-lived one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OneSealProfile {
    /// The cipher.
    pub aead: Aead,
    /// The HKDF's digest a key for one seal is derived with.
    pub derivation: Digest,
    /// How long the salt drawn for each seal is, in bytes.
    pub salt: usize,
    /// How long the nonce is, in bytes: all zeros, the key sealing once.
    pub nonce: usize,
    /// How long the tag is, in bytes.
    pub tag: usize,
}

impl OneSealProfile {
    /// Its parameters, as its row says them.
    #[must_use]
    pub fn parameters(&self) -> String {
        format!(
            "ChaCha20-Poly1305 second, in TLS alone; a collection's entry under a {}-bit key \
             HKDF-{} derives for it alone, extracted under a {}-bit salt drawn as it is sealed, \
             a {}-bit nonce of zeros and a {}-bit tag",
            self.aead.key() * 8,
            self.derivation.word(),
            self.salt * 8,
            self.nonce * 8,
            self.tag * 8
        )
    }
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
    /// The fewest bits of a key: a key of atomos's own is
    /// [`atomos_secret::KEY`] bytes by its type, held to this at build time
    /// ([`crate::mac::Key::new`]); a key whose length a protocol fixes is
    /// taken at that length ([`crate::mac::Key::over`], EX-5), each such
    /// protocol named in the row ([`MAC_KEYS_A_PROTOCOL_FIXES`]).
    pub floor: usize,
}

/// What a signature someone else made is verified with: the floor below
/// which [`crate::certificate::Certificate::verifies`] refuses it by name.
/// The schemes are [`crate::certificate::Algorithm`]'s and the digests
/// [`crate::digest::Sha2`]'s, each by its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForeignSignatureProfile {
    /// The fewest bits of an RSA key a signature is verified with.
    pub rsa_floor: u32,
    /// The curves an ECDSA signature is verified on, the shortest first.
    pub curves: &'static [crate::certificate::NistCurve],
}

impl ForeignSignatureProfile {
    /// Its parameters, as its row says them: the floor of RSA, the curves
    /// of ECDSA and the digests, and what is beneath them.
    fn parameters(self) -> String {
        let curves: Vec<&str> = self.curves.iter().map(|curve| curve.word()).collect();
        format!(
            "RSA of {} bits and more; ECDSA on {}; over SHA-256, SHA-384 or SHA-512; a signature \
             beneath them refused by name, never judged",
            self.rsa_floor,
            curves.join(", ")
        )
    }
}

/// A version of TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    /// TLS 1.2 (RFC 5246).
    Tls12,
    /// TLS 1.3 (RFC 9846).
    Tls13,
}

impl TlsVersion {
    /// Its name.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        }
    }
}

/// Whom a TLS connection of atomos's meets at its other end, which decides
/// the key exchanges it asks for (the owner, 2026-12-27, D-20261227-1555-8
/// and D-20261227-2253-12, amending Q-411; decision 0066): the highest
/// level is asked for everywhere, and between atomos machines it alone is
/// agreed; towards the outside the middle level is taken as well; anything
/// older only by a [`DeclaredException`] named for the one server or site
/// it is for, which an [`Allowance`] here carries. An atomos machine's end
/// carries none: the type has no place for one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Peer {
    /// Another atomos machine, at either end: a push to a machine's
    /// receiver, the project's telemetry receiver, the cluster's members, a
    /// network's clock asked by the machines it serves.
    Own,
    /// A client of what atomos serves to the outside -- a web site, the mail
    /// relay, a network's clock asked by the devices on it -- and what a
    /// declared exception named for that site allows, where one is.
    Visitor(Option<Allowance>),
    /// A server that is not atomos's, asked by a client of atomos's -- the
    /// clock's NTS servers, registries, a `DynDNS` provider, the publishers'
    /// lists, web feeds -- and what a declared exception named for that
    /// server allows, where one is.
    Foreign(Option<Allowance>),
}

impl Peer {
    /// The profile a connection with this end speaks.
    #[must_use]
    pub const fn tls(self) -> &'static TlsProfile {
        match self {
            Self::Own => &TLS_OWN,
            Self::Visitor(None) => &TLS_SERVING,
            Self::Visitor(Some(Allowance::ClassicalKeyAgreement)) => &TLS_SERVING_CLASSICAL,
            Self::Visitor(Some(Allowance::Tls12)) => &TLS_SERVING_TLS12,
            Self::Foreign(None) => &TLS_FOREIGN,
            Self::Foreign(Some(Allowance::ClassicalKeyAgreement)) => &TLS_FOREIGN_CLASSICAL,
            Self::Foreign(Some(Allowance::Tls12)) => &TLS_FOREIGN_TLS12,
        }
    }

    /// The key exchanges an SSH connection with this end agrees, as
    /// OpenSSH's `KexAlgorithms` names them: [`SSH`]'s with every end --
    /// `sshd` offers it to every visitor, and no site's exception reaches
    /// it -- and, towards a server a declared exception names, whatever it
    /// allows, the classical exchanges after it ([`SSH_FOREIGN_CLASSICAL`]):
    /// SSH has no TLS 1.2, and its classical exchanges are what `tls_1_2`
    /// allows too.
    #[must_use]
    pub const fn ssh_key_exchange(self) -> &'static str {
        match self {
            Self::Foreign(Some(_)) => SSH_FOREIGN_CLASSICAL,
            Self::Own | Self::Visitor(_) | Self::Foreign(None) => SSH.key_exchange,
        }
    }

    /// The ciphers an SSH connection with this end agrees, as OpenSSH's
    /// `Ciphers` names them: [`SSH`]'s with every end, and towards a
    /// server a declared exception names, BSI TR-02102-4's others after it
    /// ([`SSH_FOREIGN_CIPHERS`]).
    #[must_use]
    pub const fn ssh_ciphers(self) -> &'static str {
        match self {
            Self::Foreign(Some(_)) => SSH_FOREIGN_CIPHERS,
            Self::Own | Self::Visitor(_) | Self::Foreign(None) => SSH.ciphers,
        }
    }

    /// The MACs an SSH connection with this end agrees, as OpenSSH's
    /// `MACs` names them: [`SSH`]'s with every end, and towards a server a
    /// declared exception names, SHA-256's after it ([`SSH_FOREIGN_MACS`]).
    #[must_use]
    pub const fn ssh_macs(self) -> &'static str {
        match self {
            Self::Foreign(Some(_)) => SSH_FOREIGN_MACS,
            Self::Own | Self::Visitor(_) | Self::Foreign(None) => SSH.macs,
        }
    }
}

/// What a declared cryptographic exception allows below the strict form,
/// the lowest it lets a connection agree (Q-412, D-20261227-2253-12): one
/// level, for one server or one site. Ordered weakest last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Allowance {
    /// A key agreed in a classical group -- X25519, P-384 or P-256 -- after
    /// the hybrids, under TLS 1.3 and its 256-bit suites: for a peer with
    /// no post-quantum exchange.
    ClassicalKeyAgreement,
    /// TLS 1.2 as well, its key agreed by ECDHE in one of those groups under
    /// a 256-bit AEAD suite: for a peer that speaks nothing newer (Q-412's
    /// `DynDNS` providers). It allows the classical groups under TLS 1.3 too,
    /// which are no weaker.
    Tls12,
}

impl Allowance {
    /// Every allowance, the stronger first.
    pub const ALL: [Self; 2] = [Self::ClassicalKeyAgreement, Self::Tls12];

    /// Its word, as a declared exception's `allows` writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::ClassicalKeyAgreement => "classical_key_agreement",
            Self::Tls12 => "tls_1_2",
        }
    }

    /// The allowance `word` names, where it names one.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|allowance| allowance.word() == word)
    }

    /// What it costs, in plain words, as its finding says it.
    #[must_use]
    pub const fn cost(self) -> &'static str {
        match self {
            Self::ClassicalKeyAgreement => {
                "its key is agreed without a post-quantum exchange: whoever records the \
                 connection today can read everything sent over it once a quantum computer \
                 breaks the classical group, years from now"
            }
            Self::Tls12 => {
                "its key is agreed without a post-quantum exchange, under TLS 1.2: whoever \
                 records the connection today can read everything sent over it once a quantum \
                 computer breaks the classical group, years from now, and TLS 1.2 shows the \
                 certificates and more of the handshake to everybody on the way"
            }
        }
    }
}

/// A declared cryptographic exception (Q-412, D-20261227-2253-12): one
/// server atomos's clients ask, or one site atomos serves, named, and what
/// it allows there -- acknowledged in the project as every risk is, and
/// applied to that name alone. No form names a machine, a network or every
/// server.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeclaredException {
    /// Which way the connection goes, and the name it is for.
    pub named: Named,
    /// What it allows there.
    pub allows: Allowance,
}

/// What a [`DeclaredException`] is named for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Named {
    /// A server that is not atomos's, by the host name its clients ask it
    /// by, lowercase.
    Server(String),
    /// A site atomos serves, by the host name its visitors ask it by,
    /// lowercase.
    Site(String),
}

/// How a TLS connection of atomos's speaks with one kind of [`Peer`], as
/// OpenSSL's lists say it: the same profile for its client and its server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsProfile {
    /// The oldest version spoken: TLS 1.3, but where a declared exception
    /// allows TLS 1.2.
    pub oldest: TlsVersion,
    /// The groups a key is agreed in, as OpenSSL 3.5's list says them: a
    /// client's in its order, a share sent of each marked `*` (of the first
    /// alone where none is); a server's in its order of preference, tuple
    /// by tuple (`/`), within a tuple the group the client sent a share
    /// for taken first.
    pub groups: &'static str,
    /// The suites of TLS 1.3, most wanted first.
    pub tls13_suites: &'static str,
    /// The suites of TLS 1.2, where it is spoken.
    pub tls12_suites: Option<&'static str>,
}

/// TLS 1.3's suites atomos speaks, in both directions: the 256-bit ones,
/// AES-256-GCM first, ChaCha20-Poly1305 for the processor without AES
/// instructions -- not OpenSSL's own list, which holds AES-128-GCM.
pub const TLS13_SUITES: &str = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";

/// TLS 1.2's suites, where a declared exception allows TLS 1.2: a key
/// agreed by ECDHE under AES-256-GCM or ChaCha20-Poly1305 -- never a key
/// carried under the server's RSA key, never finite-field DHE, never a
/// 128-bit cipher.
pub const TLS12_SUITES: &str = "ECDHE+AES256+AESGCM:ECDHE+CHACHA20";

/// The highest level: the hybrid of P-384 and ML-KEM-1024
/// (draft-ietf-tls-ecdhe-mlkem; ML-KEM-1024 as CNSA 2.0 asks, P-384 atomos's
/// one classical curve), as OpenSSL names it.
pub const HIGHEST: &str = "SecP384r1MLKEM1024";

/// The middle level: the hybrid of X25519 and ML-KEM-768, the one every
/// browser and OpenSSL offer first, as OpenSSL names it.
pub const MIDDLE: &str = "X25519MLKEM768";

/// The classical groups a declared exception allows after the hybrids,
/// the stronger curves of NIST's after X25519, which every peer of them
/// has: nothing under 128 bits, no finite field.
pub const CLASSICAL: &str = "X25519:secp384r1:secp256r1";

/// Between atomos machines, at both ends: the highest level alone, its
/// share sent at once (the owner, D-20261227-1555-8). No exception
/// applies.
pub const TLS_OWN: TlsProfile = TlsProfile {
    oldest: TlsVersion::Tls13,
    groups: "*SecP384r1MLKEM1024",
    tls13_suites: TLS13_SUITES,
    tls12_suites: None,
};

/// Serving the outside -- web sites, the mail relay, a network's clock:
/// the highest level first, then the middle, in one tuple, so that a
/// visitor that sent a share for the middle level alone is served with it
/// and never asked again for another, and one that sent both, or one that
/// lists the highest, agrees the highest.
pub const TLS_SERVING: TlsProfile = TlsProfile {
    oldest: TlsVersion::Tls13,
    groups: "SecP384r1MLKEM1024:X25519MLKEM768",
    tls13_suites: TLS13_SUITES,
    tls12_suites: None,
};

/// [`TLS_SERVING`], for a site a declared exception allows a classical
/// key agreement: the classical groups in a tuple after the hybrids', so
/// that a visitor that has a hybrid still agrees it.
pub const TLS_SERVING_CLASSICAL: TlsProfile = TlsProfile {
    oldest: TlsVersion::Tls13,
    groups: "SecP384r1MLKEM1024:X25519MLKEM768/X25519:secp384r1:secp256r1",
    tls13_suites: TLS13_SUITES,
    tls12_suites: None,
};

/// [`TLS_SERVING_CLASSICAL`], and TLS 1.2 by ECDHE, for a site a declared
/// exception allows it -- which the project refuses to declare while no
/// server of atomos's speaks TLS 1.2: the one that reads a site's
/// exception, NTS's key exchange, holds TLS 1.3 over it (RFC 8915 section
/// 3).
pub const TLS_SERVING_TLS12: TlsProfile = TlsProfile {
    oldest: TlsVersion::Tls12,
    groups: TLS_SERVING_CLASSICAL.groups,
    tls13_suites: TLS13_SUITES,
    tls12_suites: Some(TLS12_SUITES),
};

/// A client of atomos's towards a server that is not atomos's: the
/// highest level listed first without a share -- a server that prefers it
/// asks for it, at a round trip -- and the middle level with its share,
/// which every server with a post-quantum exchange measured on 2026-12-28
/// took at once; nothing else.
pub const TLS_FOREIGN: TlsProfile = TlsProfile {
    oldest: TlsVersion::Tls13,
    groups: "SecP384r1MLKEM1024:*X25519MLKEM768",
    tls13_suites: TLS13_SUITES,
    tls12_suites: None,
};

/// [`TLS_FOREIGN`], towards a server a declared exception allows a
/// classical key agreement: the classical groups after the hybrids, a share
/// of X25519 sent too, so that the server that has neither hybrid answers
/// without a second round trip.
pub const TLS_FOREIGN_CLASSICAL: TlsProfile = TlsProfile {
    oldest: TlsVersion::Tls13,
    groups: "SecP384r1MLKEM1024:*X25519MLKEM768:*X25519:secp384r1:secp256r1",
    tls13_suites: TLS13_SUITES,
    tls12_suites: None,
};

/// [`TLS_FOREIGN_CLASSICAL`], and TLS 1.2 by ECDHE, towards a server a
/// declared exception allows it.
pub const TLS_FOREIGN_TLS12: TlsProfile = TlsProfile {
    oldest: TlsVersion::Tls12,
    groups: TLS_FOREIGN_CLASSICAL.groups,
    tls13_suites: TLS13_SUITES,
    tls12_suites: Some(TLS12_SUITES),
};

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

/// How atomos seals under a key used once (decision 0316 point 4,
/// personalsecrets' finding A19): AES-256-GCM, as HPKE, TLS and SSH use it
/// inside their constructions, and a synchronised collection's entry under
/// a key HKDF-SHA-384 derives for that one seal from the collection's key,
/// extracted under a 256-bit salt drawn as it is sealed -- so that its
/// nonce, all zeros, never comes up twice under a key.
pub const ONE_SEAL: OneSealProfile = OneSealProfile {
    aead: Aead::Aes256Gcm,
    derivation: Digest::Sha384,
    salt: 32,
    nonce: 12,
    tag: 16,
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

/// The passphrases atomos proposes and admits (roadmap M4.19): a proposal
/// of eleven words of a list of 2,048, 121 bits, as BSI TR-02102-1
/// (2026-01) Remark 6.4 (iii) asks of a password a key is derived from
/// directly; an own passphrase of 15 characters at the least, NIST SP
/// 800-63B-4's where it is the only factor, and not on the blocklist.
pub const PASSPHRASES: PassphraseProfile = PassphraseProfile {
    words: 11,
    list: 2048,
    minimum: 15,
};

/// How atomos derives a key from another key: HKDF over SHA-256 (RFC 5869),
/// and over SHA-384 for a P-384 scalar.
pub const KEY_DERIVATION: DerivationProfile = DerivationProfile {
    digest: Digest::Sha256,
    scalar: Digest::Sha384,
};

/// How atomos makes a MAC where a protocol asks for one: HMAC-SHA-256
/// (RFC 2104), TSIG's (RFC 8945), and HMAC-SHA-384 or HMAC-SHA-512 where
/// the protocol names that digest.
pub const MAC: MacProfile = MacProfile {
    digest: Digest::Sha256,
    floor: 256,
};

/// The keys whose length a protocol fixes, taken at that length rather than
/// as atomos's own of 256 bits (EX-5, [`crate::mac::Key::over`]): each
/// caller of `Key::over`, by its protocol and its place.
pub const MAC_KEYS_A_PROTOCOL_FIXES: &str = "a TSIG secret a DNS provider gives \
     (atomos-dyndns, and atomos-testd's provider), SigV4's chain from AWS4 and a secret access \
     key (atomos-s3), TLS 1.3's finished key for a PSK binder (the link's fuzz harness), TPM \
     2.0's KDFa and credential integrity (tpm_credential)";

/// The floor of a signature someone else made: RSA of 2048 bits, which BSI
/// TR-02102-1 and ETSI TS 119 312 agree is the least still acceptable, and
/// ECDSA on NIST's three curves, P-521 among them (the owner's
/// D-20261224-1413-3).
pub const FOREIGN_SIGNATURES: ForeignSignatureProfile = ForeignSignatureProfile {
    rsa_floor: 2048,
    curves: &crate::certificate::NistCurve::ALL,
};

/// HMAC-SHA-384, where a protocol fixes the digest: TPM 2.0's `KDFa` and a
/// credential's integrity under a name algorithm of SHA-384 (TPM 2.0 Part
/// 1, §11.4.10.2 and §24.5), and TLS 1.3's PSK binder under a suite that
/// hashes with SHA-384 (RFC 9846 section 4.3.11.2).
pub const MAC_SHA384: MacProfile = MacProfile {
    digest: Digest::Sha384,
    floor: MAC.floor,
};

/// HMAC-SHA-512, where a protocol fixes the digest: as [`MAC_SHA384`], for
/// a name algorithm of SHA-512.
pub const MAC_SHA512: MacProfile = MacProfile {
    digest: Digest::Sha512,
    floor: MAC.floor,
};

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

impl CertificateProfile {
    /// Its parameters, as a row says them.
    fn parameters(&self) -> String {
        format!(
            "a root valid {} days, until {} at the latest; intermediates {} days; serials of {} \
             bits; name constraints",
            self.root_days, self.root_latest_day, self.intermediate_days, self.serial_bits
        )
    }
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

/// How atomos speaks Network Time Security (RFC 8915), whose peer dictates
/// its cipher (EX-5): the authenticated ciphers its key exchange offers,
/// and the TLS that exchange is made over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsProfile {
    /// The authenticated ciphers offered, most wanted first.
    pub algorithms: &'static [Algorithm],
    /// The one version of TLS the key exchange speaks, whatever a declared
    /// exception allows: its groups are its [`Peer`]'s, as every
    /// connection's are.
    pub version: TlsVersion,
}

/// How atomos speaks NTS (EX-5): `AEAD_AES_SIV_CMAC_512` first, the
/// stronger, then `AEAD_AES_SIV_CMAC_256`, which every server has (RFC
/// 8915 section 5.1) -- no other cipher, since the RFC names no other and
/// the time servers of the world offer none; the key exchange over TLS 1.3
/// alone, as RFC 8915 section 3 requires -- a declared exception's
/// `tls_1_2` allows its classical groups and never TLS 1.2 -- its key
/// agreed as its [`Peer`]'s profile says: the clock of a machine of the
/// project ([`Peer::Own`]) in the highest level alone, a server of the
/// world's ([`Peer::Foreign`]) as every foreign server is; and
/// `atomos-time serve` serving the devices of its networks as every server
/// to the outside does ([`Peer::Visitor`]).
pub const NTS: NtsProfile = NtsProfile {
    algorithms: &[Algorithm::SivCmac512, Algorithm::SivCmac256],
    version: TlsVersion::Tls13,
};

/// How the link attestation between two atomos devices agrees its key
/// (roadmap M4.189; the owner, 2026-12-24, D-20261224-1337): a
/// profile of its own beside [`TLS_OWN`], for a link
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
/// exchange alone (`psk_dhe_ke`, RFC 9846 section 4.3.9; RFC 9257 section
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

/// A signature a CMS `SignerInfo` is made with (RFC 5652 section 5.3): the
/// algorithm its `signatureAlgorithm` names and the digests its
/// `digestAlgorithm` may name with it -- what [`crate::cms`] verifies and
/// writes, each one a row here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmsSignature {
    /// RSA with PKCS #1 v1.5 over SHA-256 (RFC 3370 section 3.2):
    /// Authenticode's and the kernel's module signatures (EX-1).
    RsaPkcs1Sha256,
    /// ECDSA over P-384 with SHA-384 (RFC 5753 section 2.1.1): a PDF
    /// signature's under a certificate atomos made (decision 0254 section
    /// 7, the owner on 2026-12-22 at 23:56).
    EcdsaP384Sha384,
    /// ML-DSA-44, pure, its context empty (RFC 9882).
    MlDsa44,
    /// ML-DSA-65, pure, its context empty (RFC 9882).
    MlDsa65,
    /// ML-DSA-87, pure, its context empty (RFC 9882).
    MlDsa87,
    /// RFC 10073's `COMPSIG-MLDSA87-ECDSA-P384-SHA512`, its context empty,
    /// as draft-ietf-lamps-cms-composite-sigs puts it in CMS: the
    /// signature every other signature of atomos's is.
    CompositeMlDsa87EcdsaP384,
}

impl CmsSignature {
    /// Its name, as a row says it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::RsaPkcs1Sha256 => "RSA PKCS#1 v1.5 over SHA-256",
            Self::EcdsaP384Sha384 => "ECDSA P-384 with SHA-384",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::CompositeMlDsa87EcdsaP384 => "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        }
    }

    /// The digests a `SignerInfo` of it may name, the one written first:
    /// the one its scheme hashes with, for RSA, ECDSA and the composite,
    /// whose pre-hash the CMS digest must be; for ML-DSA, SHA-512, which
    /// RFC 9882 has every implementation support, and those of at least
    /// its parameter set's strength.
    #[must_use]
    pub const fn digests(self) -> &'static [Digest] {
        match self {
            Self::RsaPkcs1Sha256 => &[Digest::Sha256],
            Self::EcdsaP384Sha384 => &[Digest::Sha384],
            Self::MlDsa44 => &[Digest::Sha512, Digest::Sha384, Digest::Sha256],
            Self::MlDsa65 => &[Digest::Sha512, Digest::Sha384],
            Self::MlDsa87 | Self::CompositeMlDsa87EcdsaP384 => &[Digest::Sha512],
        }
    }
}

/// What atomos's CMS verifies and writes: the signatures a `SignerInfo`
/// may be made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmsProfile {
    /// What a `SignerInfo` read is verified in; any other is refused.
    pub verified: &'static [CmsSignature],
    /// What a `SignerInfo` is written in; any other is refused before
    /// anything is signed.
    pub written: &'static [CmsSignature],
}

/// atomos's CMS (decision 0368): it verifies today's two signatures and
/// the post-quantum ones from their first day -- ML-DSA as RFC 9882 puts
/// it in CMS, and the composite as draft-ietf-lamps-cms-composite-sigs
/// does -- and writes RSA, which Secure Boot dictates (EX-1), and ECDSA
/// P-384, which a PDF signature under a certificate atomos made is
/// (decision 0254 section 7).
///
/// `written` is the switch the owner named on 2026-12-22 at 23:56
/// (D-20261222-2356): a PDF signature carries a post-quantum co-signature
/// once the PDF standard publishes it. That day
/// [`CmsSignature::CompositeMlDsa87EcdsaP384`] is added here, and nothing
/// else changes: the writer writes it already, and its tests prove it.
pub const CMS: CmsProfile = CmsProfile {
    verified: &[
        CmsSignature::RsaPkcs1Sha256,
        CmsSignature::EcdsaP384Sha384,
        CmsSignature::MlDsa44,
        CmsSignature::MlDsa65,
        CmsSignature::MlDsa87,
        CmsSignature::CompositeMlDsa87EcdsaP384,
    ],
    written: &[CmsSignature::RsaPkcs1Sha256, CmsSignature::EcdsaP384Sha384],
};

/// How atomos speaks SSH, each list as OpenSSH's configuration writes it,
/// most wanted first: what `sshd` and the backup's endpoint offer, and what
/// the backup's client and the machine's own client ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshProfile {
    /// The OpenSSH the image ships, whose lists these are read against.
    pub openssh: &'static str,
    /// The key exchanges, `KexAlgorithms`.
    pub key_exchange: &'static str,
    /// The key exchange above [`Self::key_exchange`] that the image's
    /// OpenSSH does not offer: once it does, the one key exchange between
    /// atomos's machines, and the first towards every other peer.
    pub next: &'static str,
    /// The ciphers, `Ciphers`.
    pub ciphers: &'static str,
    /// The MACs, `MACs`.
    pub macs: &'static str,
    /// The one kind of key a machine makes for itself: its host key, the
    /// backup endpoint's, and the keys its accounts log in elsewhere with.
    pub key: &'static str,
    /// What a client takes a project's machine by, `HostKeyAlgorithms`:
    /// its certificate first, which the project's SSH host authority signed
    /// (decision 0268), then its bare key (Q-128) -- a client given its
    /// list orders it no further, so the certificate is named first.
    pub host_keys: &'static str,
    /// What a person signs in with, `PubkeyAcceptedAlgorithms`: Ed25519,
    /// on a FIDO2 security key or not, each with its certificate (the
    /// owner's decisions of 2026-12-23 and 2026-12-24 01:20, Q-087).
    pub person_keys: &'static str,
    /// What an authority's signature over a certificate may be,
    /// `CASignatureAlgorithms`.
    pub authorities: &'static str,
}

/// How atomos speaks SSH (the standard's phase 2, item 11; roadmap M4.24).
///
/// The key exchange is the highest the image's OpenSSH offers, and nothing
/// else: `mlkem768x25519-sha256`, ML-KEM-768 with X25519, the strongest of
/// those `ssh -Q kex` of OpenSSH 10.0p2 lists -- it lists no ML-KEM-1024
/// with P-384 -- so that no session recorded now can be read with a
/// quantum computer later. The owner asks for the highest level everywhere,
/// that alone between atomos's machines, and towards the outside the middle
/// level beside it (D-20261227-1555-8, amending Q-411): with OpenSSH 10.0
/// the two are one, so one list serves every peer. Not
/// `sntrup761x25519-sha512` (Q-411), whose NTRU Prime is no standard of
/// NIST's, and no classical exchange: an older exchange with a foreign
/// server is only an exception named for it and acknowledged
/// (D-20261227-2253-12), which the machine's own client alone applies
/// ([`Peer::ssh_key_exchange`]). Towards every other server the machine's
/// client asks for the same lists: the middle level the owner supports
/// towards the outside is a key exchange's, and the image's OpenSSH has
/// none between this one and the classical.
/// OpenSSH has offered `mlkem768x25519-sha256` since 9.9, the oldest client
/// that connects.
///
/// AES-256-GCM, whose tag authenticates what it seals and which every
/// processor atomos runs on does in hardware (BSI TR-02102-4); its MAC is
/// never used, and is the BSI's encrypt-then-MAC with SHA-512. Ed25519 for
/// every key and every authority (EX-4; the owner, 2026-12-24 01:20), a
/// person's on a FIDO2 security key or not.
pub const SSH: SshProfile = SshProfile {
    openssh: "OpenSSH 10.0",
    key_exchange: "mlkem768x25519-sha256",
    next: "mlkem1024nistp384-sha384",
    ciphers: "aes256-gcm@openssh.com",
    macs: "hmac-sha2-512-etm@openssh.com",
    key: "ssh-ed25519",
    host_keys: "ssh-ed25519-cert-v01@openssh.com,ssh-ed25519",
    person_keys: "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,\
                  sk-ssh-ed25519-cert-v01@openssh.com",
    authorities: "ssh-ed25519",
};

/// A signature scheme of a token atomos's own services accept
/// ([`Purpose::SignedTokens`]): the closed list, each one row of
/// [`SignatureScheme::row`], with the places it is verified in and the
/// standing exception it is, where one dictates it. A scheme that has no
/// variant here cannot be named, so no JSON Web Signature is verified by
/// it -- [`crate::key::PublicKey::verifies`] refuses a token of any other;
/// a scheme is added as a variant and its row, both by the policy's change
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

    /// The algorithm a signature by it is verified under: ECDSA over its
    /// curve's digest.
    #[must_use]
    pub const fn algorithm(self) -> crate::certificate::Algorithm {
        match self {
            Self::EcdsaP384Sha384 => {
                crate::certificate::Algorithm::Ecdsa(crate::digest::Sha2::Sha384)
            }
            Self::EcdsaP256Sha256 => {
                crate::certificate::Algorithm::Ecdsa(crate::digest::Sha2::Sha256)
            }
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

/// How atomos verifies a token's signature: by a scheme of the closed
/// list, the one the key names, and no other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedTokenProfile {
    /// The schemes, each its own row.
    pub schemes: &'static [SignatureScheme],
}

impl SignedTokenProfile {
    /// Its parameters, as its row says them.
    fn parameters(self) -> String {
        format!(
            "verification alone, by the scheme the key names, of a closed list of {} schemes, \
             each a row of its own with the places it is verified in; a scheme outside it \
             refused by name, never judged",
            self.schemes.len()
        )
    }
}

/// The schemes a token is verified by: every [`SignatureScheme`].
pub const SIGNED_TOKENS: SignedTokenProfile = SignedTokenProfile {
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

impl OneTimeProfile {
    /// Its parameters, as its row says them.
    fn parameters(self) -> String {
        format!(
            "a seed made as long as its digest, one given at least 128 bits, sealed before it is \
             stored; {} to {} digits; a {}-second step; at most {} step either side of the \
             present; a step taken once",
            self.fewest_digits, self.most_digits, self.step, self.window
        )
    }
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

/// The classical key exchanges a declared exception adds for the one
/// server it names (D-20261227-2253-12), as OpenSSH's `KexAlgorithms`
/// names them: X25519 first, then NIST's P-384 and P-256 -- the curves
/// [`CLASSICAL`] names for TLS -- and RFC 8268's 4096-bit group 16 for a
/// server without an elliptic curve (BSI TR-02102-4 2026-01, Table 2). No
/// group exchange: OpenSSH's client asks for a modulus of 2048 bits at the
/// least, below the 3000 of the TR's section 3.3, remark 1, and no setting
/// of the client's raises it (OpenSSH 10.0p2's `SSH2_MSG_KEX_DH_GEX_REQUEST
/// (2048<8192<8192)`, measured); no group 14, whose 2048 bits are as few,
/// and nothing over SHA-1 (RFC 9142 section 5).
pub const SSH_CLASSICAL: &str =
    "curve25519-sha256,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group16-sha512";

/// The key exchanges atomos's SSH client asks a server a declared exception
/// names for: [`SSH`]'s first, so that a server that has it agrees it, then
/// [`SSH_CLASSICAL`].
pub const SSH_FOREIGN_CLASSICAL: &str = "mlkem768x25519-sha256,curve25519-sha256,\
                                         ecdh-sha2-nistp384,ecdh-sha2-nistp256,\
                                         diffie-hellman-group16-sha512";

/// The ciphers atomos's SSH client asks a server a declared exception
/// names for (D-20261227-2253-12): [`SSH`]'s first, so that a server that
/// has it agrees it, then the others BSI TR-02102-4 (2026-01) Table 3
/// recommends that OpenSSH offers -- AES-128 in GCM, and AES-256 and
/// AES-128 in CTR mode, each beside a MAC of [`SSH_FOREIGN_MACS`], which
/// are encrypt-then-MAC alone. No AES-192 in CTR, which no server of
/// OpenSSH's offers alone; no ChaCha20-Poly1305, which the TR does not
/// name.
pub const SSH_FOREIGN_CIPHERS: &str =
    "aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr";

/// The MACs atomos's SSH client asks a server a declared exception names
/// for: [`SSH`]'s first, then HMAC over SHA-256, each computed over what
/// was sealed (encrypt-then-MAC, so that CTR is never used without one),
/// BSI TR-02102-4 (2026-01) Table 4. No `umac-64`, whose 64-bit tag is
/// short, and no `hmac-sha1`.
pub const SSH_FOREIGN_MACS: &str = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com";

/// What atomos's SSH client takes a server that is not atomos's by, as
/// OpenSSH's `HostKeyAlgorithms` names it: its host key's signature is one
/// someone else made, verified and never made (D-20261224-1413-3) --
/// Ed25519, ECDSA on [`FOREIGN_SIGNATURES`]' three curves, on a FIDO key
/// or not, and RSA over SHA-512 or SHA-256 of [`FOREIGN_SIGNATURES`]' bits
/// at the least, each certified first. It is OpenSSH 10.0's own list, which
/// the client is left to: a list written out makes it stop preferring the
/// kind of key it already knows for a server, and refuse a server it knows
/// by its ECDSA key when the server shows its Ed25519 one (measured,
/// OpenSSH 10.0p2).
pub const SSH_FOREIGN_HOST_KEYS: &str = "ssh-ed25519-cert-v01@openssh.com,\
     ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,\
     ecdsa-sha2-nistp521-cert-v01@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,\
     sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,\
     rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,\
     ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,\
     rsa-sha2-512,rsa-sha2-256";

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
    /// PDF's security handlers: the ciphers and key derivations a document
    /// names.
    Ex10,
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
    pub const ALL: [Self; 11] = [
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
        Self::Ex10,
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
            Self::Ex10 => "EX-10",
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
    pub const ALL: [Self; 39] = [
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
        Self::ForeignSignatures,
        Self::SignedTokens,
        Self::OneTimePasswords,
        Self::PdfSecurityHandlers,
    ];

    /// Its row.
    #[must_use]
    pub fn row(self) -> &'static Row {
        &PURPOSES[self as usize]
    }
}

/// The standard, purpose by purpose (section 3.1), in [`Purpose::ALL`]'s
/// order.
const PURPOSES: [Row; 39] = [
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
        primary: "to atomos's machines SecP384r1MLKEM1024 alone; to the outside \
                  SecP384r1MLKEM1024:X25519MLKEM768 in one tuple, the share a visitor sent taken",
        parameters: "classical groups refused; a declared exception for one site, acknowledged, \
                     adds X25519:secp384r1:secp256r1 in a tuple after them \
                     (classical_key_agreement), and TLS 1.2 by ECDHE (tls_1_2)",
        sources: &["draft-ietf-tls-ecdhe-mlkem", "FIPS 203", "decision 0066"],
        exception: Some(Exception::Ex8),
        status: Status::Held(Profile::TlsServers),
    },
    Row {
        purpose: Purpose::TlsClientKeyAgreement,
        primary: "to atomos's machines SecP384r1MLKEM1024 alone, its share sent; to the world \
                  SecP384r1MLKEM1024:X25519MLKEM768, the share of the second sent",
        parameters: "classical groups refused; a declared exception for one server, \
                     acknowledged, adds X25519:secp384r1:secp256r1 after them \
                     (classical_key_agreement), and TLS 1.2 by ECDHE (tls_1_2)",
        sources: &["draft-ietf-tls-ecdhe-mlkem", "FIPS 203", "decision 0066"],
        exception: Some(Exception::Ex8),
        status: Status::Held(Profile::TlsClients),
    },
    Row {
        purpose: Purpose::TlsVersionsAndSuites,
        primary: "TLS 1.3 alone, in both directions",
        parameters: "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256; only a declared \
                     exception's tls_1_2 for one server or site relaxes it, to TLS 1.2's \
                     ECDHE+AES256+AESGCM:ECDHE+CHACHA20",
        sources: &["RFC 9846", "RFC 9325", "RFC 9151", "Q-412"],
        exception: Some(Exception::Ex8),
        status: Status::Held(Profile::TlsVersions),
    },
    Row {
        purpose: Purpose::SshKeyAgreement,
        primary: "mlkem768x25519-sha256 alone",
        parameters: "the highest key exchange the image's OpenSSH 10.0 offers, the middle level \
                     as well, so one list for every peer; a declared exception for one server \
                     over SSH, acknowledged, adds curve25519-sha256,ecdh-sha2-nistp384,\
                     ecdh-sha2-nistp256,diffie-hellman-group16-sha512 after it for the machine's \
                     own client; no other offered or taken; once the image's OpenSSH offers \
                     mlkem1024nistp384-sha384, that alone between atomos's machines and first \
                     towards every other peer",
        sources: &[
            "draft-ietf-sshm-mlkem-hybrid-kex",
            "FIPS 203",
            "BSI TR-02102-4",
            "RFC 9142",
            "Q-411",
            "D-20261227-1555-8",
            "D-20261227-2253-12",
        ],
        exception: Some(Exception::Ex8),
        status: Status::Held(Profile::SshKeyAgreement(&SSH)),
    },
    Row {
        purpose: Purpose::SshCiphersAndMacs,
        primary: "aes256-gcm@openssh.com; hmac-sha2-512-etm@openssh.com",
        parameters: "sshd's, the backup endpoint's, the backup's client's and the machine's \
                     own client's towards every server; the cipher authenticates what it seals, \
                     so the MAC is never used beside it, and is named for a peer that would \
                     look for one; a declared exception for one server over SSH, acknowledged, \
                     adds aes128-gcm@openssh.com,aes256-ctr,aes128-ctr and \
                     hmac-sha2-256-etm@openssh.com for that server alone: CTR only beside a MAC \
                     over what it sealed, no umac-64 and no hmac-sha1",
        sources: &[
            "BSI TR-02102-4",
            "RFC 5647",
            "RFC 6668",
            "D-20261227-2253-12",
        ],
        exception: Some(Exception::Ex8),
        status: Status::Held(Profile::SshCiphersAndMacs(&SSH)),
    },
    Row {
        purpose: Purpose::SshSignatures,
        primary: "Ed25519, sk-ssh-ed25519",
        parameters: "persons' and authorities' keys; RSA refused; the host key moves into the \
                     TPM (D-20261225-0413-7, roadmap M4.54), whose block amends this row's \
                     host-key words",
        sources: &["RFC 8709", "Q-087", "decision 0268"],
        exception: Some(Exception::Ex4),
        // Planned for the host key alone: what the code does today --
        // Ed25519 for every key, the persons', the authorities' and the
        // host's -- is the profile's, and the host key's kind is the TPM's
        // block's to settle.
        status: Status::Planned {
            item: Some("phase 2, item 11"),
            today: Some(Profile::SshSignatures(&SSH)),
            until: "2027-03-22",
            row: "M4.24",
            granted: None,
        },
    },
    Row {
        purpose: Purpose::WireGuard,
        primary: "Noise IK over X25519 with a 32-byte preshared key per peer pair, between atomos \
                  devices derived from the link attestation and never stored",
        parameters: "between atomos devices the preshared key derived by HKDF from the link \
                     attestation's exporter and the static-static X25519 of both WireGuard keys, \
                     held in the link agent's memory and the kernel's alone, never in the vault \
                     or on a medium (D-20261222-2218)",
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
        primary: "AES-256-GCM, inside HPKE, TLS, SSH and a synchronised collection's entries",
        parameters: "ChaCha20-Poly1305 second, in TLS alone; a collection's entry under a \
                     256-bit key HKDF-SHA-384 derives for it alone, extracted under a 256-bit salt \
                     drawn as it is sealed, a 96-bit nonce of zeros and a 128-bit tag",
        sources: &["RFC 9180", "RFC 9846", "RFC 5869", "NIST SP 800-38D"],
        exception: None,
        status: Status::Held(Profile::OneSeal(&ONE_SEAL)),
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
        primary: "11 words of the recovery engine's list of the person's language (BIP-39 \
                  English, dys2p de-2048), generated",
        parameters: "121 bits, 11 of a list of 2048; an own passphrase of at least 15 \
                     characters, not on the blocklist",
        sources: &["NIST SP 800-63B-4", "BSI TR-02102-1 Remark 6.4 (iii)"],
        exception: None,
        // The words are held by the recovery key's proposal and an
        // administrator's passphrase rules (Profile::Passphrases); a
        // machine's passphrase and a cluster's token are 256 random bits
        // until phase 2, item 4.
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
        parameters: "a key of at least 256 bits, atomos's own of 32 bytes by its type; one whose \
                     length a protocol fixes taken at that length (EX-5), a TSIG secret held to 32 \
                     bytes where it is read: a TSIG secret a DNS provider gives (atomos-dyndns, \
                     and atomos-testd's provider), SigV4's chain from AWS4 and a secret access key \
                     (atomos-s3), TLS 1.3's finished key for a PSK binder (the link's fuzz \
                     harness), TPM 2.0's KDFa and credential integrity (tpm_credential); compared \
                     in constant time; 256-bit tags, or HMAC-SHA-384's or HMAC-SHA-512's where a \
                     protocol names that digest; truncated where the protocol truncates them",
        sources: &["RFC 2104", "RFC 8945"],
        exception: Some(Exception::Ex5),
        status: Status::Held(Profile::Mac(&MAC)),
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
        primary: "ECC P-256 or P-384, RSA-2048, RSA-3072 or RSA-4096, what the TPM offers; \
                  the SHA-256 bank",
        parameters: "the storage root key the TPM makes; the endorsement key a credential is \
                     made for",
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
        sources: &["RFC 9904"],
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
            "RFC 9846",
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
        purpose: Purpose::ForeignSignatures,
        primary: FOREIGN_SIGNATURES_PRIMARY,
        parameters: "RSA of 2048 bits and more; ECDSA on P-256, P-384, P-521; over SHA-256, \
                     SHA-384 or SHA-512; a signature beneath them refused by name, never judged",
        sources: &[
            "RFC 8017",
            "RFC 9231",
            "FIPS 186-5",
            "NIST SP 800-186",
            "ETSI TS 119 312",
            "BSI TR-02102-1",
        ],
        exception: Some(Exception::Ex5),
        status: Status::Held(Profile::ForeignSignatures(&FOREIGN_SIGNATURES)),
    },
    Row {
        purpose: Purpose::SignedTokens,
        primary: "ECDSA P-384 with SHA-384; ECDSA P-256 with SHA-256",
        parameters: "verification alone, by the scheme the key names, of a closed list of 2 \
                     schemes, each a row of its own with the places it is verified in; a scheme \
                     outside it refused by name, never judged",
        sources: &["FIPS 186-5", "RFC 7515", "RFC 7518", "decision 0280"],
        exception: None,
        status: Status::Held(Profile::SignedTokens(&SIGNED_TOKENS)),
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
    Row {
        purpose: Purpose::PdfSecurityHandlers,
        primary: PDF_PRIMARY,
        parameters: PDF_PARAMETERS,
        sources: &[
            "ISO 32000-2",
            "ISO/TS 32003",
            "D-20261223-0640",
            "decision 0254",
        ],
        exception: Some(Exception::Ex10),
        status: Status::Held(Profile::Pdf),
    },
];

/// The standing exceptions (section 3.8), in [`Exception::ALL`]'s order.
const EXCEPTIONS: [ExceptionRow; 11] = [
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
        place: "keys inside a TPM -- its storage root key, and its endorsement key, to which a \
                verifier's credential is encrypted (TPM 2.0 Part 1, section 24) --; the PCR bank",
        algorithm: "ECC P-256 and P-384, RSA-2048, RSA-3072 and RSA-4096, as the TPM makes them; \
                    a credential's seed agreed by ECDH with an ECC key and encrypted by RSAES-OAEP \
                    to an RSA key, under the key's name algorithm, SHA-256 or SHA-384; the \
                    SHA-256 bank",
        constraint: "the TCG PC Client Platform TPM Profile and EK Credential Profile: every PC's \
                     TPM makes the low range's P-256 (L-2) and RSA-2048 (L-1) keys, and some \
                     certify the RSA key alone; a maker that certifies the high range holds P-384 \
                     (H-3), RSA-3072 (H-6) or RSA-4096 (H-7) keys beside them or instead; the TPM \
                     decrypts an RSA key's seed by OAEP alone",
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
                backup target's SSH host key, a foreign SSH server's host key (OpenSSH's own \
                list: Ed25519, ECDSA on P-256, P-384 and P-521, RSA over SHA-2 from 2048 bits), \
                the Secret Service API's transfer of a secret \
                (dh-ietf1024-sha256-aes128-cbc-pkcs7: DH in RFC 2409's 1024-bit group, \
                HKDF-SHA-256, AES-128-CBC), NTS's time packets (AES-SIV-CMAC-512 and -256, keyed by TLS \
                1.3's exporter), OpenSSL's hashed certificate directory (`X509_NAME_hash`, SHA-1 as \
                the format's name for a certificate's subject), S3's checksums (MD5 and SHA-1 among \
                them), Mozilla's content signatures (ECDSA P-384 over SHA-384, their chain \
                under Mozilla's RSA-4096 root), a signature someone else made (an EU trusted \
                list's, a document's: RSA PKCS#1 v1.5 and PSS, ECDSA on P-256, P-384 and P-521)",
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
        place: "classical key agreement where the other side can do nothing else: a server or \
                a site a declared exception names, acknowledged, each alone \
                (D-20261227-2253-12, Q-412) -- its classical_key_agreement's groups, a \
                server's tls_1_2's TLS 1.2, and towards a server excepted over SSH the \
                machine's SSH client's classical exchanges, ciphers and MACs -- a server atomos \
                itself fetches from, approved in the product with its reason \
                (approved::APPROVED), the public time servers at their category's minimum \
                (approved::PUBLIC_TIME), and EAP-TLS supplicants",
        algorithm: "ECDHE in X25519, P-384 or P-256; SSH's also in RFC 8268's 4096-bit group 16, \
                    and AES-128-GCM or AES in CTR mode beside HMAC-SHA-256 over what it sealed",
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
    ExceptionRow {
        exception: Exception::Ex10,
        place: "PDF's security handlers, in atomos-cryptography's pdf module and the binding's \
                pdf module alone: documents encrypted with RC4 or AES-128, revisions 2 to 5's \
                MD5, SHA-1 and SHA-256 key derivations, read; nothing older than AES-256 \
                written",
        algorithm: "as the document names it: RC4 40 to 128 bits from OpenSSL's legacy \
                    provider in a library context of its own, AES-128-CBC, MD5, SHA-1; \
                    AES-256-CBC and AES-256-GCM written",
        constraint: "ISO 32000-2 section 7.6 and the documents written under its older \
                     revisions; the owner's grant D-20261223-0640",
        ends: "never by itself",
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
