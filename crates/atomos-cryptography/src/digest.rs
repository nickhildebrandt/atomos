// SPDX-License-Identifier: Apache-2.0

//! Digests: SHA-256, where a format fixes it -- dm-verity, OCI, Debian's
//! archive, the TPM's bank, UEFI, a GPT's GUIDs -- and for identifiers that
//! are no security boundary (the standard's EX-9 and section 3.1).
//! OpenSSL's, whose SHA-NI path is two and a half times SHA-512's on the
//! machines atomos targets.
//!
//! A SHA-256 is made only by the constructor of what it is of (CONTRIBUTING
//! §13, [decision 0159], *Left*), so that every digest says at its call why
//! it is computed and none is written as a bare hash:
//!
//! - [`content`]: the digest of one value's own bytes -- a file, a package,
//!   a blob, a statement -- read whole or in pieces;
//! - [`standard`]: bytes in an order a standard fixes, the [`Standard`]
//!   named;
//! - [`shared`]: a name a program outside the workspace computes by the
//!   same rule, the [`Shared`] named;
//! - [`framed`]: a thing named by its parts, a domain and fields each
//!   framed by its length ([`Framed`]).
//!
//! [`Hashing`] is the same four fed piece by piece; it has no constructor
//! but these. OpenSSL's SHA-256 is named in this module alone: Clippy
//! refuses its type and functions everywhere else (`ci/owners.tsv`).
//!
//! SHA-384 and SHA-512 are here for the signatures that name them -- an
//! OpenPGP signature packet, OpenSSH's SSHSIG ([`Sha2`]) -- and for a TLS
//! 1.3 transcript under a suite that names one ([`transcript`]). SHA-512 is
//! here too where atomos names a value by it: one value's own bytes, which
//! a document of atomos's names so ([`content_sha512`]), a signed record
//! named by a domain and its fields, framed as [`Framed`] frames them
//! ([`framed_sha512`]), and the pin a signed statement or a project's lock
//! names a value by, which bytes are compared with ([`Pinned`]). Two
//! digests are a format's names for something and nothing verifies by them,
//! so each is offered under a name that says which: SHA-1 as an OpenPGP v4
//! key fingerprint ([`sha1_fingerprint`]) and as Git's name for an object
//! and its pack's trailer ([`git_object_name`], [`GitHashing`]), MD5 as
//! dpkg's `md5sums` lists a file ([`md5_listed`]). [`Revoking`] names the
//! two digests an OpenPGP revocation alone is honoured over. [`Checksum`]
//! names the digests a protocol fixes over the bytes it carries -- S3's
//! `ETag` and `Content-MD5`, its `x-amz-checksum-*` headers -- each
//! compared with what the peer sent, none ever a signature's digest, at
//! once or fed piece by piece ([`Checksummer`]).
//!
//! A digest an OpenPGP signature names is also fed piece by piece
//! ([`Digesting`]), so that a signed file of any length -- a source read or
//! decompressed as it comes -- is hashed where it lies and never copied
//! beside the signature's own bytes (roadmap M4.158, measurement 0375); its
//! result ([`Digested`]) carries the algorithm it is of, and is what an RSA
//! signature is verified over ([`crate::key::PublicKey::verify_rsa_with`]).
//! Only the two purpose-bound sets are fed so ([`SignatureDigest`]): a
//! signature's digest goes through a context of its own, made for the one
//! algorithm the signature names and finished once, whose every step
//! OpenSSL can refuse.
//!
//! [decision 0159]: ../../../docs/decisions/0159-the-dependency-model-s-engine.md#left

use std::fmt;
use std::io;
use std::num::NonZeroUsize;

use atomos_openssl::hash::{DigestBytes, Hasher, MessageDigest};

/// How long a SHA-256 digest is, in bytes.
pub const SHA256: usize = 32;

/// OpenSSL's SHA-256 state, which this module alone names.
#[expect(
    clippy::disallowed_types,
    reason = "a SHA-256 is made by the constructor of what it is of, in atomos_cryptography::digest alone (CONTRIBUTING.md §13, decision 0159)"
)]
type State = atomos_openssl::sha::Sha256;

/// A standard that lays out the bytes a SHA-256 is taken over, by its own
/// name: what a [`standard`] digest is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standard {
    /// RFC 7469, section 2.4: a public key's pin, the SHA-256 of a
    /// certificate's DER-encoded `SubjectPublicKeyInfo`.
    SpkiPin,
    /// TPM 2.0, Part 1, section 16: the Name of an object or an NV index,
    /// the digest of its public area under its name algorithm.
    TpmName,
    /// TPM 2.0, Part 1, section 17.2: a PCR extended, the SHA-256 of its
    /// value and the event's digest ([`Standard::TcgPcClientEvent`]).
    TpmExtend,
    /// The TCG PC Client Platform Firmware Profile (version 1.06, revision
    /// 52), section 10.2.2 and table 27: an event's digest in its
    /// `TCG_PCR_EVENT2`, the digest of the bytes its type names -- the
    /// event's data, for most types, or a signature list's entry -- and of
    /// no PCR: what a PCR is extended by ([`Standard::TpmExtend`]), as the
    /// firmware and systemd's stub make it.
    TcgPcClientEvent,
    /// TPM 2.0, Part 3, section 23: a policy digest -- `TPM2_PolicyPCR`'s
    /// (23.7), over the policy before, the command code, the selection and
    /// the PCRs' digest; `TPM2_PolicyAuthorize`'s (23.16), over the policy
    /// before, the command code and the key's Name, then the reference --
    /// and the `aHash` `TPM2_PolicyAuthorize` checks the key's signature
    /// over, the approved policy and its reference.
    TpmPolicy,
    /// TPM 2.0, Part 1, section 11.4.10.3: `KDFe`, SP 800-56A's one-step key
    /// derivation as the TPM lays it -- a big-endian counter, the shared
    /// secret, a label and its terminating nought, then the two parties' `x`
    /// coordinates -- each block under the name algorithm of the key a
    /// credential is made for ([`tpm`]).
    TpmKdfe,
    /// Microsoft's Authenticode, the PE image hash a UEFI signature is over:
    /// the headers and sections in their order, the checksum and the
    /// certificate table's entry left out.
    Authenticode,
    /// RFC 5652, section 11.2: a CMS signature's `messageDigest` attribute,
    /// the digest of the content it signs.
    CmsMessageDigest,
    /// RFC 4034, section 5.1.4, with RFC 4509's SHA-256: a DS record's
    /// digest, over the owner's name in wire form and the DNSKEY's RDATA.
    DelegationSigner,
    /// dm-verity's hash tree (the kernel's `verity` target, format 1): each
    /// block's digest over the salt, then the block.
    DmVerity,
    /// RFC 9162, section 2.1.1: a Merkle tree's leaf hash, `0x00` before the
    /// entry, and node hash, `0x01` before the two children.
    MerkleTreeHash,
    /// C2SP's signed note: a key's ID, the first four bytes of the SHA-256
    /// of its name, a line feed, its type byte and its key.
    SignedNoteKeyId,
    /// Content Security Policy Level 3, section 2.3.1: a hash source, the
    /// digest of an inline script's or style's text.
    CspHashSource,
    /// RFC 5905, section 7.3: an IPv6 server's reference identifier, the
    /// first four bytes of a digest of its address (the standard takes
    /// MD5's; atomos SHA-256's, which `atomos-ntp` says why).
    NtpReferenceIdentifier,
    /// The OCI image specification's descriptor digest, `sha256:` and the
    /// digest of a manifest's or a blob's bytes as a registry serves them.
    OciDescriptor,
    /// Go's module hash, `h1:`: a construction over SHA-256 of Go's own,
    /// golang.org/x/mod's `dirhash.Hash1` -- the digest of a line for each
    /// file in the order of their names, the file's own [`content`] digest
    /// in hexadecimal, two spaces and its name, a line feed after each. For
    /// Go's `h1:` alone: what `go.sum` pins a module's zip and its `go.mod`
    /// by and `go` checks them by; nothing of atomos's own is named by it.
    GoModuleHash,
    /// OpenZFS's label checksum: SHA-256 over a label's block with the
    /// block's own offset written as the verifier.
    ZfsLabelChecksum,
    /// OpenSSH's key fingerprint, `SHA256:` and the digest of the key's
    /// public blob in unpadded base64, as `ssh-keygen -l` writes it.
    OpenSshFingerprint,
    /// AWS Signature Version 4: the digest of a canonical request in the
    /// string to sign, and, signing `aws-chunked`, of a chunk's data and of
    /// the trailer's lines in the string to sign it fixes for each.
    AwsSignatureV4,
    /// RFC 7638, section 3: a JSON Web Key's thumbprint, the digest of its
    /// required members in lexicographic order with no white space.
    JwkThumbprint,
    /// RFC 8555, section 8.1: the digest of an ACME key authorization, the
    /// challenge's token, a full stop and the account key's thumbprint. One
    /// digest of one text, whichever challenge carries it: the challenges
    /// differ in where it goes -- `dns-01`'s TXT record, `tls-alpn-01`'s
    /// `acmeIdentifier`, the qualifying data `device-attest-01`'s
    /// attestation is made over -- not in what is hashed.
    AcmeKeyAuthorization,
    /// RFC 9846, section 4.1: a TLS 1.3 handshake's transcript hash, the
    /// digest of its messages so far -- the empty transcript's included,
    /// which a pre-shared key's binder key is expanded over (section 7.1)
    /// -- under a suite whose hash is SHA-256 ([`transcript`]).
    Tls13Transcript,
}

/// A signature format that names the SHA-2 its signature is made over:
/// what a signature's [`Sha2`] digest is taken for, and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureFormat {
    /// RFC 9580, section 5.2.4: what an OpenPGP signature is made over --
    /// the signed data, then the packet's hashed part and its trailer --
    /// under the hash algorithm the packet names (EX-5).
    OpenPgp,
    /// OpenSSH's `PROTOCOL.sshsig`: the digest of the message an SSHSIG
    /// signs, under the hash it names, `sha256` or `sha512`.
    SshSig,
    /// FIPS 186-5's ECDSA on a key's curve, under the digest of the curve's
    /// strength -- SHA-256 on P-256, SHA-384 on P-384 -- which a key inside
    /// a TPM names as its scheme.
    Ecdsa,
    /// RFC 5652, sections 5.4 and 11.2: what a CMS `SignerInfo` written
    /// here carries and signs -- the content's digest in its
    /// `message-digest` attribute, and the digest of its signed attributes
    /// -- under the digest algorithm it names (decision 0368).
    Cms,
    /// ETSI EN 319 132-1's `XAdES` over W3C's XML Signature: a reference's
    /// digest of its canonical form, and a signing certificate's of its DER
    /// (`xades:CertDigest`, section 5.2.2), under the digest the signature
    /// names -- an EU trusted list's signature (decision 0321; EX-5).
    Xades,
}

/// A TPM 2.0 structure taken under the name algorithm an object names --
/// SHA-256, SHA-384 or SHA-512 -- rather than SHA-256 alone: what a [`tpm`]
/// digest is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmDigest {
    /// An object's Name ([`Standard::TpmName`]).
    Name,
    /// A block of `KDFe` ([`Standard::TpmKdfe`]).
    Kdfe,
}

/// A program outside the workspace that names something by a SHA-256 of
/// its own rule, which atomos computes alike: what a [`shared`] digest is
/// of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shared {
    /// `ci/manual-diagrams.sh`, which names a drawing with `sha256sum`: the
    /// recipe's digest in hexadecimal, a line feed, the source.
    ManualDiagram,
    /// systemd's name for a PCR policy's signing key, `pkfp` in a UKI's
    /// `.pcrsig` and what `systemd-cryptenroll` binds to: the digest of the
    /// public key as PKCS #1 writes it (`i2d_PublicKey`).
    SystemdKeyFingerprint,
    /// k3s's join token, `K10`, the digest of the servers' certificate
    /// authority as k3s holds it, in hexadecimal, then `::` and the secret:
    /// what a joining member checks the servers' authority by.
    K3sJoinToken,
    /// JA4's fingerprint of a TLS client (the JA4 specification,
    /// BSD-3-Clause): its hashed parts the first twelve hexadecimal digits
    /// of the SHA-256 of its sorted cipher suites and of its extensions and
    /// signature algorithms, as every sensor and rule that names a JA4
    /// computes it.
    Ja4,
    /// Mozilla's CRLite (clubcard-crlite 0.6.2's `CRLiteKey`): a
    /// certificate's key in a revocation filter, the digest of its
    /// issuer's `SubjectPublicKeyInfo` digest ([`Standard::SpkiPin`]) and
    /// then its serial's content octets (decision 0415).
    CrliteKey,
    /// Mozilla's OneCRL as atomos's revocation list holds it
    /// (`atomos-revocation`'s `atomos-revocation-list`, which its writer
    /// and the check name alike): an entry by issuer and serial, the
    /// digest of the issuer's DER `Name` and then the serial's content
    /// octets.
    OneCrlIssuerSerial,
    /// The same list's entry by subject and key: the digest of the
    /// subject's DER `Name` and then its `SubjectPublicKeyInfo` digest
    /// ([`Standard::SpkiPin`]).
    OneCrlSubjectKey,
}

/// What a [`Hashing`] is of, which it says when it is printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Of {
    /// One value's own bytes.
    Content,
    /// Bytes a standard lays out.
    Standard(Standard),
    /// A name another program computes alike.
    Shared(Shared),
    /// What a signature of a format is made over.
    Signature(SignatureFormat),
}

/// A SHA-256 fed piece by piece, for what is not in memory at once: a file
/// read through it, a structure written field by field. Made only by the
/// constructor of what it is of.
#[derive(Clone)]
pub struct Hashing {
    /// What it is of.
    of: Of,
    /// OpenSSL's state.
    state: State,
}

impl fmt::Debug for Hashing {
    /// By what it is of alone: its state is no value to anyone reading.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("Hashing").field(&self.of).finish()
    }
}

impl Hashing {
    /// A digest of nothing yet, of `of`.
    fn of(of: Of) -> Self {
        Self {
            of,
            state: State::default(),
        }
    }

    /// The digest of one value's own bytes, fed in pieces.
    #[must_use]
    pub fn content() -> Self {
        Self::of(Of::Content)
    }

    /// The digest of bytes `standard` lays out, fed in pieces.
    #[must_use]
    pub fn standard(standard: Standard) -> Self {
        Self::of(Of::Standard(standard))
    }

    /// The digest of a name `shared` computes alike, fed in pieces.
    #[must_use]
    pub fn shared(shared: Shared) -> Self {
        Self::of(Of::Shared(shared))
    }

    /// `bytes` fed in, after what was before.
    pub fn update(&mut self, bytes: &[u8]) {
        self.state.update(bytes);
    }

    /// Everything `read` holds fed in, after what was before, read a
    /// [`PIECE`] at a time ([`in_pieces`]); how many bytes that was. How a
    /// file or any other stream is hashed whole, never through the 8 KiB
    /// `std::io::copy` reads in (measurement 0370); a stream hashed while
    /// it is bounded or written reads through [`in_pieces`] itself.
    ///
    /// # Errors
    ///
    /// What reading said.
    pub fn update_from(&mut self, read: &mut dyn io::Read) -> Result<u64, io::Error> {
        in_pieces(read, |piece| {
            self.update(piece);
            Ok(())
        })
    }

    /// The digest of everything fed in.
    #[must_use]
    pub fn finish(self) -> [u8; SHA256] {
        self.state.finish()
    }

    /// The digest of everything fed in, and the digest started again, of
    /// nothing yet and of what it was of, on the state it holds: for a
    /// caller that digests many short inputs in turn -- a verity tree's
    /// blocks -- with one state for all, none made or freed per input.
    #[must_use]
    pub fn finish_reset(&mut self) -> [u8; SHA256] {
        self.state.finish_reset()
    }
}

/// How much a stream is read at once to be hashed ([`Hashing::update_from`],
/// [`in_pieces`]): a mebibyte, the fewest reads before a larger piece stops
/// paying (measurement 0370).
pub const PIECE: usize = 1 << 20;

/// [`PIECE`] as the size of a buffer, which is never nought: a [`PIECE`] of
/// none would fail to compile here.
const PIECE_SIZE: NonZeroUsize = match NonZeroUsize::new(PIECE) {
    Some(size) => size,
    None => panic!("a piece holds a byte"),
};

/// Everything `read` holds read to its end, a [`PIECE`] at most at a time,
/// each piece handed to `each` as it is read; how many bytes there were.
/// The one loop a stream is read by to be hashed ([`Hashing::update_from`])
/// or copied where it is hashed on its way, a bound on its size or a write
/// of each piece in `each`.
///
/// # Errors
///
/// What reading said, as `E` -- an interrupted read is read again -- or
/// what `each` said, which ends the reading.
pub fn in_pieces<E: From<io::Error>>(
    read: &mut dyn io::Read,
    each: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<u64, E> {
    in_pieces_of(read, PIECE_SIZE, each)
}

/// [`in_pieces`] in pieces of `size`: what measurement 0370 compares sizes
/// by.
fn in_pieces_of<E: From<io::Error>>(
    read: &mut dyn io::Read,
    size: NonZeroUsize,
    mut each: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<u64, E> {
    let mut piece = vec![0; size.get()];
    let mut handed = 0_u64;
    loop {
        match read.read(&mut piece) {
            Ok(0) => return Ok(handed),
            Ok(length) => {
                each(&piece[..length])?;
                handed += length as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// A writer that hashes what goes through it into `inner`: a file's
/// SHA-256 known as it is written, without reading it back -- and what was
/// written known to be what was hashed. Each write is hashed in turn, as
/// `inner` takes it: the one way for the engine's image and the installer's
/// disk, as a thread of its own beside a large write was measured no faster
/// under load (roadmap M15.142, which measures it again on a quiet host).
pub struct HashingWriter<'w, W: io::Write> {
    inner: &'w mut W,
    hasher: Hashing,
}

impl<W: io::Write> std::fmt::Debug for HashingWriter<'_, W> {
    /// Said by its name alone: what it has hashed so far is no one's to read
    /// before [`HashingWriter::finish`].
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HashingWriter")
            .finish_non_exhaustive()
    }
}

impl<'w, W: io::Write> HashingWriter<'w, W> {
    /// A writer that hashes what it passes on to `inner`.
    pub fn new(inner: &'w mut W) -> Self {
        Self {
            inner,
            hasher: Hashing::content(),
        }
    }

    /// The SHA-256 of everything written: one value's own bytes, as
    /// [`content`] gives it at once.
    #[must_use]
    pub fn finish(self) -> [u8; SHA256] {
        self.hasher.finish()
    }
}

impl<W: io::Write> io::Write for HashingWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(bytes)?;
        self.hasher.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The digest `digest` gives over `bytes`, at once.
fn once(mut digest: Hashing, bytes: &[u8]) -> [u8; SHA256] {
    digest.update(bytes);
    digest.finish()
}

/// The SHA-256 of one value's own bytes -- a file, a package, a blob, a
/// statement -- at once.
#[must_use]
pub fn content(bytes: &[u8]) -> [u8; SHA256] {
    once(Hashing::content(), bytes)
}

/// The SHA-512 of one value's own bytes, at once: a [`content`] digest
/// where a document of atomos's names a value by SHA-512 -- a bill of
/// materials the release document lists, the design part the approvers'
/// plan will name (Q-358). A digest atomos makes of its own; one a statement
/// or a lock names, which bytes are compared with, is a [`Pinned`].
#[must_use]
pub fn content_sha512(bytes: &[u8]) -> [u8; 64] {
    atomos_openssl::sha::sha512(bytes)
}

/// The SHA-256 of `bytes`, laid out as `standard` fixes, at once.
#[must_use]
pub fn standard(standard: Standard, bytes: &[u8]) -> [u8; SHA256] {
    once(Hashing::standard(standard), bytes)
}

/// The SHA-256 of `bytes`, as `shared` computes a name by it, at once.
#[must_use]
pub fn shared(shared: Shared, bytes: &[u8]) -> [u8; SHA256] {
    once(Hashing::shared(shared), bytes)
}

/// The digest of `bytes`, laid out as the TPM 2.0 structure `of` fixes,
/// under the name algorithm `hash` an object names, at once:
/// [`Standard::TpmName`] or [`Standard::TpmKdfe`] where that is SHA-256,
/// the same digest by SHA-384 or SHA-512 where the object names one -- as
/// the EK Credential Profile's high range does SHA-384.
#[must_use]
pub fn tpm(hash: Sha2, of: TpmDigest, bytes: &[u8]) -> Vec<u8> {
    match hash {
        Sha2::Sha256 => standard(
            match of {
                TpmDigest::Name => Standard::TpmName,
                TpmDigest::Kdfe => Standard::TpmKdfe,
            },
            bytes,
        )
        .to_vec(),
        Sha2::Sha384 => atomos_openssl::sha::sha384(bytes).to_vec(),
        Sha2::Sha512 => atomos_openssl::sha::sha512(bytes).to_vec(),
    }
}

/// The digest of `bytes` an event of a firmware's log records in the PCR
/// bank of `hash` (the TCG PC Client Platform Firmware Profile, version
/// 1.06, revision 52, section 10.2.2 and table 27: the tagged hash of the
/// event for each PCR bank), at once: [`Standard::TcgPcClientEvent`] in the
/// SHA-256 bank, the same bytes' digest by SHA-384 or SHA-512 in theirs --
/// the firmware hashes one event's bytes into every bank it extends.
#[must_use]
pub fn tcg_event(hash: Sha2, bytes: &[u8]) -> Vec<u8> {
    match hash {
        Sha2::Sha256 => standard(Standard::TcgPcClientEvent, bytes).to_vec(),
        Sha2::Sha384 => atomos_openssl::sha::sha384(bytes).to_vec(),
        Sha2::Sha512 => atomos_openssl::sha::sha512(bytes).to_vec(),
    }
}

/// RFC 9846, section 4.1: a TLS 1.3 handshake's transcript hash, the
/// digest of `messages` by the hash of its suite, `suite`, at once:
/// [`Standard::Tls13Transcript`] where that is SHA-256, the same digest by
/// SHA-384 or SHA-512 where the suite names one -- as the link's suite does
/// SHA-384 ([`crate::policy`]'s QUIC packets).
#[must_use]
pub fn transcript(suite: crate::policy::Digest, messages: &[u8]) -> Vec<u8> {
    match suite {
        crate::policy::Digest::Sha256 => standard(Standard::Tls13Transcript, messages).to_vec(),
        crate::policy::Digest::Sha384 => atomos_openssl::sha::sha384(messages).to_vec(),
        crate::policy::Digest::Sha512 => atomos_openssl::sha::sha512(messages).to_vec(),
    }
}

/// A SHA-256 over a domain and a list of fields, each framed by its
/// length: the one way atomos names a thing by what it is made of -- a
/// cache key, a kept entry, a state.
///
/// Each field, the domain first, goes in as its length in eight bytes,
/// least significant first, then its bytes. A list of fields framed so is
/// read back in one way only, so that two lists that differ never feed the
/// same bytes -- `["ab", "c"]` and `["a", "bc"]` are two inputs, not one
/// -- and the domain keeps two kinds of name apart that happen to have the
/// same fields: a step's key is never a kept block's. The idea is NIST SP
/// 800-185's `TupleHash`, its framing written as atomos's other formats
/// write a length.
#[derive(Clone)]
pub struct Framed(State);

impl fmt::Debug for Framed {
    /// By its name alone: its state is no value to anyone reading.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Framed")
    }
}

impl Framed {
    /// A digest of `domain`, what kind of name it is, and no field yet.
    #[must_use]
    pub fn new(domain: &str) -> Self {
        let mut framed = Self(State::default());
        framed.field(domain.as_bytes());
        framed
    }

    /// `bytes` fed in as the next field.
    pub fn field(&mut self, bytes: &[u8]) -> &mut Self {
        frame(bytes, |piece| self.0.update(piece));
        self
    }

    /// The digest of the domain and every field fed in.
    #[must_use]
    pub fn finish(self) -> [u8; SHA256] {
        self.0.finish()
    }
}

/// The SHA-512 a value is pinned by, so that a reader takes no other value
/// beside it: a release timestamp's index note, named by it, and a package
/// a project's lock names by its `integrity` (npm's lock, decision 0326
/// point 21), which npm's cache keeps it under too. What atomos signs rests
/// on SHA-512 (REQ-SIGN-95), and a digest pinned inside a signed statement
/// is part of what is signed. Of a type of its own, which a [`content`]
/// digest is never mistaken for; made by [`Pinned::of`], which Clippy
/// refuses but in the one file `ci/owners.tsv` grants it, or read back as a
/// statement or a lock wrote it ([`Pinned::read`]) and compared with bytes
/// ([`Pinned::pins`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pinned([u8; 64]);

impl Pinned {
    /// The pin of `bytes`, the value's own bytes.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(atomos_openssl::sha::sha512(bytes))
    }

    /// A pin as a statement or a lock wrote it, read back.
    #[must_use]
    pub const fn read(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Whether `bytes` are the value this pin names: the one comparison a
    /// pin read back is held to, which makes no pin of its own.
    #[must_use]
    pub fn pins(&self, bytes: &[u8]) -> bool {
        atomos_openssl::sha::sha512(bytes) == self.0
    }

    /// Its bytes, as a statement writes them.
    #[must_use]
    pub const fn bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// `field` framed as [`Framed`] frames a field, fed to `feed`: its length in
/// eight bytes, least significant first, then its bytes. The one framing
/// of both digests, [`Framed`] and [`framed_sha512`].
fn frame(field: &[u8], mut feed: impl FnMut(&[u8])) {
    feed(&(field.len() as u64).to_le_bytes());
    feed(field);
}

/// The [`Framed`] digest of `domain` and `fields`, at once.
#[must_use]
pub fn framed(domain: &str, fields: &[&[u8]]) -> [u8; SHA256] {
    let mut digest = Framed::new(domain);
    for field in fields {
        digest.field(field);
    }
    digest.finish()
}

/// The SHA-2 digests a signature is made over, as its format names the
/// one it took: what an OpenPGP signature packet says it hashed
/// ([`SignatureFormat::OpenPgp`]; EX-5), and the hash an SSHSIG signs
/// ([`SignatureFormat::SshSig`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sha2 {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl Sha2 {
    /// The digest of `bytes`, laid out as the signature `format` fixes,
    /// that a signature of this digest is made over. Only a signature
    /// format is taken, never another standard:
    ///
    /// ```compile_fail
    /// use atomos_cryptography::digest::{Sha2, Standard};
    ///
    /// let _ = Sha2::Sha512.of(Standard::DmVerity, b"bytes");
    /// ```
    #[must_use]
    pub fn of(self, format: SignatureFormat, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => once(Hashing::of(Of::Signature(format)), bytes).to_vec(),
            Self::Sha384 => atomos_openssl::sha::sha384(bytes).to_vec(),
            Self::Sha512 => atomos_openssl::sha::sha512(bytes).to_vec(),
        }
    }

    /// How long its digest is, in bytes.
    #[must_use]
    pub fn length(self) -> usize {
        self.policy().length()
    }

    /// The cryptography standard's name for it, which OpenSSL's for a
    /// verifier is taken from.
    pub(crate) fn policy(self) -> crate::policy::Digest {
        match self {
            Self::Sha256 => crate::policy::Digest::Sha256,
            Self::Sha384 => crate::policy::Digest::Sha384,
            Self::Sha512 => crate::policy::Digest::Sha512,
        }
    }

    /// OpenSSL's name for it, for a verifier.
    pub(crate) fn message_digest(self) -> MessageDigest {
        self.policy().message_digest()
    }
}

/// The digests an OpenPGP revocation is honoured over though no other
/// signature counts over them, SHA-1 and SHA-224 ([decision 0024],
/// *Later*; roadmap M4.35): honouring a revocation can only end a key, and
/// a key pinned for its material is one whose own revocation is as old as
/// it is. Verified, never signed with, and only ever to end trust: what
/// verifies over one of these refuses a key and admits nothing. MD5 is no
/// variant: RFC 9580 forbids making a signature with it.
///
/// [decision 0024]: ../../../docs/decisions/0024-a-verifier-of-our-own.md
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revoking {
    /// SHA-1.
    Sha1,
    /// SHA-224.
    Sha224,
}

impl SignatureDigest for Sha2 {}

impl sealed::Sealed for Sha2 {
    fn algorithm(self) -> sealed::Algorithm {
        sealed::Algorithm(Sha2::message_digest(self))
    }
}

impl SignatureDigest for Revoking {}

impl sealed::Sealed for Revoking {
    fn algorithm(self) -> sealed::Algorithm {
        sealed::Algorithm(match self {
            Self::Sha1 => MessageDigest::sha1(),
            Self::Sha224 => MessageDigest::sha224(),
        })
    }
}

mod sealed {
    use atomos_openssl::hash::MessageDigest;

    /// OpenSSL's name for a digest of [`Sealed`], held in a type of this
    /// crate's own: no dependent holds an object of the library (§4,
    /// decision 0074), and none reads the name it wraps.
    pub struct Algorithm(pub(super) MessageDigest);

    impl core::fmt::Debug for Algorithm {
        fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            formatter.write_str("Algorithm")
        }
    }

    /// What keeps [`super::SignatureDigest`] to the two sets of this
    /// module.
    pub trait Sealed {
        /// OpenSSL's name for it.
        fn algorithm(self) -> Algorithm;
    }
}

/// A digest an OpenPGP signature is made over: one any signature counts
/// over ([`Sha2`]), or one only a revocation does ([`Revoking`]) -- these
/// two sets alone, so that what is fed in pieces ([`Digesting`]) is a
/// digest a format names for a signature, and its result says which.
pub trait SignatureDigest: sealed::Sealed + Copy + fmt::Debug {}

/// A digest a signature names, fed piece by piece: the signed bytes where
/// they lie -- a file of any length, read or decompressed as it comes --
/// then the signature's own, never copied into one buffer.
pub struct Digesting<D> {
    /// OpenSSL's context, for the one algorithm.
    hasher: Hasher,
    /// The algorithm it is of.
    algorithm: D,
}

impl<D: SignatureDigest> fmt::Debug for Digesting<D> {
    /// By its algorithm alone: its state is no value to anyone reading.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Digesting")
            .field(&self.algorithm)
            .finish()
    }
}

impl<D: SignatureDigest> Digesting<D> {
    /// A digest of nothing yet under `algorithm`.
    ///
    /// # Errors
    ///
    /// [`crate::Refused`] where OpenSSL would not set one up.
    pub fn new(algorithm: D) -> Result<Self, crate::Refused> {
        Ok(Self {
            hasher: Hasher::new(sealed::Sealed::algorithm(algorithm).0)?,
            algorithm,
        })
    }

    /// `bytes` fed in, after what was before.
    ///
    /// # Errors
    ///
    /// [`crate::Refused`] where OpenSSL refused the bytes.
    pub fn update(&mut self, bytes: &[u8]) -> Result<(), crate::Refused> {
        Ok(self.hasher.update(bytes)?)
    }

    /// The digest of everything fed in.
    ///
    /// # Errors
    ///
    /// [`crate::Refused`] where OpenSSL could not finish it.
    pub fn finish(self) -> Result<Digested<D>, crate::Refused> {
        Ok(Digested {
            bytes: self.hasher.finish()?,
            algorithm: self.algorithm,
        })
    }
}

/// A finished digest a signature names, and the algorithm it is of: made
/// only by [`Digesting::finish`], so that what a signature is verified over
/// is a digest computed here, of the algorithm it says.
#[derive(Clone, Copy)]
pub struct Digested<D> {
    /// The digest.
    bytes: DigestBytes,
    /// The algorithm it is of.
    algorithm: D,
}

impl<D: SignatureDigest> fmt::Debug for Digested<D> {
    /// Its algorithm and its bytes in hexadecimal.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Digested")
            .field("algorithm", &self.algorithm)
            .field("bytes", &atomos_hexadecimal::encode(self.as_bytes()))
            .finish()
    }
}

impl<D: SignatureDigest> Digested<D> {
    /// The digest's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The algorithm it is of.
    #[must_use]
    pub fn algorithm(&self) -> D {
        self.algorithm
    }

    /// OpenSSL's name for its algorithm, for a verifier.
    pub(crate) fn message_digest(&self) -> MessageDigest {
        sealed::Sealed::algorithm(self.algorithm).0
    }
}

/// A SHA-512 over a domain and a list of fields, framed as [`Framed`]
/// frames them: the standard's digest for the names of signed records
/// (section 3.1, `SignedDigest`) -- a ledger's statement, and a body a
/// statement names by its digest.
#[must_use]
pub fn framed_sha512(domain: &str, fields: &[&[u8]]) -> [u8; 64] {
    let mut written = Vec::new();
    for field in std::iter::once(domain.as_bytes()).chain(fields.iter().copied()) {
        frame(field, |piece| written.extend_from_slice(piece));
    }
    atomos_openssl::sha::sha512(&written)
}

/// SHA-1 as a format's name for something, never as a signature's digest:
/// an OpenPGP v4 key fingerprint (RFC 9580, 5.5.4.2; EX-5). What atomos
/// trusts a key by is the SHA-256 of the same bytes.
#[must_use]
pub fn sha1_fingerprint(bytes: &[u8]) -> [u8; 20] {
    atomos_openssl::sha::sha1(bytes)
}

/// SHA-1 as Git's name for an object -- a blob, a tree -- never as a
/// protection: which commit's tree a release's content is, a name the
/// project's repository gives it, held beside atomos's SHA-256 over the
/// same content, which is what atomos trusts (the cryptography standard of
/// 2026-12-13). `object` is the object as Git hashes it, its header
/// (`blob 12\0`) first.
#[must_use]
pub fn git_object_name(object: &[u8]) -> [u8; 20] {
    atomos_openssl::sha::sha1(object)
}

/// SHA-1 as Git's formats fix it, fed piece by piece, over what is not
/// in memory at once: an object's name ([`GitHashing::object`]) -- a blob
/// a pack carries, written to its file as it is inflated -- and a pack's
/// trailer, the SHA-1 of every byte before it ([`GitHashing::pack`]). A
/// name and a format's checksum, never a protection, as
/// [`git_object_name`] is (the cryptography standard of 2026-12-13).
#[derive(Debug, Default)]
pub struct GitHashing {
    /// OpenSSL's SHA-1, fed so far.
    state: atomos_openssl::sha::Sha1,
}

impl GitHashing {
    /// The name of an object of `kind` -- Git's word for it, `blob`,
    /// `tree`, `commit` or `tag` -- and `size` bytes: its header
    /// (`blob 12\0`) fed, none of its content yet.
    #[must_use]
    pub fn object(kind: &str, size: u64) -> Self {
        let mut hashing = Self::default();
        hashing.update(format!("{kind} {size}\0").as_bytes());
        hashing
    }

    /// A pack's trailer, nothing of the pack fed yet.
    #[must_use]
    pub fn pack() -> Self {
        Self::default()
    }

    /// `bytes` fed in, after what was before.
    pub fn update(&mut self, bytes: &[u8]) {
        self.state.update(bytes);
    }

    /// The SHA-1 of everything fed.
    #[must_use]
    pub fn finish(self) -> [u8; 20] {
        self.state.finish()
    }
}

/// MD5 as dpkg's `md5sums` lists a file (phase 2, item 24): a list dpkg
/// writes and `dpkg --verify` reads, which nothing atomos verifies by.
///
/// # Errors
///
/// [`crate::Refused`] where OpenSSL would not compute MD5 -- a library
/// whose configuration forbids it.
#[expect(
    clippy::disallowed_methods,
    reason = "a digest OpenSSL computes by its name is one of atomos_cryptography's named digests, and only dpkg's MD5 and CHAP's have no other (CONTRIBUTING.md §13, decision 0159)"
)]
pub fn md5_listed(bytes: &[u8]) -> Result<[u8; 16], crate::Refused> {
    let digest = atomos_openssl::hash::hash(MessageDigest::md5(), bytes)?;
    let mut listed = [0; 16];
    listed.copy_from_slice(&digest);
    Ok(listed)
}

/// A checksum a protocol fixes over the bytes it carries, compared with
/// the one the peer sent and never a signature's digest: nothing atomos
/// trusts is trusted by it, and no key or signature is made over it (the
/// policy's [`crate::policy::Purpose::ProtocolChecksum`], EX-5). S3 names
/// each: MD5 is an object's `ETag` and a body's `Content-MD5` (RFC 1864),
/// SHA-1 and SHA-256 its `x-amz-checksum-sha1` and `x-amz-checksum-sha256`,
/// and SHA-512 the checksum AWS's model of it adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checksum {
    /// MD5 (RFC 1321).
    Md5,
    /// SHA-1 (FIPS 180-4).
    Sha1,
    /// SHA-256 (FIPS 180-4).
    Sha256,
    /// SHA-512 (FIPS 180-4).
    Sha512,
}

impl Checksum {
    /// Every checksum, in the order of their variants.
    pub const ALL: [Self; 4] = [Self::Md5, Self::Sha1, Self::Sha256, Self::Sha512];

    /// Its name, as the standard writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha512 => "SHA-512",
        }
    }

    /// How long its digest is, in bytes.
    #[must_use]
    pub const fn length(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => SHA256,
            Self::Sha512 => 64,
        }
    }

    /// The checksum of `bytes`, at once: of what a protocol bounds and
    /// holds in memory whole, as S3's `DeleteObjects` body, whose
    /// `Content-MD5` it requires.
    ///
    /// # Errors
    ///
    /// [`crate::Refused`] where OpenSSL would not compute it -- MD5, under
    /// a library whose configuration forbids it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a protocol's checksum is computed by OpenSSL's name for it, compared with the peer's and never trusted (CONTRIBUTING.md §13, decision 0159)"
    )]
    pub fn of(self, bytes: &[u8]) -> Result<Vec<u8>, crate::Refused> {
        Ok(atomos_openssl::hash::hash(self.message_digest(), bytes)?.to_vec())
    }

    /// OpenSSL's name for it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a protocol's checksum is computed by OpenSSL's name for it, compared with the peer's and never trusted (CONTRIBUTING.md §13, decision 0159)"
    )]
    fn message_digest(self) -> MessageDigest {
        match self {
            Self::Md5 => MessageDigest::md5(),
            Self::Sha1 => MessageDigest::sha1(),
            Self::Sha256 => MessageDigest::sha256(),
            Self::Sha512 => MessageDigest::sha512(),
        }
    }
}

/// A [`Checksum`] fed piece by piece: a body checked as it streams past,
/// never held whole -- an object's `ETag`, a part's `x-amz-checksum-*`.
#[derive(Debug)]
pub struct Checksummer {
    /// Which checksum it computes.
    checksum: Checksum,
    /// OpenSSL's digest, fed so far.
    hasher: atomos_openssl::hash::Hasher,
}

impl Checksummer {
    /// A checksum of nothing yet.
    ///
    /// # Errors
    ///
    /// [`crate::Refused`] where OpenSSL would not compute it -- MD5, under
    /// a library whose configuration forbids it.
    pub fn new(checksum: Checksum) -> Result<Self, crate::Refused> {
        Ok(Self {
            checksum,
            hasher: atomos_openssl::hash::Hasher::new(checksum.message_digest())?,
        })
    }

    /// Which checksum it computes.
    #[must_use]
    pub fn checksum(&self) -> Checksum {
        self.checksum
    }

    /// `bytes` fed in, after what was before.
    ///
    /// # Errors
    ///
    /// [`crate::Refused`] where OpenSSL refuses them.
    pub fn update(&mut self, bytes: &[u8]) -> Result<(), crate::Refused> {
        Ok(self.hasher.update(bytes)?)
    }

    /// The checksum of everything fed in, [`Checksum::length`] bytes.
    ///
    /// # Errors
    ///
    /// [`crate::Refused`] where OpenSSL cannot finish it.
    pub fn finish(self) -> Result<Vec<u8>, crate::Refused> {
        Ok(self.hasher.finish()?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use proptest::prelude::{any, prop, prop_assert_eq, prop_assert_ne, proptest};

    use super::{
        Checksum, Checksummer, Digested, Digesting, Framed, GitHashing, Hashing, HashingWriter,
        PIECE, Pinned, Revoking, Sha2, Shared, SignatureDigest, SignatureFormat, Standard, content,
        content_sha512, framed, framed_sha512, git_object_name, md5_listed, sha1_fingerprint,
        shared, standard, tcg_event, transcript,
    };

    /// Verifies: [`Standard::GoModuleHash`] is Go's `h1:` -- two real
    /// modules' `go.mod` files, hashed as `dirhash.Hash1` hashes the one file
    /// `go.mod`. Technique: example, of real lines. Oracle: reference -- the
    /// `h1:` lines Go's checksum database, sum.golang.org, publishes for
    /// them (`github.com/OneOfOne/xxhash v1.2.8/go.mod`,
    /// `github.com/pkg/errors v0.9.1/go.mod`), the files `atomos-ecosystem`
    /// keeps as its data (`data/modules`).
    #[test]
    fn go_s_module_hash_is_the_h1_go_s_checksum_database_publishes() {
        for (go_mod, published) in [
            (
                "module github.com/OneOfOne/xxhash\n\ngo 1.11\n",
                "eZbhyaAYD41SGSSsnmcpxVoRiQ/MPUTjUdIIOT9Um7Q=",
            ),
            (
                "module github.com/pkg/errors\n",
                "bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=",
            ),
        ] {
            let line = format!(
                "{}  go.mod\n",
                atomos_hexadecimal::encode(content(go_mod.as_bytes()))
            );
            assert_eq!(
                crate::base64::encode(&standard(Standard::GoModuleHash, line.as_bytes())),
                published,
                "{go_mod:?}"
            );
        }
    }

    /// Verifies: a writer's hash, taken in turn, is the plain digest of what
    /// it wrote. Technique: boundary value analysis around a piece's edge,
    /// the size the engine and the installer write at once: no bytes, one,
    /// a byte short of a piece, a piece, a byte more, and the same around
    /// two, each written at once and a byte short of a piece at a time.
    /// Oracle: the SHA-256 of the same bytes at once, and the bytes written.
    #[test]
    fn a_hashing_writer_hashes_as_the_plain_digest_around_a_piece_s_edge() {
        for length in [
            0,
            1,
            PIECE - 1,
            PIECE,
            PIECE + 1,
            2 * PIECE - 1,
            2 * PIECE,
            2 * PIECE + 1,
        ] {
            let bytes: Vec<u8> = (0..length)
                .map(|index| index.to_le_bytes()[0] ^ index.to_le_bytes()[2])
                .collect();
            // At once.
            let mut whole = Vec::new();
            let mut hashing = HashingWriter::new(&mut whole);
            hashing.write_all(&bytes).expect("written");
            let at_once = hashing.finish();
            // A byte short of a piece at a time.
            let mut parts = Vec::new();
            let mut hashing = HashingWriter::new(&mut parts);
            for part in bytes.chunks(PIECE - 1) {
                hashing.write_all(part).expect("written");
            }
            let in_parts = hashing.finish();
            assert_eq!(at_once, content(&bytes), "{length} bytes at once");
            assert_eq!(in_parts, content(&bytes), "{length} bytes in parts");
            assert!(whole == bytes && parts == bytes, "{length} bytes written");
        }
    }

    /// Verifies: the digest is of everything written, in order, however it
    /// was written, and the writer says nothing of it. Technique: a header,
    /// three pieces at once and a tail by `write`. Oracle: the SHA-256 of
    /// what reached the inner writer.
    #[test]
    fn the_digest_is_of_everything_written_in_order_however_it_was_written() {
        let large: Vec<u8> = (0..PIECE * 3).map(|index| index.to_le_bytes()[0]).collect();
        let mut out = Vec::new();
        let mut hashing = HashingWriter::new(&mut out);
        hashing.write_all(b"a header").expect("written");
        hashing.write_all(&large).expect("written");
        let _ = hashing.write(b"a tail").expect("written");
        hashing.flush().expect("flushed");
        // Said by its name alone, never by what it has hashed so far.
        assert_eq!(format!("{hashing:?}"), "HashingWriter { .. }");
        let hashed = hashing.finish();
        assert_eq!(hashed, content(&out));
        assert_eq!(out.len(), 8 + large.len() + 6);
    }

    /// FIPS 180-2's examples, B.1 and B.2 (180-4 prints none), and the empty input's.
    const KNOWN: [(&[u8], &str); 3] = [
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ];

    /// A class's constructor at once, and its digest to feed in pieces.
    type Class = (fn(&[u8]) -> [u8; 32], fn() -> Hashing);

    /// Every class a digest is made in, by its constructor at once and fed
    /// in pieces.
    fn classes() -> [Class; 3] {
        [
            (content, Hashing::content),
            (
                |bytes| standard(Standard::DmVerity, bytes),
                || Hashing::standard(Standard::DmVerity),
            ),
            (
                |bytes| shared(Shared::ManualDiagram, bytes),
                || Hashing::shared(Shared::ManualDiagram),
            ),
        ]
    }

    /// Technique: known answer, each class; oracle: FIPS 180-2's SHA-256,
    /// which every class computes, at once and piece by piece alike.
    #[test]
    fn each_class_gives_fips_180_2_s_known_answers_at_once_and_piece_by_piece() {
        for (at_once, fed) in classes() {
            for (input, expected) in KNOWN {
                assert_eq!(atomos_hexadecimal::encode(at_once(input)), expected);
                let mut digest = fed();
                for piece in input.chunks(5) {
                    digest.update(piece);
                }
                assert_eq!(atomos_hexadecimal::encode(digest.finish()), expected);
            }
        }
    }

    /// Verifies: a TLS 1.3 transcript hash is taken by its suite's hash.
    /// Technique: known answer, each hash a suite names, over the empty
    /// transcript and three bytes. Oracle: FIPS 180-2's examples for "abc"
    /// (B.1, D.1, C.1; 180-4 prints none) and the empty input's digests.
    #[test]
    fn a_transcript_is_hashed_by_its_suite_s_hash() {
        use crate::policy::Digest;
        let known: [(Digest, &[u8], &str); 6] = [
            (Digest::Sha256, b"", KNOWN[0].1),
            (Digest::Sha256, b"abc", KNOWN[1].1),
            (
                Digest::Sha384,
                b"",
                "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
            ),
            (
                Digest::Sha384,
                b"abc",
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                Digest::Sha512,
                b"",
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
            ),
            (
                Digest::Sha512,
                b"abc",
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
        ];
        for (suite, messages, expected) in known {
            let hashed = transcript(suite, messages);
            assert_eq!(hashed.len(), suite.length(), "{}", suite.word());
            assert_eq!(
                atomos_hexadecimal::encode(hashed),
                expected,
                "{}",
                suite.word()
            );
        }
    }

    /// Verifies: REQ-TPM-34, an event's digest is taken in each SHA-2 bank
    /// of a firmware's log over the same bytes. Technique: known answer,
    /// each bank, over three bytes. Oracle: FIPS 180-2's SHA-256 (B.1) and
    /// FIPS 180-4's SHA-384 and SHA-512 of the same.
    #[test]
    fn an_event_s_digest_is_taken_by_its_bank_s_hash_over_the_same_bytes() {
        let known: [(Sha2, &str); 3] = [
            (Sha2::Sha256, KNOWN[1].1),
            (
                Sha2::Sha384,
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                Sha2::Sha512,
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
        ];
        for (bank, expected) in known {
            let digest = tcg_event(bank, b"abc");
            assert_eq!(digest.len(), bank.length(), "{bank:?}");
            assert_eq!(atomos_hexadecimal::encode(digest), expected, "{bank:?}");
        }
    }

    /// Technique: equivalence partitioning, one constructor of each class;
    /// oracle: specification -- a digest says what it is of, and only that.
    #[test]
    fn a_digest_says_what_it_is_of_and_nothing_of_its_state() {
        assert_eq!(format!("{:?}", Hashing::content()), "Hashing(Content)");
        assert_eq!(
            format!("{:?}", Hashing::standard(Standard::SpkiPin)),
            "Hashing(Standard(SpkiPin))"
        );
        assert_eq!(
            format!("{:?}", Hashing::shared(Shared::ManualDiagram)),
            "Hashing(Shared(ManualDiagram))"
        );
        assert_eq!(format!("{:?}", Framed::new("atomos test")), "Framed");
    }

    #[test]
    fn a_digest_fed_from_a_reader_is_the_digest_of_what_it_held_and_a_copy_goes_on_alone() {
        let mut fed = Hashing::content();
        assert_eq!(fed.update_from(&mut &b"ab"[..]).expect("read"), 2);
        let copy = fed.clone();
        assert_eq!(fed.update_from(&mut &b"c"[..]).expect("read"), 1);
        assert_eq!(atomos_hexadecimal::encode(fed.finish()), KNOWN[1].1);
        assert_eq!(copy.finish(), content(b"ab"));
        assert_eq!(format!("{:?}", Hashing::content()), "Hashing(Content)");
    }

    /// A reader that gives at most `most` bytes a read, says it was
    /// interrupted before every other read, and fails with `failure` once
    /// what it holds is given, where there is one.
    struct Halting<'a> {
        held: &'a [u8],
        most: usize,
        interrupted: bool,
        failure: Option<std::io::ErrorKind>,
    }

    impl std::io::Read for Halting<'_> {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            if self.held.is_empty()
                && let Some(failure) = self.failure
            {
                return Err(failure.into());
            }
            let length = self.held.len().min(self.most).min(into.len());
            let (given, rest) = self.held.split_at(length);
            into[..length].copy_from_slice(given);
            self.held = rest;
            Ok(length)
        }
    }

    #[test]
    fn a_stream_longer_than_a_piece_is_fed_whole_and_a_failed_read_is_said() {
        // Technique: known answer over more than two pieces; oracle: the
        // digest of the same bytes at once.
        let held: Vec<u8> = (0..super::PIECE * 5 / 2)
            .map(|at| u8::try_from(at % 251).expect("under 251"))
            .collect();
        let mut fed = Hashing::content();
        let read = fed
            .update_from(&mut Halting {
                held: &held,
                most: usize::MAX,
                interrupted: false,
                failure: None,
            })
            .expect("read");
        assert_eq!(read, held.len() as u64);
        assert_eq!(fed.finish(), content(&held));
        let failed = Hashing::content()
            .update_from(&mut Halting {
                held: b"abc",
                most: 1,
                interrupted: false,
                failure: Some(std::io::ErrorKind::BrokenPipe),
            })
            .expect_err("failed");
        assert_eq!(failed.kind(), std::io::ErrorKind::BrokenPipe);
        // A piece refused where it is handed: the reading ends there.
        let mut handed = 0;
        let four = std::num::NonZeroUsize::new(4).expect("not nought");
        let refused = super::in_pieces_of(&mut &held[..], four, |_| {
            handed += 1;
            Err::<(), _>(std::io::Error::from(std::io::ErrorKind::StorageFull))
        })
        .expect_err("refused");
        assert_eq!(
            (refused.kind(), handed),
            (std::io::ErrorKind::StorageFull, 1)
        );
    }

    /// What `each` refuses with, of its own kind, or a failed read made it.
    #[derive(Debug, PartialEq, Eq)]
    enum Bounded {
        Larger(u64),
        Read(std::io::ErrorKind),
    }

    impl From<std::io::Error> for Bounded {
        fn from(error: std::io::Error) -> Self {
            Self::Read(error.kind())
        }
    }

    #[test]
    fn a_reading_whose_pieces_are_refused_by_an_error_of_their_own_ends_with_it() {
        // Requirement: a stream read in pieces and bounded, or written, in
        // `each` ends with `each`'s own error, and a failed read with the
        // same type, made from what reading said. Technique: a bound of
        // three bytes over a stream of five read a byte at a time, between
        // interruptions, and a stream that fails. Oracle: the error and the
        // pieces handed before it.
        let mut total = 0_u64;
        let larger = super::in_pieces(
            &mut Halting {
                held: b"abcde",
                most: 1,
                interrupted: false,
                failure: None,
            },
            |piece| {
                total += piece.len() as u64;
                if total > 3 {
                    return Err(Bounded::Larger(total));
                }
                Ok(())
            },
        );
        assert_eq!(larger, Err(Bounded::Larger(4)));
        let failed = super::in_pieces(
            &mut Halting {
                held: b"",
                most: 1,
                interrupted: false,
                failure: Some(std::io::ErrorKind::BrokenPipe),
            },
            |_| Ok::<_, Bounded>(()),
        );
        assert_eq!(failed, Err(Bounded::Read(std::io::ErrorKind::BrokenPipe)));
    }

    /// The fastest and the median of `runs`, in milliseconds, the median by
    /// the one definition (`atomos_statistics::Sample::median`, decision
    /// 0343).
    fn summary(runs: &[std::time::Duration]) -> (f64, f64) {
        let milliseconds: Vec<f64> = runs.iter().map(|run| run.as_secs_f64() * 1e3).collect();
        let sample = atomos_statistics::Sample::new(&milliseconds).expect("runs were timed");
        (sample.least(), sample.median())
    }

    /// A gibibyte's SHA-256 read from a file in the page cache: through
    /// `std::io::copy`'s 8 KiB, as the engine's pool, the manifest's digest
    /// and the device writer read before measurement 0370, and in pieces
    /// of 64 KiB to 4 MiB as [`Hashing::update_from`] reads -- the sizes
    /// taken in turn, the one first changing every round.
    #[test]
    #[ignore = "a measurement: run it with --ignored when measurement 0370 is taken again, alone, in a release build"]
    fn a_gibibyte_hashed_through_8_kib_and_through_larger_pieces() {
        use std::io::{Seek as _, Write as _};

        /// The former way: `std::io::copy` into the digest as a writer.
        struct Written(Hashing);
        impl std::io::Write for Written {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.update(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        const ROUNDS: usize = 7;
        const SIZES: [usize; 5] = [8 << 10, 64 << 10, 256 << 10, 1 << 20, 4 << 20];
        let mut file = tempfile::tempfile().expect("a file");
        let block: Vec<u8> = (0..1 << 20)
            .map(|at: usize| {
                u8::try_from(at.wrapping_mul(2_654_435_761) >> 24 & 0xff).expect("a byte")
            })
            .collect();
        for _ in 0..1024 {
            file.write_all(&block).expect("written");
        }
        let mut expected = None;
        let mut runs = vec![Vec::new(); SIZES.len()];
        for round in 0..ROUNDS {
            for turn in 0..SIZES.len() {
                let which = (turn + round) % SIZES.len();
                file.rewind().expect("rewound");
                let started = std::time::Instant::now();
                let digest = if which == 0 {
                    let mut written = Written(Hashing::content());
                    std::io::copy(&mut file, &mut written).expect("copied");
                    written.0.finish()
                } else {
                    let mut fed = Hashing::content();
                    let size = std::num::NonZeroUsize::new(SIZES[which]).expect("not nought");
                    super::in_pieces_of(&mut file, size, |piece| {
                        fed.update(piece);
                        Ok::<_, std::io::Error>(())
                    })
                    .expect("read");
                    fed.finish()
                };
                runs[which].push(started.elapsed());
                assert_eq!(*expected.get_or_insert(digest), digest);
            }
        }
        println!("way\tfastest ms\tmedian ms");
        for (size, runs) in SIZES.iter().zip(runs) {
            let (fastest, median) = summary(&runs);
            let way = if *size == SIZES[0] {
                "std::io::copy, 8 KiB".to_owned()
            } else {
                format!("pieces of {} KiB", size >> 10)
            };
            println!("{way}\t{fastest:.1}\t{median:.1}");
        }
        // The floor: the same gibibyte hashed where it lies in memory, no
        // read at all -- what reading and hashing at once could come to.
        let held = block.repeat(1024);
        let mut floor = Vec::new();
        for _ in 0..ROUNDS {
            let started = std::time::Instant::now();
            assert_eq!(Some(content(&held)), expected);
            floor.push(started.elapsed());
        }
        let (fastest, median) = summary(&floor);
        println!("in memory, no read\t{fastest:.1}\t{median:.1}");
    }

    /// Technique: known answer, each input in turn on one state started
    /// again after each, then back; oracle: FIPS 180-2's SHA-256 of each
    /// input alone, and of nothing after the last.
    #[test]
    fn a_digest_finished_and_started_again_answers_each_input_alone() {
        let mut kept = Hashing::standard(Standard::DmVerity);
        for (input, expected) in KNOWN.iter().chain(KNOWN.iter().rev()) {
            kept.update(input);
            assert_eq!(atomos_hexadecimal::encode(kept.finish_reset()), *expected);
        }
        assert_eq!(
            format!("{kept:?}"),
            "Hashing(Standard(DmVerity))",
            "started again, it is of what it was of"
        );
        assert_eq!(kept.finish(), content(b""));
    }

    #[test]
    fn a_framed_digest_is_the_sha256_of_each_field_after_its_length() {
        // Technique: known answer; oracle: the framing as specified --
        // every field, the domain first, as its length in eight bytes, least
        // significant first, then its bytes -- fed to FIPS 180-4's SHA-256.
        let mut written = Vec::new();
        for field in [&b"atomos test"[..], b"ab", b"", b"c"] {
            written.extend_from_slice(&(field.len() as u64).to_le_bytes());
            written.extend_from_slice(field);
        }
        assert_eq!(
            framed("atomos test", &[b"ab", b"", b"c"]),
            content(&written)
        );
        let mut fed = Framed::new("atomos test");
        fed.field(b"ab").field(b"").field(b"c");
        assert_eq!(fed.clone().finish(), content(&written));
        assert_eq!(
            atomos_hexadecimal::encode(framed("", &[])),
            "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc"
        );
    }

    #[test]
    fn a_framed_sha512_is_the_sha512_of_the_same_framing() {
        // Technique: known answer; oracle: the framing as specified for
        // `framed`, fed to FIPS 180-4's SHA-512, whose answer for "abc" is
        // its example C.1 -- the framing of no domain and no field is
        // eight zero bytes, whose SHA-512 the second answer is.
        let mut written = Vec::new();
        for field in [&b"atomos test"[..], b"ab", b"", b"c"] {
            written.extend_from_slice(&(field.len() as u64).to_le_bytes());
            written.extend_from_slice(field);
        }
        assert_eq!(
            framed_sha512("atomos test", &[b"ab", b"", b"c"]),
            content_sha512(&written)
        );
        assert_eq!(
            atomos_hexadecimal::encode(content_sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            framed_sha512("", &[]),
            content_sha512(&[0; 8]),
            "the empty domain framed alone"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn two_lists_of_fields_that_differ_never_feed_the_same_bytes(
            one in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..6), 0..5),
            other in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..6), 0..5),
        ) {
            // Technique: property-based; oracle: injectivity of the framing
            // -- equal digests only for equal lists, and a field's bytes
            // moved into its neighbour are another list.
            let digest = |fields: &[Vec<u8>]| {
                let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
                framed("atomos property", &fields)
            };
            if one == other {
                prop_assert_eq!(digest(&one), digest(&other));
            } else {
                prop_assert_ne!(digest(&one), digest(&other));
            }
            let joined: Vec<u8> = one.concat();
            if one.len() != 1 {
                prop_assert_ne!(digest(&one), digest(&[joined]));
            }
        }

        #[test]
        fn the_domain_keeps_two_kinds_of_name_apart(field in prop::collection::vec(any::<u8>(), 0..8)) {
            // Technique: property-based; oracle: domain separation -- the
            // same field under two domains is two digests.
            prop_assert_ne!(framed("atomos one", &[&field]), framed("atomos two", &[&field]));
        }

        #[test]
        fn a_reader_s_digest_is_its_bytes_digest_however_it_gives_them(
            held in prop::collection::vec(any::<u8>(), 0..4096),
            most in 1_usize..700,
            size in 1_usize..300,
        ) {
            // Technique: property-based over the bytes, how many a read
            // gives and the piece read into; oracle: the digest of the same
            // bytes at once, and their count.
            let mut fed = Hashing::content();
            let mut pieces = 0_usize;
            let read = super::in_pieces_of(
                &mut Halting { held: &held, most, interrupted: false, failure: None },
                std::num::NonZeroUsize::new(size).expect("not nought"),
                |piece| {
                    assert!(!piece.is_empty() && piece.len() <= size.min(most), "{}", piece.len());
                    pieces += 1;
                    fed.update(piece);
                    Ok::<_, std::io::Error>(())
                },
            )
            .expect("read");
            prop_assert_eq!(read, held.len() as u64);
            prop_assert_eq!(pieces, held.len().div_ceil(size.min(most)));
            prop_assert_eq!(fed.finish(), content(&held));
        }

        #[test]
        fn every_class_is_the_one_sha256_of_its_bytes(bytes in prop::collection::vec(any::<u8>(), 0..300)) {
            // Technique: property-based, each class against content;
            // oracle: the classes name why a SHA-256 is computed and
            // compute the same function -- fed in any two pieces alike.
            let whole = content(&bytes);
            for (at_once, fed) in classes() {
                prop_assert_eq!(at_once(&bytes), whole);
                let (first, second) = bytes.split_at(bytes.len() / 3);
                let mut digest = fed();
                digest.update(first);
                digest.update(second);
                prop_assert_eq!(digest.finish(), whole);
            }
        }
    }

    /// The digest of `bytes` under `algorithm`, fed in pieces of three.
    fn digested<D: SignatureDigest>(algorithm: D, bytes: &[u8]) -> Digested<D> {
        let mut digest = Digesting::new(algorithm).expect("a digest");
        for piece in bytes.chunks(3) {
            digest.update(piece).expect("fed");
        }
        digest.finish().expect("finished")
    }

    /// Verifies: a digest a signature names, fed in pieces, is the digest
    /// of the same bytes at once, of the algorithm it was begun with.
    /// Technique: known answer, fed in pieces of three across a block's
    /// edge. Oracle: FIPS 180-2's "abc" and its two-block message (B.1,
    /// B.2; C.1, C.2 for SHA-512; and SHA-384's), and the digest at once
    /// ([`Sha2::of`]).
    #[test]
    fn a_signature_s_digest_fed_in_pieces_is_its_known_answer() {
        for (digest, abc, two_blocks) in [
            (Sha2::Sha256, KNOWN[1].1, KNOWN[2].1),
            (
                Sha2::Sha384,
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
                 8086072ba1e7cc2358baeca134c825a7",
                "3391fdddfc8dc7393707a65b1b4709397cf8b1d162af05abfe8f450de5f36bc6\
                 b0455a8520bc4e6f5fe95b1fe3c8452b",
            ),
            (
                Sha2::Sha512,
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335\
                 96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445",
            ),
        ] {
            let computed = digested(digest, b"abc");
            assert_eq!(
                atomos_hexadecimal::encode(computed.as_bytes()),
                abc,
                "{digest:?}"
            );
            assert_eq!(computed.algorithm(), digest);
            assert_eq!(
                computed.as_bytes(),
                digest.of(SignatureFormat::OpenPgp, b"abc"),
                "{digest:?}"
            );
            assert_eq!(
                atomos_hexadecimal::encode(digested(digest, KNOWN[2].0).as_bytes()),
                two_blocks,
                "{digest:?}"
            );
        }
        assert_eq!(
            format!("{:?}", Digesting::new(Sha2::Sha384).expect("a digest")),
            "Digesting(Sha384)"
        );
        assert_eq!(
            format!("{:?}", digested(Revoking::Sha224, b"")),
            "Digested { algorithm: Sha224, bytes: \"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f\" }"
        );
    }

    /// FIPS 180-2's "abc" (180-4 prints none) under each other digest here, and RFC 1321's.
    #[test]
    fn every_other_digest_gives_its_known_answer_for_abc() {
        for (digest, expected, word) in [
            (Sha2::Sha256, KNOWN[1].1, "SHA-256"),
            (
                Sha2::Sha384,
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
                 8086072ba1e7cc2358baeca134c825a7",
                "SHA-384",
            ),
            (
                Sha2::Sha512,
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                "SHA-512",
            ),
        ] {
            let computed = digest.of(SignatureFormat::OpenPgp, b"abc");
            assert_eq!(
                atomos_hexadecimal::encode(&computed),
                expected,
                "{digest:?}"
            );
            assert_eq!(computed.len(), digest.length(), "{digest:?}");
            assert_eq!(
                digest.of(SignatureFormat::SshSig, b"abc"),
                computed,
                "{digest:?}"
            );
            assert_eq!(digest.policy().word(), word, "{digest:?}");
            assert_eq!(
                digest.message_digest().size(),
                digest.length(),
                "{digest:?}"
            );
        }

        let fingerprint = "a9993e364706816aba3e25717850c26c9cd0d89d";
        assert_eq!(
            atomos_hexadecimal::encode(sha1_fingerprint(b"abc")),
            fingerprint
        );
        let sha1 = digested(Revoking::Sha1, b"abc");
        assert_eq!(atomos_hexadecimal::encode(sha1.as_bytes()), fingerprint);
        assert_eq!(sha1.algorithm(), Revoking::Sha1);
        // Git's empty blob and empty tree, as `git hash-object` names them.
        assert_eq!(
            atomos_hexadecimal::encode(git_object_name(b"blob 0\0")),
            "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
        );
        assert_eq!(
            atomos_hexadecimal::encode(git_object_name(b"tree 0\0")),
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        );
        // The same names fed in pieces: the header made of the kind and
        // the size, and `git hash-object`'s name of "hello\n".
        assert_eq!(
            atomos_hexadecimal::encode(GitHashing::object("blob", 0).finish()),
            "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
        );
        let mut hello = GitHashing::object("blob", 6);
        for piece in [&b"hel"[..], b"", b"lo\n"] {
            hello.update(piece);
        }
        assert_eq!(
            atomos_hexadecimal::encode(hello.finish()),
            "ce013625030ba8dba906f756967f9e9ca394464a"
        );
        // A pack's trailer is the SHA-1 of what it closes.
        let mut pack = GitHashing::pack();
        pack.update(b"abc");
        assert_eq!(pack.finish(), sha1_fingerprint(b"abc"));
        assert_eq!(
            atomos_hexadecimal::encode(git_object_name(b"blob 6\0hello\n")),
            "ce013625030ba8dba906f756967f9e9ca394464a"
        );
        assert_eq!(
            atomos_hexadecimal::encode(digested(Revoking::Sha224, b"abc").as_bytes()),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            atomos_hexadecimal::encode(md5_listed(b"abc").expect("MD5")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
    }

    /// Verifies: RFC 4034, 5.1.4. Technique: known answer. Oracle: IANA's
    /// published trust anchor of the root zone (`root-anchors.xml`).
    /// The root's KSK-2017, flags 257, protocol 3, RSA/SHA-256 (algorithm
    /// 8), digests under the root's name to the DS IANA publishes for it,
    /// tag 20326: the owner's name first, then the key's RDATA.
    #[test]
    fn a_delegation_signer_s_digest_is_the_one_iana_publishes_for_the_root_s_key() {
        let public = crate::base64::decode(
            "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
        )
        .expect("base64");
        let root = [0u8];
        let dnskey = [&[1u8, 1, 3, 8][..], &public].concat();
        assert_eq!(
            atomos_hexadecimal::encode(standard(
                Standard::DelegationSigner,
                &[&root[..], &dnskey].concat()
            )),
            "e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d"
        );
    }

    /// Technique: known answer, FIPS 180-2's example C.1, and a breaker --
    /// the same pin over other bytes; oracle: FIPS 180-2's SHA-512, which a
    /// content digest of SHA-512 and a pin read back both are, and a pin
    /// that names "abc" and nothing else. FIPS 180-4 prints no examples.
    #[test]
    fn a_sha512_of_content_and_a_pin_give_fips_180_2_s_known_answer() {
        let expected = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                        2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
        let digest = content_sha512(b"abc");
        assert_eq!(atomos_hexadecimal::encode(digest), expected);
        let pin = Pinned::read(digest);
        assert_eq!(atomos_hexadecimal::encode(pin.bytes()), expected);
        assert!(pin.pins(b"abc"));
        assert!(!pin.pins(b"abd"));
        assert!(!pin.pins(b""));
    }

    /// Each checksum's known answers: RFC 1321's suite (A.5) for MD5, and
    /// FIPS 180-2's examples (B.1, B.2; A.1, A.2 for SHA-1; C.1, C.2 for
    /// SHA-512; FIPS 180-4 prints none) with the empty input's for the SHA family.
    const CHECKSUMS: [(Checksum, &[u8], &str); 11] = [
        (Checksum::Md5, b"", "d41d8cd98f00b204e9800998ecf8427e"),
        (Checksum::Md5, b"abc", "900150983cd24fb0d6963f7d28e17f72"),
        (
            Checksum::Md5,
            b"message digest",
            "f96b697d7cb7938d525a2f31aaf161d0",
        ),
        (
            Checksum::Md5,
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "57edf4a22be3c955ac49da2e2107b67a",
        ),
        (
            Checksum::Sha1,
            b"",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        ),
        (
            Checksum::Sha1,
            b"abc",
            "a9993e364706816aba3e25717850c26c9cd0d89d",
        ),
        (
            Checksum::Sha1,
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
        ),
        (Checksum::Sha256, KNOWN[0].0, KNOWN[0].1),
        (
            Checksum::Sha512,
            b"",
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        ),
        (
            Checksum::Sha512,
            b"abc",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            Checksum::Sha512,
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopq\
              klmnopqrlmnopqrsmnopqrstnopqrstu",
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        ),
    ];

    #[test]
    fn every_checksum_gives_its_known_answers_at_its_length() {
        // Technique: known answer; oracle: RFC 1321 and FIPS 180-2.
        for (checksum, input, expected) in CHECKSUMS {
            let computed = checksum.of(input).expect("computed");
            assert_eq!(
                atomos_hexadecimal::encode(&computed),
                expected,
                "{checksum:?}"
            );
            assert_eq!(computed.len(), checksum.length(), "{checksum:?}");
            let mut fed = Checksummer::new(checksum).expect("a checksummer");
            assert_eq!(fed.checksum(), checksum);
            for piece in input.chunks(3) {
                fed.update(piece).expect("fed");
            }
            assert_eq!(
                atomos_hexadecimal::encode(fed.finish().expect("finished")),
                expected,
                "{checksum:?}"
            );
        }
        assert!(
            format!(
                "{:?}",
                Checksummer::new(Checksum::Md5).expect("a checksummer")
            )
            .starts_with("Checksummer { checksum: Md5")
        );
        for checksum in Checksum::ALL {
            assert!(
                CHECKSUMS.iter().any(|(known, _, _)| *known == checksum),
                "{checksum:?} has no known answer"
            );
        }
    }

    #[test]
    fn each_checksum_is_named_as_the_standard_writes_it() {
        // Technique: partition, one case a variant; oracle: the standards'
        // own names, as the policy's rows write them.
        let words: Vec<&str> = Checksum::ALL.into_iter().map(Checksum::word).collect();
        assert_eq!(words, ["MD5", "SHA-1", "SHA-256", "SHA-512"]);
        assert_eq!(
            atomos_hexadecimal::encode(Checksum::Md5.of(b"abc").expect("MD5")),
            atomos_hexadecimal::encode(md5_listed(b"abc").expect("MD5"))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_checksum_is_the_digest_of_its_bytes_however_they_were_fed(
            bytes in prop::collection::vec(any::<u8>(), 0..300),
            cuts in prop::collection::vec(any::<prop::sample::Index>(), 0..6),
        ) {
            // Technique: metamorphic; oracle: one input, one digest -- each
            // checksum fed in pieces cut anywhere is the checksum of the
            // bytes at once, and that is the digest the crate's other
            // one-shot functions give the same bytes.
            let mut at: Vec<usize> = cuts.iter().map(|cut| cut.index(bytes.len() + 1)).collect();
            at.push(0);
            at.push(bytes.len());
            at.sort_unstable();
            for checksum in Checksum::ALL {
                let mut fed = Checksummer::new(checksum).expect("a checksummer");
                for window in at.windows(2) {
                    fed.update(&bytes[window[0]..window[1]]).expect("fed");
                }
                prop_assert_eq!(fed.finish().expect("finished"), checksum.of(&bytes).expect("at once"));
            }
            prop_assert_eq!(Checksum::Sha256.of(&bytes).expect("SHA-256"), content(&bytes).to_vec());
            prop_assert_eq!(Checksum::Sha512.of(&bytes).expect("SHA-512"), content_sha512(&bytes).to_vec());
            prop_assert_eq!(
                Checksum::Sha1.of(&bytes).expect("SHA-1"),
                sha1_fingerprint(&bytes).to_vec()
            );
            prop_assert_eq!(
                Checksum::Md5.of(&bytes).expect("MD5"),
                md5_listed(&bytes).expect("MD5").to_vec()
            );
        }
    }
}
