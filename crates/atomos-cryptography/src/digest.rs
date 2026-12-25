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
//! OpenPGP signature packet, OpenSSH's SSHSIG ([`Sha2`]). Two digests are a
//! format's names for something and nothing verifies by them, so each is
//! offered under a name that says which: SHA-1 as an OpenPGP v4 key
//! fingerprint ([`sha1_fingerprint`]), MD5 as dpkg's `md5sums` lists a file
//! ([`md5_listed`]). [`Revoking`] names the two digests an OpenPGP
//! revocation alone is honoured over.
//!
//! [decision 0159]: ../../../docs/decisions/0159-the-dependency-model-s-engine.md#left

use std::fmt;
use std::io;

use atomos_openssl::hash::MessageDigest;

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
    /// value and the event's digest, and the event's digest itself.
    TpmExtend,
    /// TPM 2.0, Part 3, section 23.7: `TPM2_PolicyPCR`'s policy digest, over
    /// the policy before, the command code, the selection and the PCRs'
    /// digest.
    TpmPolicy,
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
    /// OpenZFS's label checksum: SHA-256 over a label's block with the
    /// block's own offset written as the verifier.
    ZfsLabelChecksum,
    /// OpenSSH's key fingerprint, `SHA256:` and the digest of the key's
    /// public blob in unpadded base64, as `ssh-keygen -l` writes it.
    OpenSshFingerprint,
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

    /// The digest of everything fed in.
    #[must_use]
    pub fn finish(self) -> [u8; SHA256] {
        self.state.finish()
    }
}

impl io::Write for Hashing {
    /// Every byte taken: a digest is never full.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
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
        self.0.update(&(bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
        self
    }

    /// The digest of the domain and every field fed in.
    #[must_use]
    pub fn finish(self) -> [u8; SHA256] {
        self.0.finish()
    }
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

impl Revoking {
    /// The digest of `bytes`: what the revocation's two left bytes are
    /// compared with, and an Ed25519 revocation signs.
    #[must_use]
    pub fn of(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => atomos_openssl::sha::sha1(bytes).to_vec(),
            Self::Sha224 => atomos_openssl::sha::sha224(bytes).to_vec(),
        }
    }

    /// OpenSSL's name for it, for a verifier.
    pub(crate) fn message_digest(self) -> MessageDigest {
        match self {
            Self::Sha1 => MessageDigest::sha1(),
            Self::Sha224 => MessageDigest::sha224(),
        }
    }
}

/// SHA-1 as a format's name for something, never as a signature's digest:
/// an OpenPGP v4 key fingerprint (RFC 9580, 5.5.4.2; EX-5). What atomos
/// trusts a key by is the SHA-256 of the same bytes.
#[must_use]
pub fn sha1_fingerprint(bytes: &[u8]) -> [u8; 20] {
    atomos_openssl::sha::sha1(bytes)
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

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use proptest::prelude::{any, prop, prop_assert_eq, prop_assert_ne, proptest};

    use super::{
        Framed, Hashing, Revoking, Sha2, Shared, SignatureFormat, Standard, content, framed,
        md5_listed, sha1_fingerprint, shared, standard,
    };

    /// FIPS 180-2's examples, B.1 and B.2, and the empty input's.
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
                assert_eq!(hex::encode(at_once(input)), expected);
                let mut digest = fed();
                for piece in input.chunks(5) {
                    digest.update(piece);
                }
                assert_eq!(hex::encode(digest.finish()), expected);
            }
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
    fn a_digest_written_to_is_the_digest_of_what_was_written_and_a_copy_goes_on_alone() {
        let mut written = Hashing::content();
        std::io::copy(&mut &b"ab"[..], &mut written).expect("copied");
        let copy = written.clone();
        assert_eq!(written.write(b"c").expect("written"), 1);
        written.flush().expect("flushed");
        assert_eq!(hex::encode(written.finish()), KNOWN[1].1);
        assert_eq!(copy.finish(), content(b"ab"));
    }

    #[test]
    fn a_framed_digest_is_the_sha256_of_each_field_after_its_length() {
        // Technique: known answer; oracle: the framing as specified --
        // every field, the domain first, as its length in eight bytes, least
        // significant first, then its bytes -- fed to FIPS 180-2's SHA-256.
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
            hex::encode(framed("", &[])),
            "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc"
        );
    }

    proptest! {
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

    /// FIPS 180-2's "abc" under each other digest here, and RFC 1321's.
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
            assert_eq!(hex::encode(&computed), expected, "{digest:?}");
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
        assert_eq!(hex::encode(sha1_fingerprint(b"abc")), fingerprint);
        assert_eq!(hex::encode(Revoking::Sha1.of(b"abc")), fingerprint);
        assert_eq!(
            hex::encode(Revoking::Sha224.of(b"abc")),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            hex::encode(md5_listed(b"abc").expect("MD5")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
    }
}
