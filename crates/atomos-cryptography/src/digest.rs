// SPDX-License-Identifier: Apache-2.0

//! Digests: SHA-256, where a format fixes it -- dm-verity, OCI, Debian's
//! archive, the TPM's bank, UEFI, a GPT's GUIDs -- and for identifiers that
//! are no security boundary (the standard's EX-9 and section 3.1).
//! OpenSSL's, whose SHA-NI path is two and a half times SHA-512's on the
//! machines atomos targets.
//!
//! SHA-384 and SHA-512 are here for the formats that name them -- an
//! OpenPGP signature packet ([`Sha2`]). Two digests are a format's names for
//! something and nothing verifies by them, so each is offered under a name
//! that says which: SHA-1 as an OpenPGP v4 key fingerprint
//! ([`sha1_fingerprint`]), MD5 as dpkg's `md5sums` lists a file
//! ([`md5_listed`]). [`Revoking`] names the two digests an OpenPGP
//! revocation alone is honoured over.
//!
//! What a signature names is computed one way, piece by piece
//! ([`Digesting`]), so that a signed file of any length is hashed where it
//! lies and never copied beside the signature's own bytes (roadmap
//! M4.158); its result ([`Digested`]) carries the algorithm it is of, and
//! is what an RSA signature is verified over
//! ([`crate::key::PublicKey::verify_rsa_with`]). No other digest is fed in
//! pieces through it: the algorithms are the two purpose-bound sets alone
//! ([`SignatureDigest`]). SHA-256 fed in pieces for anything else -- a
//! file's identity, a framed name -- is [`Sha256`]: infallible and
//! cloneable, over a digest context of SHA-256 fetched once for the
//! program. A signature's digest goes through a context of its own, made
//! for the one algorithm the signature names and finished once, whose
//! every step OpenSSL can refuse.

use std::io;

use atomos_openssl::hash::{DigestBytes, Hasher, MessageDigest};

/// How long a SHA-256 digest is, in bytes.
pub const SHA256: usize = 32;

/// The SHA-256 of `bytes`, at once.
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; SHA256] {
    atomos_openssl::sha::sha256(bytes)
}

/// A SHA-256 fed piece by piece, for what is not in memory at once: a file
/// read through it, a structure written field by field.
#[derive(Clone, Default)]
pub struct Sha256(atomos_openssl::sha::Sha256);

impl std::fmt::Debug for Sha256 {
    /// By its name alone: its state is no value to anyone reading.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Sha256")
    }
}

impl Sha256 {
    /// A digest of nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `bytes` fed in, after what was before.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// The digest of everything fed in.
    #[must_use]
    pub fn finish(self) -> [u8; SHA256] {
        self.0.finish()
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
#[derive(Debug, Clone)]
pub struct Framed(Sha256);

impl Framed {
    /// A digest of `domain`, what kind of name it is, and no field yet.
    #[must_use]
    pub fn new(domain: &str) -> Self {
        let mut framed = Self(Sha256::new());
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

/// The SHA-2 digests a format names and a signature may be made over:
/// what an OpenPGP signature packet says it hashed (EX-5).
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
    /// How long its digest is, in bytes.
    #[must_use]
    pub fn length(self) -> usize {
        match self {
            Self::Sha256 => SHA256,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

impl SignatureDigest for Sha2 {}

impl sealed::Sealed for Sha2 {
    fn algorithm(self) -> sealed::Algorithm {
        match self {
            Self::Sha256 => sealed::Algorithm::Sha256,
            Self::Sha384 => sealed::Algorithm::Sha384,
            Self::Sha512 => sealed::Algorithm::Sha512,
        }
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

impl SignatureDigest for Revoking {}

impl sealed::Sealed for Revoking {
    fn algorithm(self) -> sealed::Algorithm {
        match self {
            Self::Sha1 => sealed::Algorithm::Sha1,
            Self::Sha224 => sealed::Algorithm::Sha224,
        }
    }
}

mod sealed {
    /// What keeps [`super::SignatureDigest`] to the two sets of this
    /// module.
    pub trait Sealed {
        /// Which of the five digests it is.
        fn algorithm(self) -> Algorithm;
    }

    /// The five digests a signature may name, as one set inside the crate
    /// (`super::message_digest` gives OpenSSL's name for each).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Algorithm {
        /// SHA-1, a revocation's alone.
        Sha1,
        /// SHA-224, a revocation's alone.
        Sha224,
        /// SHA-256.
        Sha256,
        /// SHA-384.
        Sha384,
        /// SHA-512.
        Sha512,
    }
}

/// A digest an OpenPGP signature is made over: one any signature counts
/// over ([`Sha2`]), or one only a revocation does ([`Revoking`]) -- these
/// two sets alone, so that what is fed in pieces ([`Digesting`]) is a
/// digest a format names for a signature, and its result says which.
pub trait SignatureDigest: sealed::Sealed + Copy + std::fmt::Debug {}

/// OpenSSL's name for `algorithm`, inside the crate.
pub(crate) fn message_digest<D: SignatureDigest>(algorithm: D) -> MessageDigest {
    match algorithm.algorithm() {
        sealed::Algorithm::Sha1 => MessageDigest::sha1(),
        sealed::Algorithm::Sha224 => MessageDigest::sha224(),
        sealed::Algorithm::Sha256 => MessageDigest::sha256(),
        sealed::Algorithm::Sha384 => MessageDigest::sha384(),
        sealed::Algorithm::Sha512 => MessageDigest::sha512(),
    }
}

/// A digest a signature names, fed piece by piece: the signed bytes where
/// they lie -- a file of any length, read or decompressed as it comes --
/// then the signature's own, never copied into one buffer.
pub struct Digesting<D> {
    hasher: Hasher,
    algorithm: D,
}

impl<D: SignatureDigest> std::fmt::Debug for Digesting<D> {
    /// By its algorithm alone: its state is no value to anyone reading.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
            hasher: Hasher::new(message_digest(algorithm))?,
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
    bytes: DigestBytes,
    algorithm: D,
}

impl<D: SignatureDigest> std::fmt::Debug for Digested<D> {
    /// Its algorithm and its bytes in hexadecimal.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Digested")
            .field("algorithm", &self.algorithm)
            .field("bytes", &hex::encode(self.as_bytes()))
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
}

/// The SHA-512 of `bytes`, at once: for a format that names it over
/// bytes in memory (an SSH signature's `SSHSIG`).
#[must_use]
pub fn sha512(bytes: &[u8]) -> [u8; 64] {
    atomos_openssl::sha::sha512(bytes)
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
pub fn md5_listed(bytes: &[u8]) -> Result<[u8; 16], crate::Refused> {
    let digest = atomos_openssl::hash::hash(MessageDigest::md5(), bytes)?;
    let mut listed = [0; 16];
    listed.copy_from_slice(&digest);
    Ok(listed)
}

impl io::Write for Sha256 {
    /// Every byte taken: a digest is never full.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use proptest::prelude::{any, prop, prop_assert_eq, prop_assert_ne, proptest};

    use super::{
        Digested, Digesting, Framed, Revoking, Sha2, Sha256, SignatureDigest, framed, md5_listed,
        sha1_fingerprint, sha256,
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

    #[test]
    fn the_known_answers_come_out_at_once_and_piece_by_piece() {
        for (input, expected) in KNOWN {
            assert_eq!(hex::encode(sha256(input)), expected);
            let mut fed = Sha256::new();
            for piece in input.chunks(5) {
                fed.update(piece);
            }
            assert_eq!(hex::encode(fed.finish()), expected);
        }
    }

    #[test]
    fn a_digest_written_to_is_the_digest_of_what_was_written_and_a_copy_goes_on_alone() {
        let mut written = Sha256::new();
        std::io::copy(&mut &b"ab"[..], &mut written).expect("copied");
        let copy = written.clone();
        assert_eq!(written.write(b"c").expect("written"), 1);
        written.flush().expect("flushed");
        assert_eq!(hex::encode(written.finish()), KNOWN[1].1);
        assert_eq!(copy.finish(), sha256(b"ab"));
        assert_eq!(format!("{:?}", Sha256::new()), "Sha256");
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
        assert_eq!(framed("atomos test", &[b"ab", b"", b"c"]), sha256(&written));
        let mut fed = Framed::new("atomos test");
        fed.field(b"ab").field(b"").field(b"c");
        assert_eq!(fed.clone().finish(), sha256(&written));
        assert_eq!(format!("{fed:?}"), "Framed(Sha256)");
        assert_eq!(
            hex::encode(framed("", &[])),
            "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc"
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
    }

    /// The digest of `bytes` under `algorithm`, fed in pieces of three.
    fn digested<D: SignatureDigest>(algorithm: D, bytes: &[u8]) -> Digested<D> {
        let mut digest = Digesting::new(algorithm).expect("a digest");
        for piece in bytes.chunks(3) {
            digest.update(piece).expect("fed");
        }
        digest.finish().expect("finished")
    }

    /// FIPS 180-2's "abc" and its two-block message under each digest a
    /// signature names, fed in pieces, and RFC 1321's MD5.
    #[test]
    fn every_digest_a_signature_names_gives_its_known_answers_fed_in_pieces() {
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
            assert_eq!(hex::encode(computed.as_bytes()), abc, "{digest:?}");
            assert_eq!(computed.as_bytes().len(), digest.length(), "{digest:?}");
            assert_eq!(computed.algorithm(), digest);
            assert_eq!(
                hex::encode(digested(digest, KNOWN[2].0).as_bytes()),
                two_blocks,
                "{digest:?}"
            );
        }
        let fingerprint = "a9993e364706816aba3e25717850c26c9cd0d89d";
        assert_eq!(hex::encode(sha1_fingerprint(b"abc")), fingerprint);
        let sha1 = digested(Revoking::Sha1, b"abc");
        assert_eq!(hex::encode(sha1.as_bytes()), fingerprint);
        assert_eq!(sha1.algorithm(), Revoking::Sha1);
        assert_eq!(
            hex::encode(digested(Revoking::Sha224, b"abc").as_bytes()),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            hex::encode(md5_listed(b"abc").expect("MD5")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            format!("{:?}", Digesting::new(Sha2::Sha384).expect("a digest")),
            "Digesting(Sha384)"
        );
        assert_eq!(
            format!("{:?}", digested(Revoking::Sha224, b"")),
            "Digested { algorithm: Sha224, bytes: \"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f\" }"
        );
    }
}
