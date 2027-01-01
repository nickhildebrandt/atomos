// SPDX-License-Identifier: Apache-2.0

//! A version-4 signature: what it says about itself, and whether a key made it.
//!
//! The cryptography is atomos-cryptography's (decision 0074), OpenSSL's
//! beneath it (decision 0040): RSA with PKCS #1 v1.5 padding over the digest
//! the packet names, and Ed25519.
//! What is ours is what the signature covers -- the hash of the data, then of
//! the signature's own hashed fields, then a trailer -- and the fields it is
//! read for. A field marked critical that this does not understand makes the
//! signature one that is not understood, and so not good (RFC 9580, 5.2.3.7).

use atomos_cryptography::Refused;
use atomos_cryptography::digest::{Digested, Digesting, Revoking, Sha2};

use super::Error;
use super::key::PublicKey;
use super::packet::{Reader, subpacket_length};

/// What a signature says it is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// Bytes as they are: what a detached signature is over.
    Binary,
    /// A text, line endings made CRLF: what a clear-signed message is.
    Text,
    /// A user ID, certified by the key it belongs to.
    Certification,
    /// A subkey, bound to its primary key by the primary.
    SubkeyBinding,
    /// The same binding the other way: the subkey vouching for its primary.
    PrimaryBinding,
    /// The primary key itself.
    Direct,
    /// The primary key, taken back.
    KeyRevocation,
    /// A subkey, taken back.
    SubkeyRevocation,
    /// Anything else, which nothing here accepts.
    Other,
}

impl Kind {
    fn of(byte: u8) -> Self {
        match byte {
            0x00 => Self::Binary,
            0x01 => Self::Text,
            0x10..=0x13 => Self::Certification,
            0x18 => Self::SubkeyBinding,
            0x19 => Self::PrimaryBinding,
            0x1f => Self::Direct,
            0x20 => Self::KeyRevocation,
            0x28 => Self::SubkeyRevocation,
            _ => Self::Other,
        }
    }
}

/// The digests a signature may be made over. SHA-1 and MD5 are not among
/// them: a signature over a hash that can be collided says nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn of(byte: u8) -> Option<Self> {
        match byte {
            8 => Some(Self::Sha256),
            9 => Some(Self::Sha384),
            10 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// Whether OpenPGP names the digest at all ([RFC 9580, 9.5]): MD5, SHA-1,
    /// RIPEMD-160, the SHA-2 and the SHA-3 family. A signature over one it
    /// does not name is not one a signer could have made.
    ///
    /// [RFC 9580, 9.5]: https://www.rfc-editor.org/rfc/rfc9580#section-9.5
    fn named(byte: u8) -> bool {
        matches!(byte, 1..=3 | 8..=12 | 14)
    }

    fn digest(self) -> Over {
        Over::Signing(match self {
            Self::Sha256 => Sha2::Sha256,
            Self::Sha384 => Sha2::Sha384,
            Self::Sha512 => Sha2::Sha512,
        })
    }
}

/// The digests a revocation counts over though no other signature does:
/// SHA-1 and SHA-224. Honouring a revocation can only end a key -- one a
/// collision forged refuses what the key signs and admits nothing -- and a
/// key pinned for its material (Q-283) is one whose own signatures, its
/// revocation among them, are as old as it is (the cryptography standard of
/// 2026-12-13). MD5 and RIPEMD-160 stay out: RFC 9580 forbids making a
/// signature with either, and no key atomos pins was given one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    Sha1,
    Sha224,
}

impl Ending {
    fn of(byte: u8) -> Option<Self> {
        match byte {
            2 => Some(Self::Sha1),
            11 => Some(Self::Sha224),
            _ => None,
        }
    }

    fn digest(self) -> Over {
        Over::Revoking(match self {
            Self::Sha1 => Revoking::Sha1,
            Self::Sha224 => Revoking::Sha224,
        })
    }
}

/// The digest a signature is checked over: one any signature counts over,
/// or one only a revocation does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Over {
    Signing(Sha2),
    Revoking(Revoking),
}

impl Over {
    /// A digest of nothing yet under it.
    ///
    /// # Errors
    ///
    /// Where OpenSSL would not set one up.
    pub(super) fn hashing(self) -> Result<Hashing, Refused> {
        Ok(match self {
            Self::Signing(digest) => Hashing::Signing(Digesting::new(digest)?),
            Self::Revoking(digest) => Hashing::Revoking(Digesting::new(digest)?),
        })
    }
}

/// A signature's digest while the data it is over is fed in: the data
/// where it lies, in whatever parts it comes -- a key's packets, a
/// canonical text, a file as it is read or decompressed -- before the
/// signature's own hashed part and its trailer ([`Signature::made`]). No
/// part is copied beside another, so a check holds nothing of the data
/// (roadmap M4.158).
#[derive(Debug)]
pub(super) enum Hashing {
    Signing(Digesting<Sha2>),
    Revoking(Digesting<Revoking>),
}

impl Hashing {
    /// `bytes` fed in, after what was before.
    ///
    /// # Errors
    ///
    /// Where OpenSSL refused them; the digest is then of nothing a
    /// signature can be over.
    pub(super) fn update(&mut self, bytes: &[u8]) -> Result<(), Refused> {
        match self {
            Self::Signing(digest) => digest.update(bytes),
            Self::Revoking(digest) => digest.update(bytes),
        }
    }

    /// The digest of everything fed in and then of `last`'s parts.
    fn finish_after(mut self, last: &[&[u8]]) -> Result<Hashed, Refused> {
        for part in last {
            self.update(part)?;
        }
        Ok(match self {
            Self::Signing(digest) => Hashed::Signing(digest.finish()?),
            Self::Revoking(digest) => Hashed::Revoking(digest.finish()?),
        })
    }
}

/// A finished [`Hashing`]: the digest and the algorithm it is of.
enum Hashed {
    Signing(Digested<Sha2>),
    Revoking(Digested<Revoking>),
}

impl Hashed {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Signing(digest) => digest.as_bytes(),
            Self::Revoking(digest) => digest.as_bytes(),
        }
    }
}

/// The signature value, as the algorithm that made it writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Rsa(Vec<u8>),
    Ed25519 {
        r: Vec<u8>,
        s: Vec<u8>,
    },
    /// An algorithm this does not check, which no key here can have made a
    /// good signature with.
    Unchecked,
}

/// A parsed version-4 signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Signature {
    pub(super) kind: Kind,
    /// The digest, when it is one this accepts.
    hash: Option<Hash>,
    /// The digest, when it is one only a revocation counts over.
    ending: Option<Ending>,
    /// Whether the digest is one OpenPGP names, weak or not.
    digest_named: bool,
    /// The bytes the trailer hashes: from the version to the end of the
    /// hashed subpackets.
    hashed: Vec<u8>,
    /// The trailer itself: 0x04, 0xff, and the length of that hashed part
    /// (RFC 9580, 5.2.4) -- six bytes and a length of two, which four hold.
    trailer: [u8; 6],
    /// The first two bytes of the digest, which a signature carries as a
    /// quick check.
    left: [u8; 2],
    value: Value,
    /// When it was made, from the hashed area.
    pub(super) created: u32,
    /// How long it holds after that, if it ends.
    expires: Option<u32>,
    /// How long the key it binds holds after the key was made, if it ends.
    pub(super) key_expires: Option<u32>,
    /// The key flags, if it says them.
    pub(super) key_flags: Option<u8>,
    /// Who made it: the full fingerprint when it says it.
    pub(super) issuer_fingerprint: Option<[u8; 20]>,
    /// And the key ID, which is the last eight bytes of it.
    pub(super) issuer_id: Option<[u8; 8]>,
    /// A signature inside this one: the subkey's half of a binding.
    pub(super) embedded: Option<Box<Signature>>,
    /// Whether every critical field is one this understands.
    understood: bool,
}

/// The fields a signature may mark critical and still be understood here:
/// those it reads, and those that say nothing about whether it is good.
const UNDERSTOOD: &[u8] = &[
    2,  // creation time
    3,  // signature expiration
    4,  // exportable
    7,  // revocable
    9,  // key expiration
    11, // preferred ciphers
    12, // revocation key
    16, // issuer key ID
    21, // preferred hashes
    22, // preferred compression
    23, // key server preferences
    25, // primary user ID
    26, // policy URI
    27, // key flags
    28, // signer's user ID
    29, // reason for revocation
    30, // features
    32, // embedded signature
    33, // issuer fingerprint
    34, // preferred AEAD algorithms
    39, // preferred AEAD ciphersuites
];

impl Signature {
    /// A signature packet's body.
    ///
    /// # Errors
    ///
    /// A signature that is not version 4, or not well formed. One that is
    /// well formed and made with something this does not check is read, and
    /// verifies as nothing.
    pub(super) fn read(body: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let version = reader.u8()?;
        if version != 4 {
            return Err(Error::Unsupported(format!("a version {version} signature")));
        }
        let kind = Kind::of(reader.u8()?);
        let algorithm = reader.u8()?;
        let digest = reader.u8()?;
        let hash = Hash::of(digest);
        let hashed_length = reader.u16()?;
        let hashed_area = reader.take(usize::from(hashed_length))?;
        let unhashed_length = usize::from(reader.u16()?);
        let unhashed_area = reader.take(unhashed_length)?;
        let left = reader.array()?;
        let value = match algorithm {
            1 => Value::Rsa(reader.mpi()?.to_vec()),
            22 => {
                let r = reader.mpi()?.to_vec();
                let s = reader.mpi()?.to_vec();
                Value::Ed25519 { r, s }
            }
            _ => {
                // Read past, unverifiable: nothing is assumed about it.
                let _ = reader.take(reader.rest().len())?;
                Value::Unchecked
            }
        };
        if !reader.done() {
            return Err(Error::packet(
                "a signature with bytes after its value".to_owned(),
            ));
        }

        let mut signature = Self {
            kind,
            hash,
            ending: Ending::of(digest),
            digest_named: Hash::named(digest),
            hashed: body[..6 + usize::from(hashed_length)].to_vec(),
            trailer: {
                let [a, b, c, d] = (6 + u32::from(hashed_length)).to_be_bytes();
                [0x04, 0xff, a, b, c, d]
            },
            left,
            value,
            created: 0,
            expires: None,
            key_expires: None,
            key_flags: None,
            issuer_fingerprint: None,
            issuer_id: None,
            embedded: None,
            understood: true,
        };
        let mut created = None;
        for field in subpackets(hashed_area)? {
            if field.critical && !UNDERSTOOD.contains(&field.kind) {
                signature.understood = false;
            }
            signature.take(field.kind, field.data, &mut created)?;
        }
        // The unhashed area is not covered by the signature, so nothing in it
        // may say anything that counts. It may say who made it -- which is a
        // hint for finding the key, checked by the key verifying -- and a
        // binding's embedded half, which carries its own signature.
        for Field { kind, data, .. } in subpackets(unhashed_area)? {
            match kind {
                16 if signature.issuer_id.is_none() => signature.take(kind, data, &mut created)?,
                32 if signature.embedded.is_none() => signature.take(kind, data, &mut created)?,
                _ => {}
            }
        }
        signature.created = created.ok_or_else(|| {
            Error::packet("a signature that does not say when it was made".to_owned())
        })?;
        Ok(signature)
    }

    /// Read one subpacket into what it says.
    fn take(&mut self, kind: u8, data: &[u8], created: &mut Option<u32>) -> Result<(), Error> {
        let mut reader = Reader::new(data);
        match kind {
            2 => {
                if created.is_some() {
                    return Err(Error::packet(
                        "a signature that says twice when it was made".to_owned(),
                    ));
                }
                *created = Some(reader.u32()?);
            }
            3 => self.expires = Some(reader.u32()?),
            9 => self.key_expires = Some(reader.u32()?),
            // RFC 9580, 5.2.3.29: a list of flags of any length, a flag not
            // stated is zero. The first octet holds every flag this reads
            // (signing among them); a second one -- `20 04` binds the
            // authenticating subkey of the SELinux userspace's release key
            // -- holds none of them.
            27 => {
                self.key_flags = Some(data.first().copied().unwrap_or(0));
                return Ok(());
            }
            16 => {
                self.issuer_id = Some(reader.array()?);
                return Ok(());
            }
            33 => {
                if reader.u8()? != 4 {
                    // A version-6 fingerprint names a key this does not read.
                    return Ok(());
                }
                self.issuer_fingerprint = Some(reader.array()?);
            }
            32 => {
                self.embedded = Some(Box::new(Self::read(data)?));
                return Ok(());
            }
            _ => return Ok(()),
        }
        if !reader.done() {
            return Err(Error::packet(format!(
                "a signature field {kind} longer than what it holds"
            )));
        }
        Ok(())
    }

    /// Whether `key` made this over `data` -- the bytes the kind of signature
    /// says, in their parts, without the trailer, which this adds.
    pub(super) fn made_by(&self, key: &PublicKey, data: &[&[u8]]) -> bool {
        // Where OpenSSL would not compute the digest, nothing is made.
        self.over()
            .is_some_and(|over| self.fed_and_made(over, key, data).unwrap_or(false))
    }

    /// Whether `key` made this revocation over `data`: as [`Self::made_by`],
    /// and over the digests only a revocation counts over ([`Ending`]).
    /// Where OpenSSL would not compute the digest, it is taken as made:
    /// honouring a revocation can only refuse a key, so a revocation that
    /// cannot be checked refuses it too.
    pub(super) fn revocation_made_by(&self, key: &PublicKey, data: &[&[u8]]) -> bool {
        self.revocation_over()
            .is_some_and(|over| self.fed_and_made(over, key, data).unwrap_or(true))
    }

    /// Whether `key` made this over `data`'s parts, fed in order to the
    /// digest `over`.
    fn fed_and_made(&self, over: Over, key: &PublicKey, data: &[&[u8]]) -> Result<bool, Refused> {
        let mut hashing = over.hashing()?;
        for part in data {
            hashing.update(part)?;
        }
        self.made(key, hashing)
    }

    /// The digest this is checked over, to be fed the data it is over and
    /// then judged by [`Self::made`]: `None` for a signature nothing makes
    /// good -- over a digest that does not count, or with a critical field
    /// this does not understand -- so that no byte of the data is hashed
    /// for it.
    pub(super) fn over(&self) -> Option<Over> {
        self.hash.filter(|_| self.understood).map(Hash::digest)
    }

    /// As [`Self::over`], for a revocation, which counts over the digests
    /// only it does too ([`Ending`]); `None` for any other kind.
    fn revocation_over(&self) -> Option<Over> {
        if !self.understood || !matches!(self.kind, Kind::KeyRevocation | Kind::SubkeyRevocation) {
            return None;
        }
        self.hash
            .map(Hash::digest)
            .or_else(|| self.ending.map(Ending::digest))
    }

    /// Whether `key` made this over the data `hashing` was fed: the data,
    /// then the hashed part of the signature, then the trailer -- 0x04,
    /// 0xff, and the length of that hashed part (RFC 9580, 5.2.4) -- hashed,
    /// and the digest checked against the two bytes the signature carries
    /// of it and verified with the key.
    ///
    /// # Errors
    ///
    /// Where OpenSSL refused to compute the digest.
    pub(super) fn made(&self, key: &PublicKey, hashing: Hashing) -> Result<bool, Refused> {
        let hashed = hashing.finish_after(&[&self.hashed, &self.trailer])?;
        Ok(self.verified(key, &hashed))
    }

    /// Whether `key` made this, its digest `hashed`.
    fn verified(&self, key: &PublicKey, hashed: &Hashed) -> bool {
        if hashed.as_bytes().get(..2) != Some(&self.left[..]) {
            return false;
        }
        match (key, &self.value) {
            (PublicKey::Rsa { modulus, exponent }, Value::Rsa(signature)) => {
                // The value is an integer, written without its leading zeros;
                // the check wants it as long as the modulus.
                if signature.len() > modulus.len() {
                    return false;
                }
                let mut padded = vec![0; modulus.len() - signature.len()];
                padded.extend_from_slice(signature);
                rsa_verifies(hashed, (modulus, exponent), &padded)
            }
            // EdDSA in a version-4 signature signs the digest, not the data.
            (PublicKey::Ed25519(point), Value::Ed25519 { r, s }) => {
                if r.len() > 32 || s.len() > 32 {
                    return false;
                }
                let mut value = [0u8; 64];
                value[32 - r.len()..32].copy_from_slice(r);
                value[64 - s.len()..].copy_from_slice(s);
                ed25519_verifies(point, hashed.as_bytes(), &value)
            }
            _ => false,
        }
    }

    /// Whether it was made by `now`, give or take the tolerance for two
    /// clocks, whether or not it has ended since.
    pub(super) fn made_by_then(&self, now: u32) -> bool {
        u64::from(self.created) <= u64::from(now) + u64::from(super::SKEW)
    }

    /// Whether it still holds at `now`: made by then -- give or take the
    /// tolerance for two clocks -- and not past its own end.
    pub(super) fn holds_at(&self, now: u32) -> bool {
        if !self.made_by_then(now) {
            return false;
        }
        match self.expires {
            None | Some(0) => true,
            Some(lasts) => u64::from(self.created) + u64::from(lasts) > u64::from(now),
        }
    }

    /// The digest it is made over, where it is one this reads.
    pub(super) fn hash(&self) -> Option<Hash> {
        self.hash
    }

    /// Whether the digest it says it is made over is one OpenPGP names: a
    /// weak one counts for nothing, one nobody names is a changed signature.
    pub(super) fn digest_named(&self) -> bool {
        self.digest_named
    }
}

/// The sizes of RSA key whose signatures count, in bits of the modulus (the
/// cryptography standard of 2026-12-13): 3072 at the least, the 128 bits of
/// security BSI TR-02102-1 asks of RSA -- every key atomos verifies with is
/// RSA 4096 or Ed25519 -- and 8192 at the most, past which a key buys
/// nothing anybody signs with and costs the verifier time.
const RSA_BITS: std::ops::RangeInclusive<u32> = 3072..=8192;

/// Whether an RSA key of `bits` is one whose signatures count.
fn rsa_counts(bits: u32) -> bool {
    RSA_BITS.contains(&bits)
}

/// Whether the RSA key `(modulus, exponent)` made `signature`, PKCS #1
/// v1.5 over the digest `hashed` -- and is of a size in [`RSA_BITS`],
/// outside which a key's signature vouches for nothing.
fn rsa_verifies(hashed: &Hashed, (modulus, exponent): (&[u8], &[u8]), signature: &[u8]) -> bool {
    atomos_cryptography::key::PublicKey::rsa(modulus, exponent).is_ok_and(|key| {
        rsa_counts(key.bits())
            && match hashed {
                Hashed::Signing(digest) => key.verify_rsa_with(digest, signature),
                Hashed::Revoking(digest) => key.verify_rsa_revocation(digest, signature),
            }
    })
}

/// Whether the ed25519 key `point` signed `digest` with `signature`: a
/// version-4 signature's `EdDSA` signs the digest, not the data.
fn ed25519_verifies(point: &[u8; 32], digest: &[u8], signature: &[u8]) -> bool {
    atomos_cryptography::key::PublicKey::ed25519(point)
        .is_ok_and(|key| key.verify(digest, signature))
}

/// One field of a signature's hashed or unhashed area.
struct Field<'a> {
    /// Whether a reader that does not understand it must not trust the
    /// signature.
    critical: bool,
    kind: u8,
    data: &'a [u8],
}

/// The fields of an area, in order.
fn subpackets(area: &[u8]) -> Result<Vec<Field<'_>>, Error> {
    let mut reader = Reader::new(area);
    let mut out = Vec::new();
    while !reader.done() {
        let length = subpacket_length(&mut reader)?;
        if length == 0 {
            return Err(Error::packet("a signature field with no type".to_owned()));
        }
        let body = reader.take(length)?;
        out.push(Field {
            critical: body[0] & 0x80 != 0,
            kind: body[0] & 0x7f,
            data: &body[1..],
        });
    }
    Ok(out)
}

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
pub(super) mod tests {
    use atomos_cryptography::digest::{
        Digesting, Revoking, Sha2, SignatureDigest, SignatureFormat, md5_listed,
    };
    use atomos_cryptography::key::{Kind as Algorithm, PrivateKey, RsaBits};
    use atomos_cryptography::policy::keys::KeyKind;

    use super::{Error, Kind, PublicKey, Signature, Value, subpackets};

    /// A version-4 signature with these hashed fields and an RSA value.
    pub(in crate::openpgp) fn signature(kind: u8, hashed: &[u8]) -> Vec<u8> {
        let mut body = vec![4, kind, 1, 8];
        body.extend_from_slice(&u16::try_from(hashed.len()).expect("short").to_be_bytes());
        body.extend_from_slice(hashed);
        body.extend_from_slice(&[0, 0]); // no unhashed fields
        body.extend_from_slice(&[0xab, 0xcd]); // the digest's first two bytes
        body.extend_from_slice(&[0, 1, 1]); // a one-bit value
        body
    }

    /// The hashed field saying when it was made.
    pub(in crate::openpgp) const MADE: [u8; 6] = [5, 2, 0, 0, 0, 7];

    #[test]
    fn what_a_signature_says_about_itself_is_read() {
        let mut hashed = MADE.to_vec();
        hashed.extend_from_slice(&[5, 3, 0, 0, 0, 9]); // expires
        hashed.extend_from_slice(&[2, 27, 0x02]); // signs
        hashed.extend_from_slice(&[22, 33, 4]);
        hashed.extend_from_slice(&[0x11; 20]);
        let read = Signature::read(&signature(0x01, &hashed)).expect("a signature");
        assert_eq!(read.kind, Kind::Text);
        assert_eq!(read.created, 7);
        assert_eq!(read.key_flags, Some(0x02));
        assert_eq!(read.issuer_fingerprint, Some([0x11; 20]));
        assert!(read.holds_at(10));
        assert!(!read.holds_at(16), "nine seconds after seven is sixteen");
    }

    /// Verifies: REQ-SIGN-12, REQ-SIGN-13. Technique: partition. Oracle: specification.
    ///
    /// RFC 9580, 5.2.3.29: the key flags are a list of any length, each
    /// flag not stated zero -- the `SELinux` userspace's release key binds
    /// its authenticating subkey with two (`20 04`, as `gpg --list-packets`
    /// reads it), beside its signing subkey. Its classes: no octet, one,
    /// two, three, and no field at all.
    #[test]
    fn key_flags_of_any_length_are_read_by_their_first_octet() {
        for (field, flags) in [
            (&[1_u8, 27][..], 0x00_u8),
            (&[2, 27, 0x02][..], 0x02),
            (&[3, 27, 0x20, 0x04][..], 0x20),
            (&[4, 27, 0x02, 0x00, 0x00][..], 0x02),
        ] {
            let mut hashed = MADE.to_vec();
            hashed.extend_from_slice(field);
            let read = Signature::read(&signature(0x18, &hashed)).expect("a binding");
            assert_eq!(read.key_flags, Some(flags), "{field:02x?}");
        }
        let read = Signature::read(&signature(0x18, &MADE)).expect("a binding");
        assert_eq!(read.key_flags, None, "flags not said at all");
    }

    #[test]
    fn a_signature_that_cannot_be_read_as_one_is_refused() {
        // No creation time; two of them; a field that runs past the area; a
        // version this does not read.
        assert!(Signature::read(&signature(0x01, &[])).is_err());
        let mut twice = MADE.to_vec();
        twice.extend_from_slice(&MADE);
        assert!(Signature::read(&signature(0x01, &twice)).is_err());
        assert!(Signature::read(&signature(0x01, &[9, 2, 0, 0, 0, 7])).is_err());
        let mut v3 = signature(0x01, &MADE);
        v3[0] = 3;
        assert!(Signature::read(&v3).is_err());
        assert!(subpackets(&[0]).is_err(), "a field with no type");
    }

    /// RFC 9580, 5.2.3.7: a subpacket's first length octet from 192 to 254
    /// is the first of two, `((first - 192) << 8) + second + 192`; the
    /// bounds 224 and 254 are where a packet would begin a part.
    #[test]
    fn a_subpacket_length_from_224_to_254_is_two_octets_not_a_part() {
        for (first, second, length) in [(224_u8, 0_u8, 8384_usize), (254, 255, 16319)] {
            let mut area = vec![first, second, 16];
            area.resize(2 + length, 0xab);
            let fields = subpackets(&area).expect("a two-octet length");
            assert_eq!(fields.len(), 1, "one field of {length} octets");
            assert_eq!(fields[0].kind, 16);
            assert_eq!(fields[0].data.len(), length - 1);
        }
    }

    #[test]
    fn a_digest_openpgp_does_not_name_is_told_from_a_weak_one() {
        let mut sha1 = signature(0x01, &MADE);
        sha1[3] = 2;
        let read = Signature::read(&sha1).expect("readable");
        assert!(
            read.hash().is_none() && read.digest_named(),
            "SHA-1: named, too weak"
        );
        let mut unnamed = signature(0x01, &MADE);
        unnamed[3] = 136;
        let read = Signature::read(&unnamed).expect("readable");
        assert!(
            read.hash().is_none() && !read.digest_named(),
            "136: nobody's"
        );
        assert!(
            Signature::read(&signature(0x01, &MADE))
                .expect("readable")
                .digest_named()
        );
    }

    #[test]
    fn a_critical_field_this_does_not_understand_makes_it_no_good() {
        let mut hashed = MADE.to_vec();
        // A notation (20), marked critical (the top bit).
        hashed.extend_from_slice(&[2, 0x94, 0]);
        let read = Signature::read(&signature(0x01, &hashed)).expect("readable");
        assert!(!read.understood);
    }

    #[test]
    fn what_a_signature_cannot_hold_is_refused_and_what_it_need_not_say_is_passed_over() {
        let mut after = signature(0x01, &MADE);
        after.push(0);
        assert_eq!(
            Signature::read(&after),
            Err(Error::packet(
                "a signature with bytes after its value".to_owned()
            ))
        );
        // A creation time of five bytes.
        let mut long = MADE.to_vec();
        long[0] = 6;
        long.push(0);
        assert_eq!(
            Signature::read(&signature(0x01, &long)),
            Err(Error::packet(
                "a signature field 2 longer than what it holds".to_owned()
            ))
        );
        // A version-6 fingerprint names a key this does not read: no issuer.
        let mut v6 = MADE.to_vec();
        v6.extend_from_slice(&[34, 33, 6]);
        v6.extend_from_slice(&[0x11; 32]);
        let read = Signature::read(&signature(0x01, &v6)).expect("readable");
        assert_eq!(read.issuer_fingerprint, None);
        // An algorithm this does not check: read past, verifying as nothing.
        let mut other = signature(0x01, &MADE);
        other[2] = 99;
        assert_eq!(
            Signature::read(&other).expect("readable").value,
            Value::Unchecked
        );
    }

    #[test]
    fn nothing_in_the_unhashed_area_says_when_a_signature_was_made() {
        // Nobody signed it: a creation time there is anybody's.
        let mut body = signature(0x01, &MADE);
        let at = 6 + MADE.len();
        body.splice(at..at + 2, [0, 6, 5, 2, 0, 0, 0, 99]);
        let read = Signature::read(&body).expect("readable");
        assert_eq!(read.created, 7);
    }

    /// A multiprecision integer as an encoder writes it.
    fn mpi(bytes: &[u8]) -> Vec<u8> {
        let start = bytes
            .iter()
            .position(|&byte| byte != 0)
            .unwrap_or(bytes.len());
        let bytes = &bytes[start..];
        let bits = bytes
            .first()
            .map_or(0, |top| 8 * bytes.len() - top.leading_zeros() as usize);
        let mut out = u16::try_from(bits).expect("short").to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    /// A text signature over `data` by `algorithm`, as a signer makes one:
    /// its hashed part, the SHA-256 digest's first two bytes, and the value
    /// `sign` makes -- encoded -- of the message and that digest.
    fn made_over(
        (algorithm, digest): (u8, u8),
        hashed: &[u8],
        data: &[u8],
        sign: impl FnOnce(&[u8], &[u8]) -> Vec<u8>,
    ) -> Signature {
        let mut body = vec![4, 0x01, algorithm, digest];
        body.extend_from_slice(&u16::try_from(hashed.len()).expect("short").to_be_bytes());
        body.extend_from_slice(hashed);
        let mut message = data.to_vec();
        message.extend_from_slice(&body);
        message.extend_from_slice(&[0x04, 0xff]);
        message.extend_from_slice(&u32::try_from(body.len()).expect("short").to_be_bytes());
        let digest = Sha2::Sha256.of(SignatureFormat::OpenPgp, &message);
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&digest[..2]);
        body.extend(sign(&message, &digest));
        Signature::read(&body).expect("readable")
    }

    /// A digest of a message, as a signer computes it.
    type Digest = fn(&[u8]) -> Vec<u8>;

    /// The digest of `bytes` under `algorithm`, as a signer computes it.
    fn digest_of<D: SignatureDigest>(algorithm: D, bytes: &[u8]) -> Vec<u8> {
        let mut digest = Digesting::new(algorithm).expect("a digest");
        digest.update(bytes).expect("fed");
        digest.finish().expect("finished").as_bytes().to_vec()
    }

    /// A signature of `kind` over `data` by the Ed25519 `key`, made over
    /// the digest OpenPGP numbers `number` -- computed as `digest` -- as a
    /// signer of that digest makes it.
    fn ed25519_made_as(
        (kind, number, digest): (u8, u8, Digest),
        key: &PrivateKey,
        data: &[u8],
    ) -> Signature {
        made_as((kind, 22, number, digest), data, |_, hashed| {
            let (r, s) = ed25519_signs(key, hashed);
            [mpi(&r), mpi(&s)].concat()
        })
    }

    /// A signature of `kind` over `data` by `algorithm`, made over the
    /// digest OpenPGP numbers `number` -- computed as `digest` -- its value
    /// what `sign` makes, encoded, of the message and that digest.
    fn made_as(
        (kind, algorithm, number, digest): (u8, u8, u8, Digest),
        data: &[u8],
        sign: impl FnOnce(&[u8], &[u8]) -> Vec<u8>,
    ) -> Signature {
        let mut body = vec![4, kind, algorithm, number];
        body.extend_from_slice(&u16::try_from(MADE.len()).expect("short").to_be_bytes());
        body.extend_from_slice(&MADE);
        let mut message = data.to_vec();
        message.extend_from_slice(&body);
        message.extend_from_slice(&[0x04, 0xff]);
        message.extend_from_slice(&u32::try_from(body.len()).expect("short").to_be_bytes());
        let hashed = digest(&message);
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&hashed[..2]);
        body.extend(sign(&message, &hashed));
        Signature::read(&body).expect("readable")
    }

    #[test]
    fn a_revocation_counts_over_sha1_and_sha224_where_nothing_else_does() {
        // Honouring a revocation can only refuse: over SHA-1 or SHA-224 it
        // counts, as a revocation of a key or of a subkey, and as nothing
        // else; over MD5, PGP 2's, never; and over
        // SHA-256 as anything does.
        let data = b"the key's packet";
        let (key, private) = ed25519();
        let (other, _) = ed25519();
        let sha1: Digest = |bytes| digest_of(Revoking::Sha1, bytes);
        let sha224: Digest = |bytes| digest_of(Revoking::Sha224, bytes);
        for (number, digest) in [(2, sha1), (11, sha224)] {
            for kind in [0x20, 0x28] {
                let revocation = ed25519_made_as((kind, number, digest), &private, data);
                assert!(
                    revocation.revocation_made_by(&key, &[data]),
                    "{kind:#x} {number}"
                );
                assert!(
                    !revocation.made_by(&key, &[data]),
                    "counts for nothing else"
                );
                assert!(
                    !revocation.revocation_made_by(&other, &[data]),
                    "another key"
                );
                assert!(!revocation.revocation_made_by(&key, &[b"other data"]));
            }
            let text = ed25519_made_as((0x01, number, digest), &private, data);
            assert!(
                !text.revocation_made_by(&key, &[data]),
                "a text is no revocation"
            );
            assert!(!text.made_by(&key, &[data]), "{number}: too weak to sign");
        }
        // MD5 as the signer of PGP 2 computed it: the digest dpkg's lists
        // name, the one MD5 atomos-cryptography computes.
        let md5: Digest = |bytes| md5_listed(bytes).expect("MD5").to_vec();
        let md5 = ed25519_made_as((0x20, 1, md5), &private, data);
        assert!(!md5.revocation_made_by(&key, &[data]), "MD5");
        let sha256: Digest = |bytes| digest_of(Sha2::Sha256, bytes);
        let strong = ed25519_made_as((0x20, 8, sha256), &private, data);
        assert!(strong.revocation_made_by(&key, &[data]) && strong.made_by(&key, &[data]));
    }

    fn rsa(bits: RsaBits) -> (PublicKey, PrivateKey) {
        let key = PrivateKey::made(KeyKind::probe(Algorithm::Rsa(bits))).expect("a key");
        let (modulus, exponent) = key
            .public()
            .expect("its public half")
            .rsa_components()
            .expect("RSA");
        (PublicKey::Rsa { modulus, exponent }, key)
    }

    /// PKCS #1 v1.5 over SHA-256, as an MPI.
    fn rsa_signs(key: &PrivateKey, message: &[u8]) -> Vec<u8> {
        mpi(&key.sign(message).expect("signed"))
    }

    /// A new Ed25519 key, its public half as a key packet holds it.
    pub(in crate::openpgp) fn ed25519() -> (PublicKey, PrivateKey) {
        let key = PrivateKey::made(KeyKind::probe(Algorithm::Ed25519)).expect("a key");
        let point = key
            .public()
            .and_then(|public| public.raw())
            .expect("its point");
        (PublicKey::Ed25519(point.try_into().expect("32 bytes")), key)
    }

    /// The body of a version-4 signature of `kind` over `data` by the
    /// Ed25519 `key`, over SHA-256, with `hashed` as its hashed fields: one
    /// a test makes as a key's holder makes it.
    pub(in crate::openpgp) fn ed25519_signed(
        kind: u8,
        hashed: &[u8],
        key: &PrivateKey,
        data: &[&[u8]],
    ) -> Vec<u8> {
        let mut body = vec![4, kind, 22, 8];
        body.extend_from_slice(&u16::try_from(hashed.len()).expect("short").to_be_bytes());
        body.extend_from_slice(hashed);
        let mut message = data.concat();
        message.extend_from_slice(&body);
        message.extend_from_slice(&[0x04, 0xff]);
        message.extend_from_slice(&u32::try_from(body.len()).expect("short").to_be_bytes());
        let digest = Sha2::Sha256.of(SignatureFormat::OpenPgp, &message);
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&digest[..2]);
        let (r, s) = ed25519_signs(key, &digest);
        body.extend([mpi(&r), mpi(&s)].concat());
        body
    }

    /// `r` and `s` of an Ed25519 signature over `digest`.
    fn ed25519_signs(key: &PrivateKey, digest: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let value = key.sign(digest).expect("signed");
        let (r, s) = value.split_at(32);
        (r.to_vec(), s.to_vec())
    }

    #[test]
    fn an_rsa_revocation_counts_over_sha1_as_the_openssl_command_makes_one() {
        // The RSA key a project revokes itself with over SHA-1 (decision
        // 0024, Later): a signature atomos makes with no digest but SHA-2,
        // so the reference makes it.
        let (key, private) = rsa(RsaBits::B3072);
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path();
        std::fs::write(
            path.join("key.pem"),
            private.pem().expect("PEM").expose_secret(),
        )
        .expect("written");
        let data: &[u8] = b"the key's packet";
        let sha1: Digest = |bytes| digest_of(Revoking::Sha1, bytes);
        let revocation = made_as((0x20, 1, 2, sha1), data, |message, _| {
            std::fs::write(path.join("message"), message).expect("written");
            let done = atomos_testkit::run::command("openssl")
                .args([
                    "dgst",
                    "-sha1",
                    "-sign",
                    "key.pem",
                    "-out",
                    "signature",
                    "message",
                ])
                .current_dir(path)
                .status()
                .expect("openssl runs");
            assert!(done.success());
            mpi(&std::fs::read(path.join("signature")).expect("signed"))
        });
        assert!(revocation.revocation_made_by(&key, &[data]));
        assert!(
            !revocation.made_by(&key, &[data]),
            "counts for nothing else"
        );
        assert!(!revocation.revocation_made_by(&key, &[b"other data"]));
    }

    #[test]
    fn an_rsa_key_counts_from_3072_to_8192_bits_and_at_no_other_size() {
        for (bits, counts) in [
            (1024, false),
            (2048, false),
            (3071, false),
            (3072, true),
            (4096, true),
            (8192, true),
            (8193, false),
            (16384, false),
        ] {
            assert_eq!(super::rsa_counts(bits), counts, "{bits}");
        }
    }

    #[test]
    fn a_good_signature_holds_by_its_own_key_alone_and_over_its_own_data_alone() {
        let data: &[u8] = b"Origin: atomos\r\n";
        let (rsa_key, rsa_private) = rsa(RsaBits::B3072);
        let (ed_key, ed_private) = ed25519();
        let by_rsa = made_over((1, 8), &MADE, data, |message, _| {
            rsa_signs(&rsa_private, message)
        });
        let by_ed = made_over((22, 8), &MADE, data, |_, digest| {
            let (r, s) = ed25519_signs(&ed_private, digest);
            [mpi(&r), mpi(&s)].concat()
        });
        assert!(by_rsa.made_by(&rsa_key, &[data]));
        assert!(by_ed.made_by(&ed_key, &[data]));
        assert!(!by_rsa.made_by(&rsa_key, &[b"Origin: evil\r\n"]));
        // A key of the other algorithm, and one this does not check.
        assert!(!by_rsa.made_by(&ed_key, &[data]));
        assert!(!by_ed.made_by(&rsa_key, &[data]));
        assert!(!by_ed.made_by(&PublicKey::Unchecked, &[data]));
    }

    /// Requirement: what a signature is over is fed in its parts where they
    /// lie, then the signature's hashed part and trailer (roadmap M4.158):
    /// it holds over the parts as over their whole, and a byte changed in
    /// the first, a middle or the last part, or in the hashed part or the
    /// trailer, refuses it -- by the signature itself, its two left bytes
    /// made to agree. Technique: a breaker per part, for RSA over SHA-256
    /// and Ed25519 over each SHA-2. Oracle: signatures made as a signer
    /// makes them, RFC 9580, 5.2.4.
    #[test]
    fn a_signature_holds_over_its_data_in_parts_and_a_changed_byte_in_any_part_refuses_it() {
        let parts: [&[u8]; 3] = [b"the first part", b"a middle part", b"the last part"];
        let data = parts.concat();
        let (rsa_key, rsa_private) = rsa(RsaBits::B3072);
        let (ed_key, ed_private) = ed25519();
        let sha256: Digest = |bytes| digest_of(Sha2::Sha256, bytes);
        let sha384: Digest = |bytes| digest_of(Sha2::Sha384, bytes);
        let sha512: Digest = |bytes| digest_of(Sha2::Sha512, bytes);
        let mut made = vec![(
            &rsa_key,
            sha256,
            made_as((0x00, 1, 8, sha256), &data, |message, _| {
                rsa_signs(&rsa_private, message)
            }),
        )];
        for (number, digest) in [(8, sha256), (9, sha384), (10, sha512)] {
            made.push((
                &ed_key,
                digest,
                ed25519_made_as((0x00, number, digest), &ed_private, &data),
            ));
        }
        // The signature with its left bytes those of `parts` hashed with
        // its hashed part and trailer: only the value can refuse it then.
        let agreeing = |signature: &Signature, digest: Digest, parts: &[&[u8]]| {
            let mut message = parts.concat();
            message.extend_from_slice(&signature.hashed);
            message.extend_from_slice(&signature.trailer);
            let mut agreeing = signature.clone();
            agreeing.left.copy_from_slice(&digest(&message)[..2]);
            agreeing
        };
        for (key, digest, signature) in &made {
            let hash = signature.hash;
            assert!(signature.made_by(key, &parts), "{hash:?}");
            assert!(signature.made_by(key, &[&data]), "{hash:?}");
            for (part, at) in [(0, 0), (1, 6), (2, parts[2].len() - 1)] {
                let mut changed: Vec<Vec<u8>> = parts.iter().map(|part| part.to_vec()).collect();
                changed[part][at] ^= 1;
                let changed: Vec<&[u8]> = changed.iter().map(Vec::as_slice).collect();
                assert!(!signature.made_by(key, &changed), "{hash:?} {part}");
                let agreeing = agreeing(signature, *digest, &changed);
                assert!(
                    !agreeing.made_by(key, &changed),
                    "{hash:?} {part}, agreeing"
                );
            }
            let mut hashed = signature.clone();
            let last = hashed.hashed.len() - 1;
            hashed.hashed[last] ^= 1;
            assert!(!hashed.made_by(key, &parts), "{hash:?}");
            let hashed = agreeing(&hashed, *digest, &parts);
            assert!(
                !hashed.made_by(key, &parts),
                "{hash:?}, hashed part, agreeing"
            );
            let mut trailer = signature.clone();
            trailer.trailer[5] ^= 1;
            let trailer = agreeing(&trailer, *digest, &parts);
            assert!(!trailer.made_by(key, &parts), "{hash:?}, trailer, agreeing");
            // Its left bytes alone changed: the quick check refuses it.
            let mut left = signature.clone();
            left.left[0] ^= 1;
            assert!(!left.made_by(key, &parts), "{hash:?}, left");
        }
    }

    #[test]
    fn a_signature_that_would_hold_holds_nothing_when_its_key_or_its_form_cannot_vouch() {
        let data: &[u8] = b"Origin: atomos\r\n";
        // An RSA key of 2048 bits, its signature good as arithmetic: below
        // the floor of 3072.
        let (short_key, short_private) = rsa(RsaBits::B2048);
        let by_short = made_over((1, 8), &MADE, data, |message, _| {
            rsa_signs(&short_private, message)
        });
        assert!(!by_short.made_by(&short_key, &[data]), "under 3072 bits");
        // A value longer than the key's modulus, which no key of it makes.
        let (rsa_key, _) = rsa(RsaBits::B3072);
        let too_long = made_over((1, 8), &MADE, data, |_, _| mpi(&[0xff; 385]));
        assert!(!too_long.made_by(&rsa_key, &[data]));
        // An Ed25519 half longer than 32 bytes, likewise.
        let (ed_key, ed_private) = ed25519();
        let wide = made_over((22, 8), &MADE, data, |_, digest| {
            let (_, s) = ed25519_signs(&ed_private, digest);
            [mpi(&[0xff; 33]), mpi(&s)].concat()
        });
        assert!(!wide.made_by(&ed_key, &[data]));
        // Over SHA-1, and with a critical field this does not understand:
        // each made well, and neither good.
        let sha1 = made_over((22, 2), &MADE, data, |_, digest| {
            let (r, s) = ed25519_signs(&ed_private, digest);
            [mpi(&r), mpi(&s)].concat()
        });
        assert!(!sha1.made_by(&ed_key, &[data]));
        let mut critical = MADE.to_vec();
        critical.extend_from_slice(&[2, 0x94, 0]);
        let not_understood = made_over((22, 8), &critical, data, |_, digest| {
            let (r, s) = ed25519_signs(&ed_private, digest);
            [mpi(&r), mpi(&s)].concat()
        });
        assert!(!not_understood.made_by(&ed_key, &[data]));
        // The same, the field not critical: good.
        critical[MADE.len() + 1] = 0x14;
        let understood = made_over((22, 8), &critical, data, |_, digest| {
            let (r, s) = ed25519_signs(&ed_private, digest);
            [mpi(&r), mpi(&s)].concat()
        });
        assert!(understood.made_by(&ed_key, &[data]));
    }

    #[test]
    fn each_kind_is_the_one_rfc_9580_gives_its_byte_and_the_rest_are_other() {
        // RFC 9580, 5.2.1: the four certifications are one kind here, and a
        // certification's revocation (0x30), a timestamp (0x40) and a third
        // party's confirmation (0x50) are nothing this accepts.
        for (byte, kind) in [
            (0x00, Kind::Binary),
            (0x01, Kind::Text),
            (0x10, Kind::Certification),
            (0x13, Kind::Certification),
            (0x18, Kind::SubkeyBinding),
            (0x19, Kind::PrimaryBinding),
            (0x1f, Kind::Direct),
            (0x20, Kind::KeyRevocation),
            (0x28, Kind::SubkeyRevocation),
            (0x02, Kind::Other),
            (0x30, Kind::Other),
            (0x40, Kind::Other),
            (0x50, Kind::Other),
        ] {
            assert_eq!(Kind::of(byte), kind, "{byte:#04x}");
        }
    }
}
