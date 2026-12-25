// SPDX-License-Identifier: Apache-2.0

//! Keys, and which of them may sign.
//!
//! A key file is certificates one after another: a primary key, the user IDs
//! it certifies, and subkeys it binds. Which of those keys may make a good
//! signature today is worked out from the signatures among them -- each
//! checked, none taken on its word:
//!
//! - a **primary key** counts when one of its own certifications or direct
//!   signatures holds, it has not revoked itself, and the newest of those
//!   does not say it has expired;
//! - a **subkey** counts when its primary does, the primary's newest binding
//!   of it holds and says it signs, the subkey has signed the binding back --
//!   without that, anybody could claim somebody else's signing key as their
//!   own -- and nothing has revoked or expired it;
//! - a primary key atomos **pins** by the SHA-256 of its key packet
//!   ([`Keyring::pinned`]) counts on that pin alone, its self-signatures
//!   believed for nothing -- until it revokes itself -- and its file holds
//!   the pinned certificates and nothing else;
//! - a **subkey of a pinned primary** counts as a subkey of an unpinned
//!   one does, the primary judged as an unpinned one is: what the pinned key
//!   itself bound, validly, is its word. A binding or a self-signature over
//!   SHA-1 binds nothing, so a pinned key whose own signatures are that old
//!   signs alone.
//!
//! A revocation by another key, which a certificate may name, is not read:
//! that key is not in the file, and a revocation nobody can check is no
//! revocation (`gpgv` reads it the same way).

use super::Error;
use super::packet::{Reader, packets};
use super::signature::{Kind, Signature};

/// The algorithms a key may be, for checking a signature with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PublicKey {
    /// RSA: the modulus and the exponent, most significant byte first.
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    /// Ed25519, in the version-4 form RFC 9580 calls `EdDSALegacy`.
    Ed25519([u8; 32]),
    /// Anything else, which nothing here checks a signature with.
    Unchecked,
}

/// The curve OpenPGP names Ed25519 by, in a version-4 key.
const ED25519: [u8; 9] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];

/// One key: a primary or a subkey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Key {
    /// When it was made.
    pub(super) created: u32,
    pub(super) public: PublicKey,
    /// SHA-1 over the key, as version 4 names a key: a name, which a
    /// signature says its key by, and never what atomos trusts a key by.
    pub(super) fingerprint: [u8; 20],
    /// SHA-256 over the same bytes: what atomos pins a key by
    /// ([`Keyring::pinned`]).
    pub(super) pin: [u8; 32],
    /// The packet's body, which every signature over the key hashes.
    body: Vec<u8>,
}

impl Key {
    /// A public key or public subkey packet's body.
    fn read(body: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let version = reader.u8()?;
        if version != 4 {
            return Err(Error::Unsupported(format!("a version {version} key")));
        }
        let created = reader.u32()?;
        let public = match reader.u8()? {
            1 => {
                let modulus = reader.mpi()?.to_vec();
                let exponent = reader.mpi()?.to_vec();
                PublicKey::Rsa { modulus, exponent }
            }
            22 => {
                let length = usize::from(reader.u8()?);
                let curve = reader.take(length)?;
                let point = reader.mpi()?;
                match (curve == ED25519, point.split_first()) {
                    (true, Some((0x40, point))) if point.len() == 32 => {
                        let mut bytes = [0; 32];
                        bytes.copy_from_slice(point);
                        PublicKey::Ed25519(bytes)
                    }
                    _ => PublicKey::Unchecked,
                }
            }
            _ => {
                let _ = reader.take(reader.rest().len())?;
                PublicKey::Unchecked
            }
        };
        if !reader.done() {
            return Err(Error::Malformed("a key with bytes after it".to_owned()));
        }
        let length = u16::try_from(body.len())
            .map_err(|_| Error::Malformed("a key longer than a key can be".to_owned()))?;
        let mut framed = vec![0x99];
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(body);
        // A version-4 key's fingerprint is SHA-1 of it, by definition (RFC
        // 9580, 5.5.4.2): a name, not a signature. What atomos trusts a key
        // by is SHA-256 of the same bytes, which no collision reaches (the
        // cryptography standard of 2026-12-13).
        let fingerprint = atomos_cryptography::digest::sha1_fingerprint(&framed);
        let pin = atomos_cryptography::digest::sha256(&framed);
        Ok(Self {
            created,
            public,
            fingerprint,
            pin,
            body: framed,
        })
    }

    /// The key as a signature over it hashes it: 0x99, its length, its body.
    fn hashed(&self) -> &[u8] {
        &self.body
    }

    /// Whether a signature names this key as the one that made it.
    pub(super) fn named_by(&self, signature: &Signature) -> bool {
        match (signature.issuer_fingerprint, signature.issuer_id) {
            (Some(fingerprint), _) => fingerprint == self.fingerprint,
            (None, Some(id)) => id == self.fingerprint[12..],
            (None, None) => false,
        }
    }
}

/// One certificate: a primary key and what hangs off it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Certificate {
    pub(super) primary: Key,
    /// Signatures on the primary key itself: direct ones and revocations.
    direct: Vec<Signature>,
    /// Each user ID and the signatures on it.
    user_ids: Vec<(Vec<u8>, Vec<Signature>)>,
    /// Each subkey and the signatures on it.
    subkeys: Vec<(Key, Vec<Signature>)>,
}

/// The keys an image trusts, read from its key files.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Keyring {
    certificates: Vec<Certificate>,
    /// A pinned key file's pins ([`Keyring::pinned`]): the primary keys
    /// that alone sign, each on its pin alone (Q-283), with the subkeys each
    /// bound validly to sign -- whatever else is read into it later.
    pinned: Option<Vec<[u8; 32]>>,
}

impl Keyring {
    /// The fingerprint of each primary key it holds, in upper-case hex, as
    /// a key is named where it is published.
    #[must_use]
    pub fn fingerprints(&self) -> Vec<String> {
        self.certificates
            .iter()
            .map(|certificate| hex::encode_upper(certificate.primary.fingerprint))
            .collect()
    }

    /// The pin of each primary key it holds, in lower-case hex, as
    /// [`Keyring::pinned`] takes one.
    #[must_use]
    pub fn pins(&self) -> Vec<String> {
        self.certificates
            .iter()
            .map(|certificate| hex::encode(certificate.primary.pin))
            .collect()
    }

    /// Read a key file -- binary, as Debian ships its keyrings, or armoured --
    /// and add what it holds.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for a file that is not a key file. A certificate
    /// of a kind this does not read -- another version, another algorithm --
    /// is kept out without failing the rest: it is a key that cannot have
    /// made a signature this checks.
    pub fn read(&mut self, file: &[u8]) -> Result<(), Error> {
        let (certificates, _) = certificates(&decoded(file)?)?;
        self.certificates.extend(certificates);
        Ok(())
    }

    /// The key file of the keys atomos carries and pins, as a keyring of
    /// those keys alone: the file holds one certificate for each of `pins`
    /// -- the SHA-256 of a primary key packet as a version-4 fingerprint
    /// frames it, sixty-four hexadecimal digits in either case -- and
    /// nothing else.
    ///
    /// Each primary signs on its pin alone, whatever its self-signatures
    /// say (Q-283): its own signatures may be over a digest that no longer
    /// counts. The key material is what the pin names, and no collision
    /// changes it -- where the fingerprint, SHA-1, is a name and not a pin
    /// (the cryptography standard of 2026-12-13). A revocation the key made
    /// of itself still ends it, even over SHA-1, as old as the key's other
    /// signatures: honouring one can only refuse. A subkey of it signs where
    /// it would under an unpinned primary: the pin names the primary by its
    /// whole key, and what that key bound -- over a digest that counts,
    /// backed by the subkey, neither revoked nor expired, the primary's own
    /// self-signature holding -- is its word (decision 0024, amended
    /// 2026-12-24). Nothing else in the file signs.
    ///
    /// A keyring that merely held the pinned keys among others would let
    /// any of the others sign by its own self-signatures, the pins naming
    /// some keys and vouching for none of the rest -- so another
    /// certificate refuses the file, of a kind this reads or not: one left
    /// out unread would be a key no one sees the file carries.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for a file that is not a key file;
    /// [`Error::Unpinned`] for one that holds anything but the pinned
    /// certificates alone, naming the pins it holds.
    pub fn pinned(file: &[u8], pins: &[&str]) -> Result<Self, Error> {
        let (certificates, unread) = certificates(&decoded(file)?)?;
        let found: Vec<String> = certificates
            .iter()
            .map(|certificate| hex::encode(certificate.primary.pin))
            .collect();
        let mut held = found.clone();
        let mut named: Vec<String> = pins.iter().map(|pin| pin.to_ascii_lowercase()).collect();
        held.sort();
        named.sort();
        if unread > 0 || held != named {
            return Err(Error::Unpinned {
                pins: pins.iter().map(|&pin| pin.to_owned()).collect(),
                found,
                unread,
            });
        }
        let pinned = certificates
            .iter()
            .map(|certificate| certificate.primary.pin)
            .collect();
        Ok(Self {
            certificates,
            pinned: Some(pinned),
        })
    }

    /// Every key that may make a good signature at `now`, primary or subkey.
    pub(super) fn signers(&self, now: u32) -> Vec<&Key> {
        let mut out = Vec::new();
        for certificate in &self.certificates {
            // In a pinned key file's keyring, a pinned primary signs
            // whatever its own signatures say -- none of them is believed
            // for it -- but for a revocation of itself, which ends it as it
            // ends any key; nothing else in it signs.
            if let Some(pinned) = &self.pinned {
                if pinned.contains(&certificate.primary.pin) && !certificate.revoked(now) {
                    out.push(&certificate.primary);
                    // What the pinned primary itself bound, validly, is its
                    // word: a signing subkey it binds signs where an
                    // unpinned primary's would, the primary judged as an
                    // unpinned one is -- a self-signature over a digest that
                    // counts, neither revoked nor expired.
                    if certificate.primary_holds(now).is_some() {
                        out.extend(certificate.signing_subkeys(now));
                    }
                }
                continue;
            }
            let Some(signs) = certificate.primary_holds(now) else {
                continue;
            };
            if signs {
                out.push(&certificate.primary);
            }
            out.extend(certificate.signing_subkeys(now));
        }
        out
    }
}

/// A key file's packets: the file itself, or what its armour holds.
fn decoded(file: &[u8]) -> Result<Vec<u8>, Error> {
    if file.len() > super::LARGEST_KEYRING {
        return Err(Error::Malformed(format!(
            "a key file of {} bytes, past the {} this reads",
            file.len(),
            super::LARGEST_KEYRING
        )));
    }
    if !file.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        return Ok(file.to_vec());
    }
    let text = std::str::from_utf8(file)
        .map_err(|_| Error::Malformed("an armoured key file that is not text".to_owned()))?;
    let lines: Vec<&str> = text.lines().collect();
    let (decoded, read) = super::armour::decoded(&lines[1..], "PUBLIC KEY BLOCK")?;
    if lines[1 + read..].iter().any(|line| !line.trim().is_empty()) {
        return Err(Error::Malformed(
            "an armoured key file with more after its end".to_owned(),
        ));
    }
    Ok(decoded)
}

/// The key flag that says a key signs data.
const SIGNS: u8 = 0x02;

/// Where a signature in a key file belongs: on the primary key, on the user
/// ID or the subkey at that place in the certificate, read just before it --
/// or nowhere, after something left out.
enum Into {
    Direct,
    UserId(usize),
    Subkey(usize),
    Nowhere,
}

/// The certificates in a run of packets, and how many more it holds of a
/// kind this does not read.
fn certificates(bytes: &[u8]) -> Result<(Vec<Certificate>, usize), Error> {
    let mut out = Vec::new();
    let mut unread = 0;
    // A certificate this cannot read is skipped up to the next primary key.
    let mut current: Option<Certificate> = None;
    let mut skipping = false;
    let mut into = Into::Direct;
    for packet in packets(bytes)? {
        match packet.tag {
            6 => {
                out.extend(current.take());
                match Key::read(packet.body) {
                    Ok(primary) => {
                        current = Some(Certificate {
                            primary,
                            direct: Vec::new(),
                            user_ids: Vec::new(),
                            subkeys: Vec::new(),
                        });
                        skipping = false;
                        into = Into::Direct;
                    }
                    Err(Error::Unsupported(_)) => {
                        skipping = true;
                        unread += 1;
                    }
                    Err(error) => return Err(error),
                }
            }
            _ if skipping => {}
            13 => {
                let certificate = current.as_mut().ok_or_else(orphan)?;
                into = Into::UserId(certificate.user_ids.len());
                certificate
                    .user_ids
                    .push((packet.body.to_vec(), Vec::new()));
            }
            14 => {
                let certificate = current.as_mut().ok_or_else(orphan)?;
                match Key::read(packet.body) {
                    Ok(subkey) => {
                        into = Into::Subkey(certificate.subkeys.len());
                        certificate.subkeys.push((subkey, Vec::new()));
                    }
                    Err(Error::Unsupported(_)) => into = Into::Nowhere,
                    Err(error) => return Err(error),
                }
            }
            // A user attribute -- a photo -- certifies nothing a signature
            // here needs, and its signatures go with it.
            17 => {
                current.as_ref().ok_or_else(orphan)?;
                into = Into::Nowhere;
            }
            2 => {
                let certificate = current.as_mut().ok_or_else(orphan)?;
                let signature = match Signature::read(packet.body) {
                    Ok(signature) => signature,
                    Err(Error::Unsupported(_)) => continue,
                    Err(error) => return Err(error),
                };
                match into {
                    Into::Direct => certificate.direct.push(signature),
                    Into::UserId(at) => certificate.user_ids[at].1.push(signature),
                    Into::Subkey(at) => certificate.subkeys[at].1.push(signature),
                    Into::Nowhere => {}
                }
            }
            // Trust packets are a keyring's local notes, and a marker says
            // nothing: neither is part of a certificate.
            10 | 12 => {}
            other => {
                return Err(Error::Malformed(format!(
                    "a key file with a packet of type {other} in it, which no key file holds"
                )));
            }
        }
    }
    out.extend(current);
    Ok((out, unread))
}

fn orphan() -> Error {
    Error::Malformed("a key file whose first packet is not a primary key".to_owned())
}

impl Certificate {
    /// Whether the primary key holds at `now` -- and if it does, whether it
    /// may sign: without key flags a primary key is taken to, as it always
    /// could; with them, it has to say so.
    fn primary_holds(&self, now: u32) -> Option<bool> {
        let primary = &self.primary;
        if self.revoked(now) {
            return None;
        }
        // Its own, held when made, before anything is checked by a key.
        let own = |signature: &&Signature| {
            primary.named_by(signature)
                && signature.created >= primary.created
                && signature.holds_at(now)
        };
        let direct = self
            .direct
            .iter()
            .filter(|signature| signature.kind == Kind::Direct)
            .filter(own)
            .filter(|signature| signature.made_by(&primary.public, &[primary.hashed()]));
        let certified = self.user_ids.iter().flat_map(|(user_id, signatures)| {
            let framed = framed_user_id(user_id);
            signatures
                .iter()
                .filter(|signature| signature.kind == Kind::Certification)
                .filter(own)
                .filter(move |signature| {
                    framed.as_ref().is_some_and(|framed| {
                        signature.made_by(&primary.public, &[primary.hashed(), framed])
                    })
                })
        });
        let newest = direct
            .chain(certified)
            .max_by_key(|signature| signature.created)?;
        if expired(primary.created, newest.key_expires, now) {
            return None;
        }
        Some(newest.key_flags.is_none_or(|flags| flags & SIGNS != 0))
    }

    /// Whether the primary key has revoked itself by `now`, over a digest
    /// that counts for a revocation -- SHA-1 and SHA-224 among them, which
    /// count for nothing else.
    fn revoked(&self, now: u32) -> bool {
        let primary = &self.primary;
        self.direct.iter().any(|signature| {
            signature.kind == Kind::KeyRevocation
                && primary.named_by(signature)
                && signature.created <= now.saturating_add(super::SKEW)
                && signature.revocation_made_by(&primary.public, &[primary.hashed()])
        })
    }

    /// Its subkeys that may sign at `now` ([`Self::subkey_signs`]).
    fn signing_subkeys(&self, now: u32) -> impl Iterator<Item = &Key> {
        self.subkeys
            .iter()
            .filter(move |(subkey, signatures)| self.subkey_signs(subkey, signatures, now))
            .map(|(subkey, _)| subkey)
    }

    /// Whether a subkey may sign at `now`: its newest binding by the primary
    /// holds over a digest that counts and says it signs, the subkey signed
    /// it back, and nothing revoked or expired it.
    fn subkey_signs(&self, subkey: &Key, signatures: &[Signature], now: u32) -> bool {
        let primary = &self.primary;
        let data = [primary.hashed(), subkey.hashed()];
        let revoked = signatures.iter().any(|signature| {
            signature.kind == Kind::SubkeyRevocation
                && primary.named_by(signature)
                && signature.created <= now.saturating_add(super::SKEW)
                && signature.revocation_made_by(&primary.public, &data)
        });
        if revoked {
            return false;
        }
        let Some(binding) = signatures
            .iter()
            .filter(|signature| {
                signature.kind == Kind::SubkeyBinding
                    && primary.named_by(signature)
                    && signature.created >= subkey.created
                    && signature.holds_at(now)
                    && signature.made_by(&primary.public, &data)
            })
            .max_by_key(|signature| signature.created)
        else {
            return false;
        };
        // A subkey signs only when its binding says so, and only when it has
        // vouched for the primary in turn.
        let signs = binding.key_flags.is_some_and(|flags| flags & SIGNS != 0);
        let backed = binding.embedded.as_deref().is_some_and(|back| {
            back.kind == Kind::PrimaryBinding
                && subkey.named_by(back)
                && back.holds_at(now)
                && back.made_by(&subkey.public, &data)
        });
        signs && backed && !expired(subkey.created, binding.key_expires, now)
    }
}

/// A user ID as a certification hashes it: 0xb4, its length in four bytes,
/// the ID.
fn framed_user_id(user_id: &[u8]) -> Option<Vec<u8>> {
    let length = u32::try_from(user_id.len()).ok()?;
    let mut framed = vec![0xb4];
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(user_id);
    Some(framed)
}

/// Whether a key made at `created` that lasts `lasts` seconds has ended by
/// `now`. No expiry, or zero, is a key that does not end.
fn expired(created: u32, lasts: Option<u32>, now: u32) -> bool {
    match lasts {
        None | Some(0) => false,
        Some(lasts) => u64::from(created) + u64::from(lasts) <= u64::from(now),
    }
}

#[cfg(test)]
mod tests {
    use super::super::packet::packets;
    use super::super::signature::tests::{MADE, signature};
    use super::{ED25519, Error, Key, Keyring, PublicKey, Signature, certificates, expired};

    /// Verifies: REQ-SIGN-12, REQ-SIGN-16. Technique: boundary.
    /// Oracle: specification (RFC 9580: a key expiration time of zero never ends).
    #[test]
    fn a_key_ends_when_its_signature_says_and_zero_is_never() {
        assert!(!expired(100, None, u32::MAX));
        assert!(!expired(100, Some(0), u32::MAX));
        assert!(!expired(100, Some(10), 109));
        assert!(expired(100, Some(10), 110));
        assert!(!expired(u32::MAX, Some(u32::MAX), u32::MAX), "no overflow");
    }

    #[test]
    fn a_key_file_that_is_not_one_is_refused() {
        let mut keyring = Keyring::default();
        // A signature with no key before it.
        assert!(keyring.read(&[0xc2, 1, 4]).is_err());
        // A packet no key file holds: literal data.
        assert!(keyring.read(&[0xcb, 0]).is_err());
        // Armour with nothing after its end but blank lines is fine; empty is
        // no certificates at all.
        keyring
            .read(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n\n")
            .expect("an empty block");
        assert_eq!(keyring.certificates, []);
        assert!(
            keyring
                .read(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n-----END PGP PUBLIC KEY BLOCK-----\nmore\n")
                .is_err()
        );
    }

    /// A packet of `tag`, in the new format.
    fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xc0 | tag];
        match u8::try_from(body.len()) {
            Ok(short) if short < 192 => out.push(short),
            _ => {
                out.push(255);
                out.extend(u32::try_from(body.len()).expect("short").to_be_bytes());
            }
        }
        out.extend_from_slice(body);
        out
    }

    /// A version-4 Ed25519 key's body, made at one second past 1970.
    fn ed25519_key(point: [u8; 32]) -> Vec<u8> {
        let mut body = vec![4, 0, 0, 0, 1, 22, 9];
        body.extend_from_slice(&ED25519);
        // 263 bits: the prefix 0x40, then the point.
        body.extend_from_slice(&[1, 7, 0x40]);
        body.extend_from_slice(&point);
        body
    }

    fn malformed(why: &str) -> Error {
        Error::Malformed(why.to_owned())
    }

    /// Verifies: REQ-SIGN-8. Technique: partition. Oracle: specification.
    #[test]
    fn what_a_key_file_holds_that_this_does_not_read_is_left_out_with_what_hangs_off_it() {
        let certification = || packet(2, &signature(0x13, &MADE));
        let mut v3_key = ed25519_key([1; 32]);
        v3_key[0] = 3;
        let mut v3_signature = signature(0x13, &MADE);
        v3_signature[0] = 3;
        let mut v5_subkey = ed25519_key([3; 32]);
        v5_subkey[0] = 5;
        let file = [
            // A certificate whose primary this does not read, skipped whole.
            packet(6, &v3_key),
            packet(13, b"skipped"),
            certification(),
            // One it does, with a keyring's trust note in it, a signature of
            // a version it does not read, a photo and a subkey it does not
            // read -- each with a signature that goes with it -- and a marker.
            packet(6, &ed25519_key([2; 32])),
            packet(12, b"trusted"),
            packet(13, b"kept"),
            certification(),
            packet(2, &v3_signature),
            packet(17, b"a photo"),
            certification(),
            packet(14, &v5_subkey),
            certification(),
            packet(10, b"PGP"),
        ]
        .concat();
        let (read, _) = certificates(&file).expect("read");
        assert_eq!(read.len(), 1);
        let only = &read[0];
        assert_eq!(only.primary.public, PublicKey::Ed25519([2; 32]));
        assert_eq!(
            only.user_ids,
            [(
                b"kept".to_vec(),
                vec![Signature::read(&signature(0x13, &MADE)).expect("a signature")]
            )]
        );
        assert_eq!(only.direct, []);
        assert_eq!(only.subkeys, []);
    }

    /// Verifies: REQ-SIGN-22. Technique: partition.
    /// Oracle: specification (the pins of the crafted certificates).
    ///
    /// A key file atomos carries and pins is taken as the
    /// pinned certificates alone -- one for each pin, in either case and
    /// any order -- and refused, naming what it holds, for another beside
    /// them, of a kind this reads or not, for one missing, and for none --
    /// else the other could sign by its own self-signatures. The cases:
    /// what a file holds against what is pinned.
    #[test]
    fn a_pinned_key_file_holds_the_pinned_certificates_alone_or_is_refused() {
        let one = packet(6, &ed25519_key([2; 32]));
        let two = packet(6, &ed25519_key([4; 32]));
        let mut v3_key = ed25519_key([1; 32]);
        v3_key[0] = 3;
        let unread = packet(6, &v3_key);
        let pin = |file: &[u8]| {
            let mut keyring = Keyring::default();
            keyring.read(file).expect("a key");
            keyring.pins().remove(0)
        };
        let (first, second) = (pin(&one), pin(&two));
        let both = [one.clone(), two.clone()].concat();

        let alone = Keyring::pinned(&one, &[&first.to_ascii_uppercase()]).expect("alone");
        assert_eq!(alone.pins(), std::slice::from_ref(&first));
        let held = alone.certificates[0].primary.pin;
        assert_eq!(alone.pinned, Some(vec![held]));
        // It signs on its pin alone -- unpinned, with no self-signature,
        // neither key would -- and alone: a key read into its keyring later
        // signs nothing.
        let pins_of = |keyring: &Keyring| -> Vec<[u8; 32]> {
            keyring.signers(1).iter().map(|key| key.pin).collect()
        };
        assert_eq!(pins_of(&alone), [held]);
        let mut grown = alone.clone();
        grown.read(&two).expect("a key");
        assert_eq!(pins_of(&grown), [held]);
        let mut unpinned = Keyring::default();
        unpinned.read(&both).expect("keys");
        assert_eq!(pins_of(&unpinned), Vec::<[u8; 32]>::new());
        let pair = Keyring::pinned(&both, &[&second, &first]).expect("both, each pinned");
        assert_eq!(pair.pins(), [first.clone(), second.clone()]);

        let refused = |file: &[u8], pins: &[&str]| {
            atomos_error::said(&Keyring::pinned(file, pins).expect_err("refused"))
        };
        let holds =
            |what: &str| format!("the key file is to hold the pin {first} alone, and holds {what}");
        // A second certificate beside the pinned one, the same one twice,
        // another alone, one this does not read, and none.
        assert_eq!(
            refused(&both, &[&first]),
            holds(&format!("the pin {first}, the pin {second}"))
        );
        assert_eq!(
            refused(&[one.clone(), one.clone()].concat(), &[&first]),
            holds(&format!("the pin {first}, the pin {first}"))
        );
        assert_eq!(
            refused(&two, &[&first]),
            holds(&format!("the pin {second}"))
        );
        assert_eq!(
            refused(&[one.clone(), unread.clone()].concat(), &[&first]),
            holds(&format!(
                "the pin {first}, 1 certificate(s) of a kind this does not read"
            ))
        );
        assert_eq!(refused(&[], &[&first]), holds("no certificate"));
        // Fewer than pinned.
        assert_eq!(
            refused(&one, &[&first, &second]),
            format!(
                "the key file is to hold the pin {first}, the pin {second} alone, and holds the pin {first}"
            )
        );
        // Not a key file at all.
        assert!(matches!(
            Keyring::pinned(&[0xcb, 0], &[&first]),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn a_key_file_that_breaks_where_it_is_read_is_refused_for_what_breaks() {
        let primary = packet(6, &ed25519_key([2; 32]));
        let refused = |packets: &[Vec<u8>]| certificates(&packets.concat()).map(|_| ());
        assert_eq!(
            refused(&[packet(6, &[4, 0])]),
            Err(malformed("4 bytes wanted where 1 are left"))
        );
        assert_eq!(
            refused(&[primary.clone(), packet(14, &[4, 0])]),
            Err(malformed("4 bytes wanted where 1 are left"))
        );
        assert_eq!(
            refused(&[primary.clone(), packet(2, &signature(0x13, &[]))]),
            Err(malformed("a signature that does not say when it was made"))
        );
        assert_eq!(
            refused(&[packet(17, b"a photo")]),
            Err(malformed(
                "a key file whose first packet is not a primary key"
            ))
        );
        let mut after = ed25519_key([2; 32]);
        after.push(0);
        assert_eq!(
            refused(&[packet(6, &after)]),
            Err(malformed("a key with bytes after it"))
        );
        // An algorithm this does not read, its key past what a signature
        // over it can say the length of.
        let mut long = vec![4, 0, 0, 0, 1, 99];
        long.resize(70_000, 0);
        assert_eq!(
            refused(&[packet(6, &long)]),
            Err(malformed("a key longer than a key can be"))
        );
        let mut keyring = Keyring::default();
        assert_eq!(
            keyring.read(&vec![0; (4 << 20) + 1]),
            Err(malformed(
                "a key file of 4194305 bytes, past the 4194304 this reads"
            ))
        );
        assert_eq!(
            keyring.read(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\xff\n"),
            Err(malformed("an armoured key file that is not text"))
        );
    }

    /// Verifies: REQ-SIGN-9, REQ-SIGN-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_of_a_curve_or_an_algorithm_this_does_not_check_is_read_as_one_it_does_not() {
        let unchecked = |body: &[u8]| Key::read(body).expect("read").public;
        // NIST P-384, which is not Ed25519.
        let mut p384 = vec![4, 0, 0, 0, 1, 22, 5, 0x2b, 0x81, 0x04, 0x00, 0x22];
        p384.extend_from_slice(&[1, 7, 0x40]);
        p384.extend_from_slice(&[2; 32]);
        assert_eq!(unchecked(&p384), PublicKey::Unchecked);
        // Ed25519's curve, its point not prefixed as EdDSALegacy writes it.
        let mut unprefixed = ed25519_key([2; 32]);
        let at = unprefixed.len() - 33;
        unprefixed[at] = 0x41;
        assert_eq!(unchecked(&unprefixed), PublicKey::Unchecked);
        assert_eq!(
            unchecked(&[4, 0, 0, 0, 1, 99, 1, 2, 3]),
            PublicKey::Unchecked
        );
        assert_eq!(
            Key::read(&[5, 0, 0, 0, 1, 22]),
            Err(Error::Unsupported("a version 5 key".to_owned()))
        );
    }

    #[test]
    fn a_signature_names_a_key_by_its_fingerprint_its_key_id_or_not_at_all() {
        let key = Key::read(&ed25519_key([2; 32])).expect("a key");
        let by = |issuer: &[u8]| {
            let mut hashed = MADE.to_vec();
            hashed.extend_from_slice(issuer);
            key.named_by(&Signature::read(&signature(0x00, &hashed)).expect("a signature"))
        };
        assert!(by(&[[22, 33, 4].as_slice(), &key.fingerprint].concat()));
        assert!(by(&[[9, 16].as_slice(), &key.fingerprint[12..]].concat()));
        assert!(!by(&[9, 16, 0, 0, 0, 0, 0, 0, 0, 1]));
        assert!(!by(&[]), "a signature that names no key names none");
    }

    /// Verifies: REQ-SIGN-12. Technique: partition. Oracle: specification.
    #[test]
    fn a_subkey_without_its_binding_signs_nothing() {
        let signer = include_bytes!("../../tests/fixtures/openpgp/test-signer.pgp");
        let mut unbound = Vec::new();
        let mut after_subkey = false;
        for read in packets(signer).expect("packets") {
            if !(after_subkey && read.tag == 2) {
                unbound.extend(packet(read.tag, read.body));
            }
            after_subkey = read.tag == 14;
        }
        // A quarter of an hour after the test key was made.
        let now = 1_767_225_600 + 900;
        let signers = |file: &[u8]| {
            let mut keyring = Keyring::default();
            keyring.read(file).expect("a key file");
            keyring
                .signers(now)
                .into_iter()
                .map(|key| key.fingerprint)
                .collect::<Vec<_>>()
        };
        let bound = signers(signer);
        assert_eq!(bound.len(), 2, "the primary and its subkey");
        assert_eq!(signers(&unbound), bound[..1], "the primary alone");
    }

    /// Verifies: REQ-SIGN-22. Technique: partition.
    /// Oracle: specification (the order `GnuPG` made the subkeys in).
    ///
    /// A pinned primary signs, and with it the subkeys it bound
    /// validly to sign -- not one that encrypts, not one bound over SHA-1,
    /// and not a subkey of another primary set beneath it in its file.
    /// The cases: a subkey's classes, in a key file made by `GnuPG` and one
    /// changed after.
    #[test]
    fn a_pinned_primary_signs_with_the_subkeys_it_bound_to_sign_alone() {
        let certifier = include_bytes!("../../tests/fixtures/openpgp/test-certifier.pgp");
        let signer = include_bytes!("../../tests/fixtures/openpgp/test-signer.pgp");
        let pin = |file: &[u8]| {
            let mut keyring = Keyring::default();
            keyring.read(file).expect("a key");
            keyring.pins().remove(0)
        };
        let fingerprints =
            |keys: Vec<&Key>| -> Vec<[u8; 20]> { keys.iter().map(|key| key.fingerprint).collect() };
        // An hour after the keys were made.
        let now = 1_767_225_600 + 3600;
        let pinned = Keyring::pinned(certifier, &[&pin(certifier)]).expect("pinned");
        let certificate = &pinned.certificates[0];
        let subkeys: Vec<[u8; 20]> = certificate
            .subkeys
            .iter()
            .map(|(subkey, _)| subkey.fingerprint)
            .collect();
        assert_eq!(subkeys.len(), 4, "signs, encrypts, bound over SHA-1, signs");
        let signing = vec![certificate.primary.fingerprint, subkeys[0], subkeys[3]];
        assert_eq!(fingerprints(pinned.signers(now)), signing);
        // The signer's subkey and its binding, set beneath the certifier.
        let mut transplanted = certifier.to_vec();
        let mut beneath = false;
        for read in packets(signer).expect("packets") {
            beneath = read.tag == 14 || (beneath && read.tag == 2);
            if beneath {
                transplanted.extend(packet(read.tag, read.body));
            }
        }
        let grown = Keyring::pinned(&transplanted, &[&pin(certifier)]).expect("pinned");
        assert_eq!(grown.certificates[0].subkeys.len(), 5, "read beneath it");
        assert_eq!(fingerprints(grown.signers(now)), signing);
    }
}
