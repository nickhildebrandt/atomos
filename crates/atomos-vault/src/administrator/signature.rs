// SPDX-License-Identifier: Apache-2.0

//! A signature as `ssh-keygen -Y sign` makes it: OpenSSH's `SSHSIG` (its
//! `PROTOCOL.sshsig`), armoured.
//!
//! What is signed is never the message itself but a structure around its
//! digest, which names a *namespace* -- `atomos-administrator-renewal` for
//! a renewal, the purpose of the signature -- so that a signature made for
//! one purpose is no signature for another.

use atomos_cryptography::digest::{Sha2, SignatureFormat};
use atomos_cryptography::ssh::wire::{self, Bounded, Reader, TooLong, Writer};

use super::Error;
use super::key::{PrivateKey, PublicKey};

/// What a signature's blob starts with, and the bytes signed do.
const MAGIC: &[u8] = b"SSHSIG";

/// The one version of the format.
const VERSION: u32 = 1;

/// The armour around it.
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";

/// How long a line of the armour is, as `ssh-keygen` writes it.
const LINE: usize = 70;

/// The digest a signature made here is over: SHA-512, `ssh-keygen`'s own.
const HASH: &str = "sha512";

/// A signature, read: who made it, for what, and the signature itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// The key that made it, as the signature names it.
    signer: PublicKey,
    /// What it was made for.
    namespace: String,
    /// The digest the message was taken with: `sha256` or `sha512`.
    hash: String,
    /// The Ed25519 signature's bytes.
    bytes: Vec<u8>,
    /// All of it in the wire encoding, as its armour carries it in base64:
    /// its one form, each field signed, checked by the signature or fixed --
    /// the reserved field empty -- so that its digest names it alone.
    blob: Vec<u8>,
}

impl Signature {
    /// `key`'s signature over `message`, for `namespace`.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the key cannot sign or say its public half;
    /// [`Error::TooLong`] where the namespace is longer than SSH's wire
    /// encoding holds.
    pub fn made(key: &PrivateKey, namespace: &str, message: &[u8]) -> Result<Self, Error> {
        let covered = signed_data(namespace, HASH, message)?;
        let signer = key.public()?;
        let bytes = key.signed(&covered)?;
        let blob = blob(&signer, namespace, &bytes)?;
        Ok(Self {
            signer,
            namespace: namespace.to_owned(),
            hash: HASH.to_owned(),
            bytes,
            blob,
        })
    }

    /// A signature, armoured as `ssh-keygen` writes it: the armour's lines
    /// and base64 between them, white space around a line ignored, as an
    /// indented block holds it.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`], saying what about it is not one.
    pub fn read(armoured: &str) -> Result<Self, Error> {
        let refused = |why: &str| Error::Signature {
            why: why.to_owned(),
        };
        let mut lines = armoured
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty());
        if lines.next() != Some(BEGIN) {
            return Err(refused(&format!("it does not begin with `{BEGIN}`")));
        }
        let mut encoded = String::new();
        let mut ended = false;
        for line in lines {
            if ended {
                return Err(refused(&format!("there is something after `{END}`")));
            }
            if line == END {
                ended = true;
            } else {
                encoded.push_str(line);
            }
        }
        if !ended {
            return Err(refused(&format!("it does not end with `{END}`")));
        }
        let blob = atomos_cryptography::base64::decode(&encoded)
            .map_err(|_| refused("what the armour holds is not base64"))?;
        Self::from_blob(blob)
    }

    /// A signature without its armour: the base64 between the armour's
    /// lines, joined, as [`Self::encoded`] writes it -- how a line of the
    /// backup list carries one.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`], saying what about it is not one.
    pub fn unarmoured(encoded: &str) -> Result<Self, Error> {
        let blob = atomos_cryptography::base64::decode(encoded).map_err(|_| Error::Signature {
            why: "it is not base64".to_owned(),
        })?;
        Self::from_blob(blob)
    }

    /// Its blob in standard base64, padded, without the armour: what
    /// [`Self::unarmoured`] reads.
    #[must_use]
    pub fn encoded(&self) -> String {
        atomos_cryptography::base64::encode(&self.blob)
    }

    /// A signature's blob, unarmoured.
    fn from_blob(blob: Vec<u8>) -> Result<Self, Error> {
        let refused = |why: &str| Error::Signature {
            why: why.to_owned(),
        };
        let mut reader = Reader::new(&blob);
        if reader.bytes(MAGIC.len()) != Ok(MAGIC) {
            return Err(refused("it does not start with `SSHSIG`"));
        }
        if reader.uint32() != Ok(VERSION) {
            return Err(refused("it is not of the format's version 1"));
        }
        let (Ok(signer), Ok(namespace), Ok(reserved), Ok(hash), Ok(signature)) = (
            reader.string(),
            reader.string(),
            reader.string(),
            reader.string(),
            reader.string(),
        ) else {
            return Err(refused("it is cut short"));
        };
        if !reader.is_done() {
            return Err(refused("there are bytes after the signature"));
        }
        // What is signed holds a reserved field of its own, empty whatever
        // the blob's says (`PROTOCOL.sshsig`; `sshsig.c` writes and checks
        // it so): bytes in the blob's would make one signature many, each
        // of another digest. `ssh-keygen` writes it empty.
        if !reserved.is_empty() {
            return Err(refused(
                "its reserved field holds bytes, and `ssh-keygen` writes it empty",
            ));
        }
        let signer = PublicKey::from_blob(signer)?;
        let namespace = std::str::from_utf8(namespace)
            .map_err(|_| refused("its namespace is not text"))?
            .to_owned();
        let hash = std::str::from_utf8(hash)
            .ok()
            .filter(|hash| *hash == "sha256" || *hash == "sha512")
            .ok_or_else(|| refused("its digest is neither sha256 nor sha512"))?
            .to_owned();
        let mut inner = Reader::new(signature);
        let (Ok(kind), Ok(signature)) = (inner.string(), inner.string()) else {
            return Err(refused("the signature in it is cut short"));
        };
        if kind != wire::ED25519 || !inner.is_done() {
            return Err(refused("the signature in it is not an Ed25519 signature"));
        }
        let bytes = signature.to_vec();
        Ok(Self {
            signer,
            namespace,
            hash,
            bytes,
            blob,
        })
    }

    /// The key that made it, as it says. Whether it did is [`Self::verify`].
    #[must_use]
    pub fn signer(&self) -> &PublicKey {
        &self.signer
    }

    /// Its digest, as a fingerprint is written: `SHA256:` and the SHA-256 of
    /// its armoured form in base64, the padding left off -- what a record
    /// that names this very signature, and no other, holds.
    #[must_use]
    pub fn digest(&self) -> String {
        let digest = atomos_cryptography::digest::content(self.to_string().as_bytes());
        format!(
            "SHA256:{}",
            atomos_cryptography::base64::encode_unpadded(&digest)
        )
    }

    /// Whether it is its signer's signature over `message`, made for
    /// `namespace`.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] where it was made for another namespace, or is
    /// not the signer's over this message; [`Error::TooLong`] where its
    /// digest's name is longer than SSH's wire encoding holds.
    pub fn verify(&self, namespace: &str, message: &[u8]) -> Result<(), Error> {
        if self.namespace != namespace {
            return Err(Error::Signature {
                why: format!(
                    "it was made for {:?}, and this asks for one made for {namespace:?}",
                    self.namespace
                ),
            });
        }
        if !self
            .signer
            .verifies(&self.bytes, &signed_data(namespace, &self.hash, message)?)
        {
            return Err(Error::Signature {
                why: format!(
                    "it is not {}'s over what it is said to be over: what was signed was \
                     changed, or the signature was",
                    self.signer.fingerprint()
                ),
            });
        }
        Ok(())
    }
}

impl std::fmt::Display for Signature {
    /// Armoured, as `ssh-keygen -Y sign` writes it.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(formatter, "{BEGIN}")?;
        let encoded = self.encoded();
        for line in encoded.as_bytes().chunks(LINE) {
            writeln!(formatter, "{}", String::from_utf8_lossy(line))?;
        }
        write!(formatter, "{END}")
    }
}

/// A signature's blob: the magic, the version, the signer's key, the
/// namespace, the reserved field, the digest's name and the signature --
/// `ssh-ed25519` and its bytes.
fn blob(signer: &PublicKey, namespace: &str, signature: &[u8]) -> Result<Vec<u8>, TooLong> {
    let mut inner = Vec::with_capacity(83);
    Writer::new(&mut inner)
        .string(wire::ED25519)
        .string(Bounded::new("signature", signature)?);
    let mut blob = Vec::new();
    Writer::new(&mut blob)
        .bytes(MAGIC)
        .uint32(VERSION)
        .string(Bounded::new("signer's key", &signer.blob())?)
        .string(Bounded::new("namespace", namespace.as_bytes())?)
        .string(b"")
        .string(Bounded::new("digest's name", HASH.as_bytes())?)
        .string(Bounded::new("signature", &inner)?);
    Ok(blob)
}

/// What a signature is made over: the magic, the namespace, the reserved
/// field, the digest's name and the message's digest.
fn signed_data(namespace: &str, hash: &str, message: &[u8]) -> Result<Vec<u8>, TooLong> {
    let digest = if hash == "sha256" {
        Sha2::Sha256
    } else {
        Sha2::Sha512
    }
    .of(SignatureFormat::SshSig, message);
    let mut out = Vec::new();
    Writer::new(&mut out)
        .bytes(MAGIC)
        .string(Bounded::new("namespace", namespace.as_bytes())?)
        .string(b"")
        .string(Bounded::new("digest's name", hash.as_bytes())?)
        .string(Bounded::new("digest", &digest)?);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::ssh::wire::{Bounded, Writer};

    use super::{BEGIN, END, Signature};
    use crate::administrator::{Error, PrivateKey, PublicKey};

    /// A signature `ssh-keygen -Y sign -n git` made over "test\n", with the
    /// key whose public line is beside it.
    const MADE_BY_SSH_KEYGEN: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgPoNg9260UVHPI3sN3bU0i2Ze6y
rE42eCxWso/DLdU6QAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5
AAAAQKZNA+mES/ocj4VWpqeV3Wo++CG5zyQWVphlDcU851UZai5nqDfHa780QCda2xJcTJ
TQuHWb5gMfWYqsXTHcgQs=
-----END SSH SIGNATURE-----";
    const ITS_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk";

    #[test]
    fn a_signature_ssh_keygen_made_verifies_and_is_written_back_as_it_was() {
        let read = Signature::read(MADE_BY_SSH_KEYGEN).expect("a signature");
        assert_eq!(read.signer(), &PublicKey::read(ITS_KEY).expect("a key"));
        read.verify("git", b"test\n").expect("it verifies");
        assert_eq!(read.to_string(), MADE_BY_SSH_KEYGEN);
        // Another message, another namespace.
        assert!(matches!(
            read.verify("git", b"test"),
            Err(Error::Signature { why }) if why.contains("changed")
        ));
        assert!(matches!(
            read.verify("atomos-administrator", b"test\n"),
            Err(Error::Signature { why }) if why.contains("made for \"git\"")
        ));
    }

    #[test]
    fn a_signature_made_here_verifies_and_reads_back() {
        let key = PrivateKey::generate().expect("a key");
        let made = Signature::made(&key, "atomos-administrator", b"a statement").expect("made");
        let read = Signature::read(&made.to_string()).expect("read back");
        assert_eq!(read, made);
        read.verify("atomos-administrator", b"a statement")
            .expect("it verifies");
        // Indented, as a commit carries it.
        let indented: String = made
            .to_string()
            .lines()
            .flat_map(|line| [" ", line, "\n"])
            .collect();
        assert_eq!(Signature::read(&indented).expect("indented"), made);
    }

    #[test]
    fn a_signature_without_its_armour_reads_as_the_armoured_one() {
        // Technique: partition (base64 of a signature, of no signature, and
        // no base64). Oracle: the armoured form, whose base64 is the same.
        let read = Signature::read(MADE_BY_SSH_KEYGEN).expect("a signature");
        let encoded: String = MADE_BY_SSH_KEYGEN
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        assert_eq!(read.encoded(), encoded);
        assert_eq!(Signature::unarmoured(&encoded).expect("unarmoured"), read);
        for (text, said) in [("!!!!", "not base64"), ("AAAA", "does not start with")] {
            let refused = Signature::unarmoured(text).expect_err(said);
            assert!(
                matches!(&refused, Error::Signature { why } if why.contains(said)),
                "{said}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    #[test]
    fn what_is_no_signature_says_what_about_it_is_not() {
        let blob = |bytes: &[u8]| {
            format!(
                "{BEGIN}\n{}\n{END}",
                atomos_cryptography::base64::encode(bytes)
            )
        };
        let mut short = b"SSHSIG".to_vec();
        short.extend_from_slice(&1u32.to_be_bytes());
        let mut version_two = b"SSHSIG".to_vec();
        version_two.extend_from_slice(&2u32.to_be_bytes());
        let good = Signature::read(MADE_BY_SSH_KEYGEN)
            .expect("good")
            .to_string();
        let mut trailing = atomos_cryptography::base64::decode(
            &good
                .lines()
                .filter(|line| !line.starts_with("-----"))
                .collect::<String>(),
        )
        .expect("base64");
        trailing.push(0);
        for (text, said) in [
            ("nothing".to_owned(), "does not begin"),
            (format!("{BEGIN}\nAAAA"), "does not end"),
            (format!("{good}\nmore"), "something after"),
            (format!("{BEGIN}\n!!!!\n{END}"), "not base64"),
            (blob(b"NOTSIG\0\0\0\x01"), "does not start with"),
            (blob(&version_two), "version 1"),
            (blob(&short), "cut short"),
            (blob(&trailing), "bytes after"),
        ] {
            let refused = Signature::read(&text).expect_err(said);
            assert!(
                matches!(&refused, Error::Signature { why } if why.contains(said)),
                "{said}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-SIGN-123. Technique: partition (the reserved field
    /// empty, and not). Oracle: specification (`PROTOCOL.sshsig`: what is
    /// signed holds a reserved field of its own, empty, so the blob's is
    /// signed by nothing; `ssh-keygen` writes it empty). One signature has
    /// one form, and its digest is that form's.
    #[test]
    fn a_signature_whose_reserved_field_is_not_empty_is_refused() {
        let key = PrivateKey::generate().expect("a key");
        let made = Signature::made(&key, "git", b"a commit").expect("made");
        let signer = key.public().expect("public").blob();
        let mut inner = Vec::new();
        Writer::new(&mut inner)
            .string(b"ssh-ed25519")
            .string(Bounded::new("signature", &made.bytes).expect("64 bytes"));
        let armoured = |reserved: &[u8]| {
            let mut blob = Vec::new();
            Writer::new(&mut blob)
                .bytes(b"SSHSIG")
                .uint32(1)
                .string(Bounded::new("signer", &signer).expect("short"))
                .string(b"git")
                .string(Bounded::new("reserved", reserved).expect("short"))
                .string(b"sha512")
                .string(Bounded::new("signature", &inner).expect("short"));
            format!(
                "{BEGIN}\n{}\n{END}",
                atomos_cryptography::base64::encode(&blob)
            )
        };
        let read = Signature::read(&armoured(b"")).expect("the signature as it was made");
        assert_eq!(read, made);
        assert_eq!(read.digest(), made.digest());
        read.verify("git", b"a commit").expect("it verifies");
        let refused = Signature::read(&armoured(b"another")).expect_err("refused");
        assert!(
            matches!(
                &refused,
                Error::Signature { why }
                    if why == "its reserved field holds bytes, and `ssh-keygen` writes it empty"
            ),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn a_signature_of_another_digest_or_kind_is_refused() {
        fn field(bytes: &[u8]) -> Bounded<'_> {
            Bounded::new("field", bytes).expect("short")
        }
        let key = PrivateKey::generate().expect("a key");
        let public = key.public().expect("public").blob();
        let made = |namespace: &[u8], hash: &[u8], kind: &[u8]| {
            let mut inner = Vec::new();
            Writer::new(&mut inner).string(field(kind)).string(&[0; 64]);
            let mut blob = Vec::new();
            Writer::new(&mut blob)
                .bytes(b"SSHSIG")
                .uint32(1)
                .string(field(&public))
                .string(field(namespace))
                .string(b"")
                .string(field(hash))
                .string(field(&inner));
            format!(
                "{BEGIN}\n{}\n{END}",
                atomos_cryptography::base64::encode(&blob)
            )
        };
        for (text, said) in [
            (made(b"git", b"md5", b"ssh-ed25519"), "neither sha256"),
            (made(b"git", b"sha512", b"ssh-rsa"), "not an Ed25519"),
            (made(&[0xff], b"sha512", b"ssh-ed25519"), "not text"),
        ] {
            let refused = Signature::read(&text).expect_err(said);
            assert!(
                matches!(&refused, Error::Signature { why } if why.contains(said)),
                "{said}: {}",
                atomos_error::said(&refused)
            );
        }
        // Over SHA-256, a digest ssh-keygen may be asked for: read, and
        // checked over that digest.
        let sha256 = Signature::read(&made(b"git", b"sha256", b"ssh-ed25519")).expect("read");
        assert!(sha256.verify("git", b"anything").is_err());
        let mut inner_short = Vec::new();
        Writer::new(&mut inner_short)
            .bytes(b"SSHSIG")
            .uint32(1)
            .string(field(&public))
            .string(b"git")
            .string(b"")
            .string(b"sha512")
            .string(b"\0\0\0\x0bssh-ed25519");
        let refused = Signature::read(&format!(
            "{BEGIN}\n{}\n{END}",
            atomos_cryptography::base64::encode(&inner_short)
        ))
        .expect_err("cut short");
        assert!(
            matches!(&refused, Error::Signature { why } if why.contains("signature in it is cut short"))
        );
    }
}
