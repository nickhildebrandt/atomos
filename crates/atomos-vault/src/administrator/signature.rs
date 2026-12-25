// SPDX-License-Identifier: Apache-2.0

//! A signature as `ssh-keygen -Y sign` makes it and Git's SSH signing keeps
//! it in a commit: OpenSSH's `SSHSIG` (its `PROTOCOL.sshsig`), armoured.
//!
//! What is signed is never the message itself but a structure around its
//! digest, which names a *namespace* -- `git` for a commit, the purpose of
//! the signature -- so that a signature made for one purpose is no
//! signature for another.

use atomos_cryptography::digest::{Digesting, Sha2, SignatureFormat};
use atomos_cryptography::ssh::wire::{Reader, put_string};

use super::Error;
use super::key::{KIND, PrivateKey, PublicKey};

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
}

impl Signature {
    /// `key`'s signature over `message`, for `namespace`.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the key cannot sign or say its public half.
    pub fn made(key: &PrivateKey, namespace: &str, message: &[u8]) -> Result<Self, Error> {
        let signed = signed_data(namespace, HASH, message)?;
        Ok(Self {
            signer: key.public()?,
            namespace: namespace.to_owned(),
            hash: HASH.to_owned(),
            bytes: key.signed(&signed)?,
        })
    }

    /// A signature, armoured as `ssh-keygen` writes it: the armour's lines
    /// and base64 between them, white space around a line ignored -- Git
    /// indents each line of one in a commit by a space.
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
        Self::from_blob(&blob)
    }

    /// A signature's blob, unarmoured.
    fn from_blob(blob: &[u8]) -> Result<Self, Error> {
        let refused = |why: &str| Error::Signature {
            why: why.to_owned(),
        };
        let mut reader = Reader::new(blob);
        if reader.bytes(MAGIC.len()) != Some(MAGIC) {
            return Err(refused("it does not start with `SSHSIG`"));
        }
        if reader.number() != Some(VERSION) {
            return Err(refused("it is not of the format's version 1"));
        }
        let (Some(signer), Some(namespace), Some(_reserved), Some(hash), Some(signature)) = (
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
        let (Some(kind), Some(signature)) = (inner.string(), inner.string()) else {
            return Err(refused("the signature in it is cut short"));
        };
        if kind != KIND.as_bytes() || !inner.is_done() {
            return Err(refused("the signature in it is not an Ed25519 signature"));
        }
        Ok(Self {
            signer,
            namespace,
            hash,
            bytes: signature.to_vec(),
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
    /// not the signer's over this message.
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
        let mut blob = MAGIC.to_vec();
        blob.extend_from_slice(&VERSION.to_be_bytes());
        put_string(&mut blob, &self.signer.blob());
        put_string(&mut blob, self.namespace.as_bytes());
        put_string(&mut blob, b"");
        put_string(&mut blob, self.hash.as_bytes());
        let mut inner = Vec::with_capacity(83);
        put_string(&mut inner, KIND.as_bytes());
        put_string(&mut inner, &self.bytes);
        put_string(&mut blob, &inner);
        writeln!(formatter, "{BEGIN}")?;
        let encoded = atomos_cryptography::base64::encode(&blob);
        for line in encoded.as_bytes().chunks(LINE) {
            writeln!(formatter, "{}", String::from_utf8_lossy(line))?;
        }
        write!(formatter, "{END}")
    }
}

/// What a signature is made over: the magic, the namespace, the reserved
/// field, the digest's name and the message's digest.
///
/// # Errors
///
/// [`Error::Unusable`] where OpenSSL would not compute the digest.
fn signed_data(namespace: &str, hash: &str, message: &[u8]) -> Result<Vec<u8>, Error> {
    let algorithm = if hash == "sha256" {
        Sha2::Sha256
    } else {
        Sha2::Sha512
    };
    let digested = || {
        let mut digest = Digesting::new(algorithm, SignatureFormat::SshSig)?;
        digest.update(message)?;
        digest.finish()
    };
    let digested = digested().map_err(super::unusable("the message's digest"))?;
    let digest = digested.as_bytes();
    let mut out = MAGIC.to_vec();
    put_string(&mut out, namespace.as_bytes());
    put_string(&mut out, b"");
    put_string(&mut out, hash.as_bytes());
    put_string(&mut out, digest);
    Ok(out)
}

#[cfg(test)]
mod tests {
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

    /// Verifies: REQ-SIGN-123. Technique: partition. Oracle: reference (a signature ssh-keygen
    /// made).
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

    /// Verifies: REQ-SIGN-123. Technique: partition. Oracle: relation.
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

    /// Verifies: REQ-SIGN-123. Technique: syntax. Oracle: specification.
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

    /// Verifies: REQ-SIGN-123. Technique: partition. Oracle: specification.
    #[test]
    fn a_signature_of_another_digest_or_kind_is_refused() {
        use atomos_cryptography::ssh::wire::put_string;
        let key = PrivateKey::generate().expect("a key");
        let public = key.public().expect("public").blob();
        let made = |namespace: &[u8], hash: &[u8], kind: &[u8]| {
            let mut blob = b"SSHSIG".to_vec();
            blob.extend_from_slice(&1u32.to_be_bytes());
            put_string(&mut blob, &public);
            put_string(&mut blob, namespace);
            put_string(&mut blob, b"");
            put_string(&mut blob, hash);
            let mut inner = Vec::new();
            put_string(&mut inner, kind);
            put_string(&mut inner, &[0; 64]);
            put_string(&mut blob, &inner);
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
        let mut inner_short = b"SSHSIG".to_vec();
        inner_short.extend_from_slice(&1u32.to_be_bytes());
        for field in [
            &public[..],
            b"git",
            b"",
            b"sha512",
            b"\0\0\0\x0bssh-ed25519",
        ] {
            put_string(&mut inner_short, field);
        }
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
